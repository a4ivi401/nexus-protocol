//! Channel-bound peer authentication (SPAKE2 over a QUIC/TLS 1.3 connection).
//!
//! The QUIC connection is already mutually authenticated with each device's
//! Ed25519 key, but nothing yet proves the key on the other end is the one
//! the *human* intended: a malicious rendezvous server or relay could have
//! handed out its own key. The PAKE closes that gap:
//!
//! * password = one-time code shown on the host (or, later, OPAQUE password),
//! * SPAKE2 identities = viewer / host key fingerprints *as seen by each side*,
//! * confirmation keys are derived with the TLS exporter as HKDF salt.
//!
//! A man-in-the-middle terminates two different TLS connections, so the two
//! sides see different exporters and different fingerprints, and the
//! confirmation MACs never verify — even if the MITM knows nothing else.
//! Each run gives an active attacker exactly one online guess of the code.
//!
//! Message flow (on the control stream):
//! ```text
//! viewer -> host : AuthStart   { method, msg: spake_A }
//! host -> viewer : AuthChallenge { msg: spake_B, confirm: H }
//! viewer -> host : AuthConfirm { confirm: V }
//! host -> viewer : AuthResult
//! ```

use crate::identity::Fingerprint;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Everything that pins the PAKE to one concrete secure channel.
#[derive(Clone, Debug)]
pub struct ChannelBinding {
    /// `TLS_EXPORTER_LEN` bytes exported with [`crate::TLS_EXPORTER_LABEL`]
    /// and empty context.
    pub exporter: [u8; 32],
    /// Fingerprint of the host's TLS key (as observed locally).
    pub host_fp: Fingerprint,
    /// Fingerprint of the viewer's TLS key (as observed locally).
    pub viewer_fp: Fingerprint,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("malformed PAKE message")]
    Malformed,
    #[error("authentication failed (wrong code or tampered channel)")]
    Failed,
}

struct Keys {
    host: Zeroizing<[u8; 32]>,
    viewer: Zeroizing<[u8; 32]>,
}

fn derive(spake_key: &[u8], cb: &ChannelBinding, msg_a: &[u8], msg_b: &[u8]) -> Keys {
    let mut th = Sha256::new();
    th.update(b"nxp-auth-v1 transcript");
    th.update(cb.host_fp.0);
    th.update(cb.viewer_fp.0);
    th.update((msg_a.len() as u32).to_le_bytes());
    th.update(msg_a);
    th.update((msg_b.len() as u32).to_le_bytes());
    th.update(msg_b);
    let transcript: [u8; 32] = th.finalize().into();

    let hk = Hkdf::<Sha256>::new(Some(&cb.exporter), spake_key);
    let mut okm = Zeroizing::new([0u8; 64]);
    let mut info = Vec::with_capacity(48);
    info.extend_from_slice(b"nxp-auth-v1 confirm");
    info.extend_from_slice(&transcript);
    hk.expand(&info, okm.as_mut())
        .expect("64 bytes is a valid HKDF-SHA256 length");

    let mut host = Zeroizing::new([0u8; 32]);
    let mut viewer = Zeroizing::new([0u8; 32]);
    host.copy_from_slice(&okm[..32]);
    viewer.copy_from_slice(&okm[32..]);
    Keys { host, viewer }
}

fn mac(key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(key).expect("any key length is valid");
    m.update(label);
    m.finalize().into_bytes().into()
}

fn ids(cb: &ChannelBinding) -> (Identity, Identity) {
    (Identity::new(&cb.viewer_fp.0), Identity::new(&cb.host_fp.0))
}

/// Viewer side, after sending `AuthStart`.
pub struct ViewerAuth {
    state: Spake2<Ed25519Group>,
    msg_a: Vec<u8>,
    cb: ChannelBinding,
}

impl ViewerAuth {
    /// Begin authentication. Returns state and the `AuthStart.msg` payload.
    pub fn start(password: &[u8], cb: ChannelBinding) -> (Self, Vec<u8>) {
        let (id_a, id_b) = ids(&cb);
        let (state, msg_a) =
            Spake2::<Ed25519Group>::start_a(&Password::new(password), &id_a, &id_b);
        (
            Self {
                state,
                msg_a: msg_a.clone(),
                cb,
            },
            msg_a,
        )
    }

    /// Process `AuthChallenge`. On success returns the `AuthConfirm.confirm`
    /// value to send; the host is already authenticated at this point.
    pub fn finish(self, msg_b: &[u8], host_confirm: &[u8; 32]) -> Result<[u8; 32], AuthError> {
        let key = Zeroizing::new(self.state.finish(msg_b).map_err(|_| AuthError::Malformed)?);
        let keys = derive(&key, &self.cb, &self.msg_a, msg_b);
        let expected = mac(&keys.host, b"host");
        if !bool::from(expected.ct_eq(host_confirm)) {
            return Err(AuthError::Failed);
        }
        Ok(mac(&keys.viewer, b"viewer"))
    }
}

/// Host side, after receiving `AuthStart` and sending `AuthChallenge`.
pub struct HostAuth {
    viewer_key: Zeroizing<[u8; 32]>,
}

impl HostAuth {
    /// Respond to `AuthStart`. Returns state, `AuthChallenge.msg` and
    /// `AuthChallenge.confirm`.
    pub fn respond(
        password: &[u8],
        cb: ChannelBinding,
        msg_a: &[u8],
    ) -> Result<(Self, Vec<u8>, [u8; 32]), AuthError> {
        let (id_a, id_b) = ids(&cb);
        let (state, msg_b) =
            Spake2::<Ed25519Group>::start_b(&Password::new(password), &id_a, &id_b);
        let key = Zeroizing::new(state.finish(msg_a).map_err(|_| AuthError::Malformed)?);
        let keys = derive(&key, &cb, msg_a, &msg_b);
        let host_confirm = mac(&keys.host, b"host");
        Ok((
            Self {
                viewer_key: keys.viewer,
            },
            msg_b,
            host_confirm,
        ))
    }

    /// Verify `AuthConfirm`.
    pub fn verify(self, viewer_confirm: &[u8; 32]) -> Result<(), AuthError> {
        let expected = mac(&self.viewer_key, b"viewer");
        if bool::from(expected.ct_eq(viewer_confirm)) {
            Ok(())
        } else {
            Err(AuthError::Failed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::PublicKey;

    fn cb(exp: u8, host: u8, viewer: u8) -> ChannelBinding {
        ChannelBinding {
            exporter: [exp; 32],
            host_fp: PublicKey([host; 32]).fingerprint(),
            viewer_fp: PublicKey([viewer; 32]).fingerprint(),
        }
    }

    fn run(
        pw_v: &[u8],
        cb_v: ChannelBinding,
        pw_h: &[u8],
        cb_h: ChannelBinding,
    ) -> Result<(), AuthError> {
        let (v, a) = ViewerAuth::start(pw_v, cb_v);
        let (h, b, hc) = HostAuth::respond(pw_h, cb_h, &a)?;
        let vc = v.finish(&b, &hc)?;
        h.verify(&vc)
    }

    #[test]
    fn success() {
        assert_eq!(
            run(b"ABCD0111", cb(1, 2, 3), b"ABCD0111", cb(1, 2, 3)),
            Ok(())
        );
    }

    #[test]
    fn wrong_code() {
        assert_eq!(
            run(b"ABCD0111", cb(1, 2, 3), b"ABCD0112", cb(1, 2, 3)),
            Err(AuthError::Failed)
        );
    }

    #[test]
    fn mitm_different_tls_sessions() {
        // Same code, but the two sides terminated different TLS sessions.
        assert_eq!(
            run(b"ABCD0111", cb(1, 2, 3), b"ABCD0111", cb(9, 2, 3)),
            Err(AuthError::Failed)
        );
    }

    #[test]
    fn mitm_substituted_host_key() {
        // Server handed the viewer an attacker key instead of the host's.
        assert_eq!(
            run(b"ABCD0111", cb(1, 66, 3), b"ABCD0111", cb(1, 2, 3)),
            Err(AuthError::Failed)
        );
    }

    #[test]
    fn forged_viewer_confirm() {
        let (_v, a) = ViewerAuth::start(b"X", cb(1, 2, 3));
        let (h, _b, _hc) = HostAuth::respond(b"X", cb(1, 2, 3), &a).unwrap();
        assert_eq!(h.verify(&[0u8; 32]), Err(AuthError::Failed));
    }

    #[test]
    fn malformed() {
        assert!(matches!(
            HostAuth::respond(b"X", cb(1, 2, 3), &[1, 2, 3]),
            Err(AuthError::Malformed)
        ));
    }
}
