//! Permanent-password authentication for unattended access: OPAQUE
//! (RFC 9807) bound to the TLS session (feature `opaque`).
//!
//! Why OPAQUE rather than SPAKE2 for passwords: the host never stores the
//! password or a password-equivalent — only an OPAQUE registration record.
//! Stealing that record gives an attacker no way to log in, and only an
//! Argon2-hardened offline guessing attack (no precomputation possible).
//!
//! Channel binding: the OPAQUE `context` is
//! `"nxp-opaque-v1" ‖ exporter ‖ host_fp ‖ viewer_fp`, so — exactly like
//! [`crate::auth`] — a man-in-the-middle terminating two TLS sessions makes
//! the key confirmation fail on both sides.
//!
//! Message flow (control stream):
//! ```text
//! viewer -> host : AuthStart { method: Password, msg: KE1 }
//! host -> viewer : AuthPasswordChallenge { msg: KE2 }
//! viewer -> host : AuthPasswordFinish { msg: KE3 }
//! host -> viewer : AuthOk | AuthDenied
//! ```

use crate::auth::{AuthError, ChannelBinding};
use opaque_ke::argon2::Argon2;
use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand_core_06::OsRng;
use zeroize::Zeroizing;

/// Minimum length for unattended-access passwords. Also guarantees a
/// password can never be mistaken for an 8-character one-time code.
pub const MIN_PASSWORD_LEN: usize = 10;

pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2_10::Sha512>;
    type Ksf = Argon2<'static>;
}

/// The host has a single account.
const CREDENTIAL_ID: &[u8] = b"nexus-host";

fn context(cb: &ChannelBinding) -> Vec<u8> {
    let mut c = Vec::with_capacity(13 + 96);
    c.extend_from_slice(b"nxp-opaque-v1");
    c.extend_from_slice(&cb.exporter);
    c.extend_from_slice(&cb.host_fp.0);
    c.extend_from_slice(&cb.viewer_fp.0);
    c
}

/// What the host stores: OPAQUE server setup + registration record.
/// Secret (keep it in the OS key store), but not password-equivalent.
pub struct PasswordRecord {
    setup: ServerSetup<Suite>,
    file: ServerRegistration<Suite>,
}

impl PasswordRecord {
    /// Register `password` locally (the host plays both OPAQUE roles).
    pub fn create(password: &[u8]) -> Result<Self, AuthError> {
        if password.len() < MIN_PASSWORD_LEN {
            return Err(AuthError::Malformed);
        }
        let mut rng = OsRng;
        let setup = ServerSetup::<Suite>::new(&mut rng);
        let c = ClientRegistration::<Suite>::start(&mut rng, password)
            .map_err(|_| AuthError::Malformed)?;
        let s = ServerRegistration::<Suite>::start(&setup, c.message, CREDENTIAL_ID)
            .map_err(|_| AuthError::Malformed)?;
        let f = c
            .state
            .finish(
                &mut rng,
                password,
                s.message,
                ClientRegistrationFinishParameters::default(),
            )
            .map_err(|_| AuthError::Malformed)?;
        Ok(Self {
            setup,
            file: ServerRegistration::finish(f.message),
        })
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let setup = self.setup.serialize();
        let file = self.file.serialize();
        let mut out = Zeroizing::new(Vec::with_capacity(2 + setup.len() + file.len()));
        out.extend_from_slice(&(setup.len() as u16).to_le_bytes());
        out.extend_from_slice(&setup);
        out.extend_from_slice(&file);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let n = u16::from_le_bytes(b.get(..2)?.try_into().ok()?) as usize;
        let setup = ServerSetup::<Suite>::deserialize(b.get(2..2 + n)?).ok()?;
        let file = ServerRegistration::<Suite>::deserialize(b.get(2 + n..)?).ok()?;
        Some(Self { setup, file })
    }
}

/// Viewer side, after sending `AuthStart{Password}`.
pub struct ViewerPassword {
    state: ClientLogin<Suite>,
    password: Zeroizing<Vec<u8>>,
    cb: ChannelBinding,
}

impl ViewerPassword {
    pub fn start(password: &[u8], cb: ChannelBinding) -> Result<(Self, Vec<u8>), AuthError> {
        let r =
            ClientLogin::<Suite>::start(&mut OsRng, password).map_err(|_| AuthError::Malformed)?;
        let ke1 = r.message.serialize().to_vec();
        Ok((
            Self {
                state: r.state,
                password: Zeroizing::new(password.to_vec()),
                cb,
            },
            ke1,
        ))
    }

    /// Process KE2. Fails on a wrong password *or* a tampered channel.
    /// Returns KE3 to send; the host is authenticated at this point.
    pub fn finish(self, ke2: &[u8]) -> Result<Vec<u8>, AuthError> {
        let resp =
            CredentialResponse::<Suite>::deserialize(ke2).map_err(|_| AuthError::Malformed)?;
        let ctx = context(&self.cb);
        let params = ClientLoginFinishParameters {
            context: Some(&ctx),
            ..Default::default()
        };
        let r = self
            .state
            .finish(&mut OsRng, &self.password, resp, params)
            .map_err(|_| AuthError::Failed)?;
        Ok(r.message.serialize().to_vec())
    }
}

/// Host side, after receiving KE1 and sending KE2.
pub struct HostPassword {
    state: ServerLogin<Suite>,
    ctx: Vec<u8>,
}

impl HostPassword {
    pub fn respond(
        record: &PasswordRecord,
        cb: &ChannelBinding,
        ke1: &[u8],
    ) -> Result<(Self, Vec<u8>), AuthError> {
        let req = CredentialRequest::<Suite>::deserialize(ke1).map_err(|_| AuthError::Malformed)?;
        let ctx = context(cb);
        let params = ServerLoginParameters {
            context: Some(&ctx),
            ..Default::default()
        };
        let r = ServerLogin::start(
            &mut OsRng,
            &record.setup,
            Some(record.file.clone()),
            req,
            CREDENTIAL_ID,
            params,
        )
        .map_err(|_| AuthError::Malformed)?;
        let ke2 = r.message.serialize().to_vec();
        Ok((
            Self {
                state: r.state,
                ctx,
            },
            ke2,
        ))
    }

    pub fn verify(self, ke3: &[u8]) -> Result<(), AuthError> {
        let fin =
            CredentialFinalization::<Suite>::deserialize(ke3).map_err(|_| AuthError::Malformed)?;
        let params = ServerLoginParameters {
            context: Some(&self.ctx),
            ..Default::default()
        };
        self.state
            .finish(fin, params)
            .map(|_| ())
            .map_err(|_| AuthError::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::PublicKey;

    fn cb(exp: u8, host: u8) -> ChannelBinding {
        ChannelBinding {
            exporter: [exp; 32],
            host_fp: PublicKey([host; 32]).fingerprint(),
            viewer_fp: PublicKey([3; 32]).fingerprint(),
        }
    }

    fn run(
        record: &PasswordRecord,
        pw: &[u8],
        cb_v: ChannelBinding,
        cb_h: ChannelBinding,
    ) -> Result<(), AuthError> {
        let (v, ke1) = ViewerPassword::start(pw, cb_v)?;
        let (h, ke2) = HostPassword::respond(record, &cb_h, &ke1)?;
        let ke3 = v.finish(&ke2)?;
        h.verify(&ke3)
    }

    #[test]
    fn password_flow() {
        let rec = PasswordRecord::create(b"correct horse battery").unwrap();
        // Record survives serialization.
        let rec = PasswordRecord::from_bytes(&rec.to_bytes()).unwrap();
        assert_eq!(
            run(&rec, b"correct horse battery", cb(1, 2), cb(1, 2)),
            Ok(())
        );
        assert_eq!(
            run(&rec, b"wrong horse battery", cb(1, 2), cb(1, 2)),
            Err(AuthError::Failed)
        );
        // MITM: different TLS sessions / substituted host key.
        assert_eq!(
            run(&rec, b"correct horse battery", cb(1, 2), cb(9, 2)),
            Err(AuthError::Failed)
        );
        assert_eq!(
            run(&rec, b"correct horse battery", cb(1, 66), cb(1, 2)),
            Err(AuthError::Failed)
        );
    }

    #[test]
    fn rejects_short_and_garbage() {
        assert!(PasswordRecord::create(b"short").is_err());
        assert!(PasswordRecord::from_bytes(&[1, 2, 3]).is_none());
        let rec = PasswordRecord::create(b"long enough pw").unwrap();
        assert!(HostPassword::respond(&rec, &cb(1, 2), &[0u8; 5]).is_err());
    }

    #[test]
    fn record_does_not_contain_password() {
        let pw = b"super-secret-passphrase";
        let rec = PasswordRecord::create(pw).unwrap().to_bytes();
        assert!(!rec.windows(pw.len()).any(|w| w == pw));
    }
}
