//! TLS 1.3 / QUIC helpers shared by clients and the server (feature `quic`).
//!
//! * [`Identity`]: a long-term Ed25519 key wrapped in a self-signed
//!   certificate. Names and validity are irrelevant — only the key matters.
//! * Verifiers accept any Ed25519 certificate (optionally requiring an exact
//!   fingerprint) and still verify the TLS 1.3 handshake signature, so the
//!   peer provably holds the private key. *Which* key is acceptable is
//!   decided by the caller: a pinned fingerprint or the channel-bound PAKE.

use crate::identity::{Fingerprint, PublicKey};
use anyhow::{Context, Result, anyhow};
use rcgen::{KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme};
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

/// SNI value used for all connections (ignored by verifiers).
pub const SERVER_NAME: &str = "nexus";

pub struct Identity {
    pkcs8: Zeroizing<Vec<u8>>,
    public: PublicKey,
    cert: CertificateDer<'static>,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let kp = KeyPair::generate_for(&PKCS_ED25519)?;
        Self::from_pkcs8(Zeroizing::new(kp.serialize_der()))
    }

    pub fn from_pkcs8(pkcs8: Zeroizing<Vec<u8>>) -> Result<Self> {
        let der = PrivatePkcs8KeyDer::from(pkcs8.as_slice());
        let kp = KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_ED25519)
            .context("invalid Ed25519 key")?;
        let raw: [u8; 32] = kp
            .public_key_raw()
            .try_into()
            .context("unexpected Ed25519 public key length")?;
        let cert = rcgen::CertificateParams::new(vec![SERVER_NAME.to_string()])?
            .self_signed(&kp)?
            .der()
            .clone();
        Ok(Self {
            pkcs8,
            public: PublicKey(raw),
            cert,
        })
    }

    /// Load the key from `path`, creating it (owner-only permissions on Unix)
    /// if it does not exist. Returns the identity and whether it was created.
    pub fn load_or_create(path: &Path) -> Result<(Self, bool)> {
        if path.exists() {
            let bytes = Zeroizing::new(
                std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
            );
            return Ok((Self::from_pkcs8(bytes)?, false));
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let id = Self::generate()?;
        write_private(path, &id.pkcs8)?;
        Ok((id, true))
    }

    /// The private key as PKCS#8 DER, for storing in a key store.
    pub fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        self.pkcs8.clone()
    }

    pub fn public(&self) -> PublicKey {
        self.public
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.public.fingerprint()
    }

    pub fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![self.cert.clone()]
    }

    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8.to_vec()))
    }
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    // Per-user profile directories are not readable by other standard users.
    std::fs::write(path, data)?;
    Ok(())
}

fn provider() -> Arc<CryptoProvider> {
    // Deprecated only for its lack of post-quantum key exchange. aws-lc-rs has
    // it, but needs a C toolchain and CMake on every platform we build for.
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

/// Extract the raw Ed25519 public key from a certificate.
pub fn cert_public_key(der: &[u8]) -> Option<PublicKey> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let spki = cert.public_key();
    if spki.algorithm.algorithm != x509_parser::oid_registry::OID_SIG_ED25519 {
        return None;
    }
    Some(PublicKey(
        spki.subject_public_key.data.as_ref().try_into().ok()?,
    ))
}

#[derive(Debug)]
struct PeerVerifier {
    expected: Option<Fingerprint>,
    algs: WebPkiSupportedAlgorithms,
}

impl PeerVerifier {
    fn new(expected: Option<Fingerprint>) -> Self {
        Self {
            expected,
            algs: provider().signature_verification_algorithms,
        }
    }

    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), TlsError> {
        let key = cert_public_key(end_entity)
            .ok_or_else(|| TlsError::General("peer certificate is not an Ed25519 key".into()))?;
        if let Some(exp) = self.expected
            && key.fingerprint() != exp
        {
            return Err(TlsError::General(format!(
                "peer key {} does not match pinned {exp}",
                key.fingerprint()
            )));
        }
        Ok(())
    }
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.check(end_entity)
            .map(|_| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for PeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.check(end_entity)
            .map(|_| ClientCertVerified::assertion())
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// rustls client config: presents `id`, requires an Ed25519 peer, pins it if
/// `expected` is set.
pub fn client_config(
    id: &Identity,
    alpn: &[u8],
    expected: Option<Fingerprint>,
) -> Result<rustls::ClientConfig> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PeerVerifier::new(expected)))
        .with_client_auth_cert(id.cert_chain(), id.private_key())?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.enable_early_data = false; // 0-RTT data is replayable
    Ok(cfg)
}

/// rustls server config: requires an Ed25519 client certificate.
pub fn server_config(id: &Identity, alpn: &[u8]) -> Result<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(PeerVerifier::new(None)))
        .with_single_cert(id.cert_chain(), id.private_key())?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

/// Public key of the remote side of an established QUIC connection.
pub fn peer_key(conn: &quinn::Connection) -> Result<PublicKey> {
    let certs = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| anyhow!("peer presented no certificate"))?;
    let first = certs
        .first()
        .ok_or_else(|| anyhow!("empty peer certificate chain"))?;
    cert_public_key(first).ok_or_else(|| anyhow!("peer certificate is not Ed25519"))
}

/// TLS exporter value used as PAKE channel binding (see [`crate::auth`]).
pub fn exporter(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let mut out = [0u8; crate::TLS_EXPORTER_LEN];
    conn.export_keying_material(&mut out, crate::TLS_EXPORTER_LABEL, b"")
        .map_err(|_| anyhow!("TLS exporter unavailable"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_roundtrip() {
        let id = Identity::generate().unwrap();
        assert_eq!(cert_public_key(&id.cert_chain()[0]).unwrap(), id.public());
    }

    #[test]
    fn load_or_create_persists() {
        let dir = std::env::temp_dir().join(format!("nxp-tls-{}", std::process::id()));
        let path = dir.join("k");
        let (a, created) = Identity::load_or_create(&path).unwrap();
        assert!(created);
        let (b, created) = Identity::load_or_create(&path).unwrap();
        assert!(!created);
        assert_eq!(a.public(), b.public());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
