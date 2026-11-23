//! Device identities: public keys, fingerprints, numeric IDs, session tokens.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

const B32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32

/// Ed25519 public key of a device or server. This — not the numeric ID — is
/// the root of trust.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    pub fn fingerprint(&self) -> Fingerprint {
        let mut h = Sha256::new();
        h.update(b"nxp-fp-v1");
        h.update(self.0);
        Fingerprint(h.finalize().into())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.fingerprint().short())
    }
}

/// SHA-256 over the public key, domain separated.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    /// Human-comparable form: first 80 bits as four groups of 4 Crockford
    /// base32 characters, e.g. `7KQ2-M9XA-0P3D-ZT4E`.
    pub fn short(&self) -> String {
        let s = base32(&self.0[..10]);
        s.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
        }
        Some(Self(out))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.short())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.short())
    }
}

pub(crate) fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Numeric, server-assigned address of a device (9 digits). Used only for
/// routing — never for trust decisions (30 bits are trivially grindable).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceId(pub u32);

impl DeviceId {
    pub const MIN: u32 = 100_000_000;
    pub const MAX: u32 = 999_999_999;

    pub fn new(v: u32) -> Option<Self> {
        (Self::MIN..=Self::MAX).contains(&v).then_some(Self(v))
    }

    pub fn is_valid(&self) -> bool {
        (Self::MIN..=Self::MAX).contains(&self.0)
    }
}

impl fmt::Display for DeviceId {
    /// `123 456 789`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        write!(
            f,
            "{:03} {:03} {:03}",
            v / 1_000_000,
            v / 1_000 % 1_000,
            v % 1_000
        )
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({self})")
    }
}

impl FromStr for DeviceId {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let digits: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if digits.len() != 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("device ID must be 9 digits");
        }
        DeviceId::new(digits.parse().map_err(|_| "invalid number")?).ok_or("device ID out of range")
    }
}

/// Random 128-bit token identifying one brokered connection attempt; also
/// the relay allocation key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionToken(pub [u8; 16]);

impl SessionToken {
    pub fn random() -> Self {
        use rand::RngExt;
        let mut b = [0u8; 16];
        rand::rng().fill(&mut b);
        Self(b)
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SessionToken({:02x}{:02x}{:02x}{:02x}…)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_parse_display() {
        let id: DeviceId = "123 456 789".parse().unwrap();
        assert_eq!(id.0, 123_456_789);
        assert_eq!(id.to_string(), "123 456 789");
        assert_eq!("123-456-789".parse::<DeviceId>().unwrap(), id);
        assert!("012345678".parse::<DeviceId>().is_err());
        assert!("12345678".parse::<DeviceId>().is_err());
        assert!("12345678a".parse::<DeviceId>().is_err());
    }

    #[test]
    fn fingerprint_short_and_hex() {
        let fp = PublicKey([7u8; 32]).fingerprint();
        let s = fp.short();
        assert_eq!(s.len(), 19);
        assert_eq!(s.matches('-').count(), 3);
        assert_eq!(Fingerprint::from_hex(&fp.to_hex()), Some(fp));
        assert_ne!(PublicKey([8u8; 32]).fingerprint(), fp);
    }

    #[test]
    fn base32_vectors() {
        assert_eq!(base32(&[0x00]), "00");
        assert_eq!(base32(&[0xff, 0xff, 0xff, 0xff, 0xff]), "ZZZZZZZZ");
    }
}
