//! Wake-on-LAN magic packets.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({self})")
    }
}

impl FromStr for MacAddr {
    type Err = &'static str;
    /// Accepts `AA:BB:CC:DD:EE:FF`, `AA-BB-…` and `AABBCCDDEEFF`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex: String = s
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
            .collect();
        if hex.len() != 12 {
            return Err("MAC address must have 12 hex digits");
        }
        let mut out = [0u8; 6];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "invalid hex digit")?;
        }
        Ok(Self(out))
    }
}

impl MacAddr {
    /// Broadcast, multicast and all-zero MACs are never valid wake targets.
    pub fn is_unicast(&self) -> bool {
        self.0 != [0; 6] && self.0[0] & 1 == 0
    }
}

/// Build a magic packet: 6×`FF`, 16× MAC, optional 6-byte SecureOn password.
pub fn magic_packet(mac: MacAddr, secure_on: Option<[u8; 6]>) -> Vec<u8> {
    let mut p = Vec::with_capacity(108);
    p.extend_from_slice(&[0xFF; 6]);
    for _ in 0..16 {
        p.extend_from_slice(&mac.0);
    }
    if let Some(pw) = secure_on {
        p.extend_from_slice(&pw);
    }
    p
}

/// Conventional WoL UDP ports.
pub const WOL_PORTS: [u16; 2] = [9, 7];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_formats() {
        let m: MacAddr = "aa:bb:cc:dd:ee:0f".parse().unwrap();
        assert_eq!(m.0, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]);
        assert_eq!("AA-BB-CC-DD-EE-0F".parse::<MacAddr>().unwrap(), m);
        assert_eq!("aabbccddee0f".parse::<MacAddr>().unwrap(), m);
        assert_eq!(m.to_string(), "AA:BB:CC:DD:EE:0F");
        assert!("aa:bb:cc".parse::<MacAddr>().is_err());
        assert!("gg:bb:cc:dd:ee:ff".parse::<MacAddr>().is_err());
        assert!(!"ff:ff:ff:ff:ff:ff".parse::<MacAddr>().unwrap().is_unicast());
        assert!(m.is_unicast());
    }

    #[test]
    fn packet_layout() {
        let mac = MacAddr([1, 2, 3, 4, 5, 6]);
        let p = magic_packet(mac, None);
        assert_eq!(p.len(), 102);
        assert_eq!(&p[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&p[6 + i * 6..12 + i * 6], &mac.0);
        }
        assert_eq!(magic_packet(mac, Some([9; 6])).len(), 108);
    }
}
