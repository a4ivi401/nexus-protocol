//! Service packets that share a UDP socket with QUIC.
//!
//! A peer uses a single UDP socket for the rendezvous connection, direct
//! peer connections and the relay, so that NAT mappings learned by the
//! server are the same ones peers punch through. Non-QUIC packets are
//! distinguished by their first byte: every QUIC v1 packet has the fixed bit
//! (`0x40`) set (implementations must not enable `grease_quic_bit`), while
//! NXP service packets start with [`MAGIC`] whose first byte is `0x00`.
//!
//! Layout: `MAGIC (4) | postcard(MuxPacket)`.

use crate::identity::SessionToken;
use serde::{Deserialize, Serialize};

pub const MAGIC: [u8; 4] = [0x00, b'N', b'X', b'P'];
pub const MAX_MUX_PACKET: usize = 256;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayRole {
    Viewer,
    Host,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum MuxPacket {
    /// Hole-punching probe sent to every candidate address of the peer.
    Punch {
        token: SessionToken,
        nonce: u64,
    },
    PunchAck {
        token: SessionToken,
        nonce: u64,
    },
    /// Sent to the relay; binds this source address to `token`/`role`.
    /// Repeated periodically as keep-alive.
    RelayBind {
        token: SessionToken,
        role: RelayRole,
    },
    /// Relay confirms the binding; `paired` once both sides are bound.
    RelayBound {
        token: SessionToken,
        paired: bool,
    },
}

/// Cheap check used on the receive hot path.
#[inline]
pub fn is_mux(buf: &[u8]) -> bool {
    buf.len() >= MAGIC.len() && buf[..4] == MAGIC
}

pub fn encode(p: &MuxPacket) -> Vec<u8> {
    postcard::to_extend(p, MAGIC.to_vec()).expect("serializing into Vec cannot fail")
}

pub fn decode(buf: &[u8]) -> Option<MuxPacket> {
    if !is_mux(buf) || buf.len() > MAX_MUX_PACKET {
        return None;
    }
    postcard::from_bytes(&buf[4..]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_demux() {
        let p = MuxPacket::RelayBind {
            token: SessionToken([9; 16]),
            role: RelayRole::Host,
        };
        let b = encode(&p);
        assert!(is_mux(&b));
        assert_eq!(decode(&b), Some(p));
        // A QUIC short header packet (fixed bit set) is never a mux packet.
        assert!(!is_mux(&[0x40, b'N', b'X', b'P', 0]));
        assert_eq!(decode(&[0, b'N', b'X', b'P', 0xff, 0xff]), None);
    }
}
