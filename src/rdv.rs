//! Client <-> rendezvous server messages (ALPN `nxp-rdv/1`).
//!
//! One bidirectional QUIC stream (the first one the client opens) carries
//! framed [`ClientMsg`] / [`ServerMsg`] (limit [`crate::frame::MAX_RDV`]).
//! The client's identity is its TLS client certificate; the server is
//! authenticated by a pinned key fingerprint from the client config.
//!
//! The server is *untrusted* for confidentiality and peer authenticity: it
//! only learns IDs, public keys and addresses. Peer authentication happens
//! end-to-end via [`crate::auth`].

use crate::identity::{DeviceId, PublicKey, SessionToken};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Caps {
    /// Can be controlled (has capture + input injection).
    pub host: bool,
    /// Can act as a Wake-on-LAN relay for its LAN.
    pub wol_relay: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ClientMsg {
    /// First message. `proto` must equal the server's [`crate::PROTO_VERSION`].
    Hello {
        proto: u16,
        /// Free-form client name/version, for logs only.
        agent: String,
        /// Registration token for servers running in private mode.
        token: Option<String>,
    },
    /// Register/refresh presence. Sent after `Welcome` and whenever local
    /// addresses change.
    Register {
        local_addrs: Vec<SocketAddr>,
        p2p_port: u16,
        caps: Caps,
    },
    /// Ask the server to broker a connection to `target`.
    Connect {
        target: DeviceId,
        local_addrs: Vec<SocketAddr>,
    },
    /// Ask whether these devices are currently online (address book).
    Presence {
        ids: Vec<DeviceId>,
    },
    Ping {
        seq: u64,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ServerMsg {
    Welcome {
        proto: u16,
        /// Stable ID bound to the client's public key.
        device_id: DeviceId,
        /// The client's address as observed by the server (server-reflexive).
        observed_addr: SocketAddr,
        /// UDP address of the relay service. An unspecified IP (`0.0.0.0`)
        /// means "the same host as the rendezvous server".
        relay_addr: SocketAddr,
    },
    Registered,
    /// Sent to the viewer in reply to `Connect`.
    PeerInfo {
        target: DeviceId,
        rendezvous: Rendezvous,
    },
    /// Sent to the host when someone asks to connect.
    IncomingPeer {
        from: DeviceId,
        rendezvous: Rendezvous,
    },
    /// Reply to `Connect` when the server cannot broker the connection.
    ConnectFailed {
        target: DeviceId,
        code: ErrorCode,
    },
    Presence {
        online: Vec<DeviceId>,
    },
    Pong {
        seq: u64,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Everything both sides need to attempt a direct connection and, failing
/// that, to meet on the relay.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Rendezvous {
    pub token: SessionToken,
    /// Public key of the *other* side as registered with the server. Must be
    /// confirmed by PAKE or by a previously pinned key — never trusted alone.
    pub peer_key: PublicKey,
    /// Candidate addresses of the other side: observed + local.
    pub peer_addrs: Vec<SocketAddr>,
    pub relay_addr: SocketAddr,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    ProtocolVersion,
    Unauthorized,
    NotFound,
    Offline,
    RateLimited,
    BadRequest,
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{MAX_RDV, decode, encode};

    #[test]
    fn roundtrip_all() {
        let addr: SocketAddr = "203.0.113.5:40000".parse().unwrap();
        let rv = Rendezvous {
            token: SessionToken([5; 16]),
            peer_key: PublicKey([1; 32]),
            peer_addrs: vec![addr, "[2001:db8::1]:7710".parse().unwrap()],
            relay_addr: addr,
        };
        let client = [
            ClientMsg::Hello {
                proto: 1,
                agent: "nexus/0.3".into(),
                token: Some("t".into()),
            },
            ClientMsg::Register {
                local_addrs: vec![addr],
                p2p_port: 7710,
                caps: Caps {
                    host: true,
                    wol_relay: true,
                },
            },
            ClientMsg::Connect {
                target: DeviceId(123_456_789),
                local_addrs: vec![],
            },
            ClientMsg::Presence {
                ids: vec![DeviceId(123_456_789)],
            },
            ClientMsg::Ping { seq: 9 },
        ];
        for m in client {
            let b = encode(&m, MAX_RDV).unwrap();
            assert_eq!(decode::<ClientMsg>(&b, MAX_RDV).unwrap().0, m);
        }
        let server = [
            ServerMsg::Welcome {
                proto: 1,
                device_id: DeviceId(123_456_789),
                observed_addr: addr,
                relay_addr: addr,
            },
            ServerMsg::Registered,
            ServerMsg::PeerInfo {
                target: DeviceId(123_456_789),
                rendezvous: rv.clone(),
            },
            ServerMsg::IncomingPeer {
                from: DeviceId(987_654_321),
                rendezvous: rv,
            },
            ServerMsg::ConnectFailed {
                target: DeviceId(123_456_789),
                code: ErrorCode::Offline,
            },
            ServerMsg::Presence { online: vec![] },
            ServerMsg::Pong { seq: 9 },
            ServerMsg::Error {
                code: ErrorCode::Offline,
                message: "x".into(),
            },
        ];
        for m in server {
            let b = encode(&m, MAX_RDV).unwrap();
            assert_eq!(decode::<ServerMsg>(&b, MAX_RDV).unwrap().0, m);
        }
    }
}
