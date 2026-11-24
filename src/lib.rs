//! # nexus-proto — Nexus Protocol (NXP)
//!
//! Shared wire protocol for Nexus Remote clients and the self-hosted
//! rendezvous/relay server. See `PROTOCOL.md` for the normative specification.
//!
//! Layering:
//! - transport: QUIC (TLS 1.3, mutual auth with pinned Ed25519 device keys)
//! - [`frame`]: length-prefixed `postcard` frames on QUIC streams
//! - [`rdv`]: client <-> rendezvous server messages (ALPN [`ALPN_RDV`])
//! - [`p2p`]: peer <-> peer session messages (ALPN [`ALPN_P2P`])
//! - [`auth`]: channel-bound PAKE (SPAKE2) peer authentication
//! - [`mux`]: non-QUIC service packets sharing the same UDP socket (punch / relay)
//! - [`wol`]: Wake-on-LAN magic packets
//! - `password` (feature `opaque`): OPAQUE for unattended-access passwords
//! - `tls` (feature `quic`): device identities and pinning TLS configs
#![forbid(unsafe_code)]

pub mod auth;
pub mod code;
pub mod frame;
pub mod identity;
pub mod mux;
pub mod p2p;
#[cfg(feature = "opaque")]
pub mod password;
pub mod rdv;
#[cfg(feature = "quic")]
pub mod tls;
pub mod wol;

/// Protocol version carried in every `Hello`. Bumped on incompatible changes.
pub const PROTO_VERSION: u16 = 1;

/// ALPN for client <-> rendezvous server connections.
pub const ALPN_RDV: &[u8] = b"nxp-rdv/1";
/// ALPN for peer <-> peer sessions.
pub const ALPN_P2P: &[u8] = b"nxp-p2p/1";

/// Label for the TLS keying-material exporter (RFC 8446 §7.5) used to bind
/// PAKE authentication to the concrete QUIC connection.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-nxp-auth-v1";
/// Length of exported keying material.
pub const TLS_EXPORTER_LEN: usize = 32;

/// Default UDP port of the rendezvous server.
pub const DEFAULT_RDV_PORT: u16 = 7700;
/// Default UDP port of the relay.
pub const DEFAULT_RELAY_PORT: u16 = 7701;
/// Default UDP port a peer listens on for direct (LAN) connections.
pub const DEFAULT_P2P_PORT: u16 = 7710;
/// mDNS service type for LAN discovery.
pub const MDNS_SERVICE: &str = "_nexus._udp.local.";
