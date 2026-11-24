//! Peer <-> peer session messages (ALPN `nxp-p2p/1`).
//!
//! Streams (the *viewer* is always the QUIC-level initiator of streams 1–2):
//! * **control** — first bidi stream opened by the viewer: [`Control`]
//!   frames both ways, limit [`crate::frame::MAX_CONTROL`]. Nothing else may
//!   be sent before authentication completes on this stream.
//! * **input** — second bidi stream opened by the viewer: [`Input`] frames
//!   viewer -> host, limit [`crate::frame::MAX_INPUT`].
//! * **datagrams** — [`Datagram`] (unframed), both ways.
//! * **video** — host opens one uni stream per GOP. First frame is a
//!   [`UniHeader`], followed by [`VideoFrame`] frames. When the host falls
//!   behind it resets the current stream and starts a new GOP with a
//!   keyframe; the viewer drops any data from older streams.

use crate::wol::MacAddr;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Viewer,
    Host,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethod {
    /// SPAKE2 with the one-time code displayed on the host.
    OneTimeCode,
    /// OPAQUE with the host's permanent password (unattended access).
    Password,
    /// The viewer key is already pinned as trusted by the host; TLS already
    /// proved possession, so no PAKE messages are exchanged.
    TrustedKey,
}

/// Fine-grained permissions granted for a session.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Permissions {
    pub view: bool,
    pub control: bool,
    pub clipboard: bool,
    pub files: bool,
    /// May ask this host to send Wake-on-LAN packets into its LAN.
    pub wake: bool,
}

impl Permissions {
    pub const VIEW_ONLY: Self = Self {
        view: true,
        control: false,
        clipboard: false,
        files: false,
        wake: false,
    };
    pub const FULL: Self = Self {
        view: true,
        control: true,
        clipboard: true,
        files: true,
        wake: true,
    };
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MonitorInfo {
    pub index: u8,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HostInfo {
    pub name: String,
    pub os: String,
    /// MAC addresses of wake-capable interfaces, for the viewer's address book.
    pub macs: Vec<MacAddr>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum DenyReason {
    BadCredentials,
    /// Too many failures; retry after this many seconds.
    Locked {
        retry_after_secs: u32,
    },
    RejectedByUser,
    MethodDisabled,
    Busy,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Control {
    Hello {
        proto: u16,
        role: Role,
        name: String,
    },

    // ---- authentication (see crate::auth) ----
    AuthStart {
        method: AuthMethod,
        #[serde(with = "serde_bytes")]
        msg: Vec<u8>,
    },
    AuthChallenge {
        #[serde(with = "serde_bytes")]
        msg: Vec<u8>,
        confirm: [u8; 32],
    },
    AuthConfirm {
        confirm: [u8; 32],
    },
    /// Host-side decision. `Ok` may arrive after the host user clicked
    /// "Allow" in the consent dialog.
    AuthOk {
        permissions: Permissions,
        host: HostInfo,
        monitors: Vec<MonitorInfo>,
    },
    AuthDenied {
        reason: DenyReason,
    },

    // ---- session ----
    SelectMonitor {
        index: u8,
    },
    RequestKeyframe,
    /// Viewer's preference; host may clamp.
    SetQuality {
        max_fps: u8,
        max_bitrate_kbps: u32,
    },
    PermissionsChanged {
        permissions: Permissions,
    },
    Clipboard {
        text: String,
    },
    /// Ask the host to broadcast a WoL magic packet into its LAN.
    WakeRequest {
        mac: MacAddr,
        secure_on: Option<[u8; 6]>,
    },
    WakeResult {
        mac: MacAddr,
        sent: bool,
    },
    Disconnect {
        reason: String,
    },
    // ---- appended in v0.3: OPAQUE password auth (see crate::password) ----
    AuthPasswordChallenge {
        #[serde(with = "serde_bytes")]
        msg: Vec<u8>,
    },
    AuthPasswordFinish {
        #[serde(with = "serde_bytes")]
        msg: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecialKey {
    /// Secure attention sequence (Windows Ctrl+Alt+Del).
    CtrlAltDel,
    LockScreen,
}

/// Viewer -> host input events. Keys are USB HID usage IDs (page 0x07),
/// i.e. physical positions, independent of either side's layout.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Input {
    Key {
        usage: u16,
        down: bool,
    },
    /// Text that has no physical-key equivalent (IME, emoji).
    Text {
        text: String,
    },
    Button {
        button: MouseButton,
        down: bool,
    },
    /// Absolute position, normalized to 0..=65535 on the selected monitor.
    /// Also sent here (reliably) right before button events.
    MoveAbs {
        x: u16,
        y: u16,
    },
    /// Scroll in 1/120 notches (Windows WHEEL_DELTA convention).
    Wheel {
        dx: i16,
        dy: i16,
    },
    Special {
        key: SpecialKey,
    },
    /// Release all held keys/buttons (focus lost).
    ReleaseAll,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Datagram {
    /// Latest-wins pointer motion; `seq` lets the host drop reordered ones.
    MouseMove {
        seq: u32,
        x: u16,
        y: u16,
    },
    /// Host -> viewer cursor position for local cursor rendering.
    Cursor {
        x: u16,
        y: u16,
        visible: bool,
    },
    Ping {
        t_us: u64,
    },
    Pong {
        t_us: u64,
    },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    H264,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum UniHeader {
    Video {
        gop: u32,
        monitor: u8,
        codec: Codec,
        width: u32,
        height: u32,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VideoFrame {
    pub seq: u32,
    /// Capture timestamp, microseconds since session start.
    pub pts_us: u64,
    pub keyframe: bool,
    /// Annex-B encoded access unit.
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::*;

    #[test]
    fn roundtrip_control() {
        let msgs = [
            Control::Hello {
                proto: 1,
                role: Role::Viewer,
                name: "mac".into(),
            },
            Control::AuthStart {
                method: AuthMethod::OneTimeCode,
                msg: vec![1; 33],
            },
            Control::AuthChallenge {
                msg: vec![2; 33],
                confirm: [3; 32],
            },
            Control::AuthConfirm { confirm: [4; 32] },
            Control::AuthOk {
                permissions: Permissions::FULL,
                host: HostInfo {
                    name: "pc".into(),
                    os: "windows".into(),
                    macs: vec![MacAddr([1, 2, 3, 4, 5, 6])],
                },
                monitors: vec![MonitorInfo {
                    index: 0,
                    name: "M".into(),
                    width: 1920,
                    height: 1080,
                    primary: true,
                }],
            },
            Control::AuthDenied {
                reason: DenyReason::Locked {
                    retry_after_secs: 60,
                },
            },
            Control::SetQuality {
                max_fps: 60,
                max_bitrate_kbps: 8000,
            },
            Control::WakeRequest {
                mac: MacAddr([1; 6]),
                secure_on: None,
            },
            Control::Disconnect {
                reason: "bye".into(),
            },
        ];
        for m in msgs {
            let b = encode(&m, MAX_CONTROL).unwrap();
            assert_eq!(decode::<Control>(&b, MAX_CONTROL).unwrap().0, m);
        }
    }

    #[test]
    fn input_fits_limit() {
        let m = Input::Key {
            usage: 0x04,
            down: true,
        };
        let b = encode(&m, MAX_INPUT).unwrap();
        assert!(b.len() < 16);
        let d = Datagram::MouseMove {
            seq: u32::MAX,
            x: 65535,
            y: 65535,
        };
        assert_eq!(
            decode_datagram::<Datagram>(&encode_datagram(&d).unwrap()).unwrap(),
            d
        );
    }

    #[test]
    fn video_frame_bytes_compact() {
        let f = VideoFrame {
            seq: 1,
            pts_us: 2,
            keyframe: true,
            data: vec![0xAB; 1000],
        };
        let b = encode(&f, MAX_VIDEO).unwrap();
        assert!(b.len() < 1000 + 16, "serde_bytes keeps payload compact");
        assert_eq!(decode::<VideoFrame>(&b, MAX_VIDEO).unwrap().0, f);
    }
}
