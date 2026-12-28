# Nexus Protocol (NXP) v1

Status: draft, protocol version `1`. The reference implementation is the `nexus-proto` crate in this repository. Where this document and the code disagree, it is a bug, and it gets fixed in both.

## 1. Goals and threat model

NXP connects a **viewer** to a **host** (the machine being controlled). Connections go over the internet with the help of a self-hostable **rendezvous server** and **relay**, or directly inside a LAN with no server at all.

The server is **not trusted**. Even a malicious or compromised server/relay must not be able to:

- read or modify session content (screen, input, clipboard, files);
- impersonate a host to a viewer or a viewer to a host;
- learn one-time codes or passwords.

The server *can* see metadata: which device IDs talk to each other, their public keys, IP addresses and traffic volume. It can also deny service.

## 2. Transport

All traffic is **QUIC v1** (RFC 9000) with **TLS 1.3** over UDP.

| ALPN | Between |
|---|---|
| `nxp-rdv/1` | client ↔ rendezvous server |
| `nxp-p2p/1` | viewer ↔ host |

### 2.1 Identities
Every device and every server holds a long-term **Ed25519** key pair. The key is generated on first run and stored in the OS key store.

- The TLS certificate is self-signed with that key. Certificate chains, names and expiry are ignored. The only thing that matters is the key.
- `fingerprint = SHA-256("nxp-fp-v1" ‖ pubkey)`. The short human form is the first 80 bits in Crockford base32, e.g. `7KQ2-M9XA-0P3D-ZT4E`.
- Both QUIC endpoints present certificates, so authentication is mutual.
  - A client verifies the server against a **pinned server fingerprint** from its configuration.
  - Between peers, the certificate only proves possession of a key. Whether that key belongs to the right peer is settled in §5.
- **Device ID**: a 9-digit number (`100000000..=999999999`) that the server assigns and binds to the public key. It is an address only and must never be used for a trust decision.

### 2.2 Single UDP socket and service packets
A client uses **one UDP socket** for the rendezvous connection, direct peer connections and the relay, so that the NAT mapping the server observes is the same one peers punch through.

UDP payloads starting with `00 4E 58 50` (`\0NXP`) are **service packets**: `MAGIC ‖ postcard(MuxPacket)`, at most 256 bytes. Every other payload is handed to QUIC.

This works because QUIC v1 packets always have the fixed bit `0x40` set. Endpoints MUST NOT negotiate `grease_quic_bit`.

| MuxPacket | Purpose |
|---|---|
| `Punch{token, nonce}` / `PunchAck` | NAT hole punching |
| `RelayBind{token, role}` | bind a source address to a relay allocation; keep-alive every 10 s |
| `RelayBound{token, paired}` | relay confirmation |

## 3. Framing and encoding

Messages are encoded with [`postcard`](https://postcard.jamesmunns.com/wire-format) (serde, varints, enums as varint discriminant).

On streams every message is a frame: `u32 length (LE) ‖ body`. The receiver MUST reject a frame whose declared length exceeds the stream's limit *before* allocating.

| Stream | Limit |
|---|---|
| rendezvous | 16 KiB |
| peer control | 1 MiB |
| peer input | 1 KiB |
| video frame | 16 MiB |
| QUIC datagram (unframed) | 1 KiB |

Unknown enum discriminants are a decode error. New message variants require a `PROTO_VERSION` bump until a forward-compatible extension mechanism is defined.

## 4. Rendezvous (`nxp-rdv/1`)

The client opens the first bidirectional stream and sends `Hello{proto, agent, token}`. `token` is only required when the server runs in private mode. The server answers:

- `Welcome{device_id, observed_addr, relay_addr}`, or
- `Error{code}` and closes the connection.

The server binds `device_id` to the client's TLS key: the same key always gets the same ID, and an ID is never reassigned to another key.

```
client → Register{local_addrs, p2p_port, caps}   server → Registered
client → Ping{seq}                                server → Pong{seq}   (every 20 s)
client → Presence{ids}                            server → Presence{online}
```

### 4.1 Brokering a connection
```
viewer → server : Connect{target, local_addrs}
server → host   : IncomingPeer{from: viewer_id, rendezvous{token, peer_key: viewer_key, peer_addrs, relay_addr}}
server → viewer : PeerInfo{target, rendezvous{token, peer_key: host_key, peer_addrs, relay_addr}}
```
`peer_addrs` contains the observed (server-reflexive) address first, followed by the peer's local addresses. `token` is 128 random bits and is valid for 60 s.

If the server cannot broker the connection it answers `ConnectFailed{target, code: Offline | NotFound | RateLimited}`.

In `Welcome`, a `relay_addr` with an unspecified IP (`0.0.0.0`) means the relay runs on the same host as the rendezvous server, at the given port.

### 4.2 Establishing the path
Both sides do the following at the same time:

1. Send `Punch{token}` to every address in `peer_addrs` every 200 ms. Reply to every `Punch` received with `PunchAck`.
2. The **viewer** starts a QUIC connection (ALPN `nxp-p2p/1`) to every candidate address of the host in parallel. It keeps the first one that completes and closes the rest. The host never dials; its `Punch` packets open its own NAT for the viewer's packets.
3. If no connection is up after 3 s, both send `RelayBind{token, role}` to `relay_addr`. Once `RelayBound{paired: true}` arrives, the viewer opens QUIC to `relay_addr`. The relay forwards UDP payloads between the two bound addresses **unmodified**. QUIC keeps both encryption and authentication end-to-end.

The peer key from the server (`peer_key`) is only a hint. The QUIC peer certificate MUST match it, and it is then authenticated via §5.

### 4.3 LAN mode (no server)
Hosts advertise over mDNS as `_nexus._udp.local.` with TXT records `id=<device_id|->`, `fp=<fingerprint hex>`, `name=<host name>`, `port=<p2p_port>`.

A viewer connects directly to `addr:port`. Manual `IP:port` entry is also allowed. Authentication (§5) is unchanged.

## 5. Peer session (`nxp-p2p/1`)

### 5.1 Streams
| Stream | Opened by | Content |
|---|---|---|
| control (bidi #0) | viewer | `Control` frames both ways |
| input (bidi #1) | viewer, after auth | `Input` frames viewer → host |
| datagrams | both | `Datagram`: mouse motion (latest wins by `seq`), cursor, ping |
| video (uni, one per GOP) | host | `UniHeader::Video{gop, monitor, codec, w, h}` and then `VideoFrame`s |

When the host's send queue grows, the host resets the current video stream, opens a new one and starts it with a keyframe. The viewer discards data from any stream whose `gop` is older than the newest one it has seen.

### 5.2 Hello and authentication
Both sides first send `Hello{proto, role, name}`. Then the viewer chooses a method:

**OneTimeCode** — SPAKE2 over Ed25519 with a channel binding:

```
exporter   = TLS-Exporter("EXPORTER-nxp-auth-v1", "", 32)
idA, idB   = viewer_fp, host_fp          (as observed locally on each side)
viewer → host : AuthStart{method, msg: X}          X = SPAKE2_A(pw, idA, idB)
host → viewer : AuthChallenge{msg: Y, confirm: Hc}
viewer → host : AuthConfirm{confirm: Vc}
host → viewer : AuthOk{permissions, host_info, monitors} | AuthDenied{reason}

K          = SPAKE2 shared key
T          = SHA-256("nxp-auth-v1 transcript" ‖ host_fp ‖ viewer_fp ‖ len‖X ‖ len‖Y)
host_key ‖ viewer_key = HKDF-SHA256(salt = exporter, ikm = K, info = "nxp-auth-v1 confirm" ‖ T, 64)
Hc         = HMAC-SHA256(host_key, "host")
Vc         = HMAC-SHA256(viewer_key, "viewer")
```

The MACs are compared in constant time. A man-in-the-middle necessarily terminates two different TLS sessions, so the two sides see different exporters and/or fingerprints, and `Hc`/`Vc` never verify.

Each attempt gives an active attacker exactly one online guess.

- One-time codes are 8 Crockford base32 characters (40 bits). They are single-use and expire after 10 min.

**Password** (unattended access) — OPAQUE (RFC 9807) with ristretto255, 3DH/SHA-512 and Argon2id as the key-stretching function. The host stores only the OPAQUE registration record, never the password or a password-equivalent. Passwords are at least 10 characters, so a password can never be mistaken for a one-time code.

```
context = "nxp-opaque-v1" ‖ exporter ‖ host_fp ‖ viewer_fp
viewer → host : AuthStart{method: Password, msg: KE1}
host → viewer : AuthPasswordChallenge{msg: KE2}
viewer → host : AuthPasswordFinish{msg: KE3}
host → viewer : AuthOk | AuthDenied
```

The OPAQUE `context` provides the channel binding, so a man-in-the-middle fails the key confirmation exactly as with SPAKE2. Failures count towards the same lockout.

**TrustedKey** — the host user has marked this viewer's key as trusted after an earlier successful session. TLS already proved possession of the key, so the host sends `AuthOk` (or asks for consent, per its policy) without any PAKE messages. Per trusted device, a host MAY require the password as well (2FA). In that case it answers `TrustedKey` with `AuthDenied{MethodDisabled}`, and the viewer must use `Password`.

Host policy requirements:
- After 5 consecutive failures from any source, the host locks out with exponential backoff (`AuthDenied{Locked{retry_after_secs}}`).
- The default permissions are the minimum the host user selected.
- An attended session needs explicit consent from the host user (`RejectedByUser` otherwise).
- While a session is active, the host shows a persistent "being controlled" indicator with a disconnect button.

Before `AuthOk` the host MUST ignore every message other than `Hello`/`Auth*` and MUST NOT accept input or video streams.

### 5.3 Input
Keys are **USB HID usage IDs** (page 0x07). They describe physical key positions, independent of the keyboard layout on either side.

- Pointer coordinates are absolute and normalized to `0..=65535` across the selected monitor.
- Wheel values are in 1/120-notch units.
- `ReleaseAll` must be sent when the viewer loses focus.

### 5.4 Wake-on-LAN
A host reports the MAC addresses of its wake-capable interfaces in `HostInfo.macs`. Viewers store them in their address book.

To wake a machine:
- **Same LAN:** the viewer sends the magic packet (`FF×6 ‖ MAC×16 [‖ SecureOn(6)]`) itself, to UDP ports 9 and 7 on the limited and directed broadcast addresses.
- **Remote:** the viewer connects to any *other* host in the target's LAN (a "wake relay") and sends `WakeRequest{mac, secure_on}`. That host broadcasts the packet and answers `WakeResult{mac, sent}`.

Requirements on the relay host:
- the session must carry `Permissions.wake`. Hosts grant it per trusted device, in the consent dialog, or implicitly to unattended sessions that may also control the computer;
- a trusted device can be given **only** `wake` (no `view`, no `control`) and no consent prompt. The viewer connects, sends the requests, and disconnects without any video being sent;
- the relay MUST refuse non-unicast MACs and SHOULD rate-limit (the reference host allows 10 requests per 5 minutes) and record each request in its audit log. `WakeResult{sent: false}` covers a missing permission, the rate limit and a send failure alike.

The rendezvous server never sends WoL packets: it is not on the target's LAN.

After waking, the viewer polls for the target to come online: `Presence` on the rendezvous connection, or mDNS on the local network.

### 5.5 Clipboard
`Clipboard{text}` carries UTF-8 text in either direction on the control stream. It needs `Permissions.clipboard`; without it both sides ignore the message.

- A side sends its clipboard only when it **changes during the session**. What was copied before the session started is never sent.
- Text longer than 512 KiB is not sent.
- After applying a received text, a side must not echo it back.

### 5.6 Quality and congestion
`SetQuality{max_fps, max_bitrate_kbps}` states the viewer's upper limits. The host clamps them to what it supports (reference host: 1–60 fps, 300–20000 kbit/s).

Below that limit the host adapts the encoder bitrate to the network by itself. It should keep little unsent video buffered, because buffered video is latency.

## 6. Versioning
- `PROTO_VERSION` appears in rendezvous `Hello` and peer `Hello`. A mismatch gets `Error{ProtocolVersion}` / `Disconnect`.
- The ALPN suffix (`/1`) changes only for a complete break of the transport layout.
