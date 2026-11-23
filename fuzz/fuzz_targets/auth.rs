#![no_main]
//! Host must handle arbitrary attacker-controlled PAKE messages.
use libfuzzer_sys::fuzz_target;
use nexus_proto::{auth::*, identity::PublicKey};

fuzz_target!(|data: &[u8]| {
    let cb = ChannelBinding {
        exporter: [1; 32],
        host_fp: PublicKey([2; 32]).fingerprint(),
        viewer_fp: PublicKey([3; 32]).fingerprint(),
    };
    if let Ok((h, _, _)) = HostAuth::respond(b"ABCD0111", cb, data) {
        let mut c = [0u8; 32];
        for (i, b) in data.iter().take(32).enumerate() {
            c[i] = *b;
        }
        let _ = h.verify(&c);
    }
});
