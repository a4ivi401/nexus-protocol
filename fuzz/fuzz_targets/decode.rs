#![no_main]
//! Every decoder must reject arbitrary input without panicking or
//! allocating more than the declared frame limit.
use libfuzzer_sys::fuzz_target;
use nexus_proto::{frame::*, mux, p2p, rdv};

fuzz_target!(|data: &[u8]| {
    let _ = decode::<rdv::ClientMsg>(data, MAX_RDV);
    let _ = decode::<rdv::ServerMsg>(data, MAX_RDV);
    let _ = decode::<p2p::Control>(data, MAX_CONTROL);
    let _ = decode::<p2p::Input>(data, MAX_INPUT);
    let _ = decode::<p2p::UniHeader>(data, MAX_CONTROL);
    let _ = decode::<p2p::VideoFrame>(data, MAX_VIDEO);
    let _ = decode_datagram::<p2p::Datagram>(data);
    let _ = mux::decode(data);
});
