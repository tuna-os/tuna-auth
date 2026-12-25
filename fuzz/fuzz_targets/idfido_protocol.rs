//! What passes between the broker and tuna-idfido: request and reply payloads
//! and their frames. The decoders are canonical, so whatever they accept
//! re-encodes to the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tuna_idfido::{Reply, Request, read_frame, write_frame};

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Request::decode(data) {
        let payload = m.encode().expect("a decoded request re-encodes");
        assert_eq!(&payload[..], data);
    }
    if let Ok(m) = Reply::decode(data) {
        let payload = m.encode().expect("a decoded reply re-encodes");
        assert_eq!(&payload[..], data);
    }
    let mut rest = data;
    if let Ok(payload) = read_frame(&mut rest) {
        let mut frame = Vec::new();
        write_frame(&mut frame, &payload).expect("a frame that was read can be written");
        assert_eq!(frame, data[..data.len() - rest.len()]);
    }
});
