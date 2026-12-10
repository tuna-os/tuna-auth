//! A byte stream as the shim reads it: length-prefixed frames, one after
//! another, through both the slice and the `Read` framing paths.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tuna_auth_proto::{BrokerMsg, read_frame, split_frame};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Ok((payload, tail)) = split_frame(rest) {
        let _ = BrokerMsg::decode(payload);
        rest = tail;
    }
    let mut r = data;
    while let Ok(p) = read_frame(&mut r) {
        let _ = BrokerMsg::decode(&p);
    }
});
