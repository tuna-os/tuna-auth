//! The root-side tuna-idtasks decoders on arbitrary socket bytes: both payload
//! decoders and the frame reader. A payload that decodes must re-encode to the
//! same bytes, since the decoders reject trailing data.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use tuna_idtasks::protocol::{EnsureHomeRequest, TaskReply, read_frame};

fn check(payload: &[u8]) {
    if let Ok(req) = EnsureHomeRequest::decode(payload) {
        assert_eq!(req.encode().as_deref(), Ok(payload));
    }
    if let Ok(reply) = TaskReply::decode(payload) {
        assert_eq!(reply.encode().as_deref(), Ok(payload));
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    let mut r = Cursor::new(data);
    while let Ok(Some(p)) = read_frame(&mut r) {
        check(&p);
    }
});
