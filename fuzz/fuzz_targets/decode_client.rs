//! What the broker parses: shim frames. Same properties as decode_broker.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tuna_auth_proto::ClientMsg;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = ClientMsg::decode(data) {
        let f = m.encode().expect("a decoded message re-encodes");
        assert_eq!(&f[4..], data);
    }
});
