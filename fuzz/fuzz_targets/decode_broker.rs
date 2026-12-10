//! What the root-side shim parses: broker frames. Any input must decode or
//! fail without panicking, and whatever decodes must re-encode to the same
//! bytes (the encoding is canonical).
#![no_main]
use libfuzzer_sys::fuzz_target;
use tuna_auth_proto::BrokerMsg;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = BrokerMsg::decode(data) {
        let f = m.encode().expect("a decoded message re-encodes");
        assert_eq!(&f[4..], data);
    }
});
