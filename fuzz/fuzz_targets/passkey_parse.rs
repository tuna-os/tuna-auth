//! The authenticator-data and COSE key parsers against arbitrary bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tuna_auth_passkey::{check_enrolment, parse_authenticator_data, parse_cose_key};

fuzz_target!(|data: &[u8]| {
    let _ = parse_cose_key(data);
    if let Ok(parsed) = parse_authenticator_data(data) {
        // Accepted credential data is within the caps.
        if let Some(attested) = parsed.attested {
            assert!((1..=1023).contains(&attested.credential_id.len()));
        }
    }
    let _ = check_enrolment(data);
});
