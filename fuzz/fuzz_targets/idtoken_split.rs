#![no_main]
use libfuzzer_sys::fuzz_target;
use std::time::{Duration, SystemTime};
use tuna_auth_idtoken::{Alg, Validation, split, validate_claims, validate_header};

fuzz_target!(|data: &[u8]| {
    if let Ok(token) = std::str::from_utf8(data)
        && let Ok(parts) = split(token)
    {
        let algorithms = [Alg::Rs256, Alg::Es256, Alg::EdDsa];
        let validation = Validation {
            issuer: "https://issuer.example",
            client_id: "client",
            algorithms: &algorithms,
            nonce: None,
            now: SystemTime::UNIX_EPOCH,
            leeway: Duration::ZERO,
        };
        let _ = validate_header(&parts.header, &algorithms);
        let _ = validate_claims(&parts.payload, &validation);
    }
});
