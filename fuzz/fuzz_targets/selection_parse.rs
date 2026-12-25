//! The `authSelection` reply and SSSD request parsers against arbitrary text.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tuna_auth_selection::{
    Answer, MAX_REPLY_LEN, MAX_REQUEST_LEN, parse_reply, parse_sssd_request,
};

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(reply) = parse_reply(input) {
        assert!(input.len() <= MAX_REPLY_LEN);
        // Nothing accepted grows past the input cap.
        let answer = match &reply.answer {
            Some(Answer::Password(password)) => password.len(),
            Some(Answer::Passkey {
                pin,
                crypto_challenge,
                ..
            }) => pin.len() + crypto_challenge.len(),
            Some(Answer::Eidp) | None => 0,
        };
        assert!(reply.status.len() + answer <= MAX_REPLY_LEN);
    }
    if let Ok(request) = parse_sssd_request(input) {
        assert!(input.len() <= MAX_REQUEST_LEN);
        let names: usize = request.mechanisms.iter().map(String::len).sum();
        let prompt = request.password_prompt.map_or(0, |p| p.len());
        assert!(names + prompt <= MAX_REQUEST_LEN);
    }
});
