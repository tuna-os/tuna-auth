#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use tuna_userdb::serve::serve_connection;
use tuna_userdb::varlink::Directory;

fuzz_target!(|data: &[u8]| {
    let stream = Cursor::new(data.to_vec());
    let _ = serve_connection(&Directory::default(), stream);
});
