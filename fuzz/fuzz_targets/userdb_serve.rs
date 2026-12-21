#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::{self, Cursor, Read, Write};
use tuna_userdb::serve::serve_connection;
use tuna_userdb::varlink::Directory;

struct FuzzStream {
    input: Cursor<Vec<u8>>,
    output: io::Sink,
}

impl Read for FuzzStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for FuzzStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

fuzz_target!(|data: &[u8]| {
    let stream = FuzzStream {
        input: Cursor::new(data.to_vec()),
        output: io::sink(),
    };
    let _ = serve_connection(&Directory::default(), stream);
});
