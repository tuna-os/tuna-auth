//! The HTTP transport against loopback servers. Nothing leaves the machine.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use tuna_idbroker::http::{Client, Error, MAX_RESPONSE_BYTES, Response};

const SECRET: &str = "MARKER-SECRET-1f9c";

/// One HTTP request: the head, then `Content-Length` bytes of body.
fn read_request(s: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let text = String::from_utf8_lossy(&got).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let len = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                .unwrap_or(0);
            if body.len() >= len {
                return text;
            }
        }
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return text,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

/// Serve one connection with `answer`; the request is sent on the channel.
fn serve(answer: impl FnOnce(&mut TcpStream) + Send + 'static) -> (String, Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", l.local_addr().expect("address"));
    let (tx, rx) = channel();
    thread::spawn(move || {
        let (mut s, _) = l.accept().expect("accept");
        let request = read_request(&mut s);
        let _ = tx.send(request);
        answer(&mut s);
    });
    (url, rx)
}

fn reply(status: &str, headers: &str, body: &str) -> (String, Receiver<String>) {
    let text = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
        body.len()
    );
    serve(move |s| {
        let _ = s.write_all(text.as_bytes());
    })
}

fn client() -> Client {
    Client::with_timeouts(Duration::from_secs(5), Duration::from_secs(10))
}

fn short() -> Client {
    Client::with_timeouts(Duration::from_millis(500), Duration::from_millis(500))
}

fn request(rx: &Receiver<String>) -> String {
    rx.recv_timeout(Duration::from_secs(5)).expect("a request")
}

fn body(r: &Response) -> &str {
    std::str::from_utf8(&r.body).expect("UTF-8")
}

#[test]
fn get() {
    let (url, rx) = reply("200 OK", "", "hello");
    let r = client()
        .get(&format!("{url}/a?b=c"), Some("Bearer t"))
        .expect("response");
    assert_eq!((r.status, body(&r)), (200, "hello"));
    let q = request(&rx);
    assert!(q.starts_with("GET /a?b=c HTTP/1.1\r\n"), "{q}");
    assert!(
        q.to_ascii_lowercase()
            .contains("authorization: bearer t\r\n")
    );
}

#[test]
fn post_form_and_json() {
    for (json, content_type, sent) in [
        (false, "application/x-www-form-urlencoded", "a=1&b=2"),
        (true, "application/json", "{\"a\":1}"),
    ] {
        let (url, rx) = reply("201 Created", "", "done");
        let c = client();
        let r = if json {
            c.post_json(&url, sent, None)
        } else {
            c.post_form(&url, sent, None)
        }
        .expect("response");
        assert_eq!((r.status, body(&r)), (201, "done"));
        let q = request(&rx);
        assert!(q.starts_with("POST / HTTP/1.1\r\n"), "{q}");
        let lower = q.to_ascii_lowercase();
        assert!(
            lower.contains(&format!("content-type: {content_type}\r\n")),
            "{q}"
        );
        assert!(!lower.contains("authorization:"), "{q}");
        assert!(q.ends_with(sent), "{q}");
    }
}

#[test]
fn error_statuses_keep_their_body() {
    for status in ["400 Bad Request", "503 Service Unavailable"] {
        let (url, _rx) = reply(status, "", "{\"error\":\"invalid_grant\"}");
        let r = client().post_form(&url, "a=1", None).expect("response");
        assert_eq!(r.status.to_string(), status[..3]);
        assert_eq!(body(&r), "{\"error\":\"invalid_grant\"}");
    }
}

#[test]
fn only_https_or_loopback_http() {
    for url in [
        "http://example.org/",
        "http://127.0.0.1.example.org/",
        "http://localhost.example.org/",
        "http://127.0.0.1@example.org/",
        "http://localhost:80@example.org/",
        "http://[::1].example.org/",
        "http://[::1]example.org/",
        "http://[::2]/",
        "https://user@example.org/",
        "https://example.org:x/",
        "https://example.org:/",
        "https://exa mple.org/",
        "https://example.org\\@evil.example/",
        "https://example.org/#f",
        "https:///path",
        "ftp://127.0.0.1/",
        "file:///etc/passwd",
        "127.0.0.1:80",
        "",
    ] {
        assert_eq!(
            short().get(url, None).err(),
            Some(Error::RefusedUrl),
            "{url}"
        );
    }
}

/// Well-formed to the eye, but no request can be built from them: the
/// provider is never contacted, so it is not blamed.
#[test]
fn urls_the_library_cannot_send_are_refused() {
    let long = format!("http://127.0.0.1:1/{}", "a".repeat(70_000));
    for url in [
        "http://127.0.0.1:1/<",
        "http://127.0.0.1:1/>",
        "http://127.0.0.1:1/`",
        "http://127.0.0.1:1/?q=<",
        "http://127.0.0.1:1/?q=\"",
        &long,
    ] {
        let e = short().post_form(url, "a=1", None).err();
        assert_eq!(e, Some(Error::RefusedUrl), "{url:.40}");
    }
}

/// Whatever the URL check lets through, the library can send.
#[test]
fn every_accepted_url_can_be_sent() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}/", l.local_addr().expect("address"));
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.expect("accept");
            read_request(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    for c in (b'!'..=b'~').map(char::from) {
        for url in [format!("{base}p{c}x"), format!("{base}p?q={c}x")] {
            match client().get(&url, None) {
                Ok(r) => assert_eq!(r.status, 200, "{url}"),
                Err(e) => assert_eq!(e, Error::RefusedUrl, "{url}"),
            }
        }
    }
}

#[test]
fn an_oversized_authorization_value_is_refused() {
    let (url, rx) = reply("200 OK", "", "");
    let huge = "a".repeat(200_000);
    let e = client().get(&url, Some(&huge)).err();
    assert_eq!(e, Some(Error::BadHeader));
    assert!(rx.try_recv().is_err(), "nothing was sent");

    // A large token still goes through.
    let large = "a".repeat(32 * 1024);
    let r = client().get(&url, Some(&large)).expect("response");
    assert_eq!(r.status, 200);
}

/// Nothing listens on port 1: these pass the URL check and fail to connect.
#[test]
fn loopback_and_https_urls_are_accepted() {
    for url in [
        "http://127.0.0.1:1/",
        "http://localhost:1/",
        "http://[::1]:1/",
        "https://127.0.0.1:1/",
    ] {
        let e = short().get(url, None).expect_err("nothing listens");
        assert!(e.is_unreachable(), "{url}: {e:?}");
    }
}

#[test]
fn redirects_are_not_followed() {
    for status in [
        "301 Moved Permanently",
        "302 Found",
        "303 See Other",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let target = TcpListener::bind("127.0.0.1:0").expect("bind");
        target.set_nonblocking(true).expect("nonblocking");
        let location = format!(
            "Location: http://{}/\r\n",
            target.local_addr().expect("address")
        );
        let (url, _rx) = reply(status, &location, "");
        let r = client()
            .post_form(&url, "a=1", Some("Bearer t"))
            .expect("the 3xx itself");
        assert_eq!(r.status.to_string(), status[..3]);
        thread::sleep(Duration::from_millis(100));
        assert!(target.accept().is_err(), "{status}: target was contacted");
    }
}

fn times_out(url: &str) {
    let start = Instant::now();
    let e = short().get(url, None).expect_err("timeout");
    assert_eq!(e, Error::Timeout);
    assert!(e.is_unreachable());
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_silent_server_times_out() {
    let (url, _rx) = serve(|_| thread::sleep(Duration::from_secs(5)));
    times_out(&url);
}

#[test]
fn a_trickled_body_is_an_answer_cut_short() {
    let (url, _rx) = serve(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
        while s.write_all(b"x").is_ok() {
            thread::sleep(Duration::from_millis(50));
        }
    });
    let start = Instant::now();
    let e = short().get(&url, None).expect_err("timeout");
    assert_eq!(e, Error::CutShort);
    assert!(!e.is_unreachable());
    assert!(start.elapsed() < Duration::from_secs(3));
}

/// A provider that sent anything has been reached, however the answer ends.
#[test]
fn an_answer_that_breaks_off_is_not_unreachable() {
    for (sent, stall) in [
        ("H", false),
        ("HTTP/1.1 403 Forbidden\r\n", false),
        ("HTTP/1.1 403 Forbidden\r\nContent-Len", true),
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n{}",
            false,
        ),
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n{}",
            true,
        ),
    ] {
        let (url, _rx) = serve(move |s| {
            let _ = s.write_all(sent.as_bytes());
            if stall {
                thread::sleep(Duration::from_secs(5));
            }
        });
        let e = short().post_form(&url, "a=1", None).expect_err(sent);
        assert_eq!(e, Error::CutShort, "{sent:?} {stall}");
        assert!(!e.is_unreachable());
    }

    // Closed without a byte: no answer. Also on a thread that just had one.
    let (url, _rx) = serve(|_| {});
    let e = short().get(&url, None).expect_err("closed");
    assert_eq!(e, Error::Connect);
    assert!(e.is_unreachable());
}

const REFUSAL: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\n{}";

/// The answer can be there although sending the request then fails.
#[test]
fn a_refusal_before_the_request_is_read_is_not_unreachable() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", l.local_addr().expect("address"));
    thread::spawn(move || {
        for s in l.incoming() {
            let _ = s.expect("accept").write_all(REFUSAL);
        }
    });
    // A race, so more than once, and with bodies of several sizes.
    for len in [3, 4096, MAX_RESPONSE_BYTES] {
        for _ in 0..50 {
            match short().post_form(&url, &"a".repeat(len), None) {
                Ok(r) => assert_eq!(r.status, 403),
                Err(e) => assert!(!e.is_unreachable(), "{len}: {e:?}"),
            }
        }
    }
}

/// A reset may have taken an answer with it: the provider was reached.
#[test]
fn a_connection_reset_under_the_request_is_not_unreachable() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", l.local_addr().expect("address"));
    thread::spawn(move || {
        let (mut s, _) = l.accept().expect("accept");
        // Closing with the rest unread resets the connection.
        let _ = s.read(&mut [0; 1]);
    });
    let e = short().post_form(&url, "a=1", None).expect_err("reset");
    assert_eq!(e, Error::CutShort);
}

#[test]
fn the_body_size_is_limited() {
    let (url, _rx) = reply("200 OK", "", &"x".repeat(MAX_RESPONSE_BYTES));
    let r = client().get(&url, None).expect("at the limit");
    assert_eq!(r.body.len(), MAX_RESPONSE_BYTES);

    let over = "x".repeat(MAX_RESPONSE_BYTES + 1);
    let (url, _rx) = reply("200 OK", "", &over);
    assert_eq!(client().get(&url, None).err(), Some(Error::TooLarge));

    // No Content-Length: the body ends when the connection does.
    let (url, _rx) = serve(move |s| {
        let _ = write!(s, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{over}");
    });
    assert_eq!(client().get(&url, None).err(), Some(Error::TooLarge));
}

#[test]
fn failures_are_told_apart() {
    // Not HTTP at all: the provider answered, badly.
    let (url, _rx) = serve(|s| {
        let _ = s.write_all(b"nonsense\r\n\r\n");
    });
    let e = client().get(&url, None).expect_err("bad response");
    assert_eq!(e, Error::BadResponse);
    assert!(!e.is_unreachable());

    // TLS to something that does not speak it. (`serve` would wait for an
    // HTTP request that a ClientHello never completes.)
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("https://{}", l.local_addr().expect("address"));
    thread::spawn(move || {
        let (mut s, _) = l.accept().expect("accept");
        let _ = s.read(&mut [0; 4096]);
        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        // Wait for the client to hang up: closing early would reset.
        let _ = s.read(&mut [0; 4096]);
    });
    let e = client().get(&url, None).expect_err("no TLS");
    assert_eq!(e, Error::Tls);
    assert!(e.is_unreachable());

    // RFC 6761 reserves .invalid: it never resolves.
    let e = client()
        .get("https://provider.invalid/", None)
        .expect_err("no such host");
    assert_eq!(e, Error::Dns);
    assert!(e.is_unreachable());

    let e = client()
        .get("http://127.0.0.1:1/", Some("a\r\nb"))
        .expect_err("header injection");
    assert_eq!(e, Error::BadHeader);
}

#[test]
fn no_secret_in_errors_or_debug_output() {
    let auth = format!("Bearer {SECRET}");
    let form = format!("token={SECRET}");
    let c = client();

    let (url, _rx) = reply("200 OK", &format!("X-Echo: {SECRET}\r\n"), SECRET);
    let r = c.post_form(&url, &form, Some(&auth)).expect("response");
    let mut out = format!("{r:?} {c:?}");

    let (bad, _rx) = serve(|s| {
        let _ = write!(s, "HTTP/1.1 {SECRET}\r\n\r\n{SECRET}");
    });
    for url in [
        format!("{bad}/?code={SECRET}"),
        format!("http://127.0.0.1:1/?code={SECRET}"),
        format!("http://{SECRET}.example.org/"),
        format!("https://{SECRET}.invalid/"),
    ] {
        let e = c.post_form(&url, &form, Some(&auth)).expect_err("error");
        out += &format!(" {e} {e:?}");
    }
    assert!(!out.contains(SECRET), "{out}");
}

/// The environment is set on a child process, since changing our own is
/// `unsafe`. The child is this test binary running only this test.
#[test]
fn no_proxy_from_the_environment() {
    if let Ok(url) = std::env::var("TUNA_TEST_URL") {
        assert_eq!(client().get(&url, None).expect("direct").status, 200);
        return;
    }
    let (url, _rx) = reply("200 OK", "", "");
    let status = std::process::Command::new(std::env::current_exe().expect("own path"))
        .args(["--exact", "no_proxy_from_the_environment"])
        .env("TUNA_TEST_URL", url)
        .envs(
            ["ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy"]
                .map(|k| (k, "http://127.0.0.1:1")),
        )
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .status()
        .expect("child");
    assert!(status.success());
}
