//! Logging to stderr with sd-daemon priority prefixes, which journald
//! turns into priorities. Never log secrets: callers pass only names,
//! operations and verdicts.

fn emit(level: u8, msg: &str) {
    for line in msg.lines() {
        eprintln!("<{level}>{line}");
    }
}

pub fn error(msg: &str) {
    emit(3, msg);
}

pub fn warn(msg: &str) {
    emit(4, msg);
}

pub fn info(msg: &str) {
    emit(6, msg);
}
