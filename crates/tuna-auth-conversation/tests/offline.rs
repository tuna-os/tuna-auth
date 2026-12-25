//! The conversation driven the way the broker will: every secret goes through
//! [`OfflineAuth`] and its on-disk store. Software sealer, no TPM.
#![allow(clippy::unwrap_used)]

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tuna_auth_conversation::{Config, Conversation, Outcome};
use tuna_auth_offline::{HsmType, OfflineAuth, ProviderStatus};
use tuna_auth_proto::Verdict;
use tuna_auth_selection::{Context, UserKind};

const UID: u32 = 60_001;
const MAX_DAYS: u32 = 14;
const DAY: Duration = Duration::from_secs(86_400);

/// The last online login.
fn t0() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

/// A 0700 state directory, removed on drop.
struct StateDir(PathBuf);

impl StateDir {
    /// With a user who logged in online at `t0` and set a password.
    fn enrolled() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let dir = Self(std::env::temp_dir().join(format!(
            "tuna-auth-conversation-{}-{}-{}",
            std::process::id(),
            nanos.as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
        let auth = dir.auth();
        auth.record_online(UID, t0()).unwrap();
        auth.enroll_password(UID, b"local pw").unwrap();
        dir
    }

    fn auth(&self) -> OfflineAuth {
        OfflineAuth::open(&self.0, HsmType::Soft, None).unwrap()
    }

    fn record(&self) -> PathBuf {
        self.0.join(format!("{UID}.offline"))
    }

    /// One unlock with a freshly opened [`OfflineAuth`], like a broker that
    /// restarted.
    fn unlock(&self, typed: &str, provider: ProviderStatus, now: SystemTime) -> Outcome {
        let auth = self.auth();
        let enrolled = auth.enrolled(UID).unwrap();
        let mut c = Conversation::new(Config {
            service: "gdm-switchable-auth".into(),
            context: Context::Unlock,
            user_kind: UserKind::Idp,
            password: enrolled.password,
            pin: enrolled.pin,
            passkey: None,
            device: None,
        });
        assert!(matches!(c.start(now), Outcome::Prompt(_)));
        let reply =
            format!(r#"{{"authSelection":{{"status":"Ok","password":{{"password":"{typed}"}}}}}}"#);
        let Outcome::CheckSecret(secret) = c.on_reply(&reply) else {
            panic!("expected CheckSecret")
        };
        c.on_secret(|factor| auth.check(UID, factor, secret.expose(), provider, MAX_DAYS, now))
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn unlock_follows_the_stored_policy() {
    let dir = StateDir::enrolled();
    let offline = ProviderStatus::Unreachable;
    for (secret, provider, now, verdict) in [
        ("local pw", offline, t0() + DAY, Verdict::Success),
        ("local px", offline, t0() + DAY, Verdict::AuthErr),
        ("local pw", offline, t0() + 15 * DAY, Verdict::PermDenied),
    ] {
        assert_eq!(dir.unlock(secret, provider, now), Outcome::Done(verdict));
        assert!(dir.record().exists());
    }
    // Even with the right password and a recent online login.
    assert_eq!(
        dir.unlock("local pw", ProviderStatus::Disabled, t0() + DAY),
        Outcome::Done(Verdict::PermDenied)
    );
    assert!(!dir.record().exists());
}

#[test]
fn guesses_are_counted_across_restarts() {
    let dir = StateDir::enrolled();
    let unlock = |typed: &str, now| dir.unlock(typed, ProviderStatus::Unreachable, now);
    let now = t0() + DAY;
    for _ in 0..4 {
        assert_eq!(unlock("no", now), Outcome::Done(Verdict::AuthErr));
    }
    // The right password is refused until the delay has passed.
    assert_eq!(unlock("local pw", now), Outcome::Done(Verdict::AuthErr));
    let later = now + Duration::from_secs(2);
    assert_eq!(unlock("local pw", later), Outcome::Done(Verdict::Success));
}
