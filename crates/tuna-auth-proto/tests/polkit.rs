//! Checks the shipped polkit files keep the intended policy.

use std::fs;
use std::path::PathBuf;

const ACTION: &str = "org.tunaos.auth.manage-config";

fn read(rel: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[test]
fn policy_defaults_are_locked_down() {
    let p = read("data/polkit-1/actions/org.tunaos.auth.policy");
    assert!(p.contains(&format!("<action id=\"{ACTION}\">")));
    assert!(p.contains("<allow_any>no</allow_any>"));
    assert!(p.contains("<allow_inactive>no</allow_inactive>"));
    assert!(p.contains("<allow_active>auth_admin_keep</allow_active>"));
}

#[test]
fn rules_name_action_and_never_grant() {
    let r = read("data/polkit-1/rules.d/50-tuna-auth.rules");
    assert!(r.contains(ACTION));
    assert!(r.contains("polkit.Result.NO"));
    assert!(!r.contains("polkit.Result.YES"));
}

#[test]
fn the_broker_may_lock_sessions_and_nothing_else() {
    let r = read("dist/polkit-1/rules.d/50-tuna-idbroker.rules");
    let code: Vec<&str> = r.lines().filter(|l| !l.starts_with("//")).collect();
    assert_eq!(
        code.join("\n"),
        r#"polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.login1.lock-sessions" &&
        subject.user == "tuna-idbroker") {
        return polkit.Result.YES;
    }
});"#
    );
}
