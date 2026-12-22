//! C5: one owner per domain. Refuse a provider domain that SSSD also owns.
//!
//! Pure: the caller (the broker's pre-start check) reads `/etc/sssd/sssd.conf`
//! and `conf.d/*.conf`, and passes the text of one file at a time. Parsing is lenient on purpose: lines it does
//! not understand are skipped, never fatal, so a half-written sssd.conf cannot
//! stop the broker for a reason unrelated to overlap.

use std::collections::BTreeSet;
use std::fmt;

/// Keys of a `[domain/X]` section that name a realm or domain.
const REALM_KEYS: [&str; 4] = [
    "ipa_domain",
    "ad_domain",
    "krb5_realm",
    "dns_discovery_domain",
];

/// Provider domains that are also SSSD domains or realms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainConflict {
    /// The offending provider domains, normalised (lowercase, no trailing dot),
    /// in the order given, without duplicates.
    pub domains: Vec<String>,
}

impl fmt::Display for DomainConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "provider domain(s) also owned by SSSD (one owner per domain): {}",
            self.domains.join(", ")
        )
    }
}

impl std::error::Error for DomainConflict {}

fn normalise(s: &str) -> String {
    s.trim().to_lowercase().trim_end_matches('.').to_owned()
}

/// Every domain and realm name that sssd.conf claims, normalised.
pub fn sssd_domains(sssd_conf: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut section = String::new();
    for line in sssd_conf.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            section = match rest.strip_suffix(']') {
                Some(name) => name.trim().to_lowercase(),
                None => String::new(), // malformed header: ignore its keys
            };
            if let Some(name) = section.strip_prefix("domain/") {
                out.insert(normalise(name));
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_lowercase();
        if section == "sssd" && key == "domains" {
            out.extend(value.split(',').map(normalise));
        } else if section.starts_with("domain/") && REALM_KEYS.contains(&key.as_str()) {
            out.insert(normalise(value));
        }
    }
    out.remove("");
    out
}

/// Errors, naming every provider domain that equals an SSSD domain or realm.
/// Comparison ignores case and a trailing dot. The broker's pre-start check
/// calls this, and the broker does not start on `Err`.
pub fn check_sssd_overlap<S: AsRef<str>>(
    sssd_conf: &str,
    provider_domains: &[S],
) -> Result<(), DomainConflict> {
    let owned = sssd_domains(sssd_conf);
    let mut domains: Vec<String> = Vec::new();
    for d in provider_domains {
        let d = normalise(d.as_ref());
        if owned.contains(&d) && !domains.contains(&d) {
            domains.push(d);
        }
    }
    if domains.is_empty() {
        Ok(())
    } else {
        Err(DomainConflict { domains })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "\
[sssd]
domains = ipa.example.test, AD.Example.Test.
services = nss, pam

[domain/ipa.example.test]
id_provider = ipa
ipa_domain = ipa.example.test
krb5_realm = IPA.EXAMPLE.TEST

[domain/ad.example.test]
id_provider = ad
ad_domain = ad.example.test
dns_discovery_domain = _msdcs.corp.example.test
";

    fn conflict(conf: &str, p: &[&str]) -> Vec<String> {
        check_sssd_overlap(conf, p)
            .err()
            .map_or(vec![], |e| e.domains)
    }

    #[test]
    fn overlap_is_named() {
        assert_eq!(conflict(CONF, &["ipa.example.test"]), ["ipa.example.test"]);
    }

    #[test]
    fn no_overlap_is_ok() {
        assert!(check_sssd_overlap(CONF, &["gmail.com", "example.org"]).is_ok());
    }

    #[test]
    fn case_is_ignored() {
        assert_eq!(conflict(CONF, &["IPA.Example.TEST"]), ["ipa.example.test"]);
        // realm names are upper case in krb5_realm
        let c = "[domain/x]\nkrb5_realm = CORP.TEST\n";
        assert_eq!(conflict(c, &["corp.test"]), ["corp.test"]);
    }

    #[test]
    fn trailing_dot_is_ignored() {
        assert_eq!(conflict(CONF, &["ad.example.test."]), ["ad.example.test"]);
        assert_eq!(
            conflict("[domain/x]\nad_domain = corp.test.\n", &["corp.test"]),
            ["corp.test"]
        );
    }

    #[test]
    fn multi_domain_names_all_and_dedups() {
        let got = conflict(
            CONF,
            &[
                "ad.example.test",
                "ok.test",
                "_msdcs.corp.example.test",
                "AD.example.test",
            ],
        );
        assert_eq!(got, ["ad.example.test", "_msdcs.corp.example.test"]);
    }

    #[test]
    fn each_realm_key_counts() {
        for k in REALM_KEYS {
            let c = format!("[domain/x]\n{k} = r.test\n");
            assert_eq!(conflict(&c, &["r.test"]), ["r.test"], "{k}");
        }
    }

    #[test]
    fn missing_or_empty_conf_has_no_conflicts() {
        assert!(check_sssd_overlap("", &["a.test"]).is_ok());
        assert!(check_sssd_overlap("  \n\n", &["a.test"]).is_ok());
        assert!(check_sssd_overlap(CONF, &[] as &[&str]).is_ok());
    }

    #[test]
    fn malformed_input_does_not_panic_or_match_garbage() {
        let c = "[sssd\ndomains = a.test\n=\nnonsense\n[domain/\n[]\n\u{0}\u{ff}";
        assert!(check_sssd_overlap(c, &["a.test", ""]).is_ok());
        // a key outside any section, comments, and unrelated sections are skipped
        let c = "domains = a.test\n# domains = b.test\n[other]\nad_domain = c.test\n";
        assert!(check_sssd_overlap(c, &["a.test", "b.test", "c.test"]).is_ok());
    }

    #[test]
    fn message_names_domains() {
        let e = check_sssd_overlap(CONF, &["ipa.example.test"]).expect_err("conflict");
        assert!(e.to_string().contains("ipa.example.test"));
    }
}
