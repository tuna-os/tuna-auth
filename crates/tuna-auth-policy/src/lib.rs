//! Pure evaluation of the sign-in allowlist and admin rules.
//!
//! No I/O. The broker parses `/etc/tuna/auth.d`, builds [`Claims`] from the
//! verified ID token, and asks this crate. An admin result maps to `wheel`
//! membership, which the broker serves later through userdb `GetMemberships`.

pub mod membership;
pub mod sssd;
pub use membership::{
    ADMIN_GROUP, Membership, admin_memberships, filter_memberships, memberships_for,
};
pub use sssd::{DomainConflict, check_sssd_overlap, sssd_domains};

use std::fmt;

/// One allowlist or admin rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// Everyone.
    Anyone,
    /// The machine's owner (passed to [`allowed`] by the caller).
    Owner,
    /// A login name (lowercased).
    User(String),
    /// The domain of a verified email address (lowercased, exact match).
    Domain(String),
    /// Google Workspace `hd` claim (lowercased, exact match).
    HostedDomain(String),
    /// An IdP group (case-sensitive).
    Group(String),
}

/// Why a rule failed to parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    /// The kind before `:` is not known.
    UnknownKind(String),
    /// The value after `:` is empty, or missing for a kind that needs one.
    EmptyValue(String),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKind(k) => write!(f, "unknown rule kind: {k:?}"),
            Self::EmptyValue(k) => write!(f, "rule {k:?} needs a value"),
        }
    }
}

impl std::error::Error for RuleError {}

impl Rule {
    /// Parses `anyone`, `owner`, `user:<login>`, `domain:<d>`, `hd:<d>` or
    /// `group:<name>`.
    pub fn parse(s: &str) -> Result<Rule, RuleError> {
        let s = s.trim();
        match s {
            "anyone" => return Ok(Rule::Anyone),
            "owner" => return Ok(Rule::Owner),
            _ => {}
        }
        let (kind, value) = match s.split_once(':') {
            Some((k, v)) => (k, v.trim()),
            None => return Err(RuleError::UnknownKind(s.to_owned())),
        };
        let domain = |v: &str| v.to_lowercase().trim_end_matches('.').to_owned();
        let rule = match kind {
            "user" => Rule::User(value.to_lowercase()),
            "domain" => Rule::Domain(domain(value)),
            "hd" => Rule::HostedDomain(domain(value)),
            "group" => Rule::Group(value.to_owned()),
            _ => return Err(RuleError::UnknownKind(kind.to_owned())),
        };
        let empty = match &rule {
            Rule::User(v) | Rule::Domain(v) | Rule::HostedDomain(v) | Rule::Group(v) => {
                v.is_empty()
            }
            _ => false,
        };
        if empty {
            return Err(RuleError::EmptyValue(kind.to_owned()));
        }
        Ok(rule)
    }
}

/// What the identity provider asserted about a person.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claims {
    /// Login name.
    pub login: String,
    /// Email address, if any.
    pub email: Option<String>,
    /// Whether the provider verified the email.
    pub email_verified: bool,
    /// Google Workspace `hd` claim.
    pub hd: Option<String>,
    /// IdP group memberships.
    pub groups: Vec<String>,
}

fn matches(rule: &Rule, c: &Claims, owner: Option<&str>) -> bool {
    let login = c.login.to_lowercase();
    match rule {
        Rule::Anyone => true,
        Rule::Owner => owner.is_some_and(|o| o.to_lowercase() == login),
        Rule::User(u) => *u == login,
        Rule::Domain(d) => {
            c.email_verified
                && c.email.as_deref().is_some_and(|e| {
                    e.to_lowercase()
                        .rsplit_once('@')
                        .is_some_and(|(_, dom)| dom.trim_end_matches('.') == d)
                })
        }
        Rule::HostedDomain(d) => {
            c.hd.as_deref()
                .is_some_and(|h| h.to_lowercase().trim_end_matches('.') == d)
        }
        Rule::Group(g) => c.groups.iter().any(|x| x == g),
    }
}

/// True if any rule matches; false for an empty list. Callers use this for
/// the sign-in allowlist.
pub fn allowed(rules: &[Rule], claims: &Claims, owner: Option<&str>) -> bool {
    rules.iter().any(|r| matches(r, claims, owner))
}

/// Same semantics as [`allowed`] over the admin rules; an empty list means
/// not admin. True maps to `wheel` membership, which the broker serves later
/// through userdb `GetMemberships`.
pub fn is_admin(admin_rules: &[Rule], claims: &Claims, owner: Option<&str>) -> bool {
    allowed(admin_rules, claims, owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Claims {
        Claims {
            login: "Alice".into(),
            email: Some("Alice@Example.com".into()),
            email_verified: true,
            hd: Some("example.com".into()),
            groups: vec!["Staff".into()],
        }
    }

    fn r(s: &str) -> Vec<Rule> {
        vec![Rule::parse(s).expect("valid rule")]
    }

    #[test]
    fn parse_kinds() {
        assert_eq!(Rule::parse("anyone"), Ok(Rule::Anyone));
        assert_eq!(Rule::parse("owner"), Ok(Rule::Owner));
        assert_eq!(Rule::parse("user:Bob"), Ok(Rule::User("bob".into())));
        assert_eq!(
            Rule::parse("domain:Ex.com."),
            Ok(Rule::Domain("ex.com".into()))
        );
        assert_eq!(
            Rule::parse("hd:Ex.com"),
            Ok(Rule::HostedDomain("ex.com".into()))
        );
        assert_eq!(Rule::parse("group:Staff"), Ok(Rule::Group("Staff".into())));
    }

    #[test]
    fn parse_errors() {
        assert!(matches!(
            Rule::parse("user:"),
            Err(RuleError::EmptyValue(_))
        ));
        assert!(matches!(
            Rule::parse("domain:."),
            Err(RuleError::EmptyValue(_))
        ));
        assert!(matches!(
            Rule::parse("nope:x"),
            Err(RuleError::UnknownKind(_))
        ));
        assert!(matches!(
            Rule::parse("nope"),
            Err(RuleError::UnknownKind(_))
        ));
    }

    #[test]
    fn each_kind_matches() {
        let c = claims();
        assert!(allowed(&r("anyone"), &c, None));
        assert!(allowed(&r("owner"), &c, Some("alice")));
        assert!(allowed(&r("user:alice"), &c, None));
        assert!(allowed(&r("domain:example.com"), &c, None));
        assert!(allowed(&r("hd:example.com"), &c, None));
        assert!(allowed(&r("group:Staff"), &c, None));
    }

    #[test]
    fn negatives() {
        let mut c = claims();
        assert!(!allowed(&[], &c, Some("alice")));
        assert!(!allowed(&r("owner"), &c, None));
        assert!(!allowed(&r("owner"), &c, Some("bob")));
        assert!(!allowed(&r("user:bob"), &c, None));
        assert!(!allowed(&r("group:staff"), &c, None));
        assert!(!allowed(&r("hd:other.com"), &c, None));
        assert!(!allowed(&r("domain:com"), &c, None));
        c.email = Some("alice@sub.example.com".into());
        assert!(!allowed(&r("domain:example.com"), &c, None));
        c.email = Some("alice@example.com".into());
        c.email_verified = false;
        assert!(!allowed(&r("domain:example.com"), &c, None));
        c.hd = None;
        c.email_verified = true;
        assert!(!allowed(&r("hd:example.com"), &c, None));
        assert!(!is_admin(&[], &c, None));
        assert!(is_admin(&r("group:Staff"), &c, None));
    }
}
