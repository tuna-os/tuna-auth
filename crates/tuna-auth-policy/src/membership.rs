//! `wheel` membership records for the broker's userdb `GetMemberships`.
//!
//! Pure data: no I/O, no varlink. The broker builds the records here and
//! applies [`filter_memberships`] to the request.

use crate::{Claims, Rule, is_admin};

/// The group that carries admin rights; polkit's distro rule already treats it as admin.
pub const ADMIN_GROUP: &str = "wheel";

/// One user-to-group membership record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    /// The member's login (lowercased).
    pub user_name: String,
    /// The group.
    pub group_name: String,
}

/// Exactly one `wheel` membership when `admin`, otherwise none.
pub fn memberships_for(login: &str, admin: bool) -> Vec<Membership> {
    if admin {
        vec![Membership {
            user_name: login.to_lowercase(),
            group_name: ADMIN_GROUP.to_owned(),
        }]
    } else {
        Vec::new()
    }
}

/// Memberships for a user, with admin decided by [`is_admin`].
pub fn admin_memberships(
    admin_rules: &[Rule],
    claims: &Claims,
    owner: Option<&str>,
) -> Vec<Membership> {
    memberships_for(&claims.login, is_admin(admin_rules, claims, owner))
}

/// Filter records the way systemd's `GetMemberships` does (see the systemd
/// `USER_GROUP_API` and userdb varlink `io.systemd.UserDatabase` docs): no
/// filters returns everything, and each filter given must match exactly.
/// An empty result is what the broker maps to the `NoRecordFound` error.
pub fn filter_memberships<'a>(
    all: &'a [Membership],
    user_name: Option<&str>,
    group_name: Option<&str>,
) -> Vec<&'a Membership> {
    all.iter()
        .filter(|m| user_name.is_none_or(|u| m.user_name == u))
        .filter(|m| group_name.is_none_or(|g| m.group_name == g))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Claims {
        Claims {
            login: "Alice".into(),
            email: None,
            email_verified: false,
            hd: None,
            groups: vec![],
        }
    }

    fn wheel(u: &str) -> Membership {
        Membership {
            user_name: u.into(),
            group_name: "wheel".into(),
        }
    }

    #[test]
    fn admin_gets_wheel_lowercased() {
        let rules = vec![Rule::parse("user:alice").expect("valid rule")];
        assert_eq!(
            admin_memberships(&rules, &claims(), None),
            vec![wheel("alice")]
        );
    }

    #[test]
    fn non_admin_and_empty_rules_get_nothing() {
        let rules = vec![Rule::parse("user:bob").expect("valid rule")];
        assert!(admin_memberships(&rules, &claims(), None).is_empty());
        assert!(admin_memberships(&[], &claims(), None).is_empty());
        assert!(memberships_for("alice", false).is_empty());
    }

    #[test]
    fn owner_is_wheel_member() {
        let rules = vec![Rule::Owner];
        assert_eq!(
            admin_memberships(&rules, &claims(), Some("alice")),
            vec![wheel("alice")]
        );
        assert!(admin_memberships(&rules, &claims(), Some("bob")).is_empty());
    }

    #[test]
    fn filters() {
        let all = vec![
            wheel("alice"),
            Membership {
                user_name: "bob".into(),
                group_name: "staff".into(),
            },
        ];
        assert_eq!(filter_memberships(&all, None, None).len(), 2);
        assert_eq!(filter_memberships(&all, Some("alice"), None), vec![&all[0]]);
        assert_eq!(filter_memberships(&all, None, Some("staff")), vec![&all[1]]);
        assert_eq!(
            filter_memberships(&all, Some("bob"), Some("staff")),
            vec![&all[1]]
        );
        assert!(filter_memberships(&all, Some("alice"), Some("staff")).is_empty());
        assert!(filter_memberships(&all, Some("carol"), None).is_empty());
    }
}
