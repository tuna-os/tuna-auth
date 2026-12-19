//! `GetMemberships`: secondary group memberships (`wheel`) from policy.
//!
//! Pure data and lookup, no sockets. The records come from
//! `tuna_auth_policy::admin_memberships`.

use crate::query::{ERR_BAD_SERVICE, ERR_NO_RECORD};
use crate::record::{SERVICE, json_string};
use tuna_auth_policy::{Membership, filter_memberships};

/// Parameters of `GetMemberships`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MembershipQuery {
    pub user_name: Option<String>,
    pub group_name: Option<String>,
    pub service: Option<String>,
}

/// Memberships matching `q`, with the same rules as `get_user_record`:
/// a foreign `service` gives `BadService`, an empty result `NoRecordFound`.
pub fn get_memberships<'a>(
    all: &'a [Membership],
    q: &MembershipQuery,
) -> Result<Vec<&'a Membership>, &'static str> {
    if q.service.as_deref().is_some_and(|s| s != SERVICE) {
        return Err(ERR_BAD_SERVICE);
    }
    let found = filter_memberships(all, q.user_name.as_deref(), q.group_name.as_deref());
    if found.is_empty() {
        Err(ERR_NO_RECORD)
    } else {
        Ok(found)
    }
}

/// The JSON object for one `GetMemberships` reply.
pub fn membership_json(m: &Membership) -> String {
    format!(
        "{{\"userName\":{},\"groupName\":{}}}",
        json_string(&m.user_name),
        json_string(&m.group_name)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tuna_auth_policy::memberships_for;

    fn all() -> Vec<Membership> {
        let mut v = memberships_for("alice", true);
        v.extend(memberships_for("bob", true));
        v
    }

    fn q(user: Option<&str>, group: Option<&str>, service: Option<&str>) -> MembershipQuery {
        MembershipQuery {
            user_name: user.map(str::to_owned),
            group_name: group.map(str::to_owned),
            service: service.map(str::to_owned),
        }
    }

    #[test]
    fn filters_and_json() {
        let a = all();
        assert_eq!(get_memberships(&a, &q(None, None, None)).unwrap().len(), 2);
        let one = get_memberships(&a, &q(Some("bob"), Some("wheel"), None)).unwrap();
        assert_eq!(
            membership_json(one[0]),
            "{\"userName\":\"bob\",\"groupName\":\"wheel\"}"
        );
        assert_eq!(
            get_memberships(&a, &q(Some("bob"), Some("audio"), None)),
            Err(ERR_NO_RECORD)
        );
        assert_eq!(
            get_memberships(&[], &q(None, None, None)),
            Err(ERR_NO_RECORD)
        );
    }

    #[test]
    fn foreign_service() {
        assert_eq!(
            get_memberships(&all(), &q(None, None, Some("other"))),
            Err(ERR_BAD_SERVICE)
        );
    }
}
