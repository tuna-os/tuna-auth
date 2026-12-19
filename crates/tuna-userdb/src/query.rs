//! `GetUserRecord` lookup semantics, without any socket or JSON parsing.
//!
//! The Varlink server parses the call parameters into a [`UserQuery`] and
//! turns the result into a reply or a Varlink error.

use crate::record::{SERVICE, UserRecord};

/// Varlink error names from `io.systemd.UserDatabase`.
pub const ERR_NO_RECORD: &str = "io.systemd.UserDatabase.NoRecordFound";
/// The call named a different service than ours.
pub const ERR_BAD_SERVICE: &str = "io.systemd.UserDatabase.BadService";

/// Parameters of `GetUserRecord`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserQuery {
    pub uid: Option<u32>,
    pub user_name: Option<String>,
    pub service: Option<String>,
}

/// Records matching `q`. No filter enumerates every user. Each filter given
/// must match, as in systemd. `Err` holds the Varlink error name: a foreign
/// `service` gives [`ERR_BAD_SERVICE`], an empty result [`ERR_NO_RECORD`].
pub fn get_user_record<'a>(
    users: &'a [UserRecord],
    q: &UserQuery,
) -> Result<Vec<&'a UserRecord>, &'static str> {
    if q.service.as_deref().is_some_and(|s| s != SERVICE) {
        return Err(ERR_BAD_SERVICE);
    }
    let found: Vec<_> = users
        .iter()
        .filter(|u| q.uid.is_none_or(|x| u.uid == x))
        .filter(|u| q.user_name.as_deref().is_none_or(|n| u.user_name == n))
        .collect();
    if found.is_empty() {
        Err(ERR_NO_RECORD)
    } else {
        Ok(found)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn users() -> Vec<UserRecord> {
        vec![
            UserRecord::new("alice", 2_000_300_000, None),
            UserRecord::new("bob", 2_000_300_001, None),
        ]
    }

    fn q(uid: Option<u32>, name: Option<&str>, service: Option<&str>) -> UserQuery {
        UserQuery {
            uid,
            user_name: name.map(str::to_owned),
            service: service.map(str::to_owned),
        }
    }

    #[test]
    fn by_name_and_uid() {
        let u = users();
        assert_eq!(
            get_user_record(&u, &q(None, Some("bob"), None)).unwrap(),
            vec![&u[1]]
        );
        assert_eq!(
            get_user_record(&u, &q(Some(2_000_300_000), None, None)).unwrap(),
            vec![&u[0]]
        );
    }

    #[test]
    fn both_filters_must_match() {
        let u = users();
        assert_eq!(
            get_user_record(&u, &q(Some(2_000_300_000), Some("bob"), None)),
            Err(ERR_NO_RECORD)
        );
        assert!(get_user_record(&u, &q(Some(2_000_300_001), Some("bob"), None)).is_ok());
    }

    #[test]
    fn enumerate_all_and_empty() {
        let u = users();
        assert_eq!(get_user_record(&u, &UserQuery::default()).unwrap().len(), 2);
        assert_eq!(
            get_user_record(&[], &UserQuery::default()),
            Err(ERR_NO_RECORD)
        );
        assert_eq!(
            get_user_record(&u, &q(None, Some("eve"), None)),
            Err(ERR_NO_RECORD)
        );
    }

    #[test]
    fn service_filter() {
        let u = users();
        assert!(get_user_record(&u, &q(None, None, Some(SERVICE))).is_ok());
        assert_eq!(
            get_user_record(&u, &q(None, None, Some("io.systemd.Multiplexer"))),
            Err(ERR_BAD_SERVICE)
        );
    }
}
