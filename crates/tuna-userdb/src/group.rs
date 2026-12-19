//! `GetGroupRecord`: the private group of each user (gid equals uid).
//!
//! Pure data and lookup, no sockets. Secondary groups such as `wheel` come
//! from `GetMemberships` (see `tuna-auth-policy`), not from here.

use crate::query::{ERR_BAD_SERVICE, ERR_NO_RECORD};
use crate::record::{SERVICE, UserRecord, json_string};

/// A user-private group served by tuna-idbroker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecord {
    pub group_name: String,
    pub gid: u32,
}

impl GroupRecord {
    /// The private group of `user`: same name, gid equal to the uid.
    pub fn private_for(user: &UserRecord) -> Self {
        Self {
            group_name: user.user_name.clone(),
            gid: user.uid,
        }
    }

    /// The JSON object for a `GetGroupRecord` reply.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"groupName\":{},\"gid\":{},\"disposition\":\"regular\",\"service\":{}}}",
            json_string(&self.group_name),
            self.gid,
            json_string(SERVICE)
        )
    }
}

/// Parameters of `GetGroupRecord`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupQuery {
    pub gid: Option<u32>,
    pub group_name: Option<String>,
    pub service: Option<String>,
}

/// Groups matching `q`, with the same rules as `get_user_record`.
pub fn get_group_record<'a>(
    groups: &'a [GroupRecord],
    q: &GroupQuery,
) -> Result<Vec<&'a GroupRecord>, &'static str> {
    if q.service.as_deref().is_some_and(|s| s != SERVICE) {
        return Err(ERR_BAD_SERVICE);
    }
    let found: Vec<_> = groups
        .iter()
        .filter(|g| q.gid.is_none_or(|x| g.gid == x))
        .filter(|g| q.group_name.as_deref().is_none_or(|n| g.group_name == n))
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

    fn groups() -> Vec<GroupRecord> {
        ["alice", "bob"]
            .iter()
            .zip(2_000_300_000..)
            .map(|(n, u)| GroupRecord::private_for(&UserRecord::new(n, u, None)))
            .collect()
    }

    fn q(gid: Option<u32>, name: Option<&str>, service: Option<&str>) -> GroupQuery {
        GroupQuery {
            gid,
            group_name: name.map(str::to_owned),
            service: service.map(str::to_owned),
        }
    }

    #[test]
    fn private_group_matches_user() {
        let g = groups();
        assert_eq!(g[1].group_name, "bob");
        assert_eq!(g[1].gid, 2_000_300_001);
        assert_eq!(
            g[0].to_json(),
            "{\"groupName\":\"alice\",\"gid\":2000300000,\"disposition\":\"regular\",\"service\":\"io.tuna.idbroker\"}"
        );
    }

    #[test]
    fn lookup_filters() {
        let g = groups();
        assert_eq!(
            get_group_record(&g, &q(Some(2_000_300_001), None, None)).unwrap(),
            vec![&g[1]]
        );
        assert_eq!(
            get_group_record(&g, &q(Some(2_000_300_000), Some("bob"), None)),
            Err(ERR_NO_RECORD)
        );
        assert_eq!(
            get_group_record(&g, &GroupQuery::default()).unwrap().len(),
            2
        );
        assert_eq!(
            get_group_record(&[], &GroupQuery::default()),
            Err(ERR_NO_RECORD)
        );
    }

    #[test]
    fn foreign_service() {
        let g = groups();
        assert_eq!(
            get_group_record(&g, &q(None, None, Some("other"))),
            Err(ERR_BAD_SERVICE)
        );
    }
}
