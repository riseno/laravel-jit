use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A level of access to a repository, in the vocabulary every provider shares, from least to most.
///
/// Each provider maps the shared levels onto its own, as docs/api.md's permission mapping shows.
/// [`Native`](Self::Native) passes a provider's own level through untouched, for what the shared
/// levels can't say, such as GitHub's `moderate` or a custom repository role, GitLab's `planner`,
/// or Bitbucket's `create-repo` on a project.
///
/// It's written as `read`, `triage`, `write`, `maintain` and `admin`, and anything else is native.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", from = "String")]
pub enum Permission {
    /// Read and clone.
    Read,
    /// Read, and manage issues and pull requests.
    Triage,
    /// Read and push.
    Write,
    /// Write, and manage the repository without its sensitive settings.
    Maintain,
    /// Everything, including settings and deletion.
    Admin,
    /// A provider's own level, as the provider writes it.
    Native(String),
}

impl Permission {
    /// The shared levels, from least to most.
    pub const SHARED: [Self; 5] = [
        Self::Read,
        Self::Triage,
        Self::Write,
        Self::Maintain,
        Self::Admin,
    ];

    /// Where a shared level ranks, or `None` for a native one.
    #[must_use]
    pub fn rank(&self) -> Option<u8> {
        match self {
            Self::Read => Some(1),
            Self::Triage => Some(2),
            Self::Write => Some(3),
            Self::Maintain => Some(4),
            Self::Admin => Some(5),
            Self::Native(_) => None,
        }
    }

    /// Whether holding `self` gives at least `wanted`. Shared levels compare by rank, and a
    /// native level covers only itself. [`Provider::covers`](crate::Provider::covers) compares
    /// native levels a provider can rank.
    #[must_use]
    pub fn covers(&self, wanted: &Self) -> bool {
        match (self.rank(), wanted.rank()) {
            (Some(held), Some(wanted)) => held >= wanted,
            _ => self == wanted,
        }
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Triage => "triage",
            Self::Write => "write",
            Self::Maintain => "maintain",
            Self::Admin => "admin",
            Self::Native(level) => level,
        })
    }
}

impl From<&str> for Permission {
    fn from(name: &str) -> Self {
        match name {
            "read" => Self::Read,
            "triage" => Self::Triage,
            "write" => Self::Write,
            "maintain" => Self::Maintain,
            "admin" => Self::Admin,
            native => Self::Native(native.to_owned()),
        }
    }
}

impl From<String> for Permission {
    fn from(name: String) -> Self {
        Self::from(name.as_str())
    }
}

impl From<Permission> for String {
    fn from(permission: Permission) -> Self {
        permission.to_string()
    }
}

impl FromStr for Permission {
    type Err = std::convert::Infallible;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Ok(name.into())
    }
}

/// A member's role in a team: a GitHub team's member or maintainer, or a GitLab subgroup's
/// Developer or Maintainer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TeamRole {
    Member,
    Maintainer,
}

impl TeamRole {
    /// The role a team grant gives: maintainer for [`Permission::Maintain`] and
    /// [`Permission::Admin`], member otherwise.
    #[must_use]
    pub fn for_permission(permission: &Permission) -> Self {
        if permission.covers(&Permission::Maintain) {
            Self::Maintainer
        } else {
            Self::Member
        }
    }
}

impl fmt::Display for TeamRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Member => "member",
            Self::Maintainer => "maintainer",
        })
    }
}

impl FromStr for TeamRole {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "member" => Ok(Self::Member),
            "maintainer" => Ok(Self::Maintainer),
            other => Err(format!(
                "`{other}` isn't a team role: it's member or maintainer"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_round_trip_through_their_names() {
        for permission in Permission::SHARED {
            assert_eq!(Permission::from(permission.to_string()), permission);
        }
        assert_eq!(
            Permission::from("moderate"),
            Permission::Native("moderate".into())
        );
        assert_eq!(Permission::Native("planner".into()).to_string(), "planner");
    }

    #[test]
    fn higher_levels_cover_lower_ones() {
        assert!(Permission::Admin.covers(&Permission::Write));
        assert!(Permission::Write.covers(&Permission::Write));
        assert!(!Permission::Read.covers(&Permission::Write));
        let custom = Permission::Native("security-manager".into());
        assert!(custom.covers(&custom));
        assert!(!custom.covers(&Permission::Read));
        assert!(!Permission::Admin.covers(&custom));
    }

    #[test]
    fn team_grants_take_the_role_their_permission_asks_for() {
        assert_eq!(
            TeamRole::for_permission(&Permission::Write),
            TeamRole::Member
        );
        assert_eq!(
            TeamRole::for_permission(&Permission::Maintain),
            TeamRole::Maintainer
        );
        assert_eq!(
            TeamRole::for_permission(&Permission::Admin),
            TeamRole::Maintainer
        );
        assert_eq!("maintainer".parse(), Ok(TeamRole::Maintainer));
        assert!("owner".parse::<TeamRole>().is_err());
    }
}
