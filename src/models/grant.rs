use std::fmt;

use laravel::db::FromRow;
use laravel::time::{Span, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{Permission, Subject, TeamRole};

/// What a grant gives access to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "name")]
pub enum Target {
    /// A repository, for a user or a team, with a [`Permission`].
    Repo(String),
    /// Membership of a team, for a user, with the [`TeamRole`] its permission asks for.
    Team(String),
}

impl Target {
    /// `repo` or `team`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Repo(_) => "repo",
            Self::Team(_) => "team",
        }
    }

    /// The repository's or team's name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Repo(name) | Self::Team(name) => name,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind(), self.name())
    }
}

/// Where a grant stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Waiting for approval.
    Pending,
    /// Approved, and being applied on the provider.
    Applying,
    /// Applied, until it expires or is revoked.
    Active,
    /// An approver turned it down.
    Denied,
    /// It ran out, and the access it gave is gone.
    Expired,
    /// Someone ended it early.
    Revoked,
    /// The provider refused to apply it.
    Failed,
}

impl Status {
    pub const ALL: [Self; 7] = [
        Self::Pending,
        Self::Applying,
        Self::Active,
        Self::Denied,
        Self::Expired,
        Self::Revoked,
        Self::Failed,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applying => "applying",
            Self::Active => "active",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Failed => "failed",
        }
    }

    /// The status of this name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.as_str() == name)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A request for time-limited access, for [`Jit::grant`](crate::Jit::grant):
///
/// ```no_run
/// use laravel::time::ToSpan;
/// use laravel_jit::{GrantRequest, Permission};
///
/// let request = GrantRequest::new("github", "acme")
///     .repo("api")
///     .user("octocat")
///     .permission(Permission::Write)
///     .expires_in(2.hours())
///     .reason("INC-4521: hotfix the billing export")
///     .requester("taylor@example.com");
/// ```
#[derive(Debug, Clone)]
pub struct GrantRequest {
    pub provider: String,
    /// Whose credentials to use, as [`connection`](Self::connection) says.
    pub connection: Option<String>,
    pub org: String,
    pub target: Option<Target>,
    pub subject: Option<Subject>,
    /// Read by default.
    pub permission: Permission,
    pub expires_at: Option<Timestamp>,
    /// How long from now, when `expires_at` isn't given. `JIT_DEFAULT_DURATION` without either.
    pub duration: Option<Span>,
    /// No expiry, as [`forever`](Self::forever) says.
    pub forever: bool,
    pub reason: String,
    pub requester: String,
    /// Record what would change without asking the provider. `JIT_DRY_RUN` makes every grant one.
    pub dry_run: bool,
}

impl GrantRequest {
    /// A request for access in `org` on `provider`.
    #[must_use]
    pub fn new(provider: impl Into<String>, org: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            connection: None,
            org: org.into(),
            target: None,
            subject: None,
            permission: Permission::Read,
            expires_at: None,
            duration: None,
            forever: false,
            reason: String::new(),
            requester: String::new(),
            dry_run: false,
        }
    }

    /// Grant through the application's own credentials, such as one tenant's, in place of the
    /// registered provider's: `name` is what
    /// [`JitServiceProvider::connections_using`](crate::JitServiceProvider::connections_using)
    /// resolves, each time the grant is applied, ended or reconciled. The grant keeps the name,
    /// never the credentials.
    #[must_use]
    pub fn connection(mut self, name: impl Into<String>) -> Self {
        self.connection = Some(name.into());
        self
    }

    /// Access to a repository.
    #[must_use]
    pub fn repo(mut self, repo: impl Into<String>) -> Self {
        self.target = Some(Target::Repo(repo.into()));
        self
    }

    /// Membership of a team.
    #[must_use]
    pub fn team(mut self, team: impl Into<String>) -> Self {
        self.target = Some(Target::Team(team.into()));
        self
    }

    /// For this user.
    #[must_use]
    pub fn user(self, user: impl Into<String>) -> Self {
        self.subject(Subject::User(user.into()))
    }

    /// For this user or team. Only a user joins a team.
    #[must_use]
    pub fn subject(mut self, subject: Subject) -> Self {
        self.subject = Some(subject);
        self
    }

    #[must_use]
    pub fn permission(mut self, permission: Permission) -> Self {
        self.permission = permission;
        self
    }

    #[must_use]
    pub fn expires_at(mut self, expires_at: Timestamp) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    #[must_use]
    pub fn expires_in(mut self, duration: Span) -> Self {
        self.duration = Some(duration);
        self
    }

    /// No expiry: the access stays until the grant is revoked. Only with `JIT_ALLOW_FOREVER`,
    /// which is off by default, and never with [`expires_at`](Self::expires_at) or
    /// [`expires_in`](Self::expires_in). An approval rule sees it as
    /// [`forever`](field@Self::forever).
    #[must_use]
    pub fn forever(mut self) -> Self {
        self.forever = true;
        self
    }

    /// Why the access is needed. Required.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    /// Who asks for it, as the audit log names them. Required.
    #[must_use]
    pub fn requester(mut self, requester: impl Into<String>) -> Self {
        self.requester = requester.into();
        self
    }

    #[must_use]
    pub fn dry_run(mut self) -> Self {
        self.dry_run = true;
        self
    }
}

/// Time-limited access, as the `jit_grants` table keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub id: i64,
    pub provider: String,
    /// The connection whose credentials it goes through, or `None` for the registered provider.
    pub connection: Option<String>,
    /// The host it's on, as [`Provider::host`](crate::Provider::host) says.
    pub host: String,
    pub org: String,
    pub target: Target,
    /// The host's lasting ID for the target, which finds it again once it's renamed.
    pub target_id: Option<String>,
    pub subject: Subject,
    /// The host's lasting ID for the subject.
    pub subject_id: Option<String>,
    pub permission: Permission,
    pub status: Status,
    pub reason: String,
    pub requester: String,
    pub approver: Option<String>,
    /// The subject's direct access to the target before the grant, or before the other active
    /// grants of theirs there when it applied: the permission or team role that ending the last
    /// of them puts back, or as much of it as was left by then. `None` when they had none, so
    /// ending it removes theirs.
    pub prior: Option<String>,
    /// Whether the subject already had what the grant gives before any grant there, so applying
    /// and ending it leave the provider alone.
    pub preexisting: bool,
    pub dry_run: bool,
    /// Whether ending it removes the subject's access rather than putting back what they had, as
    /// [`Jit::revoke_and_remove`](crate::Jit::revoke_and_remove) asked.
    pub remove_prior: bool,
    /// When it runs out, or `None` for a grant that lasts until it's revoked.
    pub expires_at: Option<Timestamp>,
    /// When it was applied, or while it's `applying`, when the provider was asked to: from then on
    /// there may be access to end.
    pub applied_at: Option<Timestamp>,
    pub ended_at: Option<Timestamp>,
    /// How many times ending it has failed, which the next expiry run tries again.
    pub attempts: i64,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Grant {
    /// Whether it has run out by `now`. One with no expiry never does.
    pub(crate) fn ran_out(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|expires_at| expires_at <= now)
    }

    /// When it runs out, as people read it.
    pub(crate) fn expiry(&self) -> String {
        self.expires_at.map_or_else(
            || "never".to_owned(),
            |expires_at| expires_at.strftime("%Y-%m-%d %H:%M UTC").to_string(),
        )
    }

    /// What the grant gives, as the provider names it: a permission, or a team role.
    #[must_use]
    pub fn access(&self) -> String {
        match self.target {
            Target::Repo(_) => self.permission.to_string(),
            Target::Team(_) => TeamRole::for_permission(&self.permission).to_string(),
        }
    }
}

#[derive(FromRow)]
pub(crate) struct GrantRow {
    id: i64,
    provider: String,
    connection: Option<String>,
    host: String,
    org: String,
    target_type: String,
    target: String,
    target_id: Option<String>,
    subject_type: String,
    subject: String,
    subject_id: Option<String>,
    permission: String,
    status: String,
    reason: String,
    requester: String,
    approver: Option<String>,
    prior: Option<String>,
    preexisting: bool,
    dry_run: bool,
    remove_prior: bool,
    expires_at: Option<Timestamp>,
    applied_at: Option<Timestamp>,
    ended_at: Option<Timestamp>,
    attempts: i64,
    last_error: Option<String>,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl From<GrantRow> for Grant {
    fn from(row: GrantRow) -> Self {
        Self {
            id: row.id,
            provider: row.provider,
            connection: row.connection,
            host: row.host,
            org: row.org,
            target: match row.target_type.as_str() {
                "team" => Target::Team(row.target),
                _ => Target::Repo(row.target),
            },
            target_id: row.target_id,
            subject: match row.subject_type.as_str() {
                "team" => Subject::Team(row.subject),
                _ => Subject::User(row.subject),
            },
            subject_id: row.subject_id,
            permission: row.permission.into(),
            status: Status::parse(&row.status).unwrap_or(Status::Failed),
            reason: row.reason,
            requester: row.requester,
            approver: row.approver,
            prior: row.prior,
            preexisting: row.preexisting,
            dry_run: row.dry_run,
            remove_prior: row.remove_prior,
            expires_at: row.expires_at,
            applied_at: row.applied_at,
            ended_at: row.ended_at,
            attempts: row.attempts,
            last_error: row.last_error,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}
