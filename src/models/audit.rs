use std::fmt;

use laravel::db::{self, FromRow, Values, col};
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::plain;
use crate::{Grant, Jit};

/// What happened, in the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Someone asked for a grant.
    Requested,
    /// An approver let a pending grant through.
    Approved,
    /// An approver turned a pending grant down.
    Denied,
    /// The grant's access was given, or found already there.
    Applied,
    /// The grant's expiry moved.
    Extended,
    /// The grant was ended early.
    Revoked,
    /// The grant ran out and its access was ended.
    Expired,
    /// The provider refused to apply or end the grant.
    Failed,
    /// Someone was invited to an organization.
    Invited,
}

impl Action {
    pub const ALL: [Self; 9] = [
        Self::Requested,
        Self::Approved,
        Self::Denied,
        Self::Applied,
        Self::Extended,
        Self::Revoked,
        Self::Expired,
        Self::Failed,
        Self::Invited,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Applied => "applied",
            Self::Extended => "extended",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Failed => "failed",
            Self::Invited => "invited",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A line of the append-only audit log in `jit_audit`, and the event dispatched for it, so
/// listeners can forward every action:
///
/// ```no_run
/// use laravel::event::Event;
/// use laravel_jit::{Action, AuditEntry};
///
/// laravel::Application::configure().with_events(|events, _| {
///     events.listen(async |entry: Event<AuditEntry>| {
///         if entry.action == Action::Failed {
///             tracing::error!(grant = entry.grant_id, error = entry.after, "JIT access failed");
///         }
///     });
/// });
/// ```
///
/// `before` and `after` are the subject's access to the target either side of the action, as in
/// `none` and `write`, or the expiry for [`Action::Extended`], or the error for
/// [`Action::Failed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub grant_id: Option<i64>,
    pub action: Action,
    pub actor: String,
    pub provider: String,
    /// The grant's connection, as [`Grant::connection`](crate::Grant) has it.
    pub connection: Option<String>,
    pub org: String,
    /// The repository or team, as in `repo api`.
    pub target: Option<String>,
    /// The user or team, as in `user octocat`.
    pub subject: Option<String>,
    pub before: Option<String>,
    pub after: Option<String>,
    /// The provider's ID for its answer, such as `X-GitHub-Request-Id`.
    pub response_id: Option<String>,
    pub dry_run: bool,
    pub created_at: Timestamp,
}

#[derive(FromRow)]
struct AuditRow {
    id: i64,
    grant_id: Option<i64>,
    action: String,
    actor: String,
    provider: String,
    connection: Option<String>,
    org: String,
    target: Option<String>,
    subject: Option<String>,
    before: Option<String>,
    after: Option<String>,
    response_id: Option<String>,
    dry_run: bool,
    created_at: Timestamp,
}

impl From<AuditRow> for AuditEntry {
    fn from(row: AuditRow) -> Self {
        Self {
            id: row.id,
            grant_id: row.grant_id,
            action: Action::ALL
                .into_iter()
                .find(|action| action.as_str() == row.action)
                .unwrap_or(Action::Failed),
            actor: row.actor,
            provider: row.provider,
            connection: row.connection,
            org: row.org,
            target: row.target,
            subject: row.subject,
            before: row.before,
            after: row.after,
            response_id: row.response_id,
            dry_run: row.dry_run,
            created_at: row.created_at,
        }
    }
}

/// An entry being written.
pub(crate) struct Entry(Values);

impl Entry {
    /// An entry about a grant.
    pub(crate) fn of(grant: &Grant, action: Action, actor: &str) -> Self {
        Self::new(&grant.provider, &grant.org, action, actor)
            .with("grant_id", grant.id)
            .with("connection", &grant.connection)
            .with("target", grant.target.to_string())
            .with("subject", grant.subject.to_string())
            .dry_run(grant.dry_run)
    }

    /// An entry about something in an organization.
    pub(crate) fn new(provider: &str, org: &str, action: Action, actor: &str) -> Self {
        Self(
            Values::new()
                .set("action", action.as_str())
                .set("actor", plain(actor, 255))
                .set("provider", provider)
                .set("org", org),
        )
    }

    pub(crate) fn with(self, column: &str, value: impl db::IntoExpr) -> Self {
        Self(self.0.set(column, value))
    }

    pub(crate) fn before(self, before: impl Into<String>) -> Self {
        self.with("before", before.into())
    }

    pub(crate) fn after(self, after: impl Into<String>) -> Self {
        self.with("after", after.into())
    }

    pub(crate) fn response(self, id: Option<String>) -> Self {
        self.with("response_id", id.map(|id| plain(&id, 255)))
    }

    pub(crate) fn dry_run(self, dry_run: bool) -> Self {
        self.with("dry_run", dry_run)
    }

    /// Append the entry, and dispatch it. A listener's failure is reported, not returned, so it
    /// can't stop access from ending.
    pub(crate) async fn record(self) -> laravel::Result<AuditEntry> {
        let id = db::table("jit_audit")
            .insert_get_id(self.0.set("created_at", laravel::now().timestamp()), "id")
            .await?;
        let entry: AuditEntry = db::table("jit_audit")
            .filter(col("id").eq(id))
            .first::<AuditRow>()
            .await?
            .ok_or_else(|| laravel::abort_with(500, "the audit entry wasn't saved"))?
            .into();
        if let Err(error) = laravel::event::dispatch(entry.clone()).await {
            laravel::report(error);
        }
        Ok(entry)
    }
}

impl Jit {
    /// The audit log, oldest first: a grant's entries, or every entry for `None`.
    ///
    /// # Errors
    ///
    /// Fails when the database can't be read.
    pub async fn audit(&self, grant: Option<i64>) -> laravel::Result<Vec<AuditEntry>> {
        let mut query = db::table("jit_audit").order_by("id");
        if let Some(grant) = grant {
            query = query.filter(col("grant_id").eq(grant));
        }
        Ok(query
            .get::<AuditRow>()
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }
}
