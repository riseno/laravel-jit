use std::fmt;
use std::sync::Arc;

use laravel::db::{self, FromRow, Values, col};
use laravel::time::{Span, Timestamp};
use serde::{Deserialize, Serialize};

use crate::audit::{Action, Entry};
use crate::{Error, Jit, JitConfig, Operation, Permission, Provider, Subject, TeamRole};

laravel::db::migrations!(pub(crate) fn migrations = "database/migrations");

/// Decides whether a grant waits for approval.
pub(crate) type ApprovalRule = Arc<dyn Fn(&GrantRequest) -> bool + Send + Sync>;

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

/// A request for time-limited access, for [`Jit::grant`]:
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
    pub org: String,
    pub target: Option<Target>,
    pub subject: Option<Subject>,
    /// Read by default.
    pub permission: Permission,
    pub expires_at: Option<Timestamp>,
    /// How long from now, when `expires_at` isn't given. `JIT_DEFAULT_DURATION` without either.
    pub duration: Option<Span>,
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
            org: org.into(),
            target: None,
            subject: None,
            permission: Permission::Read,
            expires_at: None,
            duration: None,
            reason: String::new(),
            requester: String::new(),
            dry_run: false,
        }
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
    pub org: String,
    pub target: Target,
    pub subject: Subject,
    pub permission: Permission,
    pub status: Status,
    pub reason: String,
    pub requester: String,
    pub approver: Option<String>,
    /// The subject's direct access to the target before the grant: the permission or team role
    /// that ending the grant puts back. `None` when they had none, so ending it removes theirs.
    pub prior: Option<String>,
    /// Whether the subject already had what the grant gives, so applying and ending it leave the
    /// provider alone.
    pub preexisting: bool,
    pub dry_run: bool,
    pub expires_at: Timestamp,
    pub applied_at: Option<Timestamp>,
    pub ended_at: Option<Timestamp>,
    /// How many times ending it has failed, which the next expiry run tries again.
    pub attempts: i64,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Grant {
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
struct GrantRow {
    id: i64,
    provider: String,
    org: String,
    target_type: String,
    target: String,
    subject_type: String,
    subject: String,
    permission: String,
    status: String,
    reason: String,
    requester: String,
    approver: Option<String>,
    prior: Option<String>,
    preexisting: bool,
    dry_run: bool,
    expires_at: Timestamp,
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
            org: row.org,
            target: match row.target_type.as_str() {
                "team" => Target::Team(row.target),
                _ => Target::Repo(row.target),
            },
            subject: match row.subject_type.as_str() {
                "team" => Subject::Team(row.subject),
                _ => Subject::User(row.subject),
            },
            permission: row.permission.into(),
            status: Status::parse(&row.status).unwrap_or(Status::Failed),
            reason: row.reason,
            requester: row.requester,
            approver: row.approver,
            prior: row.prior,
            preexisting: row.preexisting,
            dry_run: row.dry_run,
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

pub(crate) fn now() -> Timestamp {
    laravel::now().timestamp()
}

pub(crate) fn abort(status: u16, message: impl Into<String>) -> laravel::Error {
    laravel::abort_with(status, message.into())
}

/// Change a grant that's still in one of `from`, and say whether it was.
pub(crate) async fn transition(id: i64, from: &[Status], changes: Values) -> laravel::Result<bool> {
    let from: Vec<&str> = from.iter().map(|status| status.as_str()).collect();
    let changed = db::table("jit_grants")
        .filter(col("id").eq(id) & col("status").is_in(from))
        .update(changes.set("updated_at", now()))
        .await?;
    Ok(changed > 0)
}

/// The pending and active grants that have run out, oldest first.
pub(crate) async fn due(now: Timestamp) -> laravel::Result<Vec<Grant>> {
    let statuses = [Status::Pending.as_str(), Status::Active.as_str()];
    Ok(db::table("jit_grants")
        .filter(col("status").is_in(statuses) & col("expires_at").le(now))
        .order_by("id")
        .get::<GrantRow>()
        .await?
        .into_iter()
        .map(Into::into)
        .collect())
}

/// The subject's direct access to the target now: their permission, or their role in the team.
pub(crate) async fn held(provider: &dyn Provider, grant: &Grant) -> crate::Result<Option<String>> {
    Ok(match &grant.target {
        Target::Repo(repo) => provider
            .repo_access(&grant.org, repo)
            .await?
            .into_iter()
            .find(|access| access.subject.is(&grant.subject))
            .map(|access| access.permission.to_string()),
        Target::Team(team) => provider
            .team_members(&grant.org, team)
            .await?
            .into_iter()
            .find(|member| member.username.eq_ignore_ascii_case(grant.subject.name()))
            .map(|member| member.role.unwrap_or_else(|| TeamRole::Member.to_string())),
    })
}

/// Whether holding `held` gives what the grant does.
pub(crate) fn covers(provider: &dyn Provider, grant: &Grant, held: &str) -> bool {
    match &grant.target {
        Target::Repo(_) => provider.covers(&held.into(), &grant.permission),
        Target::Team(_) => held
            .parse::<TeamRole>()
            .is_ok_and(|role| role >= TeamRole::for_permission(&grant.permission)),
    }
}

/// Give the subject `access` on the target: a permission, or a team role.
async fn give(
    provider: &dyn Provider,
    grant: &Grant,
    access: &str,
) -> crate::Result<crate::Receipt> {
    match &grant.target {
        Target::Repo(repo) => {
            provider
                .grant_repo(&grant.org, repo, &grant.subject, &access.into())
                .await
        }
        Target::Team(team) => {
            let role = access.parse().map_err(Error::Invalid)?;
            provider
                .add_team_member(&grant.org, team, grant.subject.name(), role)
                .await
        }
    }
}

/// Take the subject's direct access to the target away.
async fn take(provider: &dyn Provider, grant: &Grant) -> crate::Result<crate::Receipt> {
    match &grant.target {
        Target::Repo(repo) => provider.revoke_repo(&grant.org, repo, &grant.subject).await,
        Target::Team(team) => {
            provider
                .remove_team_member(&grant.org, team, grant.subject.name())
                .await
        }
    }
}

impl Jit {
    /// Ask for time-limited access. The grant applies at once, or waits for
    /// [`approve`](Self::approve) when `JIT_REQUIRE_APPROVAL` or
    /// [`JitServiceProvider::approval_when`](crate::JitServiceProvider::approval_when) says so, and
    /// `JIT_APPROVERS` get an email about it.
    ///
    /// Before applying, it reads the subject's direct access to the target. When that already
    /// gives what's asked, the grant changes nothing and ending it changes nothing either.
    /// Otherwise ending it puts back what they had, or removes theirs when they had none.
    ///
    /// # Errors
    ///
    /// Fails with a `422` for a request without a target, a subject, a reason or a requester, a
    /// team grant for a team, or an expiry in the past or past `JIT_MAX_DURATION`, and with
    /// [`Error::Unsupported`] when the provider can't grant the target. When the provider
    /// refuses to apply it, the grant is `failed` and the provider's error is returned.
    pub async fn grant(&self, request: GrantRequest) -> laravel::Result<Grant> {
        let config = laravel::config().section::<JitConfig>().clone();
        let provider = self.provider(&request.provider)?;
        let (Some(target), Some(subject)) = (&request.target, &request.subject) else {
            return Err(abort(
                422,
                "A grant needs a repository or team, and a user or team.",
            ));
        };
        if matches!((target, subject), (Target::Team(_), Subject::Team(_))) {
            return Err(abort(422, "Only a user can join a team."));
        }
        if request.reason.trim().is_empty() || request.requester.trim().is_empty() {
            return Err(abort(422, "A grant needs a reason and a requester."));
        }
        let needs = match target {
            Target::Repo(_) => [
                Operation::RepoAccess,
                Operation::GrantRepo,
                Operation::RevokeRepo,
            ],
            Target::Team(_) => [
                Operation::TeamMembers,
                Operation::AddTeamMember,
                Operation::RemoveTeamMember,
            ],
        };
        if let Some(missing) = needs
            .into_iter()
            .find(|operation| !provider.supports(*operation))
        {
            return Err(provider.unsupported(missing).into());
        }

        let now = now();
        let expires_at = match (request.expires_at, request.duration) {
            (Some(expires_at), _) => expires_at,
            (None, Some(duration)) => laravel::now().checked_add(duration)?.timestamp(),
            (None, None) => now.checked_add(*config.default_duration)?,
        };
        if expires_at <= now || expires_at > now.checked_add(*config.max_duration)? {
            return Err(abort(
                422,
                "A grant expires in the future, within JIT_MAX_DURATION.",
            ));
        }
        let pending = self
            .approval
            .as_ref()
            .map_or(config.require_approval, |rule| rule(&request));
        let dry_run = request.dry_run || config.dry_run;

        let id = db::table("jit_grants")
            .insert_get_id(
                Values::new()
                    .set("provider", &request.provider)
                    .set("org", &request.org)
                    .set("target_type", target.kind())
                    .set("target", target.name())
                    .set("subject_type", subject.kind())
                    .set("subject", subject.name())
                    .set("permission", request.permission.to_string())
                    .set(
                        "status",
                        if pending {
                            Status::Pending
                        } else {
                            Status::Applying
                        }
                        .as_str(),
                    )
                    .set("reason", &request.reason)
                    .set("requester", &request.requester)
                    .set("dry_run", dry_run)
                    .set("expires_at", expires_at)
                    .set("created_at", now)
                    .set("updated_at", now),
                "id",
            )
            .await?;
        let grant = self.find_or_fail(id).await?;
        Entry::of(&grant, Action::Requested, &grant.requester)
            .after(grant.access())
            .record()
            .await?;

        if pending {
            crate::approvals::notify(&grant).await;
            return Ok(grant);
        }
        self.apply(grant, &request.requester).await
    }

    /// Apply a grant that's `applying`, and make it `active`, or `failed` when the provider
    /// refuses.
    pub(crate) async fn apply(&self, grant: Grant, actor: &str) -> laravel::Result<Grant> {
        let access = grant.access();
        let applied = if grant.dry_run {
            Ok((None, false, None))
        } else {
            let provider = self.provider(&grant.provider)?;
            async {
                let held = held(&*provider, &grant).await?;
                if held
                    .as_deref()
                    .is_some_and(|held| covers(&*provider, &grant, held))
                {
                    return Ok((held, true, None));
                }
                let receipt = give(&*provider, &grant, &access).await?;
                Ok::<_, Error>((held, false, Some(receipt)))
            }
            .await
        };

        let (prior, preexisting, receipt) = match applied {
            Ok(applied) => applied,
            Err(error) => {
                let message = error.to_string();
                transition(
                    grant.id,
                    &[Status::Applying],
                    Values::new()
                        .set("status", Status::Failed.as_str())
                        .set("last_error", &message),
                )
                .await?;
                Entry::of(&grant, Action::Failed, actor)
                    .after(message)
                    .record()
                    .await?;
                return Err(error.into());
            }
        };
        transition(
            grant.id,
            &[Status::Applying],
            Values::new()
                .set("status", Status::Active.as_str())
                .set("prior", &prior)
                .set("preexisting", preexisting)
                .set("applied_at", now()),
        )
        .await?;
        let before = prior.clone().unwrap_or_else(|| "none".to_owned());
        Entry::of(&grant, Action::Applied, actor)
            .before(before.clone())
            .after(if preexisting { before } else { access })
            .response(receipt.and_then(|receipt| receipt.request_id.or(receipt.id)))
            .record()
            .await?;
        self.find_or_fail(grant.id).await
    }

    /// End an active grant: put back the subject's prior access, or take theirs away. When the
    /// provider refuses, the grant stays active with the error and another attempt counted, and
    /// the inner result is the provider's error.
    pub(crate) async fn end(
        &self,
        grant: Grant,
        status: Status,
        actor: &str,
    ) -> laravel::Result<crate::Result<Grant>> {
        let ended = if grant.dry_run || grant.preexisting {
            Ok(None)
        } else {
            async {
                let provider = self.provider(&grant.provider)?;
                match &grant.prior {
                    Some(prior) => give(&*provider, &grant, prior).await,
                    None => take(&*provider, &grant).await,
                }
            }
            .await
            .map(Some)
        };
        let receipt = match ended {
            Ok(receipt) => receipt,
            Err(error) => {
                let message = error.to_string();
                db::table("jit_grants")
                    .filter(col("id").eq(grant.id))
                    .update(
                        Values::new()
                            .set("attempts", col("attempts") + 1)
                            .set("last_error", &message)
                            .set("updated_at", now()),
                    )
                    .await?;
                Entry::of(&grant, Action::Failed, actor)
                    .before(grant.access())
                    .after(message)
                    .record()
                    .await?;
                return Ok(Err(error));
            }
        };

        let ended = transition(
            grant.id,
            &[Status::Active],
            Values::new()
                .set("status", status.as_str())
                .set("ended_at", now()),
        )
        .await?;
        if ended {
            let action = match status {
                Status::Expired => Action::Expired,
                _ => Action::Revoked,
            };
            let unchanged = grant.preexisting;
            let after = grant.prior.clone().unwrap_or_else(|| "none".to_owned());
            Entry::of(&grant, action, actor)
                .before(if unchanged {
                    after.clone()
                } else {
                    grant.access()
                })
                .after(after)
                .response(receipt.and_then(|receipt| receipt.request_id.or(receipt.id)))
                .record()
                .await?;
        }
        Ok(Ok(self.find_or_fail(grant.id).await?))
    }

    /// A grant by its ID.
    ///
    /// # Errors
    ///
    /// Fails when the database can't be read.
    pub async fn find(&self, id: i64) -> laravel::Result<Option<Grant>> {
        Ok(db::table("jit_grants")
            .filter(col("id").eq(id))
            .first::<GrantRow>()
            .await?
            .map(Into::into))
    }

    /// The grant, or a `404`.
    pub(crate) async fn find_or_fail(&self, id: i64) -> laravel::Result<Grant> {
        self.find(id)
            .await?
            .ok_or_else(|| abort(404, format!("There's no grant {id}.")))
    }

    /// The grants in these statuses, or every grant for none, newest first.
    ///
    /// # Errors
    ///
    /// Fails when the database can't be read.
    pub async fn grants(&self, statuses: &[Status]) -> laravel::Result<Vec<Grant>> {
        let mut query = db::table("jit_grants").order_by(col("id").desc());
        if !statuses.is_empty() {
            let names: Vec<&str> = statuses.iter().map(|status| status.as_str()).collect();
            query = query.filter(col("status").is_in(names));
        }
        Ok(query
            .get::<GrantRow>()
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Move a grant's expiry, while it's pending or active. The new expiry is within
    /// `JIT_MAX_DURATION` of now.
    ///
    /// # Errors
    ///
    /// Fails with a `404` for an unknown grant, a `409` for one that has ended, and a `422` for an
    /// expiry in the past or too far ahead.
    pub async fn extend_grant(
        &self,
        id: i64,
        expires_at: Timestamp,
        actor: &str,
    ) -> laravel::Result<Grant> {
        let max = *laravel::config().section::<JitConfig>().max_duration;
        let grant = self.find_or_fail(id).await?;
        let now = now();
        if expires_at <= now || expires_at > now.checked_add(max)? {
            return Err(abort(
                422,
                "A grant expires in the future, within JIT_MAX_DURATION.",
            ));
        }
        let extended = transition(
            id,
            &[Status::Pending, Status::Applying, Status::Active],
            Values::new().set("expires_at", expires_at),
        )
        .await?;
        if !extended {
            return Err(abort(409, format!("Grant {id} is {}.", grant.status)));
        }
        Entry::of(&grant, Action::Extended, actor)
            .before(grant.expires_at.to_string())
            .after(expires_at.to_string())
            .record()
            .await?;
        self.find_or_fail(id).await
    }

    /// End a grant early. A pending grant is withdrawn, and an active one is ended as when it
    /// expires. One that has ended already is returned as it is.
    ///
    /// # Errors
    ///
    /// Fails with a `404` for an unknown grant, a `409` for one being applied, and with the
    /// provider's error when it can't end the access, which the grant keeps.
    pub async fn revoke(&self, id: i64, actor: &str) -> laravel::Result<Grant> {
        let grant = self.find_or_fail(id).await?;
        match grant.status {
            Status::Active => Ok(self.end(grant, Status::Revoked, actor).await??),
            Status::Pending => {
                let withdrawn = transition(
                    id,
                    &[Status::Pending],
                    Values::new()
                        .set("status", Status::Revoked.as_str())
                        .set("ended_at", now()),
                )
                .await?;
                if withdrawn {
                    Entry::of(&grant, Action::Revoked, actor)
                        .before(Status::Pending.to_string())
                        .after(Status::Revoked.to_string())
                        .record()
                        .await?;
                }
                self.find_or_fail(id).await
            }
            Status::Applying => Err(abort(409, format!("Grant {id} is being applied."))),
            Status::Denied | Status::Expired | Status::Revoked | Status::Failed => Ok(grant),
        }
    }
}
