use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use laravel::cache::{self, Lock, LockTimeout};
use laravel::db::{self, Values, col};
use laravel::time::{Span, Timestamp, ToSpan};
use ring::digest::{SHA256, digest};

use crate::audit::{Action, Entry};
use crate::error::plain;
pub(crate) use crate::models::grant::GrantRow;
pub use crate::models::grant::{Grant, GrantRequest, Status, Target};
use crate::{Error, Jit, JitConfig, Named, Operation, Permission, Provider, Subject, TeamRole};

pub(crate) mod approvals;
pub(crate) mod connections;
pub(crate) mod reconcile;
pub(crate) mod scheduler;

laravel::db::migrations!(pub(crate) fn migrations = "database/migrations");

/// Decides whether a grant waits for approval.
pub(crate) type ApprovalRule = Arc<dyn Fn(&GrantRequest) -> bool + Send + Sync>;

/// Decides whether a grant's requester may approve it.
pub(crate) type SelfApprovalRule = Arc<dyn Fn(&Grant) -> bool + Send + Sync>;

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

/// The grants to end now, oldest first: those that have run out, and those that may have been
/// applied without the host saying so.
pub(crate) async fn due(now: Timestamp) -> laravel::Result<Vec<Grant>> {
    let live = [Status::Pending, Status::Applying, Status::Active].map(Status::as_str);
    let unclear = col("status").eq(Status::Applying.as_str()) & col("attempts").gt(0);
    Ok(db::table("jit_grants")
        // A grant with no expiry is never `<=` anything...
        .filter((col("status").is_in(live) & col("expires_at").le(now)) | unclear)
        .order_by("id")
        .get::<GrantRow>()
        .await?
        .into_iter()
        .map(Grant::from)
        .filter(|grant| is_due(grant, now))
        .collect())
}

/// Whether a live grant is to end now. One whose access the provider refused to end waits a
/// minute after the first refusal, then twice as long after each, up to an hour.
fn is_due(grant: &Grant, now: Timestamp) -> bool {
    let unclear = grant.status == Status::Applying && grant.attempts > 0;
    (unclear || grant.ran_out(now))
        && (grant.attempts == 0
            || grant
                .updated_at
                .checked_add(backoff(grant.attempts))
                .is_ok_and(|retry| retry <= now))
}

/// The wait after `attempts` refusals, less half a minute, so the scheduler's run a minute
/// after the first refusal tries again.
fn backoff(attempts: i64) -> Span {
    let minutes = (1_i64 << (attempts - 1).clamp(0, 6)).min(60);
    (minutes * 60 - 30).seconds()
}

/// How long a change waits for another one to the same access before it gives up.
const WAIT: Duration = Duration::from_secs(30);

/// The cache store the locks are in: a table of their own, as the application's default store may
/// be its memory, which no other server sees.
pub(crate) const LOCKS: &str = "jit";

/// The lock under which one change at a time applies or ends a subject's access to a target, on
/// every server, however each grant names them. It outlasts the provider's calls, which give up
/// after a minute or two each.
fn lock(grant: &Grant) -> laravel::Result<Lock> {
    let name = digest(&SHA256, key(grant).as_bytes())
        .as_ref()
        .iter()
        .fold("grant:".to_owned(), |name, byte| {
            format!("{name}{byte:02x}")
        });
    Ok(cache::store(LOCKS)?.lock(&name, Duration::from_secs(900)))
}

/// How often a lock that the database couldn't take or release is tried again.
const TRIES: usize = 10;

/// Run `work` under the grant's [`lock`], once, after waiting up to `wait` for it, which fails
/// with [`LockTimeout`]. Servers that take and release one lock at the same moment can deadlock
/// on MySQL, which fails one of them, so both are tried again.
pub(crate) async fn locked<T, F>(
    grant: &Grant,
    wait: Duration,
    work: impl Fn() -> F,
) -> laravel::Result<T>
where
    F: Future<Output = laravel::Result<T>>,
{
    let done = Mutex::new(None);
    let take_done = || done.lock().unwrap_or_else(PoisonError::into_inner).take();
    let mut tries = 0;
    loop {
        // A new owner each time, as a failed try releases its lock in the background...
        let lock = lock(grant)?;
        let ran = lock
            .block(wait)
            .get(|| async {
                let result = work().await;
                *done.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
                Ok(())
            })
            .await;
        tries += 1;
        match (take_done(), ran) {
            (Some(result), Ok(())) => return result,
            (Some(result), Err(error)) => {
                laravel::report(error);
                for _ in 0..TRIES {
                    if lock.release().await.is_ok() {
                        break;
                    }
                }
                return result;
            }
            (None, Err(error)) if error.is::<LockTimeout>() || tries == TRIES => return Err(error),
            (None, _) => {}
        }
    }
}

/// What a grant gives access to and to whom, the same for every grant of the same access: by the
/// host's IDs, or by names, ignoring case, where it has none.
pub(crate) fn key(grant: &Grant) -> String {
    let target = grant
        .target_id
        .clone()
        .unwrap_or_else(|| format!("{}/{}", grant.org, grant.target.name()).to_lowercase());
    let subject = grant
        .subject_id
        .clone()
        .unwrap_or_else(|| grant.subject.name().to_lowercase());
    [
        grant.host.to_lowercase().as_str(),
        grant.target.kind(),
        &target,
        grant.subject.kind(),
        &subject,
    ]
    .join("\n")
}

impl From<&Target> for Named {
    fn from(target: &Target) -> Self {
        match target.clone() {
            Target::Repo(name) => Self::Repo(name),
            Target::Team(name) => Self::Team(name),
        }
    }
}

/// The grant with what the host calls its target now.
async fn target_now(provider: &dyn Provider, grant: &Grant) -> crate::Result<Grant> {
    let mut now = grant.clone();
    if let Some(id) = &grant.target_id {
        let name = provider
            .current_name(&grant.org, &Named::from(&grant.target), id)
            .await?;
        now.target = match now.target {
            Target::Repo(_) => Target::Repo(name),
            Target::Team(_) => Target::Team(name),
        };
    }
    Ok(now)
}

/// The grant with what the host calls its target and subject now, for the provider's calls. The
/// person it's for may have renamed either since, and someone else may have the old name.
async fn named_now(provider: &dyn Provider, grant: &Grant) -> crate::Result<Grant> {
    let mut now = target_now(provider, grant).await?;
    if let Some(id) = &grant.subject_id {
        let subject = Named::Subject(grant.subject.clone());
        let name = provider.current_name(&grant.org, &subject, id).await?;
        now.subject = match now.subject {
            Subject::User(_) => Subject::User(name),
            Subject::Team(_) => Subject::Team(name),
        };
    }
    Ok(now)
}

/// The subject's direct access to the target now: their permission, or their role in the team.
async fn held(provider: &dyn Provider, grant: &Grant) -> crate::Result<Option<String>> {
    let is_theirs = |id: Option<&str>, name: &str| match (&grant.subject_id, id) {
        (Some(subject), Some(id)) if !id.is_empty() => subject == id,
        _ => grant.subject.name().eq_ignore_ascii_case(name),
    };
    Ok(match &grant.target {
        Target::Repo(repo) => provider
            .repo_access(&grant.org, repo)
            .await?
            .into_iter()
            .find(|access| {
                access.subject.kind() == grant.subject.kind()
                    && is_theirs(access.id.as_deref(), access.subject.name())
            })
            .map(|access| access.permission.to_string()),
        Target::Team(team) => provider
            .team_members(&grant.org, team)
            .await?
            .into_iter()
            .find(|member| is_theirs(Some(&member.id), &member.username))
            .map(|member| member.role.unwrap_or_else(|| TeamRole::Member.to_string())),
    })
}

/// What the subject holds, by the names the host has now.
pub(crate) async fn held_now(
    provider: &dyn Provider,
    grant: &Grant,
) -> crate::Result<Option<String>> {
    held(provider, &named_now(provider, grant).await?).await
}

/// Whether holding `held` on the target gives `wanted`: permissions, or team roles.
pub(crate) fn covers(provider: &dyn Provider, target: &Target, held: &str, wanted: &str) -> bool {
    match target {
        Target::Repo(_) => provider.covers(&held.into(), &wanted.into()),
        Target::Team(_) => matches!(
            (held.parse::<TeamRole>(), wanted.parse::<TeamRole>()),
            (Ok(held), Ok(wanted)) if held >= wanted
        ),
    }
}

/// What the subject keeps once `grant` ends: the strongest of what they had before it and what
/// their `others` grants on the target give. A level that doesn't rank against the one before
/// it, such as a custom role, takes its place.
fn remaining(
    provider: &dyn Provider,
    grant: &Grant,
    prior: Option<String>,
    others: &[Grant],
) -> Option<String> {
    others
        .iter()
        .map(Grant::access)
        .fold(prior, |kept, access| match kept {
            Some(kept) if covers(provider, &grant.target, &kept, &access) => Some(kept),
            _ => Some(access),
        })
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

/// What's left of what the subject had before the grant. Someone may have taken it away or
/// lowered it since, as when they leave the company, and ending the grant mustn't give it back.
fn still_prior(provider: &dyn Provider, grant: &Grant, held: Option<String>) -> Option<String> {
    let (prior, held) = (grant.prior.clone()?, held?);
    let covers = |held: &str, wanted: &str| covers(provider, &grant.target, held, wanted);
    let team = matches!(grant.target, Target::Team(_));
    if covers(&held, &grant.access()) || covers(&held, &prior) {
        Some(prior)
    } else if covers(&prior, &held) || team {
        Some(held)
    } else {
        // They don't rank, such as custom roles...
        Some(prior)
    }
}

/// Whether the host refused `access` because it doesn't have it anymore: a custom role, which it
/// lets go once nobody holds it, as nobody does while a grant replaces it.
fn role_is_gone(target: &Target, access: &str, error: &Error) -> bool {
    matches!(
        (target, Permission::from(access)),
        (Target::Repo(_), Permission::Native(_))
    ) && [400, 404, 422]
        .into_iter()
        .any(|status| error.is_status(status))
}

/// Refuse a request whose names can't be the host's, or don't fit what keeps them.
fn check(request: &GrantRequest) -> laravel::Result<(Target, Subject)> {
    let (Some(target), Some(subject)) = (request.target.clone(), request.subject.clone()) else {
        return Err(abort(
            422,
            "A grant needs a repository or team, and a user or team.",
        ));
    };
    if matches!((&target, &subject), (Target::Team(_), Subject::Team(_))) {
        return Err(abort(422, "Only a user can join a team."));
    }
    if request.reason.trim().is_empty() || request.requester.trim().is_empty() {
        return Err(abort(422, "A grant needs a reason and a requester."));
    }
    let permission = request.permission.to_string();
    let texts = [
        ("organization", request.org.as_str(), 255),
        ("repository or team", target.name(), 255),
        ("user or team", subject.name(), 255),
        ("requester", &request.requester, 255),
        (
            "connection",
            request.connection.as_deref().unwrap_or("-"),
            255,
        ),
        ("permission", &permission, 64),
    ];
    for (what, text, max) in texts {
        let blank = text.trim().is_empty() || matches!(text, "." | "..");
        if blank || text.chars().any(char::is_control) || text.chars().count() > max {
            return Err(abort(
                422,
                format!(
                    "A grant's {what} is a name of at most {max} characters, without line breaks."
                ),
            ));
        }
    }
    if request.reason.contains('\0') || request.reason.len() > 10_000 {
        return Err(abort(422, "A grant's reason is at most 10,000 characters."));
    }
    Ok((target, subject))
}

/// What applying a grant is about to do.
struct Plan {
    provider: Arc<dyn Provider>,
    now: Grant,
    held: Option<String>,
    prior: Option<String>,
    preexisting: bool,
    /// Whether what they hold gives what the grant does, so there's nothing to change.
    enough: bool,
}

/// What ending a grant left.
struct Ended {
    /// What the subject keeps.
    kept: Option<String>,
    /// What's left of what they had before the grant.
    prior: Option<String>,
    unchanged: bool,
    receipt: Option<crate::Receipt>,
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
    /// A grant lasts at most `JIT_MAX_DURATION`, a day by default: raise it for longer ones.
    /// [`GrantRequest::forever`] asks for one with no expiry, which `JIT_ALLOW_FOREVER` has to
    /// allow.
    ///
    /// # Errors
    ///
    /// Fails with a `422` for a request without a target, a subject, a reason or a requester, a
    /// team grant for a team, an expiry in the past or past `JIT_MAX_DURATION`, or a `forever`
    /// that isn't allowed or has an expiry too, and with
    /// [`Error::Unsupported`] when the provider can't grant the target. When the provider
    /// refuses to apply it, the grant is `failed` and the provider's error is returned.
    pub async fn grant(&self, mut request: GrantRequest) -> laravel::Result<Grant> {
        let config = laravel::config().section::<JitConfig>().clone();
        let provider = self
            .provider_for(&request.provider, request.connection.as_deref())
            .await?;
        let (target, subject) = check(&request)?;
        request.permission = provider.parse_permission(&request.permission.to_string());
        let needs = match &target {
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
        let expires_at = if request.forever {
            if !config.allow_forever {
                return Err(abort(
                    422,
                    "A grant with no expiry needs JIT_ALLOW_FOREVER, which is off.",
                ));
            }
            if request.expires_at.is_some() || request.duration.is_some() {
                return Err(abort(422, "A grant that lasts forever has no expiry."));
            }
            None
        } else {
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
            Some(expires_at)
        };
        let pending = self
            .approval
            .as_ref()
            .map_or(config.require_approval, |rule| rule(&request));
        let dry_run = request.dry_run || config.dry_run;
        let (target_id, subject_id) = if dry_run {
            (None, None)
        } else {
            let subject = Named::Subject(subject.clone());
            (
                provider
                    .identify(&request.org, &Named::from(&target))
                    .await?,
                provider.identify(&request.org, &subject).await?,
            )
        };

        let id = db::table("jit_grants")
            .insert_get_id(
                Values::new()
                    .set("provider", &request.provider)
                    .set("connection", &request.connection)
                    .set("host", provider.host())
                    .set("org", &request.org)
                    .set("target_type", target.kind())
                    .set("target", target.name())
                    .set("target_id", target_id)
                    .set("subject_type", subject.kind())
                    .set("subject", subject.name())
                    .set("subject_id", subject_id)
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
            crate::grants::approvals::notify(&grant).await;
            return Ok(grant);
        }
        self.apply(grant, &request.requester).await
    }

    /// Apply a grant that's `applying`, and make it `active`, or `failed` when the provider
    /// refuses, or another change to the subject's access to the target holds it up too long.
    pub(crate) async fn apply(&self, grant: Grant, actor: &str) -> laravel::Result<Grant> {
        let applied = locked(&grant, WAIT, || self.apply_locked(&grant, actor)).await;
        match applied {
            Err(error) if error.is::<LockTimeout>() => {
                self.fail(&grant, actor, &error.to_string()).await?;
                Err(error)
            }
            applied => applied,
        }
    }

    async fn apply_locked(&self, grant: &Grant, actor: &str) -> laravel::Result<Grant> {
        // It may have run out or been revoked while this waited for the lock...
        let grant = &self.find_or_fail(grant.id).await?;
        if grant.status != Status::Applying || grant.ran_out(now()) {
            return Err(abort(
                409,
                format!("Grant {} ran out or ended before it was applied.", grant.id),
            ));
        }
        if grant.dry_run {
            return self.activate(grant, actor, None, None).await;
        }

        let others = self.overlapping(grant).await?;
        let plan = match self.plan(grant, &others).await {
            Ok(plan) => plan,
            Err(error) => {
                self.fail(grant, actor, &error.to_string()).await?;
                return Err(error.into());
            }
        };
        // Saved before the host is asked, so whatever happens next, such as this server dying,
        // ending the grant knows there may be access to take back, and what to put back...
        let planned = transition(
            grant.id,
            &[Status::Applying],
            Values::new()
                .set("prior", &plan.prior)
                .set("preexisting", plan.preexisting)
                .set("applied_at", now()),
        )
        .await;
        match planned {
            Ok(true) => {}
            Ok(false) => return Err(abort(409, format!("Grant {} has ended.", grant.id))),
            Err(error) => {
                self.fail(grant, actor, "what they had before couldn't be saved")
                    .await?;
                return Err(error);
            }
        }
        if plan.enough {
            return self.activate(grant, actor, plan.held, None).await;
        }
        match give(&*plan.provider, &plan.now, &grant.access()).await {
            Ok(receipt) => self.activate(grant, actor, plan.held, Some(receipt)).await,
            Err(error) => {
                self.undo(grant.id, actor, &error).await?;
                Err(error.into())
            }
        }
    }

    /// What the subject holds, what they held before this grant and those it joins, and whether
    /// either gives what this one does.
    async fn plan(&self, grant: &Grant, others: &[Grant]) -> crate::Result<Plan> {
        let provider = self
            .provider_for(&grant.provider, grant.connection.as_deref())
            .await?;
        let now = named_now(&*provider, grant).await?;
        let held = held(&*provider, &now).await?;
        if let (Target::Team(team), Some(role)) = (&grant.target, &held)
            && role.parse::<TeamRole>().is_err()
        {
            return Err(Error::Invalid(format!(
                "{} is in {team} as `{role}` already, which ending a grant couldn't put back: change their role there, or remove them first",
                grant.subject
            )));
        }
        let prior = others
            .first()
            .map_or_else(|| held.clone(), |other| other.prior.clone());
        let access = grant.access();
        let gives = |level: &Option<String>| {
            level
                .as_deref()
                .is_some_and(|level| covers(&*provider, &grant.target, level, &access))
        };
        let enough = gives(&held);
        if !enough
            && let Some(held) = &held
            && provider.lowers(
                &provider.parse_permission(held),
                &provider.parse_permission(&access),
            )
        {
            return Err(Error::Invalid(format!(
                "{} has `{held}` there, and `{access}` would give them less access until the grant ended: ask for a custom role on their role or a higher one",
                grant.subject
            )));
        }
        Ok(Plan {
            preexisting: gives(&prior),
            enough,
            now,
            held,
            prior,
            provider,
        })
    }

    /// Make a grant that's applied `active`.
    async fn activate(
        &self,
        grant: &Grant,
        actor: &str,
        held: Option<String>,
        receipt: Option<crate::Receipt>,
    ) -> laravel::Result<Grant> {
        transition(
            grant.id,
            &[Status::Applying],
            Values::new()
                .set("status", Status::Active.as_str())
                .set("applied_at", now()),
        )
        .await?;
        let before = held.unwrap_or_else(|| "none".to_owned());
        let changed = grant.dry_run || receipt.is_some();
        Entry::of(grant, Action::Applied, actor)
            .before(before.clone())
            .after(if changed { grant.access() } else { before })
            .response(receipt.and_then(|receipt| receipt.request_id.or(receipt.id)))
            .record()
            .await?;
        self.find_or_fail(grant.id).await
    }

    /// Settle a grant whose access the host didn't confirm: `failed` once it's sure there's none,
    /// or left `applying`, with an attempt counted, for the expiry runs to end.
    async fn undo(&self, id: i64, actor: &str, error: &Error) -> laravel::Result<()> {
        let grant = self.find_or_fail(id).await?;
        let message = error.to_string();
        if error.refused() {
            return self.fail(&grant, actor, &message).await;
        }
        match self.withdraw(&grant).await? {
            Ok(_) => self.fail(&grant, actor, &message).await,
            Err(refusal) => {
                let message = format!("{message}. Taking it back: {refusal}");
                self.stuck(&grant, actor, &message).await
            }
        }
    }

    /// Mark a grant that couldn't be applied `failed`, with why.
    async fn fail(&self, grant: &Grant, actor: &str, message: &str) -> laravel::Result<()> {
        let message = plain(message, 1000);
        transition(
            grant.id,
            &[Status::Applying],
            Values::new()
                .set("status", Status::Failed.as_str())
                .set("applied_at", None::<Timestamp>)
                .set("last_error", &message),
        )
        .await?;
        Entry::of(grant, Action::Failed, actor)
            .after(message)
            .record()
            .await?;
        Ok(())
    }

    /// Count a refusal to end a grant's access, which it keeps, with why.
    async fn stuck(&self, grant: &Grant, actor: &str, message: &str) -> laravel::Result<()> {
        let message = plain(message, 1000);
        db::table("jit_grants")
            .filter(col("id").eq(grant.id))
            .update(
                Values::new()
                    .set("attempts", col("attempts") + 1)
                    .set("last_error", &message)
                    .set("updated_at", now()),
            )
            .await?;
        Entry::of(grant, Action::Failed, actor)
            .before(grant.access())
            .after(message)
            .record()
            .await?;
        crate::grants::scheduler::alert(self.find_or_fail(grant.id).await?).await;
        Ok(())
    }

    /// The other grants of the same access, oldest first, whichever connection or name they go
    /// through: the active ones, and those that may have been applied. Dry runs gave nothing, so
    /// they're left out.
    async fn overlapping(&self, grant: &Grant) -> laravel::Result<Vec<Grant>> {
        let key = key(grant);
        // ponytail: reads every live grant; filter in SQL if there are thousands.
        Ok(self
            .grants(&[Status::Active, Status::Applying])
            .await?
            .into_iter()
            .rev()
            .filter(|other| {
                other.id != grant.id
                    && !other.dry_run
                    && other.applied_at.is_some()
                    && self::key(other) == key
            })
            .collect())
    }

    /// Take a grant's access away on the host, and put back what the subject keeps: what they had
    /// before, or what another of their grants on the target gives. The inner result is the
    /// provider's.
    async fn withdraw(&self, grant: &Grant) -> laravel::Result<crate::Result<Ended>> {
        // A grant that has run out keeps nothing, even while it can't be ended...
        let mut others = self.overlapping(grant).await?;
        others.retain(|other| other.status == Status::Active && !other.ran_out(now()));
        // A connection that can't be used counts as a refusal, so it holds up only its own
        // grants...
        Ok(async {
            let provider = self
                .provider_for(&grant.provider, grant.connection.as_deref())
                .await?;
            let unchanged = |kept, prior| {
                Ok(Ended {
                    kept,
                    prior,
                    unchanged: true,
                    receipt: None,
                })
            };
            if grant.preexisting && !grant.remove_prior {
                return unchanged(grant.prior.clone(), grant.prior.clone());
            }
            let named = match named_now(&*provider, grant).await {
                Ok(named) => named,
                // A deleted account has nothing left to end, once the host's list agrees...
                Err(error @ Error::NotFound { .. }) if grant.subject_id.is_some() => {
                    let target = target_now(&*provider, grant).await?;
                    return match held(&*provider, &target).await? {
                        None => unchanged(None, None),
                        Some(_) => Err(error),
                    };
                }
                Err(error) => return Err(error),
            };
            let held = if grant.prior.is_some() || grant.remove_prior {
                held(&*provider, &named).await?
            } else {
                None
            };
            let prior = still_prior(&*provider, grant, held.clone());
            let kept = remaining(&*provider, grant, prior.clone(), &others);
            let enough = kept.as_deref().is_some_and(|kept| {
                let covers =
                    |held: &str, wanted: &str| covers(&*provider, &grant.target, held, wanted);
                match &held {
                    // Removing only lowers what's there, to what their other grants give...
                    Some(held) if grant.remove_prior => covers(kept, held),
                    // ...or an invitation to it, which isn't listed, and may be for more.
                    _ => covers(kept, &grant.access()) || Some(kept) == held.as_deref(),
                }
            });
            if enough {
                return unchanged(kept, prior);
            }
            let (kept, prior, receipt) = match kept {
                None => (None, prior, take(&*provider, &named).await?),
                Some(kept) => match give(&*provider, &named, &kept).await {
                    Ok(receipt) => (Some(kept), prior, receipt),
                    Err(error) if role_is_gone(&grant.target, &kept, &error) => {
                        tracing::warn!(grant = grant.id, role = kept, %error, "A custom role couldn't be put back, so the access was removed");
                        (None, None, take(&*provider, &named).await?)
                    }
                    Err(error) => return Err(error),
                },
            };
            Ok::<_, Error>(Ended {
                kept,
                prior,
                unchanged: false,
                receipt: Some(receipt),
            })
        }
        .await)
    }

    /// End grant `id`, under its lock, unless it has ended, or isn't due when it's to expire,
    /// which is `None`. When the provider refuses, the grant keeps its status with the error and
    /// another attempt counted, and the inner result is the provider's error. One that was to be
    /// revoked has run out then, so it's tried again.
    pub(crate) async fn end_locked(
        &self,
        id: i64,
        status: Status,
        actor: &str,
    ) -> laravel::Result<Option<crate::Result<Grant>>> {
        let grant = self.find_or_fail(id).await?;
        let live = matches!(grant.status, Status::Active | Status::Applying);
        // Another server may have tried or someone extended it since it was read...
        if !live || (status == Status::Expired && !is_due(&grant, now())) {
            return Ok(None);
        }
        // One the host never confirmed failed, unless it has run out as well...
        let status = if status == Status::Expired && !grant.ran_out(now()) {
            Status::Failed
        } else {
            status
        };
        let ended = if grant.dry_run || grant.applied_at.is_none() {
            Ended {
                kept: grant.prior.clone(),
                prior: grant.prior.clone(),
                unchanged: !grant.dry_run,
                receipt: None,
            }
        } else {
            match self.withdraw(&grant).await? {
                Ok(ended) => ended,
                Err(error) => {
                    if !grant.ran_out(now()) && status == Status::Revoked {
                        // Someone wants it over, so the expiry runs try from now on...
                        transition(id, &[grant.status], Values::new().set("expires_at", now()))
                            .await?;
                    }
                    self.stuck(&grant, actor, &error.to_string()).await?;
                    return Ok(Some(Err(error)));
                }
            }
        };

        let recorded = transition(
            id,
            &[Status::Active, Status::Applying],
            Values::new()
                .set("status", status.as_str())
                .set("prior", &ended.prior)
                .set("ended_at", now()),
        )
        .await?;
        if recorded {
            let action = match status {
                Status::Expired => Action::Expired,
                Status::Failed => Action::Failed,
                _ => Action::Revoked,
            };
            let after = ended.kept.unwrap_or_else(|| "none".to_owned());
            Entry::of(&grant, action, actor)
                .before(if ended.unchanged {
                    after.clone()
                } else {
                    grant.access()
                })
                .after(after)
                .response(
                    ended
                        .receipt
                        .and_then(|receipt| receipt.request_id.or(receipt.id)),
                )
                .record()
                .await?;
        }
        Ok(Some(Ok(self.find_or_fail(id).await?)))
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

    /// Forget what the subject had before this grant and every other live one of the same access,
    /// so that ending them puts none of it back. Saved before the host is asked, so a later try
    /// removes it too. Under the grant's lock.
    async fn forget_prior(&self, grant: &Grant) -> laravel::Result<()> {
        // A dry run gave nothing, and mustn't change what real grants put back...
        if grant.dry_run {
            return Ok(());
        }
        let forget = || {
            Values::new()
                .set("prior", None::<String>)
                .set("preexisting", false)
        };
        let live = [Status::Applying, Status::Active];
        if !transition(grant.id, &live, forget().set("remove_prior", true)).await? {
            // It ended since it was read, so the others keep what they had...
            return Ok(());
        }
        for other in self.overlapping(grant).await? {
            transition(other.id, &live, forget()).await?;
        }
        Ok(())
    }

    /// Move the expiry of a grant that needed no approval, while it's active or being applied. The
    /// new expiry is within `JIT_MAX_DURATION` of now. A grant that needed approval can't be
    /// extended, as that would skip it: request a new grant.
    ///
    /// # Errors
    ///
    /// Fails with a `404` for an unknown grant, a `409` for one that needed approval or has ended,
    /// and a `422` for an expiry in the past or too far ahead.
    pub async fn extend_grant(
        &self,
        id: i64,
        expires_at: Timestamp,
        actor: &str,
    ) -> laravel::Result<Grant> {
        let max = *laravel::config().section::<JitConfig>().max_duration;
        let grant = self.find_or_fail(id).await?;
        // Only a grant that waited is pending or has an approver...
        if grant.status == Status::Pending || grant.approver.is_some() {
            return Err(abort(
                409,
                format!(
                    "Grant {id} needed approval, so it can't be extended: request a new grant, which is approved anew."
                ),
            ));
        }
        let now = now();
        if expires_at <= now || expires_at > now.checked_add(max)? {
            return Err(abort(
                422,
                "A grant expires in the future, within JIT_MAX_DURATION.",
            ));
        }
        let mut changes = Values::new().set("expires_at", expires_at);
        if grant.status == Status::Active {
            // Refusals to end it count from the start, so it alerts again...
            changes = changes.set("attempts", 0);
        }
        let live = [Status::Applying, Status::Active];
        let extended = transition(id, &live, changes).await?;
        if !extended {
            return Err(abort(409, format!("Grant {id} is {}.", grant.status)));
        }
        Entry::of(&grant, Action::Extended, actor)
            .before(
                grant
                    .expires_at
                    .map_or_else(|| "never".to_owned(), |at| at.to_string()),
            )
            .after(expires_at.to_string())
            .record()
            .await?;
        self.find_or_fail(id).await
    }

    /// End a grant early. A pending grant is withdrawn, and an active one is ended as when it
    /// expires, which puts back what the subject had before. One that has ended already is
    /// returned as it is.
    ///
    /// # Errors
    ///
    /// Fails with a `404` for an unknown grant, a `423` when another change to the access takes too
    /// long, and with the provider's error when it can't end the access. The grant keeps it then,
    /// with its expiry moved to now, even one that lasts forever, so the expiry runs try again.
    pub async fn revoke(&self, id: i64, actor: &str) -> laravel::Result<Grant> {
        self.end_early(id, actor, false).await
    }

    /// End a grant early, as [`revoke`](Self::revoke) does, and remove the subject's direct
    /// access to the target rather than put back what they had before, even access the grant
    /// didn't give. What their other active grants there give stays. If the host refuses, later
    /// tries remove it too. A pending grant is only withdrawn, and one that was removed already
    /// is returned as it is.
    ///
    /// # Errors
    ///
    /// As [`revoke`](Self::revoke) does, and with a `409` for a grant that ended any other way,
    /// such as one another server's expiry run came to first: what they had before was put back.
    /// When they are to have nothing, call [`Provider::revoke_repo`] or
    /// [`Provider::remove_team_member`] through the grant's own connection.
    pub async fn revoke_and_remove(&self, id: i64, actor: &str) -> laravel::Result<Grant> {
        self.end_early(id, actor, true).await
    }

    async fn end_early(&self, id: i64, actor: &str, remove: bool) -> laravel::Result<Grant> {
        let grant = self.find_or_fail(id).await?;
        let ended = match grant.status {
            Status::Active | Status::Applying => {
                let ended = locked(&grant, WAIT, || async {
                    if remove {
                        self.forget_prior(&self.find_or_fail(id).await?).await?;
                    }
                    self.end_locked(id, Status::Revoked, actor).await
                })
                .await?;
                match ended {
                    Some(ended) => ended?,
                    None => self.find_or_fail(id).await?,
                }
            }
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
                    // It never gave anything, so there's nothing to have removed...
                    return self.find_or_fail(id).await;
                }
                self.find_or_fail(id).await?
            }
            Status::Denied | Status::Expired | Status::Revoked | Status::Failed => grant,
        };
        if remove && !ended.remove_prior && !ended.dry_run {
            return Err(abort(
                409,
                format!(
                    "Grant {id} is {}, and nothing was removed: if they are to have no access, take it away with the provider's revoke_repo or remove_team_member.",
                    ended.status
                ),
            ));
        }
        Ok(ended)
    }
}
