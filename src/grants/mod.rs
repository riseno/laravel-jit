use std::sync::Arc;
use std::time::Duration;

use laravel::cache::{self, Lock, LockTimeout};
use laravel::db::{self, Values, col};
use laravel::time::{Span, Timestamp, ToSpan};

use crate::audit::{Action, Entry};
pub(crate) use crate::models::grant::GrantRow;
pub use crate::models::grant::{Grant, GrantRequest, Status, Target};
use crate::{Error, Jit, JitConfig, Operation, Provider, Subject, TeamRole};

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

/// The pending and active grants that have run out, oldest first. One whose access the provider
/// refused to end waits a minute after the first refusal, then twice as long after each, up to an
/// hour.
pub(crate) async fn due(now: Timestamp) -> laravel::Result<Vec<Grant>> {
    let statuses = [Status::Pending.as_str(), Status::Active.as_str()];
    Ok(db::table("jit_grants")
        .filter(col("status").is_in(statuses) & col("expires_at").le(now))
        .order_by("id")
        .get::<GrantRow>()
        .await?
        .into_iter()
        .map(Grant::from)
        .filter(|grant| {
            grant.attempts == 0
                || grant
                    .updated_at
                    .checked_add(backoff(grant.attempts))
                    .is_ok_and(|retry| retry <= now)
        })
        .collect())
}

/// The wait after `attempts` refusals, less half a minute, so the scheduler's run a minute
/// after the first refusal tries again.
fn backoff(attempts: i64) -> Span {
    let minutes = (1_i64 << (attempts - 1).clamp(0, 6)).min(60);
    (minutes * 60 - 30).seconds()
}

/// How long a change waits for another one to the same access before it gives up.
const WAIT: Duration = Duration::from_secs(30);

/// The lock under which one change at a time applies or ends a subject's grants on a target, on
/// every server that shares the cache store. It outlasts the provider's calls, which give up
/// after a minute each.
pub(crate) fn lock(grant: &Grant) -> laravel::Result<Lock> {
    let name = format!(
        "jit:{}:{}:{}:{}",
        grant.provider, grant.org, grant.target, grant.subject
    );
    cache::lock(&name.to_lowercase(), Duration::from_secs(600))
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
fn remaining(provider: &dyn Provider, grant: &Grant, others: &[Grant]) -> Option<String> {
    others
        .iter()
        .map(Grant::access)
        .fold(grant.prior.clone(), |kept, access| match kept {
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
        let connection = request.connection.as_deref();
        if connection.is_some_and(|name| name.trim().is_empty()) {
            return Err(abort(422, "A grant's connection can't be blank."));
        }
        let provider = self.provider_for(&request.provider, connection).await?;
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
                    .set("connection", &request.connection)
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
            crate::grants::approvals::notify(&grant).await;
            return Ok(grant);
        }
        self.apply(grant, &request.requester).await
    }

    /// Apply a grant that's `applying`, and make it `active`, or `failed` when the provider
    /// refuses, or another change to the subject's access to the target holds it up too long.
    pub(crate) async fn apply(&self, grant: Grant, actor: &str) -> laravel::Result<Grant> {
        let applied = lock(&grant)?
            .block(WAIT)
            .get(|| self.apply_locked(&grant, actor))
            .await;
        match applied {
            Err(error) if error.is::<LockTimeout>() => {
                self.fail(&grant, actor, error.to_string()).await?;
                Err(error)
            }
            applied => applied,
        }
    }

    async fn apply_locked(&self, grant: &Grant, actor: &str) -> laravel::Result<Grant> {
        let access = grant.access();
        // What the subject holds now, what they held before this grant and those it joins,
        // whether that gave what this one does, and the provider's receipt when it changed
        // anything...
        let applied = if grant.dry_run {
            Ok((None, None, false, None))
        } else {
            let others = self.overlapping(grant).await?;
            async {
                let provider = self
                    .provider_for(&grant.provider, grant.connection.as_deref())
                    .await?;
                let has = |level: &Option<String>| {
                    level
                        .as_deref()
                        .is_some_and(|level| covers(&*provider, &grant.target, level, &access))
                };
                let held = held(&*provider, grant).await?;
                let prior = others
                    .first()
                    .map_or_else(|| held.clone(), |other| other.prior.clone());
                let preexisting = has(&prior);
                if has(&held) {
                    return Ok((held, prior, preexisting, None));
                }
                let receipt = give(&*provider, grant, &access).await?;
                Ok::<_, Error>((held, prior, preexisting, Some(receipt)))
            }
            .await
        };

        let (held, prior, preexisting, receipt) = match applied {
            Ok(applied) => applied,
            Err(error) => {
                self.fail(grant, actor, error.to_string()).await?;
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
        let before = held.unwrap_or_else(|| "none".to_owned());
        let changed = grant.dry_run || receipt.is_some();
        Entry::of(grant, Action::Applied, actor)
            .before(before.clone())
            .after(if changed { access } else { before })
            .response(receipt.and_then(|receipt| receipt.request_id.or(receipt.id)))
            .record()
            .await?;
        self.find_or_fail(grant.id).await
    }

    /// Mark a grant that couldn't be applied `failed`, with why.
    async fn fail(&self, grant: &Grant, actor: &str, message: String) -> laravel::Result<()> {
        transition(
            grant.id,
            &[Status::Applying],
            Values::new()
                .set("status", Status::Failed.as_str())
                .set("last_error", &message),
        )
        .await?;
        Entry::of(grant, Action::Failed, actor)
            .after(message)
            .record()
            .await?;
        Ok(())
    }

    /// The subject's other active grants on the grant's target, oldest first. Dry runs gave
    /// nothing, so they're left out.
    async fn overlapping(&self, grant: &Grant) -> laravel::Result<Vec<Grant>> {
        // ponytail: reads every active grant; filter in SQL if there are thousands.
        Ok(self
            .grants(&[Status::Active])
            .await?
            .into_iter()
            .rev()
            .filter(|other| {
                other.id != grant.id
                    && !other.dry_run
                    && other.provider == grant.provider
                    && other.connection == grant.connection
                    && other.org == grant.org
                    && other.target.kind() == grant.target.kind()
                    && other
                        .target
                        .name()
                        .eq_ignore_ascii_case(grant.target.name())
                    && other.subject.is(&grant.subject)
            })
            .collect())
    }

    /// End grant `id`, under its lock, unless it isn't active anymore, which is `None`. What the
    /// subject keeps is what they had before, or what another of their grants on the target
    /// gives, or nothing. When the provider refuses, the grant stays active with the error and
    /// another attempt counted, and the inner result is the provider's error.
    pub(crate) async fn end_locked(
        &self,
        id: i64,
        status: Status,
        actor: &str,
    ) -> laravel::Result<Option<crate::Result<Grant>>> {
        let grant = self.find_or_fail(id).await?;
        if grant.status != Status::Active {
            return Ok(None);
        }
        let access = grant.access();
        // What the subject keeps, whether that's what they have already, and the provider's
        // receipt when it changed anything...
        let ended = if grant.dry_run {
            Ok((grant.prior.clone(), false, None))
        } else {
            let others = self.overlapping(&grant).await?;
            // A connection that can't be used counts as a refusal, so it holds up only its own
            // grants...
            async {
                let provider = self
                    .provider_for(&grant.provider, grant.connection.as_deref())
                    .await?;
                let kept = remaining(&*provider, &grant, &others);
                if grant.preexisting
                    || kept
                        .as_deref()
                        .is_some_and(|kept| covers(&*provider, &grant.target, kept, &access))
                {
                    return Ok((kept, true, None));
                }
                let receipt = match &kept {
                    Some(kept) => give(&*provider, &grant, kept).await?,
                    None => take(&*provider, &grant).await?,
                };
                Ok::<_, Error>((kept, false, Some(receipt)))
            }
            .await
        };
        let (kept, unchanged, receipt) = match ended {
            Ok(ended) => ended,
            Err(error) => {
                let message = error.to_string();
                db::table("jit_grants")
                    .filter(col("id").eq(id))
                    .update(
                        Values::new()
                            .set("attempts", col("attempts") + 1)
                            .set("last_error", &message)
                            .set("updated_at", now()),
                    )
                    .await?;
                Entry::of(&grant, Action::Failed, actor)
                    .before(access)
                    .after(message)
                    .record()
                    .await?;
                crate::grants::scheduler::alert(self.find_or_fail(id).await?).await;
                return Ok(Some(Err(error)));
            }
        };

        let ended = transition(
            id,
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
            let after = kept.unwrap_or_else(|| "none".to_owned());
            Entry::of(&grant, action, actor)
                .before(if unchanged { after.clone() } else { access })
                .after(after)
                .response(receipt.and_then(|receipt| receipt.request_id.or(receipt.id)))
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
            Status::Active => {
                let ended = lock(&grant)?
                    .block(WAIT)
                    .get(|| self.end_locked(id, Status::Revoked, actor))
                    .await?;
                match ended {
                    Some(ended) => Ok(ended?),
                    None => self.find_or_fail(id).await,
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
                }
                self.find_or_fail(id).await
            }
            Status::Applying => Err(abort(409, format!("Grant {id} is being applied."))),
            Status::Denied | Status::Expired | Status::Revoked | Status::Failed => Ok(grant),
        }
    }
}
