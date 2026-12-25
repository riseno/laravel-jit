use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use laravel::cache::LockTimeout;
use laravel::container::Inject;
use laravel::db::Values;
use laravel::schedule::Schedule;
use laravel::stream::{self, StreamExt as _};
use serde::Serialize;

use crate::audit::{Action, Entry};
use crate::grants::{Status, abort, due, locked, now, transition};
use crate::{Grant, GrantStuck, Jit, JitConfig};

/// Who the audit log says ended a grant that ran out.
pub const SCHEDULER: &str = "scheduler";

/// How many connections' grants end at once.
const CONNECTIONS: usize = 16;

/// How long a run spends on one connection's grants before it leaves the rest to the next.
const PATIENCE: Duration = Duration::from_secs(300);

/// What an expiry run did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Expiry {
    /// The grants that ran out and ended.
    pub expired: Vec<Grant>,
    /// The grants whose access couldn't be ended, with why. They stay active, and the next run
    /// tries them again.
    pub failed: Vec<(Grant, String)>,
}

impl Jit {
    /// End every grant that has run out. An active grant's access ends as when it's revoked, and
    /// a pending one is withdrawn. The scheduler runs this every minute, and `jit:expire` runs it
    /// now.
    ///
    /// Running it twice, even at once, ends nothing twice, and a grant whose access the provider
    /// refuses to end stays active, with its error and its attempts counted, for a later run: a
    /// minute later, then twice as long after each refusal, up to an hour. After
    /// `JIT_ALERT_AFTER` refusals, [`GrantStuck`] is dispatched.
    ///
    /// Each connection's grants end apart from the others', so a host that's slow or answers
    /// nonsense holds up only its own.
    ///
    /// # Errors
    ///
    /// Fails when the database can't be read. What went wrong with a grant is in
    /// [`Expiry::failed`].
    pub async fn expire(&self) -> laravel::Result<Expiry> {
        let mut connections: BTreeMap<_, Vec<Grant>> = BTreeMap::new();
        for grant in due(now()).await? {
            connections
                .entry((grant.provider.clone(), grant.connection.clone()))
                .or_default()
                .push(grant);
        }
        let mut expiry = Expiry::default();
        let mut runs = stream::iter(
            connections
                .into_values()
                .map(|grants| self.expire_each(grants)),
        )
        .buffer_unordered(CONNECTIONS);
        while let Some(run) = runs.next().await {
            expiry.expired.extend(run.expired);
            expiry.failed.extend(run.failed);
        }
        expiry.expired.sort_by_key(|grant| grant.id);
        expiry.failed.sort_by_key(|(grant, _)| grant.id);
        Ok(expiry)
    }

    /// End a connection's grants, one after another, and leave the rest to the next run once it
    /// has taken too long.
    async fn expire_each(&self, grants: Vec<Grant>) -> Expiry {
        let started = Instant::now();
        let mut expiry = Expiry::default();
        for grant in grants {
            if started.elapsed() > PATIENCE {
                break;
            }
            match self.expire_one(&grant).await {
                Ok(ended) => expiry.expired.extend(ended),
                Err(error) => {
                    tracing::warn!(grant = grant.id, %error, "A grant that ran out couldn't be ended");
                    expiry.failed.push((grant, error.to_string()));
                }
            }
        }
        expiry
    }

    /// End a grant that's due, unless it has ended since, or its access is changing elsewhere,
    /// which leaves it for the next run.
    async fn expire_one(&self, grant: &Grant) -> laravel::Result<Option<Grant>> {
        if grant.status != Status::Pending {
            let ended = locked(grant, Duration::ZERO, || {
                self.end_locked(grant.id, Status::Expired, SCHEDULER)
            })
            .await;
            return match ended {
                Err(error) if error.is::<LockTimeout>() => Ok(None),
                ended => Ok(ended?.transpose()?),
            };
        }
        let withdrawn = transition(
            grant.id,
            &[Status::Pending],
            Values::new()
                .set("status", Status::Expired.as_str())
                .set("ended_at", now()),
        )
        .await?;
        if !withdrawn {
            return Ok(None);
        }
        Entry::of(grant, Action::Expired, SCHEDULER)
            .before(Status::Pending.to_string())
            .after(Status::Expired.to_string())
            .record()
            .await?;
        self.find(grant.id).await
    }
}

/// Log and dispatch [`GrantStuck`] when the grant's latest refusal is the `JIT_ALERT_AFTER`th.
pub(crate) async fn alert(grant: Grant) {
    let after = laravel::config().section::<JitConfig>().alert_after;
    if grant.attempts != i64::from(after) {
        return;
    }
    tracing::error!(
        grant = grant.id,
        attempts = grant.attempts,
        error = grant.last_error,
        "A grant's access couldn't be ended"
    );
    if let Err(error) = laravel::event::dispatch(GrantStuck { grant }).await {
        laravel::report(error);
    }
}

/// Run [`Jit::expire`] every minute. Each grant's own lock keeps runs apart, on one server or
/// many, so the task takes none, which a scheduler that dies would leave held, for a day, while
/// nothing expires. A run with failures fails, so the scheduler reports them.
pub(crate) fn schedule(schedule: &mut Schedule) {
    schedule
        .call(async |jit: Inject<Jit>| -> laravel::Result<()> {
            let expiry = jit.expire().await?;
            if expiry.failed.is_empty() {
                return Ok(());
            }
            Err(abort(
                500,
                format!(
                    "{} grants that ran out couldn't be ended; the next run tries again",
                    expiry.failed.len()
                ),
            ))
        })
        .name("jit:expire")
        .every_minute();
}
