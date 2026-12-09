use laravel::container::Inject;
use laravel::db::Values;
use laravel::schedule::Schedule;
use serde::Serialize;

use crate::audit::{Action, Entry};
use crate::grants::{Status, abort, due, lock, now, transition};
use crate::{Grant, Jit, JitConfig};

/// Who the audit log says ended a grant that ran out.
pub const SCHEDULER: &str = "scheduler";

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
    /// # Errors
    ///
    /// Fails when the database can't be read or written. The provider's failures are in
    /// [`Expiry::failed`].
    pub async fn expire(&self) -> laravel::Result<Expiry> {
        let mut expiry = Expiry::default();
        for grant in due(now()).await? {
            if grant.status == Status::Pending {
                let withdrawn = transition(
                    grant.id,
                    &[Status::Pending],
                    Values::new()
                        .set("status", Status::Expired.as_str())
                        .set("ended_at", now()),
                )
                .await?;
                if withdrawn {
                    Entry::of(&grant, Action::Expired, SCHEDULER)
                        .before(Status::Pending.to_string())
                        .after(Status::Expired.to_string())
                        .record()
                        .await?;
                    expiry.expired.push(grant);
                }
                continue;
            }
            // A grant whose access is changing elsewhere is left for the next run...
            let ended = lock(&grant)?
                .get(|| self.end_locked(grant.id, Status::Expired, SCHEDULER))
                .await?
                .flatten();
            match ended {
                None => {}
                Some(Ok(ended)) => expiry.expired.push(ended),
                Some(Err(error)) => {
                    tracing::warn!(grant = grant.id, %error, "A grant that ran out couldn't be ended");
                    expiry.failed.push((grant, error.to_string()));
                }
            }
        }
        Ok(expiry)
    }
}

/// A grant whose access the provider has refused to end `JIT_ALERT_AFTER` times in a row,
/// dispatched once as an event so a listener can alert someone. The grant stays active, with
/// its attempts and last error, and later runs keep trying.
///
/// ```no_run
/// use laravel::event::Event;
/// use laravel_jit::GrantStuck;
///
/// laravel::Application::configure().with_events(|events, _| {
///     events.listen(async |stuck: Event<GrantStuck>| {
///         tracing::error!(grant = stuck.grant.id, error = stuck.grant.last_error, "JIT access is stuck");
///     });
/// });
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantStuck {
    pub grant: Grant,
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

/// Run [`Jit::expire`] every minute, on one server. A run with failures fails, so the scheduler
/// reports them.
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
        .every_minute()
        .without_overlapping()
        .on_one_runner();
}
