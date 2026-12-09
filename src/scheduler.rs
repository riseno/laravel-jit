use laravel::container::Inject;
use laravel::db::Values;
use laravel::schedule::Schedule;
use serde::Serialize;

use crate::audit::{Action, Entry};
use crate::grants::{Status, abort, due, now, transition};
use crate::{Grant, Jit};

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
    /// Running it twice ends nothing twice, and a grant whose access the provider refuses to end
    /// stays active, with its error and its attempts counted, for the next run.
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
            match self.end(grant.clone(), Status::Expired, SCHEDULER).await? {
                Ok(ended) => expiry.expired.push(ended),
                Err(error) => {
                    tracing::warn!(grant = grant.id, %error, "A grant that ran out couldn't be ended");
                    expiry.failed.push((grant, error.to_string()));
                }
            }
        }
        Ok(expiry)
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
