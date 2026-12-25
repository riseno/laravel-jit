use std::collections::HashSet;

use laravel::time::ToSpan;
use serde::Serialize;

use crate::grants::{Status, covers, held_now, key, now};
use crate::{Grant, Jit};

/// A stored grant that the provider disagrees with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Drift {
    pub grant: Grant,
    /// What the grant says the subject has: the access it gives while it's active, or the
    /// access they had before once it has ended, `none` for none.
    pub expected: String,
    /// What the provider says they have, `none` for none.
    pub actual: String,
}

impl Jit {
    /// Compare the grants with the providers: each active grant's access should be there, and
    /// each grant that ended in the last 24 hours should have left what the subject had before.
    /// A grant stuck while it was being applied is drift too. Dry runs are left out.
    ///
    /// It reads only. `jit:reconcile` prints what it finds.
    ///
    /// # Errors
    ///
    /// Fails when the database can't be read. A grant whose provider can't be asked is listed as
    /// drift, with why, so one that's in trouble doesn't hide the others.
    pub async fn reconcile(&self) -> laravel::Result<Vec<Drift>> {
        let since = now().checked_sub(24.hours())?;
        let live = self.grants(&[Status::Applying, Status::Active]).await?;
        let ended = self.grants(&[Status::Expired, Status::Revoked]).await?;
        // A target and subject's newest ended grant says what they should have now...
        let mut seen: HashSet<_> = live.iter().map(key).collect();

        let mut drift = Vec::new();
        let recent = ended.into_iter().filter(|grant| {
            grant.ended_at.is_some_and(|ended_at| ended_at >= since)
                && seen.insert(key(grant))
                && !grant.preexisting
        });
        for grant in live.into_iter().chain(recent) {
            if grant.dry_run {
                continue;
            }
            if grant.status == Status::Applying {
                drift.push(Drift {
                    expected: grant.access(),
                    actual: Status::Applying.to_string(),
                    grant,
                });
                continue;
            }
            // ponytail: one listing of the target per grant; cache them by target if there are many.
            let asked = async {
                let provider = self
                    .provider_for(&grant.provider, grant.connection.as_deref())
                    .await?;
                let actual = held_now(&*provider, &grant).await?;
                Ok::<_, crate::Error>((provider, actual))
            };
            let (provider, actual) = match asked.await {
                Ok(answer) => answer,
                Err(error) => {
                    drift.push(Drift {
                        expected: if grant.status == Status::Active {
                            grant.access()
                        } else {
                            grant.prior.clone().unwrap_or_else(|| "none".to_owned())
                        },
                        actual: format!("unknown: {error}"),
                        grant,
                    });
                    continue;
                }
            };
            let (expected, matches) = if grant.status == Status::Active {
                let matches = actual.as_deref().is_some_and(|actual| {
                    covers(&*provider, &grant.target, actual, &grant.access())
                });
                (grant.access(), matches)
            } else {
                (
                    grant.prior.clone().unwrap_or_else(|| "none".to_owned()),
                    actual == grant.prior,
                )
            };
            if !matches {
                drift.push(Drift {
                    expected,
                    actual: actual.unwrap_or_else(|| "none".to_owned()),
                    grant,
                });
            }
        }
        Ok(drift)
    }
}
