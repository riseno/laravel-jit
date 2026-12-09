use laravel::auth::{Ability, Authorizable};
use laravel::db::Values;
use laravel::mail::{Address, Message};
use laravel::notification::{self, ReceivesMail};

use crate::audit::{Action, Entry};
use crate::grants::{Status, abort, now, transition};
use crate::{Grant, Jit, JitConfig};

impl Jit {
    /// Approve a pending grant, and apply it.
    ///
    /// `ability` is a [policy](https://laravel.com/rust/docs/authorization) method that decides
    /// whether `approver` may approve the grant, such as `GrantPolicy::approve(user: &User,
    /// grant: &Grant) -> bool`, and `actor` is how the audit log names them. Nobody approves a
    /// grant they asked for, unless
    /// [`JitServiceProvider::self_approval_when`](crate::JitServiceProvider::self_approval_when)
    /// allows it. Approving it again, as the same approver, while it's being applied or active,
    /// returns it as it is.
    ///
    /// # Errors
    ///
    /// Fails with the policy's denial, a `403` for the requester, a `404` for an unknown grant, a
    /// `409` for one that isn't pending or ran out while it waited, and with the provider's error
    /// when it refuses to apply the grant, which is then `failed`.
    pub async fn approve<U, M>(
        &self,
        id: i64,
        approver: &U,
        actor: &str,
        ability: impl for<'g> Ability<U, &'g Grant, M>,
    ) -> laravel::Result<Grant>
    where
        U: Authorizable,
    {
        let grant = self.decide(id, approver, ability).await?;
        if actor.trim().eq_ignore_ascii_case(grant.requester.trim())
            && !self.self_approval.as_ref().is_some_and(|rule| rule(&grant))
        {
            return Err(abort(
                403,
                "Grants are approved by someone other than their requester.",
            ));
        }
        if approved_by(&grant, actor) {
            return Ok(grant);
        }
        if grant.status != Status::Pending {
            return Err(not_pending(&grant));
        }
        if grant.expires_at <= now() {
            return Err(abort(
                409,
                format!("Grant {id} ran out while it waited for approval."),
            ));
        }
        let claimed = transition(
            id,
            &[Status::Pending],
            Values::new()
                .set("status", Status::Applying.as_str())
                .set("approver", actor),
        )
        .await?;
        if !claimed {
            // Approved, or decided otherwise, since it was read...
            let grant = self.find_or_fail(id).await?;
            return if approved_by(&grant, actor) {
                Ok(grant)
            } else {
                Err(not_pending(&grant))
            };
        }
        Entry::of(&grant, Action::Approved, actor)
            .before(Status::Pending.to_string())
            .after(Status::Applying.to_string())
            .record()
            .await?;
        self.apply(self.find_or_fail(id).await?, actor).await
    }

    /// Deny a pending grant, for `reason`. `approver`, `actor` and `ability` work as they do for
    /// [`approve`](Self::approve).
    ///
    /// # Errors
    ///
    /// Fails with the policy's denial, a `404` for an unknown grant and a `409` for one that
    /// isn't pending.
    pub async fn deny<U, M>(
        &self,
        id: i64,
        approver: &U,
        actor: &str,
        ability: impl for<'g> Ability<U, &'g Grant, M>,
        reason: &str,
    ) -> laravel::Result<Grant>
    where
        U: Authorizable,
    {
        let grant = self.decide(id, approver, ability).await?;
        if grant.status != Status::Pending {
            return Err(not_pending(&grant));
        }
        let denied = transition(
            id,
            &[Status::Pending],
            Values::new()
                .set("status", Status::Denied.as_str())
                .set("approver", actor)
                .set("ended_at", now()),
        )
        .await?;
        if !denied {
            return Err(abort(409, format!("Grant {id} isn't pending.")));
        }
        Entry::of(&grant, Action::Denied, actor)
            .before(Status::Pending.to_string())
            .after(reason)
            .record()
            .await?;
        self.find_or_fail(id).await
    }

    /// The grant, once the policy lets `approver` decide it.
    async fn decide<U, M>(
        &self,
        id: i64,
        approver: &U,
        ability: impl for<'g> Ability<U, &'g Grant, M>,
    ) -> laravel::Result<Grant>
    where
        U: Authorizable,
    {
        let grant = self.find_or_fail(id).await?;
        approver.authorize(ability, &grant).await?;
        Ok(grant)
    }
}

/// Whether `actor` approved the grant and it's being applied or active, so approving it again
/// changes nothing.
fn approved_by(grant: &Grant, actor: &str) -> bool {
    matches!(grant.status, Status::Applying | Status::Active)
        && grant
            .approver
            .as_deref()
            .is_some_and(|approver| approver.eq_ignore_ascii_case(actor.trim()))
}

fn not_pending(grant: &Grant) -> laravel::Error {
    abort(
        409,
        format!("Grant {} is {}, not pending.", grant.id, grant.status),
    )
}

/// An approver's address from `JIT_APPROVERS`, who gets [`ApprovalRequested`] by email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverEmail {
    pub email: String,
}

impl ReceivesMail for ApproverEmail {
    fn mail_address(&self) -> Option<Address> {
        Some(Address::new(&self.email))
    }
}

/// A grant waits for approval: the notification `JIT_APPROVERS` get.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequested {
    pub grant: Grant,
}

#[laravel::notification]
impl ApprovalRequested {
    fn mail(&self, _approver: &ApproverEmail) -> Message {
        let grant = &self.grant;
        Message::new()
            .subject(format!(
                "Approve {} for {} on {}?",
                grant.access(),
                grant.subject,
                grant.target
            ))
            .text(format!(
                "{} asks for {} on {} in {} ({}), for {}, until {}.\n\nReason: {}\n\nGrant {} waits for an approver.\n",
                grant.requester,
                grant.access(),
                grant.target,
                grant.org,
                grant.provider,
                grant.subject,
                grant.expires_at,
                grant.reason,
                grant.id,
            ))
    }
}

/// Email the approvers about a pending grant. A failure is reported, and the grant still waits.
pub(crate) async fn notify(grant: &Grant) {
    let approvers: Vec<ApproverEmail> = laravel::config()
        .section::<JitConfig>()
        .approvers
        .iter()
        .map(|email| email.trim())
        .filter(|email| !email.is_empty())
        .map(|email| ApproverEmail {
            email: email.to_owned(),
        })
        .collect();
    if approvers.is_empty() {
        return;
    }
    let sent = notification::to(approvers.as_slice())
        .send(ApprovalRequested {
            grant: grant.clone(),
        })
        .await;
    if let Err(error) = sent {
        laravel::report(error);
    }
}
