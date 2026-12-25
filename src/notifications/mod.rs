//! What approvers are sent.

use laravel::mail::{Address, Message};
use laravel::notification::ReceivesMail;

use crate::Grant;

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
                "{} asks for {} on {} in {} ({}), for {}, {}.\n\nReason: {}\n\nGrant {} waits for an approver.\n",
                grant.requester,
                grant.access(),
                grant.target,
                grant.org,
                grant.provider,
                grant.subject,
                grant.expires_at.map_or_else(
                    || "with no expiry".to_owned(),
                    |expires_at| format!("until {expires_at}")
                ),
                grant.reason,
                grant.id,
            ))
    }
}
