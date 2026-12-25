//! What the crate dispatches, besides each [`AuditEntry`](crate::AuditEntry).

use serde::Serialize;

use crate::Grant;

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
