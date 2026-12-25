use laravel::config::Section;
use laravel::time::ExactDuration;

/// How just-in-time access behaves, read from the environment.
#[derive(Debug, Clone, Section)]
pub struct JitConfig {
    /// Whether every grant waits for approval, read from `JIT_REQUIRE_APPROVAL`.
    /// [`JitServiceProvider::approval_when`](crate::JitServiceProvider::approval_when) decides
    /// per grant instead.
    #[env("JIT_REQUIRE_APPROVAL", default = false)]
    pub require_approval: bool,
    /// How long a grant lasts when it doesn't say, read in minutes from `JIT_DEFAULT_DURATION`.
    #[env("JIT_DEFAULT_DURATION", minutes, default = 60)]
    pub default_duration: ExactDuration,
    /// The longest a grant may last from now, read in minutes from `JIT_MAX_DURATION`.
    #[env("JIT_MAX_DURATION", minutes, default = 1440)]
    pub max_duration: ExactDuration,
    /// Whether a grant may have no expiry, as
    /// [`GrantRequest::forever`](crate::GrantRequest::forever) asks, read from
    /// `JIT_ALLOW_FOREVER`.
    #[env("JIT_ALLOW_FOREVER", default = false)]
    pub allow_forever: bool,
    /// Whether to record what grants and invitations would change without asking the providers,
    /// read from `JIT_DRY_RUN`.
    #[env("JIT_DRY_RUN", default = false)]
    pub dry_run: bool,
    /// How many refusals in a row to end a grant's access raise
    /// [`GrantStuck`](crate::GrantStuck), read from `JIT_ALERT_AFTER`.
    #[env("JIT_ALERT_AFTER", default = 3)]
    pub alert_after: u32,
    /// Who gets an email when a grant waits for approval, read from `JIT_APPROVERS`, as in
    /// `security@example.com,lead@example.com`.
    #[env("JIT_APPROVERS", separator = ",")]
    pub approvers: Vec<String>,
}
