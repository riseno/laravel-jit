use laravel::errors::Status;
use laravel::http::client;
use laravel::time::Timestamp;

use crate::Operation;

/// What a [`Provider`](crate::Provider) call can fail with.
///
/// `?` turns it into `laravel::Error`, with the status each variant names.
#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum Error {
    /// The provider can't do this, as its [capabilities](crate::Provider::capabilities) say.
    #[error(
        "{provider} doesn't support {operation}: check `Provider::supports` or `jit:capabilities {provider}` first, and make this change on the host itself"
    )]
    #[status(501)]
    Unsupported {
        provider: String,
        operation: Operation,
    },
    /// No provider is registered under this name.
    #[error(
        "no provider is registered as `{0}`: use `github`, `gitlab` or `bitbucket`, register yours with `JitServiceProvider::extend` or `Jit::extend`, or pass runtime credentials to `Jit::build`"
    )]
    #[status(404)]
    UnknownProvider(String),
    /// The provider's credentials aren't set.
    #[error("{provider} isn't configured: set {missing}")]
    NotConfigured {
        provider: String,
        missing: &'static str,
    },
    /// A grant's connection gave no usable credentials: see
    /// `JitServiceProvider::connections_using`.
    #[error(
        "connection `{connection}` can't be used: {message}. Fix its credentials, and the next try asks for them again"
    )]
    Connection { connection: String, message: String },
    /// The input can't be sent to the provider, such as an unknown native level.
    #[error("{0}")]
    #[status(422)]
    Invalid(String),
    /// The provider's rate limit ran out, and resets at `reset_at` when it said when. Retries of
    /// a `Retry-After` that fits within the request's time have already run.
    #[error("{provider}'s rate limit ran out: try again {}", .reset_at.map(|at| format!("after {at}")).unwrap_or_else(|| "later".to_owned()))]
    #[status(503)]
    RateLimited {
        provider: String,
        reset_at: Option<Timestamp>,
    },
    /// The provider didn't accept the credentials, a `401`: the token is wrong, expired or
    /// revoked.
    #[error(
        "{provider} didn't accept the credentials (401): {message}. Check the token, API token or App key, and replace it if it expired or was revoked"
    )]
    #[status(502)]
    Unauthorized { provider: String, message: String },
    /// The credentials lack a permission, scope or role the request needs, a `403`.
    #[error(
        "{provider} refused the request, as the credentials lack a permission it needs (403): {message}. Give the token or App the permission docs/api.md lists"
    )]
    #[status(502)]
    Forbidden { provider: String, message: String },
    /// The organization, repository, team or user isn't there, or the credentials can't see it,
    /// a `404`.
    #[error(
        "{provider} found nothing there, or the credentials can't see it (404): {message}. Check the names, and that the token or App installation has access"
    )]
    #[status(404)]
    NotFound { provider: String, message: String },
    /// The request conflicts with what's there, a `409`.
    #[error(
        "{provider} refused the request, as it conflicts with what's there (409): {message}. Read what's there, then send it again"
    )]
    #[status(409)]
    Conflict { provider: String, message: String },
    /// The provider refused what the request asked for, a `422`, such as a permission it can't
    /// give this subject.
    #[error(
        "{provider} refused what the request asked for (422): {message}. Change what it asks for, as sending it again won't help"
    )]
    #[status(422)]
    Rejected { provider: String, message: String },
    /// The provider refused the request with another status.
    #[error(
        "{provider} answered {status}: {message}. Try again, and check the host's status page if it keeps failing"
    )]
    #[status(502)]
    Api {
        provider: String,
        status: u16,
        message: String,
    },
    /// The request got no answer, or the answer couldn't be read.
    #[error("{provider}: {source}. Check the host's URL and your network, then try again")]
    #[status(502)]
    Http {
        provider: String,
        source: client::Error,
    },
}

impl Error {
    /// Whether the provider refused a change, so it wasn't made. Anything else, such as a dropped
    /// connection or a `500`, may have come after it was.
    #[cfg(any(feature = "database", feature = "gitlab"))]
    pub(crate) fn refused(&self) -> bool {
        match self {
            Self::Http { .. } => false,
            Self::Api { status, .. } => (300..500).contains(status),
            _ => true,
        }
    }

    /// Whether this is the provider's answer with this HTTP status.
    #[must_use]
    pub fn is_status(&self, code: u16) -> bool {
        match self {
            Self::Unauthorized { .. } => code == 401,
            Self::Forbidden { .. } => code == 403,
            Self::NotFound { .. } => code == 404,
            Self::Conflict { .. } => code == 409,
            Self::Rejected { .. } => code == 422,
            Self::Api { status, .. } => *status == code,
            _ => false,
        }
    }
}

/// What a host said, fit to store and show: no longer than `max` characters, and without control
/// characters, as PostgreSQL refuses a NUL and a terminal obeys the rest.
#[cfg(any(
    feature = "database",
    feature = "github",
    feature = "gitlab",
    feature = "bitbucket"
))]
pub(crate) fn plain(text: &str, max: usize) -> String {
    text.chars()
        .map(|char| if char.is_control() { ' ' } else { char })
        .take(max)
        .collect()
}

/// What provider calls return.
pub type Result<T, E = Error> = std::result::Result<T, E>;
