//! Git hosting access management and just-in-time access for Laravel Rust.
//!
//! Providers are the foundation, as Socialite's drivers are: a [`Provider`] speaks one Git host's
//! API in a vocabulary they all share, organizations, members and invitations, teams, and who may
//! use each repository with which [`Permission`]. [`GitHub`], [`GitLab`] and [`Bitbucket`] come
//! with the default features, and [`JitServiceProvider::extend`] or [`Jit::extend`] add your
//! own. [`provider`] and [`Jit::provider`] return one by name. What a provider can't do fails with
//! [`Error::Unsupported`], never quietly, and its [`capabilities`](Provider::capabilities) say
//! which operations those are. Every call goes through Laravel's HTTP client, so
//! `client::fake()` answers them in tests.
//!
//! With the default `database` feature, [`Jit::grant`] gives time-limited access to a repository
//! or a team. A grant may wait for an approver whom a policy allows, through [`Jit::approve`]
//! and [`Jit::deny`]. The scheduler ends grants that run out every minute, putting back what the
//! subject had before, so access the grant didn't create stays. [`Jit::extend_grant`] and
//! [`Jit::revoke`] move or end a grant, a dry run records what would change without asking the
//! provider, and [`Jit::reconcile`] compares the grants with the providers. Every action appends
//! an [`AuditEntry`] to the `jit_audit` table and is dispatched as an event.

mod config;
mod console;
mod error;
#[cfg(feature = "database")]
mod events;
#[cfg(feature = "database")]
mod grants;
mod manager;
mod models;
#[cfg(feature = "database")]
mod notifications;
mod providers;
mod service_provider;
mod testing;

#[cfg(feature = "database")]
pub(crate) use models::audit;
#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
pub(crate) use providers::http;

pub use async_trait::async_trait;
pub use config::JitConfig;
pub use error::{Error, Result};
pub use manager::{Jit, provider};
pub use models::permission::{Permission, TeamRole};
pub use providers::{
    CustomRole, FailedList, Health, Invitation, InvitationStatus, Invitee, Member, Named,
    Operation, Page, Project, Provider, Receipt, RepoAccess, Repository, RolePermission,
    RolePermissions, RotatedToken, Subject, Team, TeamSpec,
};
pub use service_provider::JitServiceProvider;

#[cfg(feature = "bitbucket")]
pub use providers::bitbucket::{Bitbucket, BitbucketConfig};
#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
pub use providers::credentials::Credentials;
#[cfg(feature = "github")]
pub use providers::github::{GitHub, GitHubConfig};
#[cfg(feature = "gitlab")]
pub use providers::gitlab::{GitLab, GitLabConfig};
pub use testing::{Call, JitFake};

#[cfg(feature = "database")]
pub use events::GrantStuck;
#[cfg(feature = "database")]
pub use grants::reconcile::Drift;
#[cfg(feature = "database")]
pub use grants::scheduler::{Expiry, SCHEDULER};
#[cfg(feature = "database")]
pub use models::audit::{Action, AuditEntry};
#[cfg(feature = "database")]
pub use models::grant::{Grant, GrantRequest, Status, Target};
#[cfg(feature = "database")]
pub use notifications::{ApprovalRequested, ApproverEmail};
