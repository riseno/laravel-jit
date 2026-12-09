use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use crate::{Error, Invitation, Invitee, JitConfig, Permission, Provider, Result};

/// The providers, by name, and just-in-time access through them. [`JitServiceProvider`]
/// registers it in the container with the built-in providers its features enable, so handlers,
/// commands and jobs take it as `Inject<Jit>`:
///
/// ```no_run
/// use laravel::container::Inject;
/// use laravel_jit::Jit;
///
/// async fn teams(jit: Inject<Jit>) -> laravel::Result<String> {
///     let teams = jit.provider("github")?.teams("acme").await?;
///     Ok(teams.iter().map(|team| team.slug.as_str()).collect::<Vec<_>>().join("\n"))
/// }
/// ```
///
/// [`JitServiceProvider`]: crate::JitServiceProvider
#[derive(Default)]
pub struct Jit {
    providers: RwLock<BTreeMap<String, Arc<dyn Provider>>>,
    #[cfg(feature = "database")]
    pub(crate) approval: Option<crate::grants::ApprovalRule>,
    #[cfg(feature = "database")]
    pub(crate) self_approval: Option<crate::grants::SelfApprovalRule>,
}

impl Jit {
    /// A manager without providers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The provider registered under `name`.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::UnknownProvider`] when none is.
    pub fn provider(&self, name: &str) -> Result<Arc<dyn Provider>> {
        self.providers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
            .ok_or_else(|| Error::UnknownProvider(name.to_owned()))
    }

    /// Register a provider under `name`, replacing any registered under it, including a built-in
    /// one. [`JitServiceProvider::extend`](crate::JitServiceProvider::extend) does the same while
    /// the application starts, with its configuration.
    pub fn extend(&self, name: impl Into<String>, provider: impl Provider) -> &Self {
        self.insert(name.into(), Arc::new(provider));
        self
    }

    pub(crate) fn insert(&self, name: String, provider: Arc<dyn Provider>) {
        self.providers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name, provider);
    }

    /// Invite someone to an organization, as [`Provider::invite`] does, and record it in the audit
    /// log with the `database` feature. With `JIT_DRY_RUN`, only the record is made.
    ///
    /// # Errors
    ///
    /// Fails with the provider's error, or when the audit log can't be written.
    pub async fn invite(
        &self,
        provider: &str,
        org: &str,
        invitee: &Invitee,
        role: &Permission,
        actor: &str,
    ) -> laravel::Result<Option<Invitation>> {
        let dry_run = laravel::config().section::<JitConfig>().dry_run;
        let found = self.provider(provider)?;
        let invitation = if dry_run {
            None
        } else {
            Some(found.invite(org, invitee, role).await?)
        };
        #[cfg(feature = "database")]
        crate::audit::Entry::new(provider, org, crate::Action::Invited, actor)
            .with("subject", invitee.to_string())
            .after(role.to_string())
            .response(
                invitation
                    .as_ref()
                    .and_then(|invitation| invitation.request_id.clone().or(invitation.id.clone())),
            )
            .dry_run(dry_run)
            .record()
            .await?;
        #[cfg(not(feature = "database"))]
        tracing::info!(provider, org, %invitee, %role, actor, dry_run, "Invited to an organization");
        Ok(invitation)
    }

    /// The registered providers, by name.
    #[must_use]
    pub fn providers(&self) -> Vec<(String, Arc<dyn Provider>)> {
        self.providers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(name, provider)| (name.clone(), Arc::clone(provider)))
            .collect()
    }
}

/// The provider registered under `name`, from the application's [`Jit`]:
///
/// ```no_run
/// # async fn example() -> laravel::Result<()> {
/// let github = laravel_jit::provider("github").await?;
/// let members = github.members("acme").await?;
/// # Ok(()) }
/// ```
///
/// # Errors
///
/// Fails when [`JitServiceProvider`](crate::JitServiceProvider) isn't registered, or no provider
/// is registered under `name`.
pub async fn provider(name: &str) -> laravel::Result<Arc<dyn Provider>> {
    Ok(laravel::resolve::<Jit>().await?.provider(name)?)
}
