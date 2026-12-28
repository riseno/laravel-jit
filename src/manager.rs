use std::collections::BTreeMap;
#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
use std::collections::HashMap;
#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
use std::sync::Mutex;
use std::sync::{Arc, PoisonError, RwLock};

#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
use crate::Credentials;
use crate::{Error, Invitation, Invitee, JitConfig, JitFake, Permission, Provider, Result};

/// How many providers [`Jit::build`] keeps, so a tenant who changes a credential over and over
/// can't fill the memory with them.
#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
const MAX_BUILT: usize = 1000;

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
    /// The providers [`build`](Self::build) made, by their credentials' fingerprint.
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    built: Mutex<HashMap<[u8; 32], Arc<dyn Provider>>>,
    fake: RwLock<Option<JitFake>>,
    /// Whether [`build`](Self::build) takes hosts on private networks.
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    pub(crate) local_hosts: bool,
    #[cfg(all(
        feature = "database",
        any(feature = "github", feature = "gitlab", feature = "bitbucket")
    ))]
    pub(crate) connections: Option<crate::grants::connections::Resolver>,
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
        let provider = self.registered(name)?;
        Ok(match self.faked() {
            Some(fake) => fake.stand_in(provider, None),
            None => provider,
        })
    }

    fn registered(&self, name: &str) -> Result<Arc<dyn Provider>> {
        self.providers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
            .ok_or_else(|| Error::UnknownProvider(name.to_owned()))
    }

    /// A provider for credentials the application holds, such as a tenant's, in place of the
    /// environment's. It's kept for the next call with the same credentials, so a GitHub App's
    /// installation token is issued once and reused, and no two sets of credentials share one.
    /// Runtime credentials never fall back to the environment's.
    ///
    /// A `url` other than the host's own default must be https and a public host. An address
    /// inside the server's network is refused here. A name is looked up as each connection is
    /// made, refused when any of its addresses isn't public, and the connection goes to an
    /// address that was checked, without the environment's proxy.
    /// [`JitServiceProvider::allow_local_hosts`](crate::JitServiceProvider::allow_local_hosts)
    /// lifts this.
    ///
    /// ```no_run
    /// # #[cfg(feature = "gitlab")]
    /// # fn example(jit: &laravel_jit::Jit, token: String) -> laravel_jit::Result<()> {
    /// use laravel_jit::GitLabConfig;
    ///
    /// let gitlab = jit.build(GitLabConfig::token(token))?;
    /// # Ok(()) }
    /// ```
    ///
    /// A grant goes through credentials like these by naming them, with
    /// `GrantRequest::connection`, as the scheduler has to end it without the request that made
    /// it.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::NotConfigured`] or [`Error::Invalid`] when the credentials are
    /// incomplete, the `url` isn't https or is an address inside, or a GitHub App's key isn't an
    /// RSA private key in PEM.
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    pub fn build(&self, credentials: impl Into<Credentials>) -> Result<Arc<dyn Provider>> {
        let credentials = credentials.into();
        let fingerprint = credentials.fingerprint();
        if let Some(fake) = self.faked() {
            let real = self.registered(credentials.name())?;
            return Ok(fake.stand_in(real, Some(fingerprint)));
        }
        let mut built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(provider) = built.get(&fingerprint) {
            return Ok(Arc::clone(provider));
        }
        let provider = credentials.connect(self.local_hosts)?;
        // ponytail: starts over when it's full, and tokens are issued again; an LRU if that's often.
        if built.len() >= MAX_BUILT {
            built.clear();
        }
        built.insert(fingerprint, Arc::clone(&provider));
        Ok(provider)
    }

    /// Drop the provider [`build`](Self::build) kept for these credentials, with its tokens.
    ///
    /// An application must call it when a tenant disconnects, or rotates or replaces their
    /// credentials, with the credentials as they were, so before it deletes them. Nothing else
    /// takes a tenant's token out of memory while the process runs. It drops it from this process
    /// only, so call it wherever `build` was called, such as in each server's handler and queue
    /// worker, or restart them.
    ///
    /// ```no_run
    /// # #[cfg(feature = "gitlab")]
    /// # fn example(jit: &laravel_jit::Jit, stored_token: String) {
    /// use laravel_jit::GitLabConfig;
    ///
    /// jit.forget(GitLabConfig::token(stored_token));
    /// // ...then delete the stored token.
    /// # }
    /// ```
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    pub fn forget(&self, credentials: impl Into<Credentials>) {
        let fingerprint = credentials.into().fingerprint();
        if let Some(fake) = self.faked() {
            fake.forgot(fingerprint);
        }
        self.built
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&fingerprint);
    }

    /// Answer every provider from memory from now on, in an application's tests: the registered
    /// ones, those [`build`](Self::build) returns, and grants. See [`JitFake`].
    ///
    /// # Panics
    ///
    /// Panics when `APP_ENV` starts with `prod`, in any case, as in `production`, where every
    /// grant would look given, and ended, without the host being asked.
    pub fn fake(&self) -> JitFake {
        let env = &laravel::config().app.env;
        assert!(
            !env.as_str().to_lowercase().starts_with("prod"),
            "Jit::fake() is for tests, and APP_ENV is {env}"
        );
        self.fake
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_default()
            .clone()
    }

    fn faked(&self) -> Option<JitFake> {
        self.fake
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
