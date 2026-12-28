use std::sync::Arc;

#[cfg(feature = "database")]
use laravel::config::cache::DatabaseStore;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

use crate::{Jit, Provider, console};

type Factory = Arc<dyn Fn(&Config) -> Arc<dyn Provider> + Send + Sync>;

/// Registers [`Jit`] with the providers its features enable, `github`, `gitlab` and `bitbucket`,
/// and any you add with [`extend`](Self::extend), and the `jit:*` commands. With the `database`
/// feature, it also registers the `jit_grants` and `jit_audit` migrations and runs
/// [`Jit::expire`] every minute.
///
/// ```no_run
/// use laravel::Application;
/// use laravel_jit::JitServiceProvider;
///
/// let app = Application::configure().with_providers(|providers| {
///     providers.add(JitServiceProvider::new());
/// });
/// # let _ = app;
/// ```
#[derive(Clone, Default)]
pub struct JitServiceProvider {
    providers: Vec<(String, Factory)>,
    #[cfg(all(
        feature = "database",
        any(feature = "github", feature = "gitlab", feature = "bitbucket")
    ))]
    connections: Option<crate::grants::connections::Resolver>,
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    local_hosts: bool,
    #[cfg(feature = "database")]
    approval: Option<crate::grants::ApprovalRule>,
    #[cfg(feature = "database")]
    self_approval: Option<crate::grants::SelfApprovalRule>,
}

impl JitServiceProvider {
    /// The built-in providers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a provider under `name`, as in `gitea`, replacing any built-in one of that name.
    /// The factory runs once, while the application starts, with its configuration, so it can
    /// read a [configuration section](struct@laravel::config::Section) of the provider's:
    ///
    /// ```no_run
    /// use laravel_jit::{JitServiceProvider, Operation, Provider, async_trait};
    ///
    /// struct Gitea {
    ///     url: String,
    /// }
    ///
    /// #[async_trait]
    /// impl Provider for Gitea {
    ///     fn name(&self) -> &str {
    ///         "gitea"
    ///     }
    ///
    ///     fn capabilities(&self) -> &[Operation] {
    ///         &[]
    ///     }
    /// }
    ///
    /// let provider = JitServiceProvider::new().extend("gitea", |config| Gitea {
    ///     url: config.app.url.clone(),
    /// });
    /// ```
    #[must_use]
    pub fn extend<P: Provider>(
        mut self,
        name: impl Into<String>,
        factory: impl Fn(&Config) -> P + Send + Sync + 'static,
    ) -> Self {
        self.providers.push((
            name.into(),
            Arc::new(move |config| Arc::new(factory(config)) as Arc<dyn Provider>),
        ));
        self
    }

    /// Let [`Jit::build`](crate::Jit::build), and so grants through a connection, take a host on
    /// a private network, over http or https: for a self-managed host the application itself
    /// names, or one in development. Not for a URL a tenant types in, which could then lead the
    /// server anywhere in its network. It's off by default: keep it off in production if any
    /// tenant can give a URL, as it's for all of them. A brace or a user name in the URL is
    /// refused either way. Providers configured from the environment are the
    /// application's own, and need none of this:
    ///
    /// ```
    /// use laravel_jit::JitServiceProvider;
    ///
    /// let provider = JitServiceProvider::new().allow_local_hosts();
    /// ```
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    #[must_use]
    pub fn allow_local_hosts(mut self) -> Self {
        self.local_hosts = true;
        self
    }

    /// Give a connection's credentials to the grants that name it with
    /// `GrantRequest::connection`, such as one tenant's. It runs whenever such a grant is applied,
    /// ended or reconciled, the scheduler's run included, so it mustn't depend on a request. The
    /// credentials must be for the grant's provider. When it fails, only that connection's grants
    /// do, and ending them is tried again:
    ///
    /// ```no_run
    /// # #[cfg(feature = "gitlab")]
    /// # fn example() {
    /// use laravel_jit::{GitLabConfig, JitServiceProvider};
    ///
    /// # async fn gitlab_token_of(_: &str) -> laravel::Result<String> { Ok(String::new()) }
    /// let provider = JitServiceProvider::new().connections_using(async |name: String| {
    ///     let token = gitlab_token_of(&name).await?;
    ///     Ok(GitLabConfig::token(token))
    /// });
    /// # }
    /// ```
    #[cfg(all(
        feature = "database",
        any(feature = "github", feature = "gitlab", feature = "bitbucket")
    ))]
    #[must_use]
    pub fn connections_using<F, C>(
        mut self,
        resolver: impl Fn(String) -> F + Send + Sync + 'static,
    ) -> Self
    where
        F: Future<Output = laravel::Result<C>> + Send + 'static,
        C: Into<crate::Credentials>,
    {
        self.connections = Some(Arc::new(move |name| {
            let credentials = resolver(name);
            Box::pin(async move { credentials.await.map(Into::into) })
        }));
        self
    }

    /// Decide per grant whether it waits for approval, in place of `JIT_REQUIRE_APPROVAL`. A
    /// team's member has all the team does, whatever the request's permission, and a custom role's
    /// name doesn't say what it gives, so this has both wait:
    ///
    /// ```no_run
    /// use laravel_jit::{JitServiceProvider, Permission, Target};
    ///
    /// let provider = JitServiceProvider::new().approval_when(|request| {
    ///     request.forever
    ///         || matches!(request.target, Some(Target::Team(_)))
    ///         || !Permission::Write.covers(&request.permission)
    /// });
    /// ```
    #[cfg(feature = "database")]
    #[must_use]
    pub fn approval_when(
        mut self,
        rule: impl Fn(&crate::GrantRequest) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.approval = Some(Arc::new(rule));
        self
    }

    /// Let a grant's requester approve it when `rule` says so, as for a read-only grant. Without
    /// a rule, nobody approves their own grant:
    ///
    /// ```no_run
    /// use laravel_jit::{JitServiceProvider, Permission};
    ///
    /// let provider = JitServiceProvider::new()
    ///     .self_approval_when(|grant| grant.permission == Permission::Read);
    /// ```
    #[cfg(feature = "database")]
    #[must_use]
    pub fn self_approval_when(
        mut self,
        rule: impl Fn(&crate::Grant) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.self_approval = Some(Arc::new(rule));
        self
    }
}

impl ServiceProvider for JitServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
        #[cfg(feature = "database")]
        config.cache.add_store(
            crate::grants::LOCKS,
            DatabaseStore::new()
                .table("jit_locks")
                .lock_table("jit_locks"),
        );
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config();
        #[cfg_attr(not(feature = "database"), allow(unused_mut))]
        let mut jit = Jit::new();
        #[cfg(feature = "github")]
        jit.extend("github", crate::GitHub::new(config.section()));
        #[cfg(feature = "gitlab")]
        jit.extend("gitlab", crate::GitLab::new(config.section()));
        #[cfg(feature = "bitbucket")]
        jit.extend("bitbucket", crate::Bitbucket::new(config.section()));
        #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
        {
            jit.local_hosts = self.local_hosts;
        }
        for (name, factory) in &self.providers {
            jit.insert(name.clone(), factory(config));
        }
        #[cfg(feature = "database")]
        {
            #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
            {
                jit.connections = self.connections.clone();
            }
            jit.approval = self.approval.clone();
            jit.self_approval = self.self_approval.clone();
        }
        app.instance(jit);
        console::register(app);

        #[cfg(feature = "database")]
        {
            crate::grants::scheduler::schedule(app.schedule());
            app.migrations().add(crate::grants::migrations());
        }
    }
}
