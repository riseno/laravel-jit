//! Credentials the application holds, which [`Jit::build`](crate::Jit::build) takes.

use std::sync::Arc;

use ring::digest::{SHA256, digest};

use crate::{Provider, Result};

/// One host's credentials: a [`GitHubConfig`](crate::GitHubConfig),
/// [`GitLabConfig`](crate::GitLabConfig) or [`BitbucketConfig`](crate::BitbucketConfig), each of
/// which turns into this.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Credentials {
    #[cfg(feature = "github")]
    GitHub(crate::GitHubConfig),
    #[cfg(feature = "gitlab")]
    GitLab(crate::GitLabConfig),
    #[cfg(feature = "bitbucket")]
    Bitbucket(crate::BitbucketConfig),
}

#[cfg(feature = "github")]
impl From<crate::GitHubConfig> for Credentials {
    fn from(config: crate::GitHubConfig) -> Self {
        Self::GitHub(config)
    }
}

#[cfg(feature = "gitlab")]
impl From<crate::GitLabConfig> for Credentials {
    fn from(config: crate::GitLabConfig) -> Self {
        Self::GitLab(config)
    }
}

#[cfg(feature = "bitbucket")]
impl From<crate::BitbucketConfig> for Credentials {
    fn from(config: crate::BitbucketConfig) -> Self {
        Self::Bitbucket(config)
    }
}

impl Credentials {
    /// The built-in provider they're for.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            #[cfg(feature = "github")]
            Self::GitHub(_) => "github",
            #[cfg(feature = "gitlab")]
            Self::GitLab(_) => "gitlab",
            #[cfg(feature = "bitbucket")]
            Self::Bitbucket(_) => "bitbucket",
        }
    }

    /// A SHA-256 over the host and every setting, which tells credentials apart without keeping
    /// them. JSON quotes each one, so no two sets run together into the same text.
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        let settings: Vec<Option<&str>> = match self {
            #[cfg(feature = "github")]
            Self::GitHub(c) => vec![
                Some(&c.url),
                c.token.as_deref(),
                c.app_id.as_deref(),
                c.app_private_key.as_deref(),
                c.app_installation_id.as_deref(),
            ],
            #[cfg(feature = "gitlab")]
            Self::GitLab(c) => vec![Some(&c.url), c.token.as_deref()],
            #[cfg(feature = "bitbucket")]
            Self::Bitbucket(c) => vec![
                Some(&c.url),
                c.token.as_deref(),
                c.consumer_key.as_deref(),
                c.consumer_secret.as_deref(),
                c.email.as_deref(),
                c.api_token.as_deref(),
            ],
        };
        let text = serde_json::json!([self.name(), settings]).to_string();
        let mut fingerprint = [0; 32];
        fingerprint.copy_from_slice(digest(&SHA256, text.as_bytes()).as_ref());
        fingerprint
    }

    /// The provider for these credentials, which keeps to public hosts unless `local_hosts`.
    pub(crate) fn connect(&self, local_hosts: bool) -> Result<Arc<dyn Provider>> {
        Ok(match self {
            #[cfg(feature = "github")]
            Self::GitHub(config) => {
                // A path would let whoever supplies the key have the server read its files.
                if config
                    .app_private_key
                    .as_deref()
                    .is_some_and(|key| !key.contains("-----BEGIN"))
                {
                    return Err(crate::Error::Invalid(
                        "a GitHub App's private key passed at runtime must be its PEM, not a file's path: read the file and pass what's in it".to_owned(),
                    ));
                }
                // Without one, the installation is looked up by whichever organization is named.
                if config.app_private_key.is_some()
                    && config
                        .app_installation_id
                        .as_deref()
                        .is_none_or(|id| id.trim().is_empty())
                {
                    return Err(crate::Error::Invalid(
                        "the GitHub App's installation ID is missing or blank: pass the tenant's installation"
                            .to_owned(),
                    ));
                }
                let mut provider = crate::GitHub::new(config);
                provider.check()?;
                if !local_hosts {
                    provider.require_public_host()?;
                }
                Arc::new(provider)
            }
            #[cfg(feature = "gitlab")]
            Self::GitLab(config) => {
                let mut provider = crate::GitLab::new(config);
                provider.check()?;
                if !local_hosts {
                    provider.require_public_host()?;
                }
                Arc::new(provider)
            }
            #[cfg(feature = "bitbucket")]
            Self::Bitbucket(config) => {
                let mut provider = crate::Bitbucket::new(config);
                provider.check()?;
                if !local_hosts {
                    provider.require_public_host()?;
                }
                Arc::new(provider)
            }
        })
    }
}
