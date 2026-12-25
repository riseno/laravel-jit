use std::fmt;

use async_trait::async_trait;
use laravel::config::Section;
use laravel::http::Method;
use laravel::http::client::{self, PendingRequest};
use laravel::time::ToSpan;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::http::{self, Pager, Tokens};
use crate::{
    Error, Member, Named, Operation, Permission, Provider, Receipt, RepoAccess, Result, Subject,
};

const NAME: &str = "bitbucket";

const MISSING: &str = "BITBUCKET_CONSUMER_KEY and BITBUCKET_CONSUMER_SECRET, BITBUCKET_EMAIL and BITBUCKET_API_TOKEN, or BITBUCKET_TOKEN, or pass BitbucketConfig::api_token to Jit::build";

/// Where an OAuth consumer trades its key and secret for an access token.
const TOKEN_URL: &str = "https://bitbucket.org/site/oauth2/access_token";

/// The Bitbucket Cloud provider's settings, read from the environment. Set an API token, an OAuth
/// consumer, or an access token. Bitbucket documents only API tokens for changing permissions.
#[derive(Clone, Section)]
pub struct BitbucketConfig {
    /// The API, read from `BITBUCKET_API_URL`.
    #[env("BITBUCKET_API_URL", default = "https://api.bitbucket.org/2.0")]
    pub url: String,
    /// A workspace access token, or another OAuth access token, read from `BITBUCKET_TOKEN`.
    /// Bitbucket doesn't let access tokens read or change permissions, so it serves only
    /// [`members`](Provider::members).
    #[env("BITBUCKET_TOKEN")]
    pub token: Option<String>,
    /// An OAuth consumer's key, read from `BITBUCKET_CONSUMER_KEY`. Its schema lists the
    /// `repository:admin` scope for permissions, but Bitbucket's own words for those endpoints
    /// name only API tokens.
    #[env("BITBUCKET_CONSUMER_KEY")]
    pub consumer_key: Option<String>,
    /// The consumer's secret, read from `BITBUCKET_CONSUMER_SECRET`.
    #[env("BITBUCKET_CONSUMER_SECRET")]
    pub consumer_secret: Option<String>,
    /// The Atlassian account email of an API token, read from `BITBUCKET_EMAIL`.
    #[env("BITBUCKET_EMAIL")]
    pub email: Option<String>,
    /// An Atlassian API token with Bitbucket scopes, read from `BITBUCKET_API_TOKEN`: what
    /// Bitbucket documents for reading and changing permissions.
    #[env("BITBUCKET_API_TOKEN")]
    pub api_token: Option<String>,
}

impl BitbucketConfig {
    /// An Atlassian API token with Bitbucket scopes and its account's email, for
    /// [`Jit::build`](crate::Jit::build). API tokens replaced Bitbucket's app passwords.
    #[must_use]
    pub fn api_token(email: impl Into<String>, api_token: impl Into<String>) -> Self {
        Self {
            url: "https://api.bitbucket.org/2.0".to_owned(),
            token: None,
            consumer_key: None,
            consumer_secret: None,
            email: Some(email.into()),
            api_token: Some(api_token.into()),
        }
    }

    /// Another address of the API. The credentials are sent there, so never take it from a tenant
    /// unchecked.
    #[must_use]
    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }
}

impl fmt::Debug for BitbucketConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitbucketConfig")
            .field("url", &self.url)
            .field("token", &http::redacted(&self.token))
            .field("consumer_key", &self.consumer_key)
            .field("consumer_secret", &http::redacted(&self.consumer_secret))
            .field("email", &self.email)
            .field("api_token", &http::redacted(&self.api_token))
            .finish()
    }
}

/// Bitbucket Cloud's REST API 2.0.
///
/// An organization is a workspace, by its slug, and a repository is a repository slug, or
/// `project:KEY` for a project's permissions, which its repositories inherit. A user is an
/// Atlassian account ID or a `{UUID}`, and a team is a group's slug. Bitbucket's API 2.0 can't
/// invite people, remove them from a workspace, or manage groups or their members, so those
/// operations are [unsupported](Error::Unsupported).
pub struct Bitbucket {
    url: String,
    auth: Auth,
    tokens: Tokens,
}

enum Auth {
    Missing,
    Bearer(String),
    Consumer { key: String, secret: String },
    ApiToken { email: String, token: String },
}

impl Bitbucket {
    /// What API 2.0 supports.
    pub const CAPABILITIES: &[Operation] = &[
        Operation::Members,
        Operation::RepoAccess,
        Operation::GrantRepo,
        Operation::RevokeRepo,
        Operation::EffectiveAccess,
    ];

    /// Why the configured credentials can't be used, when they can't.
    pub(crate) fn check(&self) -> Result<()> {
        match self.auth {
            Auth::Missing => Err(Error::NotConfigured {
                provider: NAME.to_owned(),
                missing: MISSING,
            }),
            _ => Ok(()),
        }
    }

    /// The provider the configuration describes: an API token, else an OAuth consumer, else an
    /// access token.
    #[must_use]
    pub fn new(config: &BitbucketConfig) -> Self {
        let auth = match (
            http::filled(&config.email).zip(http::filled(&config.api_token)),
            http::filled(&config.consumer_key).zip(http::filled(&config.consumer_secret)),
            http::filled(&config.token),
        ) {
            (Some((email, token)), _, _) => Auth::ApiToken { email, token },
            (_, Some((key, secret)), _) => Auth::Consumer { key, secret },
            (_, _, Some(token)) => Auth::Bearer(token),
            _ => Auth::Missing,
        };
        Self {
            url: config.url.trim_end_matches('/').to_owned(),
            auth,
            tokens: Tokens::default(),
        }
    }

    /// Bitbucket's permission for a shared one: `read` for read and triage, `write` for write and
    /// maintain, `admin` for admin. A native one, such as a project's `create-repo`, is sent as
    /// it's written.
    #[must_use]
    pub fn to_native(permission: &Permission) -> String {
        match permission {
            Permission::Read | Permission::Triage => "read".to_owned(),
            Permission::Write | Permission::Maintain => "write".to_owned(),
            Permission::Admin => "admin".to_owned(),
            Permission::Native(level) => level.clone(),
        }
    }

    /// The permission for one Bitbucket reports.
    #[must_use]
    pub fn from_native(level: &str) -> Permission {
        match level {
            "read" => Permission::Read,
            "write" => Permission::Write,
            "admin" => Permission::Admin,
            other => Permission::Native(other.to_owned()),
        }
    }

    /// A request, authenticated as the configuration says.
    async fn request(&self, method: Method, path: &str) -> Result<PendingRequest> {
        let request = client::base_url(&self.url)
            .request(method, path)
            .accept_json();
        Ok(match &self.auth {
            Auth::Missing => {
                return Err(Error::NotConfigured {
                    provider: NAME.to_owned(),
                    missing: MISSING,
                });
            }
            Auth::Bearer(token) => request.token(token),
            Auth::ApiToken { email, token } => request.basic_auth(email, token),
            Auth::Consumer { key, secret } => {
                request.token(self.consumer_token(key, secret).await?)
            }
        })
    }

    /// The consumer's access token, from the client credentials grant, kept until a minute
    /// before it expires.
    async fn consumer_token(&self, key: &str, secret: &str) -> Result<String> {
        if let Some(token) = self.tokens.get(key) {
            return Ok(token);
        }
        #[derive(Deserialize)]
        struct Issued {
            access_token: String,
            expires_in: i64,
        }
        let issued: Issued = http::json(
            NAME,
            client::post(TOKEN_URL)
                .basic_auth(key, secret)
                .form([("grant_type", "client_credentials")]),
        )
        .await?;
        let expires_at = laravel::now()
            .timestamp()
            .checked_add(issued.expires_in.seconds())
            .map_err(|_| Error::Invalid("Bitbucket's token expiry is out of range".to_owned()))?;
        self.tokens.put(key, &issued.access_token, expires_at);
        tracing::debug!("Issued a Bitbucket OAuth consumer token");
        Ok(issued.access_token)
    }

    async fn api(
        &self,
        method: Method,
        path: &str,
        parameters: impl Serialize,
    ) -> Result<PendingRequest> {
        Ok(self.request(method, path).await?.url_parameters(parameters))
    }

    /// Every page's `values`, following each page's `next`.
    async fn list(&self, path: &str, parameters: impl Serialize) -> Result<Vec<Value>> {
        let mut values = Vec::new();
        let mut request = self
            .api(Method::GET, path, parameters)
            .await?
            .query([("pagelen", "100")]);
        let mut pager = Pager::new(NAME, &request)?;
        loop {
            let page: Value = http::json(NAME, request).await?;
            values.extend(page["values"].as_array().cloned().unwrap_or_default());
            match page["next"].as_str() {
                Some(next) => request = pager.follow(self.request(Method::GET, next).await?)?,
                None => return Ok(values),
            }
        }
    }
}

/// A repository's permission settings, or a project's for `project:KEY`.
fn settings(workspace: &str, repo: &str) -> (String, Vec<(&'static str, String)>) {
    match repo.strip_prefix("project:") {
        Some(project) => (
            "/workspaces/{workspace}/projects/{project}/permissions-config".to_owned(),
            vec![
                ("workspace", workspace.to_owned()),
                ("project", project.to_owned()),
            ],
        ),
        None => (
            "/repositories/{workspace}/{repo}/permissions-config".to_owned(),
            vec![
                ("workspace", workspace.to_owned()),
                ("repo", repo.to_owned()),
            ],
        ),
    }
}

/// The permission settings path and parameters for a user or group.
fn setting(
    workspace: &str,
    repo: &str,
    subject: &Subject,
) -> (String, Vec<(&'static str, String)>) {
    let (base, mut parameters) = settings(workspace, repo);
    let (kind, key) = match subject {
        Subject::User(_) => ("users", "user"),
        Subject::Team(_) => ("groups", "group"),
    };
    parameters.push((key, subject.name().to_owned()));
    (format!("{base}/{kind}/{{{key}}}"), parameters)
}

#[async_trait]
impl Provider for Bitbucket {
    fn name(&self) -> &str {
        NAME
    }

    fn capabilities(&self) -> &[Operation] {
        Self::CAPABILITIES
    }

    fn parse_permission(&self, name: &str) -> Permission {
        Self::from_native(name)
    }

    fn host(&self) -> &str {
        &self.url
    }

    /// A repository's `{UUID}`, which Bitbucket takes in place of its slug, and a user's account
    /// ID, which a member's `{UUID}` is looked up for. A project's key and a group's slug are all
    /// API 2.0 gives them.
    async fn identify(&self, workspace: &str, named: &Named) -> Result<Option<String>> {
        match named {
            Named::Repo(repo) if !repo.starts_with("project:") => {
                let request = self
                    .api(
                        Method::GET,
                        "/repositories/{workspace}/{repo}",
                        [("workspace", workspace), ("repo", repo)],
                    )
                    .await?;
                let found: Value = http::json(NAME, request).await?;
                Ok(found["uuid"].as_str().map(str::to_owned))
            }
            Named::Subject(Subject::User(user)) if user.starts_with('{') => self
                .members(workspace)
                .await?
                .into_iter()
                .find(|member| member.id == *user)
                .map(|member| Some(member.username))
                .ok_or_else(|| Error::Invalid(format!("`{user}` isn't in {workspace}"))),
            Named::Subject(Subject::User(user)) => Ok(Some(user.clone())),
            _ => Ok(None),
        }
    }

    async fn current_name(&self, _workspace: &str, _named: &Named, id: &str) -> Result<String> {
        Ok(id.to_owned())
    }

    /// The workspace's members, by account ID, with their UUIDs as IDs.
    async fn members(&self, workspace: &str) -> Result<Vec<Member>> {
        let members = self
            .list(
                "/workspaces/{workspace}/members",
                [("workspace", workspace)],
            )
            .await?;
        Ok(members
            .iter()
            .map(|membership| Member {
                id: http::text(&membership["user"]["uuid"]),
                username: http::text(&membership["user"]["account_id"]),
                role: None,
            })
            .collect())
    }

    /// The explicit user and group permissions of the repository or project.
    async fn repo_access(&self, workspace: &str, repo: &str) -> Result<Vec<RepoAccess>> {
        let (base, parameters) = settings(workspace, repo);
        let users = self.list(&format!("{base}/users"), &parameters).await?;
        let groups = self.list(&format!("{base}/groups"), &parameters).await?;
        Ok(users
            .iter()
            .map(|setting| RepoAccess {
                id: Some(http::text(&setting["user"]["account_id"])),
                subject: Subject::User(http::text(&setting["user"]["account_id"])),
                permission: Self::from_native(&http::text(&setting["permission"])),
            })
            .chain(groups.iter().map(|setting| RepoAccess {
                id: None,
                subject: Subject::Team(http::text(&setting["group"]["slug"])),
                permission: Self::from_native(&http::text(&setting["permission"])),
            }))
            .collect())
    }

    /// Sets the explicit permission, which Bitbucket replaces if there's one. Account IDs stay
    /// out of logs.
    async fn grant_repo(
        &self,
        workspace: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
    ) -> Result<Receipt> {
        let (path, parameters) = setting(workspace, repo, subject);
        let request = self
            .api(Method::PUT, &path, parameters)
            .await?
            .redact_url()
            .json(json!({ "permission": Self::to_native(permission) }));
        let response = http::send(NAME, request).await?;
        Ok(http::receipt(&response, None))
    }

    async fn revoke_repo(&self, workspace: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        let (path, parameters) = setting(workspace, repo, subject);
        let request = self
            .api(Method::DELETE, &path, parameters)
            .await?
            .redact_url();
        http::gone(http::send(NAME, request).await, async {
            Ok(RepoAccess::lists(
                &self.repo_access(workspace, repo).await?,
                subject,
            ))
        })
        .await
    }

    /// The highest permission from the user's own and their groups'. Bitbucket has it for
    /// repositories, not projects.
    async fn effective_access(
        &self,
        workspace: &str,
        repo: &str,
        user: &str,
    ) -> Result<Option<Permission>> {
        if repo.starts_with("project:") {
            return Err(Error::Invalid(
                "Bitbucket reports effective access for repositories, not projects".to_owned(),
            ));
        }
        if user.contains(['"', '\\']) {
            return Err(Error::Invalid(format!("Bitbucket has no user `{user}`")));
        }
        let field = if user.starts_with('{') {
            "uuid"
        } else {
            "account_id"
        };
        let request = self
            .api(
                Method::GET,
                "/workspaces/{workspace}/permissions/repositories/{repo}",
                [("workspace", workspace), ("repo", repo)],
            )
            .await?
            .redact_url()
            .query([("q", format!(r#"user.{field}="{user}""#))]);
        let found: Value = http::json(NAME, request).await?;
        Ok(found["values"][0]["permission"]
            .as_str()
            .filter(|permission| *permission != "none")
            .map(Self::from_native))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_map_both_ways() {
        for (permission, native) in [
            (Permission::Read, "read"),
            (Permission::Write, "write"),
            (Permission::Admin, "admin"),
        ] {
            assert_eq!(Bitbucket::to_native(&permission), native);
            assert_eq!(Bitbucket::from_native(native), permission);
        }
        // Triage and maintain fall to the strongest level that doesn't give more...
        assert_eq!(Bitbucket::to_native(&Permission::Triage), "read");
        assert_eq!(Bitbucket::to_native(&Permission::Maintain), "write");
        let create = Permission::Native("create-repo".into());
        assert_eq!(Bitbucket::to_native(&create), "create-repo");
        assert_eq!(Bitbucket::from_native("create-repo"), create);
    }

    #[test]
    fn projects_have_settings_of_their_own() {
        assert_eq!(
            settings("acme", "project:CORE").0,
            "/workspaces/{workspace}/projects/{project}/permissions-config"
        );
        let user = Subject::User("557058:abc".into());
        let (path, parameters) = setting("acme", "api", &user);
        assert_eq!(
            path,
            "/repositories/{workspace}/{repo}/permissions-config/users/{user}"
        );
        assert_eq!(parameters.last().unwrap().1, "557058:abc");
    }
}
