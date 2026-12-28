use std::fmt;

use async_trait::async_trait;
use laravel::config::Section;
use laravel::http::Method;
use laravel::http::client::{self, PendingRequest};
use laravel::time::ToSpan;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::http::{self, Pager, Tokens};
use crate::providers::guard;
use crate::{
    Error, Health, Member, Named, Operation, Page, Permission, Project, Provider, Receipt,
    RepoAccess, Repository, Result, Subject, Team, TeamRole,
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
    /// [`members`](Provider::members). That's from Bitbucket's documentation: grants and reads of
    /// permissions with a workspace access token are untested against the live API.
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
/// invite people, remove them from a workspace, or create, change or delete groups, so those
/// operations are [unsupported](Error::Unsupported). Groups and their members are read and
/// changed through API 1.0, which Atlassian keeps for them.
pub struct Bitbucket {
    /// Whether `url` came at runtime and isn't the default, so it must stay public.
    public_only: bool,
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
    /// What API 2.0 supports, and 1.0 for groups.
    pub const CAPABILITIES: &[Operation] = &[
        Operation::Members,
        Operation::Teams,
        Operation::TeamMembers,
        Operation::AddTeamMember,
        Operation::RemoveTeamMember,
        Operation::RepoAccess,
        Operation::GrantRepo,
        Operation::RevokeRepo,
        Operation::EffectiveAccess,
        Operation::FindUser,
        Operation::Health,
        Operation::Repositories,
        Operation::Projects,
    ];

    /// Check `url`, unless it's Bitbucket's own, and keep to a public host from now on unless
    /// `local_hosts`: for credentials given at runtime.
    pub(crate) fn guard_host(&mut self, local_hosts: bool) -> Result<()> {
        if self.url != "https://api.bitbucket.org/2.0" {
            guard::check(&self.url, local_hosts)?;
            self.public_only = !local_hosts;
        }
        Ok(())
    }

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
    ///
    /// `url` isn't checked: it's for hosts configured from the environment. For a tenant's, use
    /// `Jit::build`.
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
            public_only: false,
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
        let request = guard::pin(request, self.public_only);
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

    /// A request to API 1.0, which is beside 2.0 and has the workspace's groups.
    async fn legacy(
        &self,
        method: Method,
        path: &str,
        parameters: &[(&str, &str)],
    ) -> Result<PendingRequest> {
        let base = self.url.strip_suffix("/2.0").unwrap_or(&self.url);
        Ok(self
            .request(method, &format!("{base}/1.0{path}"))
            .await?
            .url_parameters(parameters.to_vec()))
    }

    /// The group's members, as API 1.0 answers: all of them at once.
    async fn group_members(&self, workspace: &str, group: &str) -> Result<Vec<Value>> {
        let request = self
            .legacy(
                Method::GET,
                "/groups/{workspace}/{group}/members/",
                &[("workspace", workspace), ("group", group)],
            )
            .await?;
        http::json(NAME, request).await
    }

    /// One page of a list's `values`, and whether there's another.
    async fn page(
        &self,
        path: &str,
        workspace: &str,
        sort: &str,
        page: u32,
    ) -> Result<(Vec<Value>, bool)> {
        let request = self
            .api(Method::GET, path, [("workspace", workspace)])
            .await?
            .query([("pagelen", "100"), ("sort", sort)])
            .query([("page", page)]);
        let found: Value = http::json(NAME, request).await?;
        let values = found["values"].as_array().cloned().unwrap_or_default();
        Ok((values, found["next"].is_string()))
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

/// A user by their account ID, with `id` the field their ID is, and their nickname to show.
fn member(user: &Value, id: &str) -> Member {
    Member {
        id: http::text(&user[id]),
        username: http::text(&user["account_id"]),
        name: http::optional(&user["nickname"]).or_else(|| http::optional(&user["display_name"])),
        role: None,
    }
}

/// Whether an API 1.0 group member is this account ID or `{UUID}`.
fn is_user(member: &Value, user: &str) -> bool {
    member["account_id"] == user || member["uuid"] == user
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
            .map(|membership| member(&membership["user"], "uuid"))
            .collect())
    }

    /// Bitbucket filters the workspace's members by email address for an administrator's
    /// credentials, and for nobody else.
    async fn find_user(&self, workspace: &str, email: &str) -> Result<Option<Member>> {
        let email = http::email(email)?;
        let request = self
            .api(
                Method::GET,
                "/workspaces/{workspace}/members",
                [("workspace", workspace)],
            )
            .await?
            .redact_url()
            .query([
                ("q", format!(r#"user.email IN ("{email}")"#)),
                ("fields", "+values.user.email".to_owned()),
            ]);
        let found: Value = http::json(NAME, request).await?;
        // Checked here too, as a filter that's ignored would answer everyone...
        Ok(found["values"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|membership| &membership["user"])
            .find(|user| {
                user["email"]
                    .as_str()
                    .is_some_and(|known| known.eq_ignore_ascii_case(email))
            })
            .map(|user| member(user, "uuid")))
    }

    /// Reads the workspace, then one of each of what grants change: a `403` or `404` there is
    /// something the token lacks.
    async fn health(&self, workspace: &str) -> Result<Health> {
        let request = self
            .api(
                Method::GET,
                "/workspaces/{workspace}",
                [("workspace", workspace)],
            )
            .await?;
        let found: Value = http::json(NAME, request).await?;
        let parameters = [("workspace", workspace)];
        let probes = [
            (
                "repositories",
                self.api(Method::GET, "/repositories/{workspace}", parameters)
                    .await?
                    .query([("pagelen", "1")]),
            ),
            (
                "projects",
                self.api(Method::GET, "/workspaces/{workspace}/projects", parameters)
                    .await?
                    .query([("pagelen", "1")]),
            ),
            (
                "groups",
                self.legacy(Method::GET, "/groups/{workspace}/", &parameters)
                    .await?,
            ),
        ];
        let mut problems = Vec::new();
        for (what, request) in probes {
            match http::send(NAME, request).await {
                Ok(_) => {}
                Err(Error::Forbidden { .. } | Error::NotFound { .. }) => {
                    problems.push(format!("the credentials can't read the workspace's {what}"));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(Health {
            account: http::text(&found["slug"]),
            permissions: Vec::new(),
            expires_on: None,
            problems,
        })
    }

    async fn repositories(
        &self,
        workspace: &str,
        cursor: Option<&str>,
    ) -> Result<Page<Repository>> {
        let page = http::page(cursor)?;
        let (found, more) = self
            .page("/repositories/{workspace}", workspace, "slug", page)
            .await?;
        let repos = found
            .iter()
            .map(|repo| Repository {
                id: http::text(&repo["uuid"]),
                org: workspace.to_owned(),
                name: http::text(&repo["slug"]),
                description: http::optional(&repo["description"]),
                private: repo["is_private"] == true,
                archived: false,
            })
            .collect();
        Ok(http::paged(repos, page, more))
    }

    async fn projects(&self, workspace: &str, cursor: Option<&str>) -> Result<Page<Project>> {
        let page = http::page(cursor)?;
        let (found, more) = self
            .page("/workspaces/{workspace}/projects", workspace, "key", page)
            .await?;
        let projects = found
            .iter()
            .map(|project| Project {
                key: http::text(&project["key"]),
                name: http::text(&project["name"]),
                description: http::optional(&project["description"]),
                private: project["is_private"] == true,
            })
            .collect();
        Ok(http::paged(projects, page, more))
    }

    async fn teams(&self, workspace: &str) -> Result<Vec<Team>> {
        let request = self
            .legacy(
                Method::GET,
                "/groups/{workspace}/",
                &[("workspace", workspace)],
            )
            .await?;
        let groups: Vec<Value> = http::json(NAME, request).await?;
        Ok(groups
            .iter()
            .map(|group| Team {
                id: http::text(&group["slug"]),
                slug: http::text(&group["slug"]),
                name: http::text(&group["name"]),
                description: None,
            })
            .collect())
    }

    /// The group's members, by account ID. A group has no roles.
    async fn team_members(&self, workspace: &str, group: &str) -> Result<Vec<Member>> {
        Ok(self
            .group_members(workspace, group)
            .await?
            .iter()
            .map(|found| member(found, "account_id"))
            .collect())
    }

    /// Only a member of the workspace, as anyone else would join all of it through the group, and
    /// leaving the group wouldn't take that back. A group has no maintainers.
    async fn add_team_member(
        &self,
        workspace: &str,
        group: &str,
        user: &str,
        role: TeamRole,
    ) -> Result<Receipt> {
        if role != TeamRole::Member {
            return Err(Error::Invalid(
                "a Bitbucket group has members only, no maintainers".to_owned(),
            ));
        }
        if !self
            .members(workspace)
            .await?
            .iter()
            .any(|member| member.username == user || member.id == user)
        {
            return Err(Error::Invalid(format!(
                "`{user}` isn't a member of {workspace}: invite them in Bitbucket first"
            )));
        }
        let had = self.group_members(workspace, group).await;
        let request = self
            .legacy(
                Method::PUT,
                "/groups/{workspace}/{group}/members/{user}/",
                &[("workspace", workspace), ("group", group), ("user", user)],
            )
            .await?
            .redact_url()
            .json(json!({}));
        match http::send(NAME, request).await {
            Ok(response) => Ok(Receipt {
                already: had.is_ok_and(|had| had.iter().any(|member| is_user(member, user))),
                ..http::receipt(&response, None)
            }),
            // A member already...
            Err(error) if error.is_status(409) => Ok(http::unchanged()),
            Err(error) => Err(error),
        }
    }

    async fn remove_team_member(
        &self,
        workspace: &str,
        group: &str,
        user: &str,
    ) -> Result<Receipt> {
        let had = self.group_members(workspace, group).await;
        let request = self
            .legacy(
                Method::DELETE,
                "/groups/{workspace}/{group}/members/{user}/",
                &[("workspace", workspace), ("group", group), ("user", user)],
            )
            .await?
            .redact_url();
        let mut receipt = http::gone(http::send(NAME, request).await, async {
            let left = self.group_members(workspace, group).await?;
            Ok(left.iter().any(|member| is_user(member, user)))
        })
        .await?;
        receipt.already |= had.is_ok_and(|had| !had.iter().any(|member| is_user(member, user)));
        Ok(receipt)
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
        let had = self.repo_access(workspace, repo).await;
        let native = Self::to_native(permission);
        let (path, parameters) = setting(workspace, repo, subject);
        let request = self
            .api(Method::PUT, &path, parameters)
            .await?
            .redact_url()
            .json(json!({ "permission": &native }));
        let response = http::send(NAME, request).await?;
        Ok(Receipt {
            already: had.is_ok_and(|had| {
                RepoAccess::of(&had, subject) == Some(&Self::from_native(&native))
            }),
            ..http::receipt(&response, None)
        })
    }

    async fn revoke_repo(&self, workspace: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        let had = self.repo_access(workspace, repo).await;
        let (path, parameters) = setting(workspace, repo, subject);
        let request = self
            .api(Method::DELETE, &path, parameters)
            .await?
            .redact_url();
        let mut receipt = http::gone(http::send(NAME, request).await, async {
            Ok(RepoAccess::lists(
                &self.repo_access(workspace, repo).await?,
                subject,
            ))
        })
        .await?;
        receipt.already |= had.is_ok_and(|had| !RepoAccess::lists(&had, subject));
        Ok(receipt)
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
