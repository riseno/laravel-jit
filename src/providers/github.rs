use std::fmt;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::config::Section;
use laravel::http::Method;
use laravel::http::client::{self, PendingRequest};
use laravel::time::Timestamp;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::{self, Tokens};
use crate::providers::guard;
use crate::{
    CustomRole, Error, FailedList, Health, Invitation, InvitationStatus, Invitee, Member, Named,
    Operation, Page, Permission, Provider, Receipt, RepoAccess, Repository, Result, RolePermission,
    RolePermissions, Subject, Team, TeamRole, TeamSpec,
};

const NAME: &str = "github";

const API_URL: &str = "https://api.github.com";

const MISSING: &str = "GITHUB_TOKEN, or GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY, or pass GitHubConfig::app to Jit::build";

/// The REST API version the provider speaks.
const API_VERSION: &str = "2026-03-10";

/// The GitHub provider's settings, read from the environment. Set a token, or a GitHub App.
#[derive(Clone, Section)]
pub struct GitHubConfig {
    /// The REST API, read from `GITHUB_API_URL`: `https://HOST/api/v3` for GitHub Enterprise
    /// Server.
    #[env("GITHUB_API_URL", default = "https://api.github.com")]
    pub url: String,
    /// A fine-grained or classic personal access token, read from `GITHUB_TOKEN`.
    #[env("GITHUB_TOKEN")]
    pub token: Option<String>,
    /// The GitHub App's ID or client ID, read from `GITHUB_APP_ID`.
    #[env("GITHUB_APP_ID")]
    pub app_id: Option<String>,
    /// The App's private key, read from `GITHUB_APP_PRIVATE_KEY`: the PEM itself, with real or
    /// `\n` line breaks, or the path of the `.pem` file.
    #[env("GITHUB_APP_PRIVATE_KEY")]
    pub app_private_key: Option<String>,
    /// The App's installation, read from `GITHUB_APP_INSTALLATION_ID`. Without it, each
    /// organization's installation is looked up.
    #[env("GITHUB_APP_INSTALLATION_ID")]
    pub app_installation_id: Option<String>,
}

impl GitHubConfig {
    /// A GitHub App's installation on github.com, for [`Jit::build`](crate::Jit::build):
    /// the App's ID or client ID, its private key's PEM, and the installation's ID.
    ///
    /// The installation is required, so one App shared by many tenants only ever acts in the
    /// tenant's own installation, whatever organization a call names.
    #[must_use]
    pub fn app(
        app_id: impl ToString,
        private_key: impl Into<String>,
        installation_id: impl ToString,
    ) -> Self {
        Self {
            url: API_URL.to_owned(),
            token: None,
            app_id: Some(app_id.to_string()),
            app_private_key: Some(private_key.into()),
            app_installation_id: Some(installation_id.to_string()),
        }
    }

    /// The REST API, `https://HOST/api/v3` for GitHub Enterprise Server. The credentials are sent
    /// there, so never take it from a tenant unchecked.
    #[must_use]
    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }
}

impl fmt::Debug for GitHubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubConfig")
            .field("url", &self.url)
            .field("token", &http::redacted(&self.token))
            .field("app_id", &self.app_id)
            .field("app_private_key", &http::redacted(&self.app_private_key))
            .field("app_installation_id", &self.app_installation_id)
            .finish()
    }
}

/// GitHub's REST API, as a token or a GitHub App's installations.
///
/// An organization is a GitHub organization, a team is one of its teams by slug, and a user is a
/// login. A GitHub App signs a JSON Web Token with its private key and trades it for an
/// installation token per organization, kept until a minute before it expires.
pub struct GitHub {
    /// Whether `url` came at runtime and isn't the default, so it must stay public.
    public_only: bool,
    url: String,
    auth: Auth,
    tokens: Tokens,
}

enum Auth {
    Missing,
    Invalid(String),
    Token(String),
    App {
        id: String,
        key: Box<RsaKeyPair>,
        installation: Option<String>,
    },
}

impl GitHub {
    /// The operations GitHub supports: all of them.
    pub const CAPABILITIES: &[Operation] = &[
        Operation::Invite,
        Operation::RemoveMember,
        Operation::Members,
        Operation::PendingInvitations,
        Operation::CancelInvitation,
        Operation::Teams,
        Operation::CreateTeam,
        Operation::UpdateTeam,
        Operation::DeleteTeam,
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
        Operation::InviteToTeams,
        Operation::RepoInvitation,
        Operation::FailedInvitations,
        Operation::RepoInvitations,
        Operation::CancelRepoInvitation,
        Operation::CustomRoles,
        Operation::RolePermissions,
    ];

    /// Check `url`, unless it's GitHub's own, and keep to a public host from now on unless
    /// `local_hosts`: for credentials given at runtime.
    pub(crate) fn guard_host(&mut self, local_hosts: bool) -> Result<()> {
        if self.url != "https://api.github.com" {
            guard::check(&self.url, local_hosts)?;
            self.public_only = !local_hosts;
        }
        Ok(())
    }

    /// Why the configured credentials can't be used, when they can't.
    pub(crate) fn check(&self) -> Result<()> {
        match &self.auth {
            Auth::Missing => Err(Error::NotConfigured {
                provider: NAME.to_owned(),
                missing: MISSING,
            }),
            Auth::Invalid(message) => Err(Error::Invalid(message.clone())),
            Auth::Token(_) | Auth::App { .. } => Ok(()),
        }
    }

    /// The provider the configuration describes. An App takes precedence over a token.
    ///
    /// `url` isn't checked: it's for hosts configured from the environment. For a tenant's, use
    /// `Jit::build`.
    #[must_use]
    pub fn new(config: &GitHubConfig) -> Self {
        let auth = match (
            http::filled(&config.app_id),
            http::filled(&config.app_private_key),
            http::filled(&config.token),
        ) {
            (Some(id), Some(key), _) => match private_key(&key) {
                Ok(key) => Auth::App {
                    id,
                    key: Box::new(key),
                    installation: http::filled(&config.app_installation_id),
                },
                Err(message) => Auth::Invalid(message),
            },
            (_, _, Some(token)) => Auth::Token(token),
            _ => Auth::Missing,
        };

        Self {
            url: config.url.trim_end_matches('/').to_owned(),
            auth,
            tokens: Tokens::default(),
            public_only: false,
        }
    }

    /// GitHub's native permission for a shared one: `pull`, `triage`, `push`, `maintain` or
    /// `admin`, or a native one as it's written, such as `moderate` or a custom role.
    #[must_use]
    pub fn to_native(permission: &Permission) -> String {
        match permission {
            Permission::Read => "pull".to_owned(),
            Permission::Triage => "triage".to_owned(),
            Permission::Write => "push".to_owned(),
            Permission::Maintain => "maintain".to_owned(),
            Permission::Admin => "admin".to_owned(),
            Permission::Native(role) => role.clone(),
        }
    }

    /// The shared permission for a role GitHub reports, by its new or its old name.
    #[must_use]
    pub fn from_native(role: &str) -> Permission {
        match role {
            "read" | "pull" => Permission::Read,
            "triage" => Permission::Triage,
            "write" | "push" => Permission::Write,
            "maintain" => Permission::Maintain,
            "admin" => Permission::Admin,
            other => Permission::Native(other.to_owned()),
        }
    }

    /// Where a permission ranks on GitHub: the shared levels, with `moderate` between triage and
    /// write. A custom role doesn't rank, as its name doesn't say which role it adds to.
    fn rank(permission: &Permission) -> Option<u8> {
        match permission {
            Permission::Native(role) if role == "moderate" => Some(25),
            permission => permission.rank().map(|rank| rank * 10),
        }
    }

    fn request(&self, token: &str, method: Method, path: &str) -> PendingRequest {
        let request = client::base_url(&self.url)
            .request(method, path)
            .token(token)
            .accept("application/vnd.github+json")
            .header("x-github-api-version", API_VERSION);
        guard::pin(request, self.public_only)
    }

    /// A request in `org` with these path parameters.
    async fn api(
        &self,
        org: &str,
        method: Method,
        path: &str,
        parameters: &[(&str, &str)],
    ) -> Result<PendingRequest> {
        let token = self.token(org).await?;
        Ok(self
            .request(&token, method, path)
            .url_parameters(parameters.to_vec()))
    }

    /// Every page of a list in `org`.
    async fn list<T: serde::de::DeserializeOwned>(
        &self,
        org: &str,
        path: &str,
        parameters: &[(&str, &str)],
        query: &[(&str, &str)],
    ) -> Result<Vec<T>> {
        let token = self.token(org).await?;
        let first = self
            .request(&token, Method::GET, path)
            .url_parameters(parameters.to_vec())
            .query(query.to_vec())
            .query([("per_page", "100")]);
        http::pages(NAME, first, |response| {
            http::next_link(response).map(|url| self.request(&token, Method::GET, &url))
        })
        .await
    }

    /// The token for requests in `org`: the configured one, or the App installation's.
    async fn token(&self, org: &str) -> Result<String> {
        let (id, key, installation) = match &self.auth {
            Auth::Token(token) => return Ok(token.clone()),
            Auth::Missing => {
                return Err(Error::NotConfigured {
                    provider: NAME.to_owned(),
                    missing: MISSING,
                });
            }
            Auth::Invalid(message) => return Err(Error::Invalid(message.clone())),
            Auth::App {
                id,
                key,
                installation,
            } => (id, key, installation),
        };
        let cache = installation.as_deref().unwrap_or(org);
        if let Some(token) = self.tokens.get(cache) {
            return Ok(token);
        }

        let jwt = jwt(id, key)?;
        let installation = match installation {
            Some(installation) => installation.clone(),
            None => {
                let found: Value = http::json(
                    NAME,
                    self.request(&jwt, Method::GET, "/orgs/{org}/installation")
                        .url_parameters([("org", org)]),
                )
                .await?;
                found["id"].to_string()
            }
        };
        #[derive(Deserialize)]
        struct Issued {
            token: String,
            expires_at: Timestamp,
        }
        let issued: Issued = http::json(
            NAME,
            self.request(
                &jwt,
                Method::POST,
                "/app/installations/{installation}/access_tokens",
            )
            .url_parameters([("installation", installation.as_str())]),
        )
        .await?;
        self.tokens.put(cache, &issued.token, issued.expires_at);
        tracing::debug!(org, installation, "Issued a GitHub App installation token");

        Ok(issued.token)
    }

    async fn send_invitation(
        &self,
        org: &str,
        invitee: &Invitee,
        role: &Permission,
        team_ids: Vec<Value>,
    ) -> Result<Invitation> {
        let role = match role {
            Permission::Admin => "admin",
            Permission::Native(role) => role,
            _ => "direct_member",
        };
        let mut body = match invitee {
            Invitee::Email(email) => json!({ "email": http::email(email)?, "role": role }),
            Invitee::Id(id) => json!({
                "invitee_id": id.parse::<i64>().map_err(|_| Error::Invalid(format!("`{id}` isn't a GitHub user ID")))?,
                "role": role,
            }),
            Invitee::Username(login) => {
                json!({ "invitee_id": self.user_id(org, login).await?, "role": role })
            }
        };
        let request = self
            .api(
                org,
                Method::POST,
                "/orgs/{org}/invitations",
                &[("org", org)],
            )
            .await?;
        if !team_ids.is_empty() {
            body["team_ids"] = Value::Array(team_ids);
        }
        let request = request.json(body);
        match http::send(NAME, request).await {
            Ok(response) => {
                let request_id = http::request_id(&response);
                Ok(invitation(&http::decode(NAME, &response)?, request_id))
            }
            Err(error) if http::already(&error) => Ok(Invitation {
                id: None,
                invitee: invitee.to_string(),
                role: Some(role.to_owned()),
                failed_reason: None,
                request_id: None,
            }),
            Err(error) => Err(error),
        }
    }

    async fn pending_repo_invitations(&self, org: &str, repo: &str) -> Result<Vec<Value>> {
        self.list(
            org,
            "/repos/{owner}/{repo}/invitations",
            &[("owner", org), ("repo", repo)],
            &[],
        )
        .await
    }

    async fn app_health(&self, org: &str, jwt: &str, installation: Option<&str>) -> Result<Health> {
        let request = match installation {
            Some(installation) => self
                .request(jwt, Method::GET, "/app/installations/{installation}")
                .url_parameters([("installation", installation)]),
            None => self
                .request(jwt, Method::GET, "/orgs/{org}/installation")
                .url_parameters([("org", org)]),
        };
        let found: Value = http::json(NAME, request).await?;
        let account = http::text(&found["account"]["login"]);
        let permissions = &found["permissions"];
        let mut problems = Vec::new();
        if !account.eq_ignore_ascii_case(org) {
            problems.push(format!(
                "the installation is on `{account}`, not on `{org}`: use {org}'s installation"
            ));
        }
        if !found["suspended_at"].is_null() {
            problems.push("the installation is suspended".to_owned());
        }
        for needed in ["members", "administration"] {
            if !matches!(permissions[needed].as_str(), Some("write" | "admin")) {
                problems.push(format!("the App lacks the `{needed}: write` permission"));
            }
        }
        Ok(Health {
            account,
            permissions: permissions
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, access)| format!("{name}:{}", http::text(access)))
                .collect(),
            expires_on: None,
            problems,
        })
    }

    /// A classic token says what its scopes are. A fine-grained one doesn't, so only whether it
    /// sees the organization is checked.
    async fn token_health(&self, org: &str) -> Result<Health> {
        let user = self.api(org, Method::GET, "/user", &[]).await?;
        let answer = http::send(NAME, user).await?;
        let account = http::text(&http::decode::<Value>(NAME, &answer)?["login"]);
        let scopes: Option<Vec<String>> = answer.header("x-oauth-scopes").map(|scopes| {
            scopes
                .split(',')
                .map(|scope| scope.trim().to_owned())
                .filter(|scope| !scope.is_empty())
                .collect()
        });
        self.get(org, "/orgs/{org}", &[("org", org)]).await?;
        let problems = scopes
            .iter()
            .flat_map(|scopes| {
                ["admin:org", "repo"]
                    .into_iter()
                    .filter(|needed| !scopes.iter().any(|scope| scope == needed))
            })
            .map(|needed| format!("the token lacks the `{needed}` scope"))
            .collect();
        Ok(Health {
            account,
            permissions: scopes.unwrap_or_default(),
            expires_on: None,
            problems,
        })
    }

    async fn get(&self, org: &str, path: &str, parameters: &[(&str, &str)]) -> Result<Value> {
        http::json(NAME, self.api(org, Method::GET, path, parameters).await?).await
    }

    /// The user's role in the team, or their invitation to it, and `None` when they're not in it.
    async fn team_role(&self, org: &str, team: &str, user: &str) -> Result<Option<String>> {
        let membership = self
            .get(
                org,
                "/orgs/{org}/teams/{team}/memberships/{user}",
                &[("org", org), ("team", team), ("user", user)],
            )
            .await;
        match membership {
            Ok(membership) => Ok(membership["role"].as_str().map(str::to_owned)),
            Err(error) if error.is_status(404) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn still_has(&self, org: &str, repo: &str, subject: &Subject) -> Result<bool> {
        Ok(RepoAccess::lists(
            &self.repo_access(org, repo).await?,
            subject,
        ))
    }

    async fn user_id(&self, org: &str, login: &str) -> Result<Value> {
        let user = self.get(org, "/users/{login}", &[("login", login)]).await?;
        Ok(user["id"].clone())
    }

    /// What GitHub knows by this name now, which may not be what had it before.
    async fn look_up(&self, org: &str, named: &Named) -> Result<Value> {
        match named {
            Named::Repo(repo) => {
                self.get(
                    org,
                    "/repos/{owner}/{repo}",
                    &[("owner", org), ("repo", repo)],
                )
                .await
            }
            Named::Team(team) | Named::Subject(Subject::Team(team)) => {
                self.get(
                    org,
                    "/orgs/{org}/teams/{team}",
                    &[("org", org), ("team", team)],
                )
                .await
            }
            Named::Subject(Subject::User(login)) => {
                self.get(org, "/users/{login}", &[("login", login)]).await
            }
        }
    }
}

/// An RSA private key from PEM, in PKCS #1 as GitHub issues it or PKCS #8, or from a `.pem` file.
fn private_key(value: &str) -> Result<RsaKeyPair, String> {
    let pem = if value.contains("-----BEGIN") {
        value.replace("\\n", "\n")
    } else {
        std::fs::read_to_string(value.trim())
            .map_err(|error| {
                format!(
                    "GITHUB_APP_PRIVATE_KEY can't be read: {error}. Set it to the PEM, or to the path of a readable .pem file"
                )
            })?
    };
    let invalid = |reason: &str| {
        format!(
            "the GitHub App's private key isn't an RSA private key: {reason}. Generate a new one in the App's settings and pass its whole PEM"
        )
    };
    let pkcs1 = pem.contains("BEGIN RSA PRIVATE KEY");
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .flat_map(|line| line.chars().filter(|char| !char.is_whitespace()))
        .collect();
    let der = STANDARD
        .decode(body)
        .map_err(|_| invalid("its PEM isn't base64"))?;
    let key = if pkcs1 {
        RsaKeyPair::from_der(&der)
    } else {
        RsaKeyPair::from_pkcs8(&der)
    };
    key.map_err(|rejected| invalid(&rejected.to_string()))
}

/// The App's JSON Web Token: issued a minute ago, for clock drift, and valid for nine minutes, as
/// GitHub allows at most ten.
fn jwt(app: &str, key: &RsaKeyPair) -> Result<String> {
    let now = laravel::now().timestamp().as_second();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD
        .encode(json!({ "iat": now - 60, "exp": now + 540, "iss": app }).to_string());
    let message = format!("{header}.{claims}");
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        message.as_bytes(),
        &mut signature,
    )
    .map_err(|_| Error::Invalid("the GitHub App's JSON Web Token couldn't be signed".to_owned()))?;

    Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

fn team(value: &Value) -> Team {
    Team {
        id: http::text(&value["id"]),
        slug: http::text(&value["slug"]),
        name: http::text(&value["name"]),
        description: http::optional(&value["description"]),
    }
}

fn invitation(value: &Value, request_id: Option<String>) -> Invitation {
    Invitation {
        id: Some(http::text(&value["id"])),
        invitee: value["login"]
            .as_str()
            .or_else(|| value["email"].as_str())
            .unwrap_or_default()
            .to_owned(),
        role: value["role"].as_str().map(str::to_owned),
        failed_reason: http::optional(&value["failed_reason"]),
        request_id,
    }
}

#[async_trait]
impl Provider for GitHub {
    fn name(&self) -> &str {
        NAME
    }

    fn capabilities(&self) -> &[Operation] {
        Self::CAPABILITIES
    }

    fn covers(&self, held: &Permission, wanted: &Permission) -> bool {
        match (Self::rank(held), Self::rank(wanted)) {
            (Some(held), Some(wanted)) => held >= wanted,
            // A custom role adds to Read, Triage, Write or Maintain, so Admin has all of it, and
            // it has all of Read...
            _ => held.covers(wanted) || *held == Permission::Admin || *wanted == Permission::Read,
        }
    }

    fn parse_permission(&self, name: &str) -> Permission {
        Self::from_native(name)
    }

    fn host(&self) -> &str {
        &self.url
    }

    async fn identify(&self, org: &str, named: &Named) -> Result<Option<String>> {
        http::id(NAME, &self.look_up(org, named).await?).map(Some)
    }

    async fn current_name(&self, org: &str, named: &Named, id: &str) -> Result<String> {
        if let Named::Subject(Subject::User(_)) = named {
            let user = self.get(org, "/user/{id}", &[("id", id)]).await?;
            return Ok(http::text(&user["login"]));
        }
        let field = if matches!(named, Named::Repo(_)) {
            "name"
        } else {
            "slug"
        };
        match self.look_up(org, named).await {
            Ok(found) if http::id(NAME, &found)? == id => return Ok(http::text(&found[field])),
            // Another has the name now, or none has...
            Ok(_) => {}
            Err(error) if error.is_status(404) || error.is_status(301) => {}
            Err(error) => return Err(error),
        }
        let moved = || {
            Error::Invalid(format!(
                "`{}` isn't in {org} under any name the credentials can see",
                named.name()
            ))
        };
        if let Named::Repo(_) = named {
            // Where GitHub redirects a renamed repository's requests to.
            let repo = self.get(org, "/repositories/{id}", &[("id", id)]).await?;
            return if http::text(&repo["owner"]["login"]).eq_ignore_ascii_case(org) {
                Ok(http::text(&repo["name"]))
            } else {
                Err(moved())
            };
        }
        self.teams(org)
            .await?
            .into_iter()
            .find(|team| team.id == id)
            .map(|team| team.slug)
            .ok_or_else(moved)
    }

    async fn invite(&self, org: &str, invitee: &Invitee, role: &Permission) -> Result<Invitation> {
        self.send_invitation(org, invitee, role, Vec::new()).await
    }

    async fn invite_to_teams(
        &self,
        org: &str,
        invitee: &Invitee,
        role: &Permission,
        teams: &[&str],
    ) -> Result<Invitation> {
        let mut ids = Vec::with_capacity(teams.len());
        for team in teams {
            let found = self.look_up(org, &Named::Team((*team).to_owned())).await?;
            ids.push(found["id"].clone());
        }
        self.send_invitation(org, invitee, role, ids).await
    }

    async fn repo_invitation(
        &self,
        org: &str,
        repo: &str,
        invitation: &str,
        user: &str,
    ) -> Result<InvitationStatus> {
        // Listed first, so one accepted meanwhile shows as access below...
        let invitations = self.pending_repo_invitations(org, repo).await?;
        if let Some(pending) = invitations
            .iter()
            .find(|pending| http::text(&pending["id"]) == invitation)
        {
            return Ok(if pending["expired"] == true {
                InvitationStatus::Expired
            } else {
                InvitationStatus::Pending
            });
        }
        let user = Subject::User(user.to_owned());
        Ok(if self.still_has(org, repo, &user).await? {
            InvitationStatus::Accepted
        } else {
            InvitationStatus::Cancelled
        })
    }

    async fn failed_invitations(&self, org: &str) -> Result<Vec<Invitation>> {
        let failed: Vec<Value> = self
            .list(org, "/orgs/{org}/failed_invitations", &[("org", org)], &[])
            .await?;
        Ok(failed.iter().map(|value| invitation(value, None)).collect())
    }

    async fn repo_invitations(&self, org: &str, repo: &str) -> Result<Vec<Invitation>> {
        Ok(self
            .pending_repo_invitations(org, repo)
            .await?
            .iter()
            .map(|pending| Invitation {
                id: Some(http::text(&pending["id"])),
                invitee: http::text(&pending["invitee"]["login"]),
                role: http::optional(&pending["permissions"]),
                failed_reason: (pending["expired"] == true).then(|| "expired".to_owned()),
                request_id: None,
            })
            .collect())
    }

    async fn cancel_repo_invitation(
        &self,
        org: &str,
        repo: &str,
        invitation: &str,
    ) -> Result<Receipt> {
        let request = self
            .api(
                org,
                Method::DELETE,
                "/repos/{owner}/{repo}/invitations/{invitation}",
                &[("owner", org), ("repo", repo), ("invitation", invitation)],
            )
            .await?;
        http::gone(http::send(NAME, request).await, async {
            let pending = self.pending_repo_invitations(org, repo).await?;
            Ok(pending
                .iter()
                .any(|pending| http::text(&pending["id"]) == invitation))
        })
        .await
    }

    /// GitHub Enterprise Cloud's custom repository roles. Granting one is granting its name.
    async fn custom_roles(&self, org: &str) -> Result<Vec<CustomRole>> {
        let found = self
            .get(org, "/orgs/{org}/custom-repository-roles", &[("org", org)])
            .await?;
        Ok(found["custom_roles"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|role| CustomRole {
                id: http::text(&role["id"]),
                name: http::text(&role["name"]),
                description: http::optional(&role["description"]),
                base: Self::from_native(&http::text(&role["base_role"])),
                permissions: role["permissions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(http::text)
                    .collect(),
                permission: Permission::Native(http::text(&role["name"])),
            })
            .collect())
    }

    async fn role_permissions(&self, org: &str) -> Result<RolePermissions> {
        let mut found = RolePermissions::default();
        for (path, organization) in [
            ("/orgs/{org}/repository-fine-grained-permissions", false),
            ("/orgs/{org}/organization-fine-grained-permissions", true),
        ] {
            let request = self.api(org, Method::GET, path, &[("org", org)]).await?;
            match http::json::<Vec<Value>>(NAME, request).await {
                Ok(listed) => found
                    .items
                    .extend(listed.iter().map(|permission| RolePermission {
                        name: http::text(&permission["name"]),
                        description: http::optional(&permission["description"]),
                        organization,
                    })),
                Err(error) => match found.failed.take() {
                    // Neither could be read...
                    Some(first) => return Err(first.error),
                    None => {
                        found.failed = Some(FailedList {
                            organization,
                            error,
                        });
                    }
                },
            }
        }
        Ok(found)
    }

    async fn repositories(&self, org: &str, cursor: Option<&str>) -> Result<Page<Repository>> {
        let page = http::page(cursor)?;
        let request = self
            .api(org, Method::GET, "/orgs/{org}/repos", &[("org", org)])
            .await?
            .query([("per_page", "100"), ("sort", "full_name")])
            .query([("page", page)]);
        let answer = http::send(NAME, request).await?;
        let repos = http::decode::<Vec<Value>>(NAME, &answer)?
            .iter()
            .map(|repo| Repository {
                id: http::text(&repo["id"]),
                org: org.to_owned(),
                name: http::text(&repo["name"]),
                description: http::optional(&repo["description"]),
                private: repo["private"] == true,
                archived: repo["archived"] == true,
            })
            .collect();
        Ok(http::paged(repos, page, http::next_link(&answer).is_some()))
    }

    /// GitHub only searches the addresses people made public on their profiles, and each match's
    /// profile is read to check it.
    async fn find_user(&self, org: &str, email: &str) -> Result<Option<Member>> {
        let email = http::email(email)?;
        let request = self
            .api(org, Method::GET, "/search/users", &[])
            .await?
            .redact_url()
            .query([("q", format!(r#""{email}" in:email"#))])
            .query([("per_page", "10")]);
        let found: Value = http::json(NAME, request).await?;
        for user in found["items"].as_array().into_iter().flatten().take(10) {
            let login = http::text(&user["login"]);
            let profile = self
                .get(org, "/users/{login}", &[("login", &login)])
                .await?;
            if profile["email"]
                .as_str()
                .is_some_and(|public| public.eq_ignore_ascii_case(email))
            {
                return Ok(Some(Member {
                    id: http::text(&profile["id"]),
                    name: Some(login.clone()),
                    username: login,
                    role: None,
                }));
            }
        }
        Ok(None)
    }

    async fn health(&self, org: &str) -> Result<Health> {
        match &self.auth {
            Auth::App {
                id,
                key,
                installation,
            } => {
                self.app_health(org, &jwt(id, key)?, installation.as_deref())
                    .await
            }
            _ => self.token_health(org).await,
        }
    }

    /// Takes an invitation they haven't accepted back too, unless it went to an email address.
    async fn remove_member(&self, org: &str, user: &str) -> Result<Receipt> {
        let request = self
            .api(
                org,
                Method::DELETE,
                "/orgs/{org}/memberships/{user}",
                &[("org", org), ("user", user)],
            )
            .await?;
        http::gone(http::send(NAME, request).await, async {
            Ok(Member::lists(&self.members(org).await?, user))
        })
        .await
    }

    async fn members(&self, org: &str) -> Result<Vec<Member>> {
        let members: Vec<Value> = self
            .list(org, "/orgs/{org}/members", &[("org", org)], &[])
            .await?;
        Ok(members
            .iter()
            .map(|member| Member {
                id: http::text(&member["id"]),
                username: http::text(&member["login"]),
                name: http::optional(&member["login"]),
                role: None,
            })
            .collect())
    }

    async fn pending_invitations(&self, org: &str) -> Result<Vec<Invitation>> {
        let invitations: Vec<Value> = self
            .list(org, "/orgs/{org}/invitations", &[("org", org)], &[])
            .await?;
        Ok(invitations
            .iter()
            .map(|value| invitation(value, None))
            .collect())
    }

    async fn cancel_invitation(&self, org: &str, invitation: &str) -> Result<Receipt> {
        let request = self
            .api(
                org,
                Method::DELETE,
                "/orgs/{org}/invitations/{invitation}",
                &[("org", org), ("invitation", invitation)],
            )
            .await?;
        http::gone(http::send(NAME, request).await, async {
            let pending = self.pending_invitations(org).await?;
            Ok(pending
                .iter()
                .any(|pending| pending.id.as_deref() == Some(invitation)))
        })
        .await
    }

    async fn teams(&self, org: &str) -> Result<Vec<Team>> {
        let teams: Vec<Value> = self
            .list(org, "/orgs/{org}/teams", &[("org", org)], &[])
            .await?;
        Ok(teams.iter().map(team).collect())
    }

    /// A team nested under another is sent with the parent's ID, which GitHub takes rather than
    /// its slug.
    async fn create_team(&self, org: &str, spec: &TeamSpec) -> Result<Team> {
        let parent = match &spec.parent {
            Some(parent) => self.look_up(org, &Named::Team(parent.clone())).await?["id"].clone(),
            None => Value::Null,
        };
        let request = self
            .api(org, Method::POST, "/orgs/{org}/teams", &[("org", org)])
            .await?
            .json(http::without_nulls(json!({
                "name": spec.name,
                "description": spec.description,
                "privacy": "closed",
                "parent_team_id": parent,
            })));
        Ok(team(&http::json(NAME, request).await?))
    }

    async fn update_team(&self, org: &str, slug: &str, changes: &TeamSpec) -> Result<Team> {
        let request = self
            .api(
                org,
                Method::PATCH,
                "/orgs/{org}/teams/{team}",
                &[("org", org), ("team", slug)],
            )
            .await?
            .json(http::without_nulls(
                json!({ "name": changes.name, "description": changes.description }),
            ));
        Ok(team(&http::json(NAME, request).await?))
    }

    async fn delete_team(&self, org: &str, slug: &str) -> Result<Receipt> {
        let request = self
            .api(
                org,
                Method::DELETE,
                "/orgs/{org}/teams/{team}",
                &[("org", org), ("team", slug)],
            )
            .await?;
        http::gone(http::send(NAME, request).await, async {
            Ok(self.teams(org).await?.iter().any(|team| team.slug == slug))
        })
        .await
    }

    /// The team's direct members, maintainers first. Members who belong through a child team
    /// are left out, when GitHub says which they are.
    async fn team_members(&self, org: &str, slug: &str) -> Result<Vec<Member>> {
        let mut members = Vec::new();
        for role in [TeamRole::Maintainer, TeamRole::Member] {
            let listed: Vec<Value> = self
                .list(
                    org,
                    "/orgs/{org}/teams/{team}/members",
                    &[("org", org), ("team", slug)],
                    &[("role", &role.to_string())],
                )
                .await?;
            members.extend(
                listed
                    .iter()
                    .filter(|member| member["inherited"] != true)
                    .map(|member| Member {
                        id: http::text(&member["id"]),
                        username: http::text(&member["login"]),
                        name: http::optional(&member["login"]),
                        role: Some(role.to_string()),
                    }),
            );
        }
        Ok(members)
    }

    /// Only a member of the organization: GitHub would invite anyone else to all of it, and
    /// leaving the team wouldn't take that back. [`invite`](Provider::invite) them first.
    async fn add_team_member(
        &self,
        org: &str,
        slug: &str,
        user: &str,
        role: TeamRole,
    ) -> Result<Receipt> {
        let membership = self
            .get(
                org,
                "/orgs/{org}/memberships/{user}",
                &[("org", org), ("user", user)],
            )
            .await;
        match membership {
            Ok(membership) if membership["state"] == "active" => {}
            Err(error) if !error.is_status(404) => return Err(error),
            _ => {
                return Err(Error::Invalid(format!(
                    "`{user}` isn't a member of {org}, and adding them to a team would invite them to all of it: use `invite` first"
                )));
            }
        }
        let had = self.team_role(org, slug, user).await;
        let request = self
            .api(
                org,
                Method::PUT,
                "/orgs/{org}/teams/{team}/memberships/{user}",
                &[("org", org), ("team", slug), ("user", user)],
            )
            .await?
            .json(json!({ "role": role.to_string() }));
        let response = http::send(NAME, request).await?;
        Ok(Receipt {
            already: had.is_ok_and(|had| had.is_some_and(|had| had == role.to_string())),
            ..http::receipt(&response, None)
        })
    }

    async fn remove_team_member(&self, org: &str, slug: &str, user: &str) -> Result<Receipt> {
        let had = self.team_role(org, slug, user).await;
        let request = self
            .api(
                org,
                Method::DELETE,
                "/orgs/{org}/teams/{team}/memberships/{user}",
                &[("org", org), ("team", slug), ("user", user)],
            )
            .await?;
        let mut receipt = http::gone(http::send(NAME, request).await, async {
            Ok(Member::lists(&self.team_members(org, slug).await?, user))
        })
        .await?;
        receipt.already |= had.is_ok_and(|had| had.is_none());
        Ok(receipt)
    }

    /// Direct collaborators and teams. GitHub reports a collaborator's highest role from every
    /// source, so one who also has access through a team shows that team's role if it's higher.
    async fn repo_access(&self, org: &str, repo: &str) -> Result<Vec<RepoAccess>> {
        let parameters = [("owner", org), ("repo", repo)];
        let users: Vec<Value> = self
            .list(
                org,
                "/repos/{owner}/{repo}/collaborators",
                &parameters,
                &[("affiliation", "direct")],
            )
            .await?;
        let teams: Vec<Value> = self
            .list(org, "/repos/{owner}/{repo}/teams", &parameters, &[])
            .await?;
        Ok(users
            .iter()
            .map(|user| RepoAccess {
                id: Some(http::text(&user["id"])),
                subject: Subject::User(http::text(&user["login"])),
                permission: Self::from_native(&http::text(&user["role_name"])),
            })
            .chain(teams.iter().map(|team| RepoAccess {
                id: Some(http::text(&team["id"])),
                subject: Subject::Team(http::text(&team["slug"])),
                permission: Self::from_native(&http::text(&team["permission"])),
            }))
            .collect())
    }

    /// A user outside the organization gets an invitation to the repository, whose ID the
    /// receipt holds, and has access once they accept it.
    async fn grant_repo(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
    ) -> Result<Receipt> {
        let (path, parameters) = match subject {
            Subject::User(user) => (
                "/repos/{owner}/{repo}/collaborators/{user}",
                vec![("owner", org), ("repo", repo), ("user", user.as_str())],
            ),
            Subject::Team(team) => (
                "/orgs/{org}/teams/{team}/repos/{owner}/{repo}",
                vec![
                    ("org", org),
                    ("team", team.as_str()),
                    ("owner", org),
                    ("repo", repo),
                ],
            ),
        };
        let had = self.repo_access(org, repo).await;
        let native = Self::to_native(permission);
        let request = self
            .api(org, Method::PUT, path, &parameters)
            .await?
            .json(json!({ "permission": &native }));
        let response = http::send(NAME, request).await?;
        let invitation = (response.status == 201)
            .then(|| http::decode::<Value>(NAME, &response).map(|body| http::text(&body["id"])))
            .transpose()?;
        let already = invitation.is_none()
            && had.is_ok_and(|had| {
                RepoAccess::of(&had, subject) == Some(&Self::from_native(&native))
            });
        Ok(Receipt {
            already,
            ..http::receipt(&response, invitation)
        })
    }

    /// Removing a user also withdraws the repository invitations they haven't accepted, first, so
    /// one they accept meanwhile is removed as access.
    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        let had = self.repo_access(org, repo).await;
        let unlisted = had.is_ok_and(|had| !RepoAccess::lists(&had, subject));
        let user = match subject {
            Subject::Team(team) => {
                let request = self
                    .api(
                        org,
                        Method::DELETE,
                        "/orgs/{org}/teams/{team}/repos/{owner}/{repo}",
                        &[("org", org), ("team", team), ("owner", org), ("repo", repo)],
                    )
                    .await?;
                let mut receipt = http::gone(
                    http::send(NAME, request).await,
                    self.still_has(org, repo, subject),
                )
                .await?;
                receipt.already |= unlisted;
                return Ok(receipt);
            }
            Subject::User(user) => user,
        };
        let mut invited = false;
        let invitations = self.pending_repo_invitations(org, repo).await?;
        for invitation in invitations.iter().filter(|invitation| {
            invitation["invitee"]["login"]
                .as_str()
                .is_some_and(|login| login.eq_ignore_ascii_case(user))
        }) {
            invited = true;
            let id = http::text(&invitation["id"]);
            let request = self
                .api(
                    org,
                    Method::DELETE,
                    "/repos/{owner}/{repo}/invitations/{invitation}",
                    &[("owner", org), ("repo", repo), ("invitation", &id)],
                )
                .await?;
            // A `404` is one they accepted or it ran out, and what they have goes next...
            http::gone(http::send(NAME, request).await, async { Ok(false) }).await?;
        }

        let request = self
            .api(
                org,
                Method::DELETE,
                "/repos/{owner}/{repo}/collaborators/{user}",
                &[("owner", org), ("repo", repo), ("user", user)],
            )
            .await?;
        let mut receipt = http::gone(
            http::send(NAME, request).await,
            self.still_has(org, repo, subject),
        )
        .await?;
        receipt.already = !invited && (receipt.already || unlisted);
        Ok(receipt)
    }

    async fn effective_access(
        &self,
        org: &str,
        repo: &str,
        user: &str,
    ) -> Result<Option<Permission>> {
        let request = self
            .api(
                org,
                Method::GET,
                "/repos/{owner}/{repo}/collaborators/{user}/permission",
                &[("owner", org), ("repo", repo), ("user", user)],
            )
            .await?;
        match http::json::<Value>(NAME, request).await {
            Ok(found) => Ok(found["role_name"]
                .as_str()
                .filter(|role| *role != "none")
                .map(Self::from_native)),
            Err(error) if error.is_status(404) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_map_both_ways() {
        for permission in Permission::SHARED {
            assert_eq!(
                GitHub::from_native(&GitHub::to_native(&permission)),
                permission
            );
        }
        assert_eq!(GitHub::to_native(&Permission::Write), "push");
        assert_eq!(GitHub::from_native("write"), Permission::Write);
        assert_eq!(GitHub::from_native("read"), Permission::Read);
        let moderate = Permission::Native("moderate".into());
        assert_eq!(GitHub::to_native(&moderate), "moderate");
        assert_eq!(GitHub::from_native("moderate"), moderate);
    }

    #[test]
    fn a_broken_private_key_is_reported() {
        let error = private_key(
            "-----BEGIN RSA PRIVATE KEY-----\nnot base64!\n-----END RSA PRIVATE KEY-----",
        )
        .err()
        .unwrap();
        assert!(error.contains("isn't an RSA private key"), "{error}");
        let error = private_key("/nowhere/app.pem").err().unwrap();
        assert!(error.contains("can't be read"), "{error}");
    }
}
