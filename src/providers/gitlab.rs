use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use laravel::config::Section;
use laravel::http::Method;
use laravel::http::client::{self, PendingRequest};
use laravel::time::civil::Date;
use serde_json::{Value, json};

use crate::http;
use crate::providers::guard;
use crate::{
    CustomRole, Error, Health, Invitation, Invitee, Member, Named, Operation, Page, Permission,
    Provider, Receipt, RepoAccess, Repository, Result, RolePermission, RolePermissions,
    RotatedToken, Subject, Team, TeamRole, TeamSpec,
};

const NAME: &str = "gitlab";

const MISSING: &str = "GITLAB_TOKEN, or pass GitLabConfig::token to Jit::build";

/// GitLab's roles by name, with their access levels.
const LEVELS: [(&str, u16); 7] = [
    ("minimal_access", 5),
    ("guest", 10),
    ("planner", 15),
    ("reporter", 20),
    ("security_manager", 25),
    ("developer", 30),
    ("maintainer", 40),
];

/// The GitLab provider's settings, read from the environment.
#[derive(Clone, Section)]
pub struct GitLabConfig {
    /// gitlab.com or a self-hosted GitLab, read from `GITLAB_URL`.
    #[env("GITLAB_URL", default = "https://gitlab.com")]
    pub url: String,
    /// A group, project or personal access token with the `api` scope, read from `GITLAB_TOKEN`.
    #[env("GITLAB_TOKEN")]
    pub token: Option<String>,
}

impl GitLabConfig {
    /// A group, project or personal access token on gitlab.com, for
    /// [`Jit::build`](crate::Jit::build).
    #[must_use]
    pub fn token(token: impl Into<String>) -> Self {
        Self {
            url: "https://gitlab.com".to_owned(),
            token: Some(token.into()),
        }
    }

    /// A self-hosted GitLab. The token is sent there, so never take it from a tenant unchecked.
    #[must_use]
    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }
}

impl fmt::Debug for GitLabConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitLabConfig")
            .field("url", &self.url)
            .field("token", &http::redacted(&self.token))
            .finish()
    }
}

/// GitLab's REST API v4, on gitlab.com or a self-hosted GitLab.
///
/// An organization is a group, by its full path, a team is a subgroup by its path within the
/// organization, and a repository is a project by its path within the organization. A user is a
/// username, or a numeric user ID. A team that a repository is shared with is a group's full
/// path.
pub struct GitLab {
    /// Whether `url` came at runtime and isn't the default, so it must stay public.
    public_only: bool,
    url: String,
    token: Option<String>,
    /// Whether the token was rotated, or may have been: GitLab revokes the new one too when the
    /// old one asks again.
    rotated: AtomicBool,
}

impl GitLab {
    /// The operations GitLab supports: all but Bitbucket's projects, and GitHub's repository
    /// invitations and invitations into several teams.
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
        Operation::AllRepositories,
        Operation::FindRepository,
        Operation::AllGroups,
        Operation::AddMember,
        Operation::GrantRepoUntil,
        Operation::InviteUntil,
        Operation::InviteToRepo,
        Operation::RepoInvitations,
        Operation::CancelRepoInvitation,
        Operation::CustomRoles,
        Operation::RolePermissions,
        Operation::RotateToken,
    ];

    /// Check `url`, unless it's GitLab's own, and keep to a public host from now on unless
    /// `local_hosts`: for credentials given at runtime.
    pub(crate) fn guard_host(&mut self, local_hosts: bool) -> Result<()> {
        if self.url != "https://gitlab.com/api/v4" {
            guard::check(&self.url, local_hosts)?;
            self.public_only = !local_hosts;
        }
        Ok(())
    }

    /// Why the configured credentials can't be used, when they can't.
    pub(crate) fn check(&self) -> Result<()> {
        self.request(Method::GET, "").map(drop)
    }

    /// The provider the configuration describes.
    ///
    /// `url` isn't checked: it's for hosts configured from the environment. For a tenant's, use
    /// `Jit::build`.
    #[must_use]
    pub fn new(config: &GitLabConfig) -> Self {
        Self {
            url: format!("{}/api/v4", config.url.trim_end_matches('/')),
            token: http::filled(&config.token),
            rotated: AtomicBool::new(false),
            public_only: false,
        }
    }

    /// GitLab's access level for a permission: Reporter (20) for read and triage, Developer (30)
    /// for write, Maintainer (40) for maintain and Owner (50) for admin. A native level is a
    /// role's name, as in `planner` or `security_manager`, or its number.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Invalid`] for a native level GitLab doesn't have.
    pub fn to_native(permission: &Permission) -> Result<u16> {
        Ok(match permission {
            Permission::Read | Permission::Triage => 20,
            Permission::Write => 30,
            Permission::Maintain => 40,
            Permission::Admin => 50,
            Permission::Native(name) => Self::custom(permission)
                .map(|(level, _)| level)
                .or_else(|| level_of(name))
                .ok_or_else(|| Error::Invalid(format!("GitLab has no role `{name}`")))?,
        })
    }

    /// The base level and member role ID of a custom role, written `developer:7`.
    fn custom(permission: &Permission) -> Option<(u16, u64)> {
        let Permission::Native(name) = permission else {
            return None;
        };
        let (base, id) = name.split_once(':')?;
        Some((level_of(base)?, id.parse().ok()?))
    }

    /// The permission that is the custom role `id` on the role of this level.
    fn custom_role(level: u16, id: u64) -> Permission {
        let base = LEVELS
            .iter()
            .find(|(_, known)| *known == level)
            .map_or_else(|| level.to_string(), |(role, _)| (*role).to_owned());
        Permission::Native(format!("{base}:{id}"))
    }

    /// The permission a member, or their effective access, has: their custom role when they have
    /// one.
    fn held_by(member: &Value) -> Permission {
        let level = level(&member["access_level"]);
        match member["member_role"]["id"].as_u64() {
            Some(id) => Self::custom_role(level, id),
            None => Self::from_native(level),
        }
    }

    /// The permission for an access level: the shared one it maps from, or the role's name.
    #[must_use]
    pub fn from_native(level: u16) -> Permission {
        match level {
            20 => Permission::Read,
            30 => Permission::Write,
            40 => Permission::Maintain,
            50 => Permission::Admin,
            level => Permission::Native(
                LEVELS
                    .iter()
                    .find(|(_, known)| *known == level)
                    .map_or_else(|| level.to_string(), |(role, _)| (*role).to_owned()),
            ),
        }
    }

    fn request(&self, method: Method, path: &str) -> Result<PendingRequest> {
        let token = self.token.as_deref().ok_or_else(|| Error::NotConfigured {
            provider: NAME.to_owned(),
            missing: MISSING,
        })?;
        let request = client::base_url(&self.url)
            .request(method, path)
            .token(token)
            .accept_json();
        Ok(guard::pin(request, self.public_only))
    }

    fn api(
        &self,
        method: Method,
        path: &str,
        parameters: &[(&str, &str)],
    ) -> Result<PendingRequest> {
        Ok(self
            .request(method, path)?
            .url_parameters(parameters.to_vec()))
    }

    /// Every page, by the `Link` header's next page, or else by `X-Next-Page`, which GitLab sends
    /// alone behind some proxies.
    async fn list(&self, path: &str, parameters: &[(&str, &str)]) -> Result<Vec<Value>> {
        let first = self
            .api(Method::GET, path, parameters)?
            .query([("per_page", "100")]);
        let link = self.request(Method::GET, "/")?;
        http::pages(NAME, first.clone(), |response| {
            match http::next_link(response) {
                Some(url) => Some(link.get(url)),
                None => response
                    .header("x-next-page")
                    .map(str::trim)
                    .filter(|page| !page.is_empty())
                    .map(|page| first.clone().query([("page", page)])),
            }
        })
        .await
    }

    async fn get(&self, path: &str, parameters: &[(&str, &str)]) -> Result<Value> {
        http::json(NAME, self.api(Method::GET, path, parameters)?).await
    }

    /// A user's ID: the number itself, or the ID of the user with this username.
    async fn user_id(&self, user: &str) -> Result<i64> {
        if let Ok(id) = user.parse() {
            return Ok(id);
        }
        let found: Vec<Value> = http::json(
            NAME,
            self.request(Method::GET, "/users")?
                .query([("username", user)]),
        )
        .await?;
        found
            .iter()
            .find(|found| {
                found["username"]
                    .as_str()
                    .is_some_and(|username| username.eq_ignore_ascii_case(user))
            })
            .and_then(|user| user["id"].as_i64())
            .ok_or_else(|| Error::Invalid(format!("GitLab has no user `{user}`")))
    }

    async fn group_id(&self, path: &str) -> Result<i64> {
        let group = self.get("/groups/{group}", &[("group", path)]).await?;
        group["id"]
            .as_i64()
            .ok_or_else(|| Error::Invalid(format!("GitLab's group `{path}` has no ID")))
    }

    /// Add a member to a group or project, or change the level of one who's there already.
    async fn upsert_member(
        &self,
        members: &str,
        id: &str,
        user: &str,
        role: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Receipt> {
        let user = self.user_id(user).await?;
        let added = self
            .api(
                Method::POST,
                &format!("/{members}/{{id}}/members"),
                &[("id", id)],
            )?
            .json(membership(json!({ "user_id": user }), role, expires_on)?);
        let mut already = false;
        let response = match http::send(NAME, added).await {
            Err(error) if error.is_status(409) => {
                let had = self
                    .get(
                        &format!("/{members}/{{id}}/members/{{user}}"),
                        &[("id", id), ("user", &user.to_string())],
                    )
                    .await;
                already = had.is_ok_and(|had| {
                    level(&had["access_level"]) == Self::to_native(role).unwrap_or_default()
                        && had["member_role"]["id"].as_u64() == Self::custom(role).map(|(_, id)| id)
                        && expires_on.is_none_or(|date| had["expires_at"] == date.to_string())
                });
                let changed = self
                    .api(
                        Method::PUT,
                        &format!("/{members}/{{id}}/members/{{user}}"),
                        &[("id", id), ("user", &user.to_string())],
                    )?
                    .json(membership(json!({}), role, expires_on)?);
                http::send(NAME, changed).await?
            }
            response => response?,
        };
        if response.status == 202 {
            return Err(queued());
        }
        Ok(Receipt {
            already,
            ..http::receipt(&response, None)
        })
    }

    /// A share keeps its expiry unless a new one is given: sharing again mustn't make temporary
    /// access permanent.
    async fn give_repo(
        &self,
        project: &str,
        subject: &Subject,
        permission: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Receipt> {
        let level = Self::to_native(permission)?;
        let group = match subject {
            Subject::User(user) => {
                return self
                    .upsert_member("projects", project, user, permission, expires_on)
                    .await;
            }
            Subject::Team(_) if Self::custom(permission).is_some() => {
                return Err(Error::Invalid(
                    "a custom role is given to users, not to a group a project is shared with"
                        .to_owned(),
                ));
            }
            Subject::Team(group) => self.group_id(group).await?,
        };
        let response = match self.share(project, group, level, expires_on).await {
            Err(error) if error.is_status(409) => {
                let shares = self.shares(project).await?;
                let before = shares.iter().find(|share| share.group == group);
                if before.is_some_and(|before| {
                    before.level == level
                        && expires_on.is_none_or(|date| before.expires_on == Some(date))
                }) {
                    return Ok(http::unchanged());
                }
                let expires_on = expires_on.or(before.and_then(|share| share.expires_on));
                self.unshare(project, group).await?;
                match self.share(project, group, level, expires_on).await {
                    Err(error) => {
                        if let Some(before) = before {
                            self.share(project, group, before.level, before.expires_on)
                                .await?;
                        }
                        return Err(error);
                    }
                    response => response?,
                }
            }
            response => response?,
        };
        Ok(http::receipt(&response, None))
    }

    /// Invite to a group or a project, which `place` says. Someone who's there or invited already
    /// is fine, unless they were to stay only until `expires_on`, which GitLab didn't set.
    async fn send_invitation(
        &self,
        place: &str,
        id: &str,
        invitee: &Invitee,
        role: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Invitation> {
        let to = match invitee {
            Invitee::Email(email) => json!({ "email": http::email(email)? }),
            Invitee::Id(user) | Invitee::Username(user) => {
                json!({ "user_id": self.user_id(user).await? })
            }
        };
        let request = self
            .api(
                Method::POST,
                &format!("/{place}/{{id}}/invitations"),
                &[("id", id)],
            )?
            .json(membership(to, role, expires_on)?);
        let response = http::send(NAME, request).await?;
        let answer: Value = http::decode(NAME, &response)?;
        let invited = Invitation {
            id: match invitee {
                Invitee::Email(email) => Some(email.clone()),
                _ => None,
            },
            invitee: invitee.to_string(),
            role: Some(self.parse_permission(&role.to_string()).to_string()),
            failed_reason: None,
            request_id: http::request_id(&response),
        };
        if answer["queued_users"]
            .as_object()
            .is_some_and(|users| !users.is_empty())
        {
            return Err(queued());
        }
        // GitLab answers `201` with `"status": "error"` and a message for each invitee it refused...
        if answer["status"] != "error" {
            return Ok(invited);
        }
        let message = answer["message"].to_string();
        if message.contains("already") {
            return if expires_on.is_none() {
                Ok(Invitation {
                    id: None,
                    ..invited
                })
            } else {
                Err(Error::Conflict {
                    provider: NAME.to_owned(),
                    message: "they're a member or invited already, and their end date wasn't set"
                        .to_owned(),
                })
            };
        }
        Err(Error::Api {
            provider: NAME.to_owned(),
            status: response.status,
            message,
        })
    }

    async fn invitations(&self, place: &str, id: &str) -> Result<Vec<Invitation>> {
        let invitations = self
            .list(&format!("/{place}/{{id}}/invitations"), &[("id", id)])
            .await?;
        Ok(invitations
            .iter()
            .map(|invitation| Invitation {
                id: Some(http::text(&invitation["invite_email"])),
                invitee: http::text(&invitation["invite_email"]),
                role: Some(Self::from_native(level(&invitation["access_level"])).to_string()),
                failed_reason: None,
                request_id: None,
            })
            .collect())
    }

    async fn withdraw_invitation(&self, place: &str, id: &str, email: &str) -> Result<Receipt> {
        let request = self
            .api(
                Method::DELETE,
                &format!("/{place}/{{id}}/invitations/{{email}}"),
                &[("id", id), ("email", email)],
            )?
            .redact_url();
        http::gone(http::send(NAME, request).await, async {
            let pending = self.invitations(place, id).await?;
            Ok(pending
                .iter()
                .any(|pending| pending.invitee.eq_ignore_ascii_case(email)))
        })
        .await
    }

    async fn remove(&self, members: &str, id: &str, user: &str) -> Result<Receipt> {
        let user = self.user_id(user).await?.to_string();
        let request = self.api(
            Method::DELETE,
            &format!("/{members}/{{id}}/members/{{user}}"),
            &[("id", id), ("user", &user)],
        )?;
        http::gone(http::send(NAME, request).await, async {
            let left = self
                .list(&format!("/{members}/{{id}}/members"), &[("id", id)])
                .await?;
            Ok(left.iter().any(|member| http::text(&member["id"]) == user))
        })
        .await
    }

    /// One page of a list, and whether there's another.
    async fn page(
        &self,
        path: &str,
        parameters: &[(&str, &str)],
        query: &[(&str, &str)],
        page: u32,
    ) -> Result<(Vec<Value>, bool)> {
        let request = self
            .api(Method::GET, path, parameters)?
            .query(query.to_vec())
            .query([("per_page", "100"), ("order_by", "path"), ("sort", "asc")])
            .query([("page", page)]);
        let answer = http::send(NAME, request).await?;
        let more = http::next_link(&answer).is_some()
            || answer
                .header("x-next-page")
                .is_some_and(|next| !next.trim().is_empty());
        Ok((http::decode(NAME, &answer)?, more))
    }

    /// The groups a project is shared with.
    async fn shares(&self, project: &str) -> Result<Vec<Share>> {
        let shared = self
            .get("/projects/{project}", &[("project", project)])
            .await?;
        Ok(shared["shared_with_groups"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|group| Share {
                group: group["group_id"].as_i64().unwrap_or_default(),
                path: http::text(&group["group_full_path"]),
                level: level(&group["group_access_level"]),
                expires_on: group["expires_at"]
                    .as_str()
                    .and_then(|date| date.parse().ok()),
            })
            .collect())
    }

    async fn share(
        &self,
        project: &str,
        group: i64,
        level: u16,
        expires_on: Option<Date>,
    ) -> Result<http::Answer> {
        let request = self
            .api(
                Method::POST,
                "/projects/{project}/share",
                &[("project", project)],
            )?
            .json(http::without_nulls(json!({
                "group_id": group,
                "group_access": level,
                "expires_at": expires_on.map(|date| date.to_string()),
            })));
        http::send(NAME, request).await
    }

    async fn unshare(&self, project: &str, group: i64) -> Result<Receipt> {
        let request = self.api(
            Method::DELETE,
            "/projects/{project}/share/{group}",
            &[("project", project), ("group", &group.to_string())],
        )?;
        http::gone(http::send(NAME, request).await, async {
            Ok(self
                .shares(project)
                .await?
                .iter()
                .any(|share| share.group == group))
        })
        .await
    }
}

/// GitLab holds a promotion to a paid role until an administrator approves it, where it's set up
/// so, and answers as if it were made.
fn queued() -> Error {
    Error::Invalid(
        "GitLab queued this for an administrator, so it gave no access: have them reject it under Role Promotions, or it's given once they approve it, and nothing here ends it"
            .to_owned(),
    )
}

/// The level of a role by its name, or its number.
fn level_of(name: &str) -> Option<u16> {
    LEVELS
        .iter()
        .chain(&[("owner", 50)])
        .find(|(role, _)| *role == name)
        .map(|(_, level)| *level)
        .or_else(|| {
            // GitLab has no level between Maintainer and Owner, or above it...
            name.parse()
                .ok()
                .filter(|level| matches!(level, 0..=40 | 50))
        })
}

/// A group a project is shared with.
struct Share {
    group: i64,
    path: String,
    level: u16,
    expires_on: Option<Date>,
}

/// A membership to add or change: its level, its custom role, and when GitLab is to end it, if
/// it is. GitLab removes a custom role that a change leaves out.
fn membership(mut body: Value, role: &Permission, expires_on: Option<Date>) -> Result<Value> {
    body["access_level"] = GitLab::to_native(role)?.into();
    if let Some((_, id)) = GitLab::custom(role) {
        body["member_role_id"] = id.into();
    }
    if let Some(date) = expires_on {
        body["expires_at"] = date.to_string().into();
    }
    Ok(body)
}

/// A project of `org`, from the listing, by its path within it.
fn repository(org: &str, project: &Value, name: String) -> Repository {
    Repository {
        id: http::text(&project["id"]),
        org: org.to_owned(),
        name,
        description: http::optional(&project["description"]),
        private: project["visibility"] != "public",
        archived: project["archived"] == true,
    }
}

/// A project found across the account, whose `org` is the first part of its path.
fn listed(project: &Value) -> Option<Repository> {
    let full = http::text(&project["path_with_namespace"]);
    let (org, name) = full.split_once('/')?;
    Some(repository(org, project, name.to_owned()))
}

/// A project's path within `org`, a group's full path.
fn within<'a>(org: &str, full: &'a str) -> Option<&'a str> {
    full.split_at_checked(org.len())
        .filter(|(group, _)| group.eq_ignore_ascii_case(org))
        .and_then(|(_, rest)| rest.strip_prefix('/'))
}

fn level(value: &Value) -> u16 {
    value
        .as_u64()
        .and_then(|level| level.try_into().ok())
        .unwrap_or(0)
}

fn path(org: &str, name: &str) -> String {
    format!("{org}/{name}")
}

/// A subgroup's path for its name: lowercase letters and digits, with dashes between words.
fn slug(name: &str) -> String {
    name.to_lowercase()
        .split(|char: char| !char.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn team(value: &Value) -> Team {
    Team {
        id: http::text(&value["id"]),
        slug: http::text(&value["path"]),
        name: http::text(&value["name"]),
        description: http::optional(&value["description"]),
    }
}

fn member(value: &Value, role: String) -> Member {
    Member {
        id: http::text(&value["id"]),
        username: http::text(&value["username"]),
        name: http::optional(&value["name"]),
        role: Some(role),
    }
}

#[async_trait]
impl Provider for GitLab {
    fn name(&self) -> &str {
        NAME
    }

    fn capabilities(&self) -> &[Operation] {
        Self::CAPABILITIES
    }

    fn covers(&self, held: &Permission, wanted: &Permission) -> bool {
        // Only the same custom role, or an owner, has all a custom role gives...
        if let Some(wanted) = Self::custom(wanted) {
            return Self::custom(held) == Some(wanted)
                || Self::to_native(held).is_ok_and(|l| l == 50);
        }
        match (Self::to_native(held), Self::to_native(wanted)) {
            (Ok(held), Ok(wanted)) => held >= wanted,
            _ => held.covers(wanted),
        }
    }

    fn lowers(&self, held: &Permission, wanted: &Permission) -> bool {
        // A plain role replaces theirs too, but only when it's higher, or `covers` says so...
        Self::custom(wanted)
            .is_some_and(|(base, _)| Self::to_native(held).is_ok_and(|held| held > base))
    }

    fn parse_permission(&self, name: &str) -> Permission {
        let native = Permission::from(name);
        if let Some((level, id)) = Self::custom(&native) {
            return Self::custom_role(level, id);
        }
        Self::to_native(&native).map_or(native, Self::from_native)
    }

    fn host(&self) -> &str {
        &self.url
    }

    async fn identify(&self, org: &str, named: &Named) -> Result<Option<String>> {
        let found = match named {
            Named::Repo(repo) => {
                self.get("/projects/{project}", &[("project", &path(org, repo))])
                    .await?
            }
            Named::Team(team) => {
                self.get("/groups/{group}", &[("group", &path(org, team))])
                    .await?
            }
            Named::Subject(Subject::Team(group)) => {
                self.get("/groups/{group}", &[("group", group)]).await?
            }
            Named::Subject(Subject::User(user)) => {
                return Ok(Some(self.user_id(user).await?.to_string()));
            }
        };
        http::id(NAME, &found).map(Some)
    }

    /// GitLab takes a user's or a group's ID in place of its name.
    async fn current_name(&self, org: &str, named: &Named, id: &str) -> Result<String> {
        let full = match named {
            Named::Subject(_) => return Ok(id.to_owned()),
            Named::Repo(_) => {
                self.get("/projects/{id}", &[("id", id)]).await?["path_with_namespace"].clone()
            }
            Named::Team(_) => self.get("/groups/{id}", &[("id", id)]).await?["full_path"].clone(),
        };
        within(org, &http::text(&full))
            .map(str::to_owned)
            .ok_or_else(|| Error::Invalid(format!("`{}` isn't in {org} anymore", named.name())))
    }

    /// An email address gets an invitation, which [`cancel_invitation`](Provider::cancel_invitation)
    /// withdraws by the address. A user GitLab knows joins at once.
    async fn invite(&self, org: &str, invitee: &Invitee, role: &Permission) -> Result<Invitation> {
        self.send_invitation("groups", org, invitee, role, None)
            .await
    }

    async fn invite_until(
        &self,
        org: &str,
        invitee: &Invitee,
        role: &Permission,
        expires_on: Date,
    ) -> Result<Invitation> {
        self.send_invitation("groups", org, invitee, role, Some(expires_on))
            .await
    }

    /// As [`invite`](Provider::invite), to a project.
    async fn invite_to_repo(
        &self,
        org: &str,
        repo: &str,
        invitee: &Invitee,
        permission: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Invitation> {
        let project = path(org, repo);
        self.send_invitation("projects", &project, invitee, permission, expires_on)
            .await
    }

    async fn repo_invitations(&self, org: &str, repo: &str) -> Result<Vec<Invitation>> {
        self.invitations("projects", &path(org, repo)).await
    }

    /// Withdraws the invitation sent to this email address. The address stays out of logs.
    async fn cancel_repo_invitation(&self, org: &str, repo: &str, email: &str) -> Result<Receipt> {
        self.withdraw_invitation("projects", &path(org, repo), email)
            .await
    }

    /// The group's custom member roles on gitlab.com, and a self-managed GitLab's own, which
    /// takes an administrator's token.
    async fn custom_roles(&self, org: &str) -> Result<Vec<CustomRole>> {
        let roles = if self.url == "https://gitlab.com/api/v4" {
            self.list("/groups/{group}/member_roles", &[("group", org)])
                .await?
        } else {
            self.list("/member_roles", &[]).await?
        };
        Ok(roles
            .iter()
            .filter_map(|role| {
                let id = role["id"].as_u64()?;
                let base = level(&role["base_access_level"]);
                Some(CustomRole {
                    id: id.to_string(),
                    name: http::text(&role["name"]),
                    description: http::optional(&role["description"]),
                    base: Self::from_native(base),
                    // Each permission is a field that says whether the role has it...
                    permissions: role
                        .as_object()
                        .into_iter()
                        .flatten()
                        .filter(|(_, held)| **held == true)
                        .map(|(name, _)| name.clone())
                        .collect(),
                    permission: Self::custom_role(base, id),
                })
            })
            .collect())
    }

    /// From GraphQL, the only API that lists them.
    async fn role_permissions(&self, _org: &str) -> Result<RolePermissions> {
        let url = format!("{}/graphql", self.url.trim_end_matches("/v4"));
        let request = self.request(Method::POST, &url)?.json(json!({
            "query": "query { memberRolePermissions { nodes { value description } } }"
        }));
        let answer = http::send(NAME, request).await?;
        let found: Value = http::decode(NAME, &answer)?;
        let Some(nodes) = found["data"]["memberRolePermissions"]["nodes"].as_array() else {
            return Err(Error::Api {
                provider: NAME.to_owned(),
                status: answer.status,
                message: "its GraphQL API answered no member role permissions".to_owned(),
            });
        };
        let items = nodes
            .iter()
            .map(|node| RolePermission {
                name: http::text(&node["value"]).to_lowercase(),
                description: http::optional(&node["description"]),
                organization: false,
            })
            .collect();
        Ok(RolePermissions {
            items,
            failed: None,
        })
    }

    /// Self-rotation, which the token needs the `api` or `self_rotate` scope for. GitLab revokes
    /// the whole family of tokens when a revoked one is rotated again, so this fails once it was
    /// rotated here, or may have been. Without `expires_on`, GitLab may give the new one a week.
    async fn rotate_token(
        &self,
        org: Option<&str>,
        expires_on: Option<Date>,
    ) -> Result<RotatedToken> {
        let request = match org {
            Some(group) => self.api(
                Method::POST,
                "/groups/{group}/access_tokens/self/rotate",
                &[("group", group)],
            )?,
            None => self.request(Method::POST, "/personal_access_tokens/self/rotate")?,
        }
        .json(http::without_nulls(
            json!({ "expires_at": expires_on.map(|date| date.to_string()) }),
        ));
        if self.rotated.swap(true, Ordering::SeqCst) {
            return Err(Error::Invalid(
                "this token was rotated already, or may have been, and asking again would have GitLab revoke the new one too: use the new one, or make another on GitLab"
                    .to_owned(),
            ));
        }
        let answer = http::send_once(NAME, request).await.inspect_err(|error| {
            if error.refused() || error.is_status(503) {
                self.rotated.store(false, Ordering::SeqCst);
            }
        })?;
        let rotated: Value = http::decode(NAME, &answer)?;
        let token = http::optional(&rotated["token"]).ok_or_else(|| Error::Api {
            provider: NAME.to_owned(),
            status: answer.status,
            message: "its answer has no token".to_owned(),
        })?;
        Ok(RotatedToken {
            token,
            expires_on: rotated["expires_at"]
                .as_str()
                .and_then(|date| date.parse().ok()),
        })
    }

    async fn remove_member(&self, org: &str, user: &str) -> Result<Receipt> {
        self.remove("groups", org, user).await
    }

    async fn members(&self, org: &str) -> Result<Vec<Member>> {
        let members = self
            .list("/groups/{group}/members", &[("group", org)])
            .await?;
        Ok(members
            .iter()
            .map(|value| member(value, Self::held_by(value).to_string()))
            .collect())
    }

    async fn pending_invitations(&self, org: &str) -> Result<Vec<Invitation>> {
        self.invitations("groups", org).await
    }

    /// Withdraws the invitation sent to this email address. The address stays out of logs.
    async fn cancel_invitation(&self, org: &str, email: &str) -> Result<Receipt> {
        self.withdraw_invitation("groups", org, email).await
    }

    async fn teams(&self, org: &str) -> Result<Vec<Team>> {
        let teams = self
            .list("/groups/{group}/subgroups", &[("group", org)])
            .await?;
        Ok(teams.iter().map(team).collect())
    }

    /// A private subgroup, whose path comes from its name.
    async fn create_team(&self, org: &str, spec: &TeamSpec) -> Result<Team> {
        let parent = match &spec.parent {
            Some(parent) => self.group_id(&path(org, parent)).await?,
            None => self.group_id(org).await?,
        };
        let request = self
            .request(Method::POST, "/groups")?
            .json(http::without_nulls(json!({
                "name": spec.name,
                "path": slug(&spec.name),
                "parent_id": parent,
                "description": spec.description,
                "visibility": "private",
            })));
        Ok(team(&http::json(NAME, request).await?))
    }

    async fn update_team(&self, org: &str, slug: &str, changes: &TeamSpec) -> Result<Team> {
        let request = self
            .api(
                Method::PUT,
                "/groups/{group}",
                &[("group", &path(org, slug))],
            )?
            .json(http::without_nulls(
                json!({ "name": changes.name, "description": changes.description }),
            ));
        Ok(team(&http::json(NAME, request).await?))
    }

    /// GitLab deletes a subgroup after its retention period, and restores it until then.
    async fn delete_team(&self, org: &str, slug: &str) -> Result<Receipt> {
        let request = self.api(
            Method::DELETE,
            "/groups/{group}",
            &[("group", &path(org, slug))],
        )?;
        http::gone(http::send(NAME, request).await, async {
            Ok(self.teams(org).await?.iter().any(|team| team.slug == slug))
        })
        .await
    }

    /// The subgroup's direct members: maintainers from Maintainer (40) up, members from Developer
    /// (30), and lower roles by their own names, such as `guest`.
    async fn team_members(&self, org: &str, slug: &str) -> Result<Vec<Member>> {
        let members = self
            .list("/groups/{group}/members", &[("group", &path(org, slug))])
            .await?;
        Ok(members
            .iter()
            .map(|value| {
                member(
                    value,
                    match level(&value["access_level"]) {
                        // Not a team role, so a team grant leaves them as they are...
                        _ if value["member_role"]["id"].is_u64() => {
                            Self::held_by(value).to_string()
                        }
                        40.. => TeamRole::Maintainer.to_string(),
                        30.. => TeamRole::Member.to_string(),
                        lower => Self::from_native(lower).to_string(),
                    },
                )
            })
            .collect())
    }

    /// A member gets Developer (30), a maintainer Maintainer (40).
    async fn add_team_member(
        &self,
        org: &str,
        slug: &str,
        user: &str,
        role: TeamRole,
    ) -> Result<Receipt> {
        let role = match role {
            TeamRole::Member => Permission::Write,
            TeamRole::Maintainer => Permission::Maintain,
        };
        self.upsert_member("groups", &path(org, slug), user, &role, None)
            .await
    }

    async fn remove_team_member(&self, org: &str, slug: &str, user: &str) -> Result<Receipt> {
        self.remove("groups", &path(org, slug), user).await
    }

    /// The project's direct members, and the groups it's shared with.
    async fn repo_access(&self, org: &str, repo: &str) -> Result<Vec<RepoAccess>> {
        let project = path(org, repo);
        let members = self
            .list("/projects/{project}/members", &[("project", &project)])
            .await?;
        let groups = self.shares(&project).await?;
        Ok(members
            .iter()
            .map(|member| RepoAccess {
                id: Some(http::text(&member["id"])),
                subject: Subject::User(http::text(&member["username"])),
                permission: Self::held_by(member),
            })
            .chain(groups.into_iter().map(|share| RepoAccess {
                id: Some(share.group.to_string()),
                subject: Subject::Team(share.path),
                permission: Self::from_native(share.level),
            }))
            .collect())
    }

    /// A user becomes a project member. A team is a group the project is shared with, again if
    /// it's shared already, to change its level, which is put back if GitLab refuses the new one.
    async fn grant_repo(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
    ) -> Result<Receipt> {
        self.give_repo(&path(org, repo), subject, permission, None)
            .await
    }

    async fn grant_repo_until(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
        expires_on: Date,
    ) -> Result<Receipt> {
        self.give_repo(&path(org, repo), subject, permission, Some(expires_on))
            .await
    }

    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        let project = path(org, repo);
        match subject {
            Subject::User(user) => self.remove("projects", &project, user).await,
            Subject::Team(group) => {
                let group = self.group_id(group).await?;
                self.unshare(&project, group).await
            }
        }
    }

    /// Any group's full path as `org`, a subgroup's too.
    async fn add_member(
        &self,
        org: &str,
        user: &str,
        role: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Receipt> {
        self.upsert_member("groups", org, user, role, expires_on)
            .await
    }

    /// GitLab searches public addresses, and with an administrator's token private ones too. Only
    /// someone whose profile shows the address is answered: a search also matches names.
    ///
    /// Anyone else's private address, such as that of someone who accepted an invitation, can't be
    /// looked up, with one exception: a group's owner on gitlab.com sees the addresses of the
    /// group's enterprise users, so its members are searched too when `org` names it.
    async fn find_user(&self, org: &str, email: &str) -> Result<Option<Member>> {
        let email = http::email(email)?;
        let request = self
            .request(Method::GET, "/users")?
            .redact_url()
            .query([("search", email), ("per_page", "10")]);
        let found: Vec<Value> = http::json(NAME, request).await?;
        let is = |known: &Value| {
            known
                .as_str()
                .is_some_and(|known| known.eq_ignore_ascii_case(email))
        };
        // Anyone can sign up with someone's address, which an administrator sees before it's
        // confirmed, while only a confirmed one can be public...
        let has = |user: &Value| {
            is(&user["public_email"]) || (is(&user["email"]) && user["confirmed_at"].is_string())
        };
        let user_of = |user: &Value| Member {
            id: http::text(&user["id"]),
            username: http::text(&user["username"]),
            name: http::optional(&user["name"]),
            role: None,
        };
        if let Some(user) = found.iter().find(|user| has(user)) {
            return Ok(Some(user_of(user)));
        }
        // The list leaves public addresses out for most tokens, and each profile has its own...
        for user in found.iter().take(10) {
            let id = http::text(&user["id"]);
            let profile = self.get("/users/{id}", &[("id", &id)]).await?;
            if has(&profile) {
                return Ok(Some(user_of(&profile)));
            }
        }
        // Only gitlab.com has enterprise users, whose addresses are on domains their company
        // proved it owns. A member's address elsewhere may be one nobody confirmed...
        if org.is_empty() || self.url != "https://gitlab.com/api/v4" {
            return Ok(None);
        }
        let request = self
            .api(Method::GET, "/groups/{group}/members", &[("group", org)])?
            .redact_url()
            .query([("query", email), ("per_page", "100")]);
        match http::json::<Vec<Value>>(NAME, request).await {
            Ok(members) => Ok(members
                .iter()
                .find(|member| is(&member["email"]))
                .map(user_of)),
            // Not a group the token can list...
            Err(Error::NotFound { .. } | Error::Forbidden { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The token itself, whatever `org` is: a group, project or personal access token.
    async fn health(&self, _org: &str) -> Result<Health> {
        let token = self.get("/personal_access_tokens/self", &[]).await?;
        let user = self.get("/user", &[]).await?;
        let scopes: Vec<String> = token["scopes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(http::text)
            .collect();
        let mut problems = Vec::new();
        if !scopes.iter().any(|scope| scope == "api") {
            problems.push("the token lacks the `api` scope".to_owned());
        }
        if token["active"] == false || token["revoked"] == true {
            problems.push("the token isn't active".to_owned());
        }
        Ok(Health {
            account: http::text(&user["username"]),
            permissions: scopes,
            expires_on: token["expires_at"]
                .as_str()
                .and_then(|date| date.parse().ok()),
            problems,
        })
    }

    /// The group's projects and its subgroups', without those only shared with it.
    async fn repositories(&self, org: &str, cursor: Option<&str>) -> Result<Page<Repository>> {
        let page = http::page(cursor)?;
        let (projects, more) = self
            .page(
                "/groups/{group}/projects",
                &[("group", org)],
                &[("include_subgroups", "true"), ("with_shared", "false")],
                page,
            )
            .await?;
        let repos = projects
            .iter()
            .filter_map(|project| {
                let full = http::text(&project["path_with_namespace"]);
                let name = within(org, &full)?.to_owned();
                Some(repository(org, project, name))
            })
            .collect();
        Ok(http::paged(repos, page, more))
    }

    /// Every project the token's user is a member of. `org` is the first part of each one's path.
    async fn all_repositories(&self, cursor: Option<&str>) -> Result<Page<Repository>> {
        let page = http::page(cursor)?;
        let (projects, more) = self
            .page("/projects", &[], &[("membership", "true")], page)
            .await?;
        let repos = projects.iter().filter_map(listed).collect();
        Ok(http::paged(repos, page, more))
    }

    /// One request. A project's ID is its number.
    async fn find_repository(&self, id: &str) -> Result<Option<Repository>> {
        if id.parse::<u64>().is_err() {
            return Err(Error::Invalid(format!("`{id}` isn't a GitLab project ID")));
        }
        match self.get("/projects/{id}", &[("id", id)]).await {
            Ok(project) => Ok(listed(&project)),
            Err(error) if error.is_status(404) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn all_groups(&self, cursor: Option<&str>) -> Result<Page<Team>> {
        let page = http::page(cursor)?;
        let (groups, more) = self.page("/groups", &[], &[], page).await?;
        let groups = groups
            .iter()
            .map(|group| Team {
                slug: http::text(&group["full_path"]),
                ..team(group)
            })
            .collect();
        Ok(http::paged(groups, page, more))
    }

    async fn effective_access(
        &self,
        org: &str,
        repo: &str,
        user: &str,
    ) -> Result<Option<Permission>> {
        let user = self.user_id(user).await?;
        let request = self.api(
            Method::GET,
            "/projects/{project}/members/all/{user}",
            &[("project", &path(org, repo)), ("user", &user.to_string())],
        )?;
        match http::json::<Value>(NAME, request).await {
            Ok(member) => Ok(Some(Self::held_by(&member))),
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
        for (permission, level) in [
            (Permission::Read, 20),
            (Permission::Write, 30),
            (Permission::Maintain, 40),
            (Permission::Admin, 50),
        ] {
            assert_eq!(GitLab::to_native(&permission).unwrap(), level);
            assert_eq!(GitLab::from_native(level), permission);
        }
        // Triage has no role of its own, so it reads back as read...
        assert_eq!(GitLab::to_native(&Permission::Triage).unwrap(), 20);
        for (role, level) in LEVELS {
            let native = Permission::Native(role.to_owned());
            if level != 20 && level != 30 && level != 40 {
                assert_eq!(GitLab::from_native(level), native);
            }
            assert_eq!(GitLab::to_native(&native).unwrap(), level);
        }
        assert_eq!(
            GitLab::to_native(&Permission::Native("owner".into())).unwrap(),
            50
        );
        assert_eq!(
            GitLab::to_native(&Permission::Native("15".into())).unwrap(),
            15
        );
        assert!(GitLab::to_native(&Permission::Native("root".into())).is_err());
    }

    #[test]
    fn levels_rank_natives_too() {
        let gitlab = GitLab::new(&GitLabConfig {
            url: "https://gitlab.test".into(),
            token: None,
        });
        let security = Permission::Native("security_manager".into());
        assert!(gitlab.covers(&security, &Permission::Read));
        assert!(!gitlab.covers(&security, &Permission::Write));
        assert!(gitlab.covers(&Permission::Read, &Permission::Triage));
    }

    #[test]
    fn subgroup_paths_come_from_names() {
        assert_eq!(slug("On-call Responders"), "on-call-responders");
        assert_eq!(slug("  API  v2 "), "api-v2");
    }
}
