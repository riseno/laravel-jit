#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
mod guard;
#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
pub(crate) mod http;

#[cfg(feature = "bitbucket")]
pub(crate) mod bitbucket;
#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
pub(crate) mod credentials;
#[cfg(feature = "github")]
pub(crate) mod github;
#[cfg(feature = "gitlab")]
pub(crate) mod gitlab;

use std::fmt;

use async_trait::async_trait;
use laravel::time::civil::Date;
use serde::{Deserialize, Serialize};

use crate::{Error, Permission, Result, TeamRole};

/// A Git host's access management, in the vocabulary every host shares: organizations, their
/// members and invitations, teams and their members, and who may use each repository.
///
/// An organization is a GitHub organization, a GitLab group or a Bitbucket workspace. A team is a
/// GitHub team, a GitLab subgroup, or a Bitbucket group. A repository is named within its
/// organization.
///
/// Every operation has a default that fails with [`Error::Unsupported`], so a provider implements
/// what its host supports and lists it in [`capabilities`](Self::capabilities). Nothing that
/// isn't supported succeeds quietly.
///
/// Granting access a subject already has isn't an error, and neither is removing access that's
/// already gone.
///
/// ```
/// use laravel_jit::{Operation, Provider, async_trait};
///
/// struct Gitea;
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
/// ```
#[async_trait]
pub trait Provider: Send + Sync + 'static {
    /// The provider's name, as in `github`, which errors and the audit log name it by.
    fn name(&self) -> &str;

    /// The operations this provider supports. The others fail with [`Error::Unsupported`].
    fn capabilities(&self) -> &[Operation];

    /// Whether the provider supports the operation.
    fn supports(&self, operation: Operation) -> bool {
        self.capabilities().contains(&operation)
    }

    /// Whether holding `held` gives at least `wanted`. Providers whose native levels rank, such as
    /// GitLab's numbered roles, compare those too.
    fn covers(&self, held: &Permission, wanted: &Permission) -> bool {
        held.covers(wanted)
    }

    /// Whether giving `wanted` to someone who holds `held`, without covering it, takes some of
    /// their access away. A grant is refused then. GitLab's custom roles can, on a base role
    /// below theirs.
    fn lowers(&self, held: &Permission, wanted: &Permission) -> bool {
        let _ = (held, wanted);
        false
    }

    /// Refuse to give `wanted` directly to someone who holds `held`, when it wouldn't give all of
    /// that: a direct grant replaces what they hold, and nothing puts it back. It's the check
    /// before [`grant_repo`](Self::grant_repo), [`add_member`](Self::add_member) and invitations,
    /// which don't check themselves:
    ///
    /// ```
    /// # async fn example(provider: &dyn laravel_jit::Provider) -> laravel_jit::Result<()> {
    /// use laravel_jit::{Permission, Subject};
    ///
    /// let (user, wanted) = (Subject::User("octocat".into()), Permission::Write);
    /// if let Some(held) = provider.effective_access("acme", "api", "octocat").await? {
    ///     provider.check_not_lowering(&held, &wanted)?;
    /// }
    /// provider.grant_repo("acme", "api", &user, &wanted).await?;
    /// # Ok(()) }
    /// ```
    ///
    /// It goes by [`covers`](Self::covers), so what can't be compared is refused, as most custom
    /// roles can't. That's stricter than `Jit::grant`, which puts back what was there once the
    /// grant ends.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Invalid`] when `wanted` doesn't cover `held`.
    fn check_not_lowering(&self, held: &Permission, wanted: &Permission) -> Result<()> {
        if self.covers(wanted, held) {
            return Ok(());
        }
        Err(Error::Invalid(format!(
            "`{held}` is held already, and `{wanted}` doesn't give all of it, so granting it would lower them: take that access away first, or grant a permission that covers it"
        )))
    }

    /// The permission this host's own name for a level means: the shared one when there is one, so
    /// GitLab's `owner` is [`Permission::Admin`]. A grant's permission goes through it before an
    /// approval rule sees it.
    fn parse_permission(&self, name: &str) -> Permission {
        name.into()
    }

    /// The host this talks to, such as its API's address. Grants on the same host share what
    /// their subject had before, whichever connection or registered name they go through.
    fn host(&self) -> &str {
        self.name()
    }

    /// The host's lasting ID for something a grant names, which a rename doesn't change, or `None`
    /// when names never change there. A grant keeps it, so whoever it's for can't outlive it by
    /// renaming their account, and [`current_name`](Self::current_name) finds them again:
    ///
    /// ```
    /// use laravel_jit::{Named, Operation, Provider, Result, Subject, async_trait};
    ///
    /// struct Gitea;
    ///
    /// #[async_trait]
    /// impl Provider for Gitea {
    ///     # fn name(&self) -> &str { "gitea" }
    ///     # fn capabilities(&self) -> &[Operation] { &[] }
    ///     async fn identify(&self, _org: &str, named: &Named) -> Result<Option<String>> {
    ///         Ok(match named {
    ///             Named::Subject(Subject::User(login)) => Some(self.user_id(login).await?),
    ///             _ => None,
    ///         })
    ///     }
    ///
    ///     async fn current_name(&self, _org: &str, _named: &Named, id: &str) -> Result<String> {
    ///         self.login_of(id).await
    ///     }
    /// }
    /// # impl Gitea {
    /// #     async fn user_id(&self, _: &str) -> Result<String> { Ok(String::new()) }
    /// #     async fn login_of(&self, _: &str) -> Result<String> { Ok(String::new()) }
    /// # }
    /// ```
    async fn identify(&self, org: &str, named: &Named) -> Result<Option<String>> {
        let _ = (org, named);
        Ok(None)
    }

    /// What the other methods call something now, by the ID [`identify`](Self::identify) gave,
    /// where `named` has its name as the grant was asked for.
    async fn current_name(&self, org: &str, named: &Named, id: &str) -> Result<String> {
        let _ = (org, id);
        Ok(named.name().to_owned())
    }

    /// Invite someone to the organization with a role: [`Permission::Admin`] makes them an owner.
    async fn invite(&self, org: &str, invitee: &Invitee, role: &Permission) -> Result<Invitation> {
        let _ = (org, invitee, role);
        Err(self.unsupported(Operation::Invite))
    }

    /// Remove someone from the organization. An invitation sent to their email address stays:
    /// [`cancel_invitation`](Self::cancel_invitation) withdraws it.
    async fn remove_member(&self, org: &str, user: &str) -> Result<Receipt> {
        let _ = (org, user);
        Err(self.unsupported(Operation::RemoveMember))
    }

    /// The organization's members.
    async fn members(&self, org: &str) -> Result<Vec<Member>> {
        let _ = org;
        Err(self.unsupported(Operation::Members))
    }

    /// The organization's invitations that wait for an answer.
    async fn pending_invitations(&self, org: &str) -> Result<Vec<Invitation>> {
        let _ = org;
        Err(self.unsupported(Operation::PendingInvitations))
    }

    /// Withdraw an invitation, by the ID [`Invitation::id`] gives. Someone who accepted it, or
    /// whom the host added at once, stays: [`remove_member`](Self::remove_member) removes them.
    async fn cancel_invitation(&self, org: &str, invitation: &str) -> Result<Receipt> {
        let _ = (org, invitation);
        Err(self.unsupported(Operation::CancelInvitation))
    }

    /// The organization's teams.
    async fn teams(&self, org: &str) -> Result<Vec<Team>> {
        let _ = org;
        Err(self.unsupported(Operation::Teams))
    }

    /// Create a team.
    async fn create_team(&self, org: &str, team: &TeamSpec) -> Result<Team> {
        let _ = (org, team);
        Err(self.unsupported(Operation::CreateTeam))
    }

    /// Rename a team or change its description.
    async fn update_team(&self, org: &str, team: &str, changes: &TeamSpec) -> Result<Team> {
        let _ = (org, team, changes);
        Err(self.unsupported(Operation::UpdateTeam))
    }

    /// Delete a team.
    async fn delete_team(&self, org: &str, team: &str) -> Result<Receipt> {
        let _ = (org, team);
        Err(self.unsupported(Operation::DeleteTeam))
    }

    /// A team's members, with their roles.
    async fn team_members(&self, org: &str, team: &str) -> Result<Vec<Member>> {
        let _ = (org, team);
        Err(self.unsupported(Operation::TeamMembers))
    }

    /// Add someone to a team, or change their role in it.
    async fn add_team_member(
        &self,
        org: &str,
        team: &str,
        user: &str,
        role: TeamRole,
    ) -> Result<Receipt> {
        let _ = (org, team, user, role);
        Err(self.unsupported(Operation::AddTeamMember))
    }

    /// Remove someone from a team.
    async fn remove_team_member(&self, org: &str, team: &str, user: &str) -> Result<Receipt> {
        let _ = (org, team, user);
        Err(self.unsupported(Operation::RemoveTeamMember))
    }

    /// Who the repository grants access to directly, users and teams, with their permissions.
    /// Access through the organization or a parent team isn't listed.
    async fn repo_access(&self, org: &str, repo: &str) -> Result<Vec<RepoAccess>> {
        let _ = (org, repo);
        Err(self.unsupported(Operation::RepoAccess))
    }

    /// Give a user or team a permission on the repository, or change the one they have.
    async fn grant_repo(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
    ) -> Result<Receipt> {
        let _ = (org, repo, subject, permission);
        Err(self.unsupported(Operation::GrantRepo))
    }

    /// Remove a user's or team's direct access to the repository.
    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        let _ = (org, repo, subject);
        Err(self.unsupported(Operation::RevokeRepo))
    }

    /// The user's effective permission on the repository from every source, or `None`.
    async fn effective_access(
        &self,
        org: &str,
        repo: &str,
        user: &str,
    ) -> Result<Option<Permission>> {
        let _ = (org, repo, user);
        Err(self.unsupported(Operation::EffectiveAccess))
    }

    /// The user with this email address, or `None` when the host doesn't show it to the
    /// credentials: see docs/api.md for what each host does. The answer is someone whose address
    /// the host confirms, never the nearest match of a search. It says whether an address has an
    /// account, so don't answer it to just anyone.
    async fn find_user(&self, org: &str, email: &str) -> Result<Option<Member>> {
        let _ = (org, email);
        Err(self.unsupported(Operation::FindUser))
    }

    /// Ask the host whether the credentials work in `org`. Credentials it doesn't accept are an
    /// error. Ones it accepts that lack something are [`Health::problems`].
    async fn health(&self, org: &str) -> Result<Health> {
        let _ = org;
        Err(self.unsupported(Operation::Health))
    }

    /// A page of the organization's repositories: GitLab's projects, the group's subgroups'
    /// included. `cursor` is `None` for the first page, then [`Page::next`].
    async fn repositories(&self, org: &str, cursor: Option<&str>) -> Result<Page<Repository>> {
        let _ = (org, cursor);
        Err(self.unsupported(Operation::Repositories))
    }

    /// A page of the workspace's projects, which group its repositories on Bitbucket. A project's
    /// permissions are those of the repository `project:KEY`.
    async fn projects(&self, org: &str, cursor: Option<&str>) -> Result<Page<Project>> {
        let _ = (org, cursor);
        Err(self.unsupported(Operation::Projects))
    }

    /// A page of every repository the credentials belong to, across the account.
    async fn all_repositories(&self, cursor: Option<&str>) -> Result<Page<Repository>> {
        let _ = cursor;
        Err(self.unsupported(Operation::AllRepositories))
    }

    /// The repository with this [`Repository::id`], or `None` when there's none the credentials
    /// can see:
    ///
    /// ```no_run
    /// # async fn example(gitlab: &dyn laravel_jit::Provider) -> laravel_jit::Result<()> {
    /// if let Some(project) = gitlab.find_repository("42").await? {
    ///     let access = gitlab.repo_access(&project.org, &project.name).await?;
    /// }
    /// # Ok(()) }
    /// ```
    async fn find_repository(&self, id: &str) -> Result<Option<Repository>> {
        let _ = id;
        Err(self.unsupported(Operation::FindRepository))
    }

    /// A page of every group the credentials can see, across the account, subgroups too. Each
    /// [`Team::slug`] is the group's full path, which an organization or a [`Subject::Team`] takes.
    async fn all_groups(&self, cursor: Option<&str>) -> Result<Page<Team>> {
        let _ = cursor;
        Err(self.unsupported(Operation::AllGroups))
    }

    /// Make a user a direct member of the organization with a role, or change theirs, until
    /// `expires_on` when the host ends memberships itself: a GitLab group or subgroup.
    async fn add_member(
        &self,
        org: &str,
        user: &str,
        role: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Receipt> {
        let _ = (org, user, role, expires_on);
        Err(self.unsupported(Operation::AddMember))
    }

    /// [`grant_repo`](Self::grant_repo), with the host ending the access on `expires_on`.
    async fn grant_repo_until(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
        expires_on: Date,
    ) -> Result<Receipt> {
        let _ = (org, repo, subject, permission, expires_on);
        Err(self.unsupported(Operation::GrantRepoUntil))
    }

    /// [`invite`](Self::invite), into these teams of the organization too, by their slugs.
    async fn invite_to_teams(
        &self,
        org: &str,
        invitee: &Invitee,
        role: &Permission,
        teams: &[&str],
    ) -> Result<Invitation> {
        let _ = (org, invitee, role, teams);
        Err(self.unsupported(Operation::InviteToTeams))
    }

    /// Where an invitation to a repository stands: `invitation` is the [`Receipt::id`] that
    /// [`grant_repo`](Self::grant_repo) gave, and `user` who it went to.
    async fn repo_invitation(
        &self,
        org: &str,
        repo: &str,
        invitation: &str,
        user: &str,
    ) -> Result<InvitationStatus> {
        let _ = (org, repo, invitation, user);
        Err(self.unsupported(Operation::RepoInvitation))
    }

    /// The organization's invitations that couldn't be delivered or ran out, with why in
    /// [`Invitation::failed_reason`].
    async fn failed_invitations(&self, org: &str) -> Result<Vec<Invitation>> {
        let _ = org;
        Err(self.unsupported(Operation::FailedInvitations))
    }

    /// [`invite`](Self::invite), with the host ending the membership on `expires_on`. Someone
    /// who's a member or invited already is a `409` when the host left their end date as it was.
    async fn invite_until(
        &self,
        org: &str,
        invitee: &Invitee,
        role: &Permission,
        expires_on: Date,
    ) -> Result<Invitation> {
        let _ = (org, invitee, role, expires_on);
        Err(self.unsupported(Operation::InviteUntil))
    }

    /// Invite someone to one repository, until `expires_on` when it's given.
    async fn invite_to_repo(
        &self,
        org: &str,
        repo: &str,
        invitee: &Invitee,
        permission: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Invitation> {
        let _ = (org, repo, invitee, permission, expires_on);
        Err(self.unsupported(Operation::InviteToRepo))
    }

    /// The repository's invitations that wait for an answer.
    async fn repo_invitations(&self, org: &str, repo: &str) -> Result<Vec<Invitation>> {
        let _ = (org, repo);
        Err(self.unsupported(Operation::RepoInvitations))
    }

    /// Withdraw an invitation to a repository, by the ID [`Invitation::id`] gives. Someone who
    /// accepted it stays: [`revoke_repo`](Self::revoke_repo) removes them.
    async fn cancel_repo_invitation(
        &self,
        org: &str,
        repo: &str,
        invitation: &str,
    ) -> Result<Receipt> {
        let _ = (org, repo, invitation);
        Err(self.unsupported(Operation::CancelRepoInvitation))
    }

    /// The custom roles the organization can give, each with the
    /// [`permission`](CustomRole::permission) that gives it. A host whose plan has none may
    /// refuse with a `404` or a `422`.
    async fn custom_roles(&self, org: &str) -> Result<Vec<CustomRole>> {
        let _ = org;
        Err(self.unsupported(Operation::CustomRoles))
    }

    /// The fine-grained permissions a custom role can be made of. GitHub has two lists of them,
    /// and when one of them can't be read, the other is still answered, with
    /// [`failed`](RolePermissions::failed) saying which and why:
    ///
    /// ```no_run
    /// # async fn example(github: &dyn laravel_jit::Provider) -> laravel_jit::Result<()> {
    /// let found = github.role_permissions("acme").await?;
    /// if let Some(failed) = found.failed {
    ///     tracing::warn!(organization = failed.organization, "{}", failed.error);
    /// }
    /// # Ok(()) }
    /// ```
    async fn role_permissions(&self, org: &str) -> Result<RolePermissions> {
        let _ = org;
        Err(self.unsupported(Operation::RolePermissions))
    }

    /// Replace the token these credentials are with a new one, which the host answers once. The
    /// old one stops working at once, so store the new one before anything else. `org` is the
    /// group of a group access token, or `None` for a personal access token. It's sent once,
    /// never retried, and refused on a provider that rotated its token before.
    ///
    /// GitLab revokes the new token too when the old one asks again, so let one server at a time
    /// rotate it, and read the token under the lock:
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "gitlab", feature = "database"))]
    /// # async fn example(jit: &laravel_jit::Jit, id: i64) -> laravel::Result<()> {
    /// # async fn stored_token(_: i64) -> laravel::Result<String> { Ok(String::new()) }
    /// # async fn store_token(_: i64, _: &str) -> laravel::Result<()> { Ok(()) }
    /// use laravel::cache;
    /// use laravel::time::ToSpan;
    /// use laravel_jit::GitLabConfig;
    ///
    /// // `jit` is this package's cache store, which every server shares.
    /// cache::store("jit")?
    ///     .lock(&format!("rotate:{id}"), 3.minutes())
    ///     .get(async || {
    ///         let old = GitLabConfig::token(stored_token(id).await?);
    ///         let rotated = jit.build(old.clone())?.rotate_token(None, None).await?;
    ///         store_token(id, &rotated.token).await?;
    ///         jit.forget(old);
    ///         Ok(())
    ///     })
    ///     .await?;
    /// # Ok(()) }
    /// ```
    async fn rotate_token(
        &self,
        org: Option<&str>,
        expires_on: Option<Date>,
    ) -> Result<RotatedToken> {
        let _ = (org, expires_on);
        Err(self.unsupported(Operation::RotateToken))
    }

    /// [`Error::Unsupported`] for this provider.
    fn unsupported(&self, operation: Operation) -> Error {
        Error::Unsupported {
            provider: self.name().to_owned(),
            operation,
        }
    }
}

/// Something a grant names, whose lasting ID [`Provider::identify`] looks up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    /// A repository of the organization.
    Repo(String),
    /// A team of the organization, whose membership is granted.
    Team(String),
    /// Who access is for.
    Subject(Subject),
}

impl Named {
    /// Its name, as the grant was asked for.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Repo(name) | Self::Team(name) => name,
            Self::Subject(subject) => subject.name(),
        }
    }
}

/// What a [`Provider`] can do, one per method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Invite,
    RemoveMember,
    Members,
    PendingInvitations,
    CancelInvitation,
    Teams,
    CreateTeam,
    UpdateTeam,
    DeleteTeam,
    TeamMembers,
    AddTeamMember,
    RemoveTeamMember,
    RepoAccess,
    GrantRepo,
    RevokeRepo,
    EffectiveAccess,
    FindUser,
    Health,
    Repositories,
    Projects,
    AllRepositories,
    FindRepository,
    AllGroups,
    AddMember,
    GrantRepoUntil,
    InviteToTeams,
    RepoInvitation,
    FailedInvitations,
    InviteUntil,
    InviteToRepo,
    RepoInvitations,
    CancelRepoInvitation,
    CustomRoles,
    RolePermissions,
    RotateToken,
}

impl Operation {
    /// Every operation, in the order of the [`Provider`] methods.
    pub const ALL: [Self; 35] = [
        Self::Invite,
        Self::RemoveMember,
        Self::Members,
        Self::PendingInvitations,
        Self::CancelInvitation,
        Self::Teams,
        Self::CreateTeam,
        Self::UpdateTeam,
        Self::DeleteTeam,
        Self::TeamMembers,
        Self::AddTeamMember,
        Self::RemoveTeamMember,
        Self::RepoAccess,
        Self::GrantRepo,
        Self::RevokeRepo,
        Self::EffectiveAccess,
        Self::FindUser,
        Self::Health,
        Self::Repositories,
        Self::Projects,
        Self::AllRepositories,
        Self::FindRepository,
        Self::AllGroups,
        Self::AddMember,
        Self::GrantRepoUntil,
        Self::InviteToTeams,
        Self::RepoInvitation,
        Self::FailedInvitations,
        Self::InviteUntil,
        Self::InviteToRepo,
        Self::RepoInvitations,
        Self::CancelRepoInvitation,
        Self::CustomRoles,
        Self::RolePermissions,
        Self::RotateToken,
    ];

    /// The name of the [`Provider`] method, as in `grant_repo`.
    #[must_use]
    pub fn method(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::RemoveMember => "remove_member",
            Self::Members => "members",
            Self::PendingInvitations => "pending_invitations",
            Self::CancelInvitation => "cancel_invitation",
            Self::Teams => "teams",
            Self::CreateTeam => "create_team",
            Self::UpdateTeam => "update_team",
            Self::DeleteTeam => "delete_team",
            Self::TeamMembers => "team_members",
            Self::AddTeamMember => "add_team_member",
            Self::RemoveTeamMember => "remove_team_member",
            Self::RepoAccess => "repo_access",
            Self::GrantRepo => "grant_repo",
            Self::RevokeRepo => "revoke_repo",
            Self::EffectiveAccess => "effective_access",
            Self::FindUser => "find_user",
            Self::Health => "health",
            Self::Repositories => "repositories",
            Self::Projects => "projects",
            Self::AllRepositories => "all_repositories",
            Self::FindRepository => "find_repository",
            Self::AllGroups => "all_groups",
            Self::AddMember => "add_member",
            Self::GrantRepoUntil => "grant_repo_until",
            Self::InviteToTeams => "invite_to_teams",
            Self::RepoInvitation => "repo_invitation",
            Self::FailedInvitations => "failed_invitations",
            Self::InviteUntil => "invite_until",
            Self::InviteToRepo => "invite_to_repo",
            Self::RepoInvitations => "repo_invitations",
            Self::CancelRepoInvitation => "cancel_repo_invitation",
            Self::CustomRoles => "custom_roles",
            Self::RolePermissions => "role_permissions",
            Self::RotateToken => "rotate_token",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.method())
    }
}

/// Who an invitation goes to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "value")]
pub enum Invitee {
    Email(String),
    Username(String),
    /// The provider's ID for the user, such as a GitHub user ID or a GitLab user ID.
    Id(String),
}

impl Invitee {
    /// An email address when `text` has an `@`, an ID when it's all digits, a username otherwise.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        if text.contains('@') {
            Self::Email(text.to_owned())
        } else if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
            Self::Id(text.to_owned())
        } else {
            Self::Username(text.to_owned())
        }
    }
}

impl fmt::Display for Invitee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Email(text) | Self::Username(text) | Self::Id(text) => f.write_str(text),
        }
    }
}

/// An invitation to an organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitation {
    /// What [`Provider::cancel_invitation`] takes: GitHub's invitation ID, or the email address
    /// GitLab sent it to. `None` when the invitee was already a member or already invited.
    pub id: Option<String>,
    /// The invitee's username or email address.
    pub invitee: String,
    /// Their role once they join, in the provider's words.
    pub role: Option<String>,
    /// Why it failed, on one that [`Provider::failed_invitations`] lists.
    pub failed_reason: Option<String>,
    /// The provider's ID for the request.
    pub request_id: Option<String>,
}

/// A member of an organization or a team.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// The provider's ID for the user.
    pub id: String,
    /// What the provider calls the user in paths: a GitHub login, a GitLab username, a Bitbucket
    /// account ID.
    pub username: String,
    /// What to show people for them: a GitLab name, a Bitbucket nickname, or a GitHub login.
    pub name: Option<String>,
    /// The member's role, in the provider's words, when it says.
    pub role: Option<String>,
}

/// A team of an organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Team {
    /// The provider's ID for the team.
    pub id: String,
    /// What the other team methods take: a GitHub team's slug, a GitLab subgroup's path within
    /// the organization.
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
}

/// A team to create, or what to change about one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamSpec {
    pub name: String,
    pub description: Option<String>,
    /// The slug of the team to nest it under, when creating one.
    pub parent: Option<String>,
}

impl TeamSpec {
    /// A team with this name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    #[must_use]
    pub fn parent(mut self, parent: impl Into<String>) -> Self {
        self.parent = Some(parent.into());
        self
    }
}

/// Who a repository grants access to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "name")]
pub enum Subject {
    /// A user, by what the provider calls them in paths: a GitHub login, a GitLab username or
    /// ID, a Bitbucket account ID or `{UUID}`.
    User(String),
    /// A team, by its slug: a GitHub team, a GitLab group's full path, a Bitbucket group.
    Team(String),
}

impl Subject {
    /// The user's or team's name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::User(name) | Self::Team(name) => name,
        }
    }

    /// `user` or `team`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::User(_) => "user",
            Self::Team(_) => "team",
        }
    }

    /// Whether this is `other`, ignoring case as the hosts do.
    #[must_use]
    pub fn is(&self, other: &Self) -> bool {
        self.kind() == other.kind() && self.name().eq_ignore_ascii_case(other.name())
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind(), self.name())
    }
}

/// A user's or team's direct permission on a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAccess {
    /// The host's lasting ID for the subject, as [`Provider::identify`] gives it, when it has one.
    pub id: Option<String>,
    pub subject: Subject,
    pub permission: Permission,
}

/// A page of a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// The cursor of the next page, or `None` on the last.
    pub next: Option<String>,
}

impl<T> Default for Page<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            next: None,
        }
    }
}

/// A repository, as a catalog lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repository {
    /// The provider's ID for it.
    pub id: String,
    /// The organization the other methods take: for a GitLab project listed across the account,
    /// the first part of its path.
    pub org: String,
    /// What the other methods take within `org`.
    pub name: String,
    pub description: Option<String>,
    pub private: bool,
    /// Whether it's archived, when hosts refuse changes to who may use it.
    pub archived: bool,
}

/// A Bitbucket project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    /// Its key, as in `project:KEY`.
    pub key: String,
    pub name: String,
    pub description: Option<String>,
    pub private: bool,
}

/// What a host said about the credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// Who the host says they are: the account a GitHub App is installed on, a token's user, or
    /// a Bitbucket workspace.
    pub account: String,
    /// What they hold, as the host names it: a GitHub App's `members:write`, or a token's scopes.
    /// Empty when the host doesn't say.
    pub permissions: Vec<String>,
    /// When the token stops working, when the host says.
    pub expires_on: Option<Date>,
    /// What the credentials lack, or what's wrong with them.
    pub problems: Vec<String>,
}

impl Health {
    /// Whether nothing's wrong.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Where an invitation to a repository stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationStatus {
    /// It waits for an answer.
    Pending,
    /// It ran out before it was answered. Grant again to send another.
    Expired,
    /// The user has direct access.
    Accepted,
    /// It was withdrawn or declined: it's gone, and the user has no direct access.
    Cancelled,
}

/// A role an organization defined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRole {
    /// The provider's ID for it.
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    /// The role it adds to.
    pub base: Permission,
    /// What it adds, as [`Provider::role_permissions`] names them.
    pub permissions: Vec<String>,
    /// What to grant to give it.
    pub permission: Permission,
}

/// A fine-grained permission a custom role can hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolePermission {
    pub name: String,
    pub description: Option<String>,
    /// Whether it's about the organization itself rather than its repositories.
    pub organization: bool,
}

/// The fine-grained permissions of [`Provider::role_permissions`], as far as they could be read.
#[derive(Debug, Default)]
pub struct RolePermissions {
    pub items: Vec<RolePermission>,
    /// The list that couldn't be read, whose permissions aren't in `items`.
    pub failed: Option<FailedList>,
}

/// One of GitHub's two lists of fine-grained permissions that couldn't be read.
#[derive(Debug)]
pub struct FailedList {
    /// Whether it's the organization's permissions, rather than the repositories', as
    /// [`RolePermission::organization`] says.
    pub organization: bool,
    pub error: Error,
}

/// A token that replaced the one the credentials had.
#[derive(Clone, PartialEq, Eq)]
pub struct RotatedToken {
    /// The new token. It's answered once.
    pub token: String,
    pub expires_on: Option<Date>,
}

impl fmt::Debug for RotatedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatedToken")
            .field("token", &"[redacted]")
            .field("expires_on", &self.expires_on)
            .finish()
    }
}

#[cfg(any(feature = "github", feature = "bitbucket"))]
impl RepoAccess {
    /// What `access` lists for the subject, by their name or ID.
    pub(crate) fn of<'a>(access: &'a [Self], subject: &Subject) -> Option<&'a Permission> {
        access
            .iter()
            .find(|access| {
                access.subject.is(subject)
                    || (access.subject.kind() == subject.kind()
                        && access.id.as_deref() == Some(subject.name()))
            })
            .map(|access| &access.permission)
    }

    /// Whether `access` lists the subject.
    pub(crate) fn lists(access: &[Self], subject: &Subject) -> bool {
        Self::of(access, subject).is_some()
    }
}

#[cfg(feature = "github")]
impl Member {
    /// Whether `members` lists the user, by their username or ID.
    pub(crate) fn lists(members: &[Self], user: &str) -> bool {
        members
            .iter()
            .any(|member| member.username.eq_ignore_ascii_case(user) || member.id == user)
    }
}

/// What a provider said about a change it made:
///
/// ```no_run
/// # async fn example(github: &dyn laravel_jit::Provider) -> laravel_jit::Result<()> {
/// use laravel_jit::Subject;
///
/// let user = Subject::User("octocat".into());
/// if github.revoke_repo("acme", "api", &user).await?.already {
///     // They had no access there to take away.
/// }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// The provider's ID for the request, from `X-GitHub-Request-Id` or `X-Request-Id`, which
    /// its support can trace.
    pub request_id: Option<String>,
    /// The ID of what the change created, such as the invitation GitHub sends a user who isn't a
    /// member of the organization yet.
    pub id: Option<String>,
    /// Whether it was so already, so nothing changed. It's `false` when the host's answer doesn't
    /// say and what was there couldn't be read.
    pub already: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitees_are_told_apart_by_their_shape() {
        assert_eq!(
            Invitee::parse("taylor@example.com"),
            Invitee::Email("taylor@example.com".into())
        );
        assert_eq!(Invitee::parse("583231"), Invitee::Id("583231".into()));
        assert_eq!(
            Invitee::parse("octocat"),
            Invitee::Username("octocat".into())
        );
    }

    #[test]
    fn subjects_match_without_case() {
        let user = Subject::User("OctoCat".into());
        assert!(user.is(&Subject::User("octocat".into())));
        assert!(!user.is(&Subject::Team("octocat".into())));
        assert_eq!(user.to_string(), "user OctoCat");
    }
}
