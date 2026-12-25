//! A fake for applications' tests, as `client::fake()` is for HTTP: [`Jit::fake`](crate::Jit::fake).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use laravel::time::civil::Date;

use crate::{
    CustomRole, Health, Invitation, InvitationStatus, Invitee, Member, Operation, Page, Permission,
    Project, Provider, Receipt, RepoAccess, Repository, Result, RolePermissions, RotatedToken,
    Subject, Team, TeamRole, TeamSpec,
};

/// A provider call the fake answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The provider's name, as in `github`.
    pub provider: String,
    pub operation: Operation,
    /// The organization, empty for a call across the account.
    pub org: String,
    /// The repository, team or invitation the call named.
    pub target: Option<String>,
    /// The user, team or invitee it was about.
    pub subject: Option<String>,
    /// The permission or role it gave.
    pub permission: Option<Permission>,
    /// When the host was told to end the access.
    pub expires_on: Option<Date>,
    /// The fingerprint of the runtime credentials, or `None` for a registered provider.
    credentials: Option<[u8; 32]>,
}

impl Call {
    /// Whether the call went through a provider built with exactly these credentials.
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    #[must_use]
    pub fn used(&self, credentials: impl Into<crate::Credentials>) -> bool {
        self.credentials == Some(credentials.into().fingerprint())
    }

    fn target(mut self, target: &str) -> Self {
        self.target = Some(target.to_owned());
        self
    }

    fn subject(mut self, subject: impl ToString) -> Self {
        self.subject = Some(subject.to_string());
        self
    }

    fn permission(mut self, permission: impl Into<Permission>) -> Self {
        self.permission = Some(permission.into());
        self
    }
}

/// What the fake hosts hold, by provider, organization, and repository or team.
type Key = (String, String, String);

#[derive(Default)]
struct State {
    calls: Vec<Call>,
    repos: HashMap<Key, Vec<RepoAccess>>,
    members: HashMap<Key, Vec<Member>>,
    /// By provider and organization.
    teams: HashMap<(String, String), Vec<Team>>,
    invitations: HashMap<(String, String), Vec<Invitation>>,
    repo_invitations: HashMap<Key, Vec<Invitation>>,
    /// The fingerprints of the credentials `Jit::forget` was called with.
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    forgotten: Vec<[u8; 32]>,
}

/// Git hosts in memory, which answer in place of the real ones and record each call. They support
/// what the real providers do, so an unsupported operation still fails. Grants, teams and
/// invitations are remembered. An organization has no members of its own, and lists of
/// repositories, projects and groups are empty. Every email address is a user's, whose username
/// is the address, no repository is found by its ID, no invitation has failed, there are no
/// custom roles, a rotated token is `fake-token`, the credentials are healthy, and a repository invitation is accepted when the
/// user has access, and cancelled when not.
///
/// ```no_run
/// # #[cfg(feature = "gitlab")]
/// # async fn example(jit: &laravel_jit::Jit) -> laravel_jit::Result<()> {
/// use laravel_jit::{GitLabConfig, Operation, Permission, Subject};
///
/// let fake = jit.fake();
///
/// jit.build(GitLabConfig::token("tenant-a"))?
///     .grant_repo("acme", "api", &Subject::User("octocat".into()), &Permission::Write)
///     .await?;
///
/// fake.assert_sent(|call| {
///     call.operation == Operation::GrantRepo && call.used(GitLabConfig::token("tenant-a"))
/// });
/// # Ok(()) }
/// ```
#[derive(Clone, Default)]
pub struct JitFake(Arc<Mutex<State>>);

impl JitFake {
    /// Every call so far, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.state().calls.clone()
    }

    /// Assert that a call matches.
    ///
    /// # Panics
    ///
    /// When none does.
    #[track_caller]
    pub fn assert_sent(&self, matches: impl Fn(&Call) -> bool) {
        let calls = self.calls();
        assert!(calls.iter().any(matches), "no call matched: {calls:#?}");
    }

    /// Assert that no provider was called.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_sent(&self) {
        let calls = self.calls();
        assert!(calls.is_empty(), "calls were made: {calls:#?}");
    }

    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    pub(crate) fn forgot(&self, fingerprint: [u8; 32]) {
        self.state().forgotten.push(fingerprint);
    }

    /// Assert that [`Jit::forget`](crate::Jit::forget) was called with these credentials, as an
    /// application must when a tenant disconnects:
    ///
    /// ```no_run
    /// # #[cfg(feature = "gitlab")]
    /// # fn example(jit: &laravel_jit::Jit) {
    /// use laravel_jit::GitLabConfig;
    ///
    /// let fake = jit.fake();
    /// // The application disconnects the tenant...
    /// fake.assert_forgotten(GitLabConfig::token("tenant-a"));
    /// # }
    /// ```
    ///
    /// # Panics
    ///
    /// When it wasn't.
    #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
    #[track_caller]
    pub fn assert_forgotten(&self, credentials: impl Into<crate::Credentials>) {
        assert!(
            self.state()
                .forgotten
                .contains(&credentials.into().fingerprint()),
            "these credentials weren't forgotten"
        );
    }

    pub(crate) fn stand_in(
        &self,
        real: Arc<dyn Provider>,
        credentials: Option<[u8; 32]>,
    ) -> Arc<dyn Provider> {
        Arc::new(Fake {
            real,
            credentials,
            fake: self.clone(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn invitation(invitee: &Invitee, role: &Permission) -> Invitation {
    Invitation {
        id: Some(invitee.to_string()),
        invitee: invitee.to_string(),
        role: Some(role.to_string()),
        failed_reason: None,
        request_id: None,
    }
}

fn receipt(already: bool) -> Receipt {
    Receipt {
        already,
        ..Receipt::default()
    }
}

/// Remove what matches, and say whether anything did.
fn remove<T>(items: &mut Vec<T>, matches: impl Fn(&T) -> bool) -> bool {
    let before = items.len();
    items.retain(|item| !matches(item));
    items.len() < before
}

/// The fake in one provider's place, which keeps its name, capabilities and ranking.
struct Fake {
    real: Arc<dyn Provider>,
    credentials: Option<[u8; 32]>,
    fake: JitFake,
}

impl Fake {
    fn call(&self, operation: Operation, org: &str) -> Call {
        Call {
            provider: self.name().to_owned(),
            operation,
            org: org.to_owned(),
            target: None,
            subject: None,
            permission: None,
            expires_on: None,
            credentials: self.credentials,
        }
    }

    /// Record a call the real provider supports, and give the state to answer it from.
    fn record(&self, call: Call) -> Result<MutexGuard<'_, State>> {
        if !self.supports(call.operation) {
            return Err(self.unsupported(call.operation));
        }
        let mut state = self.fake.state();
        state.calls.push(call);
        Ok(state)
    }

    fn org(&self, org: &str) -> (String, String) {
        (self.name().to_owned(), org.to_owned())
    }

    fn key(&self, org: &str, name: &str) -> Key {
        (self.name().to_owned(), org.to_owned(), name.to_owned())
    }

    fn give_repo(
        &self,
        call: Call,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
    ) -> Result<Receipt> {
        let call = call.target(repo).subject(subject.name());
        let org = call.org.clone();
        let mut state = self.record(call.permission(permission.clone()))?;
        let access = state.repos.entry(self.key(&org, repo)).or_default();
        let already = access
            .iter()
            .any(|access| access.subject.is(subject) && access.permission == *permission);
        access.retain(|access| !access.subject.is(subject));
        access.push(RepoAccess {
            id: None,
            subject: subject.clone(),
            permission: permission.clone(),
        });
        Ok(receipt(already))
    }

    fn send_invitation(
        &self,
        call: Call,
        invitee: &Invitee,
        role: &Permission,
    ) -> Result<Invitation> {
        let org = call.org.clone();
        let mut state = self.record(call.subject(invitee).permission(role.clone()))?;
        let invitation = invitation(invitee, role);
        state
            .invitations
            .entry(self.org(&org))
            .or_default()
            .push(invitation.clone());
        Ok(invitation)
    }
}

#[async_trait]
impl Provider for Fake {
    fn name(&self) -> &str {
        self.real.name()
    }

    fn capabilities(&self) -> &[Operation] {
        self.real.capabilities()
    }

    fn parse_permission(&self, name: &str) -> Permission {
        self.real.parse_permission(name)
    }

    fn host(&self) -> &str {
        self.real.host()
    }

    fn covers(&self, held: &Permission, wanted: &Permission) -> bool {
        self.real.covers(held, wanted)
    }

    fn lowers(&self, held: &Permission, wanted: &Permission) -> bool {
        self.real.lowers(held, wanted)
    }

    async fn invite(&self, org: &str, invitee: &Invitee, role: &Permission) -> Result<Invitation> {
        self.send_invitation(self.call(Operation::Invite, org), invitee, role)
    }

    async fn invite_to_teams(
        &self,
        org: &str,
        invitee: &Invitee,
        role: &Permission,
        teams: &[&str],
    ) -> Result<Invitation> {
        let call = self.call(Operation::InviteToTeams, org);
        self.send_invitation(call.target(&teams.join(",")), invitee, role)
    }

    async fn invite_until(
        &self,
        org: &str,
        invitee: &Invitee,
        role: &Permission,
        expires_on: Date,
    ) -> Result<Invitation> {
        let mut call = self.call(Operation::InviteUntil, org);
        call.expires_on = Some(expires_on);
        self.send_invitation(call, invitee, role)
    }

    async fn invite_to_repo(
        &self,
        org: &str,
        repo: &str,
        invitee: &Invitee,
        permission: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Invitation> {
        let mut call = self.call(Operation::InviteToRepo, org).target(repo);
        call.expires_on = expires_on;
        let mut state = self.record(call.subject(invitee).permission(permission.clone()))?;
        let invitation = invitation(invitee, permission);
        state
            .repo_invitations
            .entry(self.key(org, repo))
            .or_default()
            .push(invitation.clone());
        Ok(invitation)
    }

    async fn repo_invitations(&self, org: &str, repo: &str) -> Result<Vec<Invitation>> {
        let call = self.call(Operation::RepoInvitations, org).target(repo);
        let state = self.record(call)?;
        Ok(state
            .repo_invitations
            .get(&self.key(org, repo))
            .cloned()
            .unwrap_or_default())
    }

    async fn cancel_repo_invitation(
        &self,
        org: &str,
        repo: &str,
        invitation: &str,
    ) -> Result<Receipt> {
        let call = self.call(Operation::CancelRepoInvitation, org).target(repo);
        let mut state = self.record(call.subject(invitation))?;
        let mut removed = false;
        if let Some(invitations) = state.repo_invitations.get_mut(&self.key(org, repo)) {
            removed = remove(invitations, |known| known.id.as_deref() == Some(invitation));
        }
        Ok(receipt(!removed))
    }

    async fn failed_invitations(&self, org: &str) -> Result<Vec<Invitation>> {
        drop(self.record(self.call(Operation::FailedInvitations, org))?);
        Ok(Vec::new())
    }

    async fn custom_roles(&self, org: &str) -> Result<Vec<CustomRole>> {
        drop(self.record(self.call(Operation::CustomRoles, org))?);
        Ok(Vec::new())
    }

    async fn role_permissions(&self, org: &str) -> Result<RolePermissions> {
        drop(self.record(self.call(Operation::RolePermissions, org))?);
        Ok(RolePermissions::default())
    }

    async fn rotate_token(
        &self,
        org: Option<&str>,
        expires_on: Option<Date>,
    ) -> Result<RotatedToken> {
        let mut call = self.call(Operation::RotateToken, org.unwrap_or_default());
        call.expires_on = expires_on;
        drop(self.record(call)?);
        Ok(RotatedToken {
            token: "fake-token".to_owned(),
            expires_on,
        })
    }

    async fn remove_member(&self, org: &str, user: &str) -> Result<Receipt> {
        drop(self.record(self.call(Operation::RemoveMember, org).subject(user))?);
        // An organization has no members here...
        Ok(receipt(true))
    }

    async fn members(&self, org: &str) -> Result<Vec<Member>> {
        drop(self.record(self.call(Operation::Members, org))?);
        Ok(Vec::new())
    }

    async fn pending_invitations(&self, org: &str) -> Result<Vec<Invitation>> {
        let state = self.record(self.call(Operation::PendingInvitations, org))?;
        Ok(state
            .invitations
            .get(&self.org(org))
            .cloned()
            .unwrap_or_default())
    }

    async fn cancel_invitation(&self, org: &str, invitation: &str) -> Result<Receipt> {
        let call = self.call(Operation::CancelInvitation, org);
        let mut state = self.record(call.target(invitation))?;
        let mut removed = false;
        if let Some(invitations) = state.invitations.get_mut(&self.org(org)) {
            removed = remove(invitations, |known| known.id.as_deref() == Some(invitation));
        }
        Ok(receipt(!removed))
    }

    async fn teams(&self, org: &str) -> Result<Vec<Team>> {
        let state = self.record(self.call(Operation::Teams, org))?;
        Ok(state.teams.get(&self.org(org)).cloned().unwrap_or_default())
    }

    async fn create_team(&self, org: &str, team: &TeamSpec) -> Result<Team> {
        let call = self.call(Operation::CreateTeam, org);
        let mut state = self.record(call.target(&team.name))?;
        let created = Team {
            id: team.name.clone(),
            slug: team.name.clone(),
            name: team.name.clone(),
            description: team.description.clone(),
        };
        state
            .teams
            .entry(self.org(org))
            .or_default()
            .push(created.clone());
        Ok(created)
    }

    async fn update_team(&self, org: &str, team: &str, changes: &TeamSpec) -> Result<Team> {
        drop(self.record(self.call(Operation::UpdateTeam, org).target(team))?);
        Ok(Team {
            id: team.to_owned(),
            slug: team.to_owned(),
            name: changes.name.clone(),
            description: changes.description.clone(),
        })
    }

    async fn delete_team(&self, org: &str, team: &str) -> Result<Receipt> {
        let mut state = self.record(self.call(Operation::DeleteTeam, org).target(team))?;
        let mut removed = false;
        if let Some(teams) = state.teams.get_mut(&self.org(org)) {
            removed = remove(teams, |known| known.slug == team);
        }
        Ok(receipt(!removed))
    }

    async fn team_members(&self, org: &str, team: &str) -> Result<Vec<Member>> {
        let state = self.record(self.call(Operation::TeamMembers, org).target(team))?;
        Ok(state
            .members
            .get(&self.key(org, team))
            .cloned()
            .unwrap_or_default())
    }

    async fn add_team_member(
        &self,
        org: &str,
        team: &str,
        user: &str,
        role: TeamRole,
    ) -> Result<Receipt> {
        let call = self.call(Operation::AddTeamMember, org).target(team);
        let mut state = self.record(call.subject(user).permission(role.to_string()))?;
        let members = state.members.entry(self.key(org, team)).or_default();
        let role = Some(role.to_string());
        let already = members
            .iter()
            .any(|member| member.username == user && member.role == role);
        members.retain(|member| member.username != user);
        members.push(Member {
            id: user.to_owned(),
            username: user.to_owned(),
            name: Some(user.to_owned()),
            role,
        });
        Ok(receipt(already))
    }

    async fn remove_team_member(&self, org: &str, team: &str, user: &str) -> Result<Receipt> {
        let call = self.call(Operation::RemoveTeamMember, org).target(team);
        let mut state = self.record(call.subject(user))?;
        let mut removed = false;
        if let Some(members) = state.members.get_mut(&self.key(org, team)) {
            removed = remove(members, |member| member.username == user);
        }
        Ok(receipt(!removed))
    }

    async fn repo_access(&self, org: &str, repo: &str) -> Result<Vec<RepoAccess>> {
        let state = self.record(self.call(Operation::RepoAccess, org).target(repo))?;
        Ok(state
            .repos
            .get(&self.key(org, repo))
            .cloned()
            .unwrap_or_default())
    }

    async fn grant_repo(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
    ) -> Result<Receipt> {
        let call = self.call(Operation::GrantRepo, org);
        self.give_repo(call, repo, subject, permission)
    }

    async fn grant_repo_until(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
        expires_on: Date,
    ) -> Result<Receipt> {
        let mut call = self.call(Operation::GrantRepoUntil, org);
        call.expires_on = Some(expires_on);
        self.give_repo(call, repo, subject, permission)
    }

    async fn add_member(
        &self,
        org: &str,
        user: &str,
        role: &Permission,
        expires_on: Option<Date>,
    ) -> Result<Receipt> {
        let mut call = self.call(Operation::AddMember, org).subject(user);
        call.expires_on = expires_on;
        drop(self.record(call.permission(role.clone()))?);
        Ok(Receipt::default())
    }

    async fn find_user(&self, org: &str, email: &str) -> Result<Option<Member>> {
        drop(self.record(self.call(Operation::FindUser, org).subject(email))?);
        Ok(Some(Member {
            id: email.to_owned(),
            username: email.to_owned(),
            name: Some(email.to_owned()),
            role: None,
        }))
    }

    async fn health(&self, org: &str) -> Result<Health> {
        drop(self.record(self.call(Operation::Health, org))?);
        Ok(Health {
            account: org.to_owned(),
            ..Health::default()
        })
    }

    async fn repositories(&self, org: &str, _cursor: Option<&str>) -> Result<Page<Repository>> {
        drop(self.record(self.call(Operation::Repositories, org))?);
        Ok(Page::default())
    }

    async fn projects(&self, org: &str, _cursor: Option<&str>) -> Result<Page<Project>> {
        drop(self.record(self.call(Operation::Projects, org))?);
        Ok(Page::default())
    }

    async fn all_repositories(&self, _cursor: Option<&str>) -> Result<Page<Repository>> {
        drop(self.record(self.call(Operation::AllRepositories, ""))?);
        Ok(Page::default())
    }

    async fn all_groups(&self, _cursor: Option<&str>) -> Result<Page<Team>> {
        drop(self.record(self.call(Operation::AllGroups, ""))?);
        Ok(Page::default())
    }

    async fn find_repository(&self, id: &str) -> Result<Option<Repository>> {
        drop(self.record(self.call(Operation::FindRepository, "").target(id))?);
        Ok(None)
    }

    async fn repo_invitation(
        &self,
        org: &str,
        repo: &str,
        _invitation: &str,
        user: &str,
    ) -> Result<InvitationStatus> {
        let call = self.call(Operation::RepoInvitation, org).target(repo);
        let state = self.record(call.subject(user))?;
        let user = Subject::User(user.to_owned());
        let has = state
            .repos
            .get(&self.key(org, repo))
            .is_some_and(|access| access.iter().any(|access| access.subject.is(&user)));
        Ok(if has {
            InvitationStatus::Accepted
        } else {
            InvitationStatus::Cancelled
        })
    }

    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        let call = self.call(Operation::RevokeRepo, org).target(repo);
        let mut state = self.record(call.subject(subject.name()))?;
        let mut removed = false;
        if let Some(access) = state.repos.get_mut(&self.key(org, repo)) {
            removed = remove(access, |access| access.subject.is(subject));
        }
        Ok(receipt(!removed))
    }

    async fn effective_access(
        &self,
        org: &str,
        repo: &str,
        user: &str,
    ) -> Result<Option<Permission>> {
        let call = self.call(Operation::EffectiveAccess, org).target(repo);
        let state = self.record(call.subject(user))?;
        let user = Subject::User(user.to_owned());
        Ok(state.repos.get(&self.key(org, repo)).and_then(|access| {
            access
                .iter()
                .find(|access| access.subject.is(&user))
                .map(|access| access.permission.clone())
        }))
    }
}
