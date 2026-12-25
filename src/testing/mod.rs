//! A fake for applications' tests, as `client::fake()` is for HTTP: [`Jit::fake`](crate::Jit::fake).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;

use crate::{
    Invitation, Invitee, Member, Operation, Permission, Provider, Receipt, RepoAccess, Result,
    Subject, Team, TeamRole, TeamSpec,
};

/// A provider call the fake answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The provider's name, as in `github`.
    pub provider: String,
    pub operation: Operation,
    pub org: String,
    /// The repository, team or invitation the call named.
    pub target: Option<String>,
    /// The user, team or invitee it was about.
    pub subject: Option<String>,
    /// The permission or role it gave.
    pub permission: Option<Permission>,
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
}

/// Git hosts in memory, which answer in place of the real ones and record each call. They support
/// what the real providers do, so an unsupported operation still fails. Grants, teams and
/// invitations are remembered. An organization has no members of its own.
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

    async fn invite(&self, org: &str, invitee: &Invitee, role: &Permission) -> Result<Invitation> {
        let call = self.call(Operation::Invite, org);
        let mut state = self.record(call.subject(invitee).permission(role.clone()))?;
        let invitations = state.invitations.entry(self.org(org)).or_default();
        let invitation = Invitation {
            id: Some(invitee.to_string()),
            invitee: invitee.to_string(),
            role: Some(role.to_string()),
            request_id: None,
        };
        invitations.push(invitation.clone());
        Ok(invitation)
    }

    async fn remove_member(&self, org: &str, user: &str) -> Result<Receipt> {
        drop(self.record(self.call(Operation::RemoveMember, org).subject(user))?);
        Ok(Receipt::default())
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
        if let Some(invitations) = state.invitations.get_mut(&self.org(org)) {
            invitations.retain(|known| known.id.as_deref() != Some(invitation));
        }
        Ok(Receipt::default())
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
        if let Some(teams) = state.teams.get_mut(&self.org(org)) {
            teams.retain(|known| known.slug != team);
        }
        Ok(Receipt::default())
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
        members.retain(|member| member.username != user);
        members.push(Member {
            id: user.to_owned(),
            username: user.to_owned(),
            role: Some(role.to_string()),
        });
        Ok(Receipt::default())
    }

    async fn remove_team_member(&self, org: &str, team: &str, user: &str) -> Result<Receipt> {
        let call = self.call(Operation::RemoveTeamMember, org).target(team);
        let mut state = self.record(call.subject(user))?;
        if let Some(members) = state.members.get_mut(&self.key(org, team)) {
            members.retain(|member| member.username != user);
        }
        Ok(Receipt::default())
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
        let call = self.call(Operation::GrantRepo, org).target(repo);
        let mut state = self.record(call.subject(subject.name()).permission(permission.clone()))?;
        let access = state.repos.entry(self.key(org, repo)).or_default();
        access.retain(|access| !access.subject.is(subject));
        access.push(RepoAccess {
            id: None,
            subject: subject.clone(),
            permission: permission.clone(),
        });
        Ok(Receipt::default())
    }

    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        let call = self.call(Operation::RevokeRepo, org).target(repo);
        let mut state = self.record(call.subject(subject.name()))?;
        if let Some(access) = state.repos.get_mut(&self.key(org, repo)) {
            access.retain(|access| !access.subject.is(subject));
        }
        Ok(Receipt::default())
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
