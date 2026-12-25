//! A Git host that lives in memory: about the smallest provider there is. It keeps who may use
//! each repository and who's in each team, and supports what a grant needs. The crate's tests
//! use it too.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use laravel_jit::{
    Member, Operation, Permission, Provider, Receipt, RepoAccess, Result, Subject, TeamRole,
    async_trait,
};

/// The host. Clones share it, so a test can look at what a grant changed.
#[derive(Clone, Default)]
pub struct Memory(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    /// By organization and repository.
    repos: HashMap<(String, String), Vec<RepoAccess>>,
    /// By organization and team.
    teams: HashMap<(String, String), Vec<Member>>,
}

impl Memory {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn key(org: &str, name: &str) -> (String, String) {
    (org.to_owned(), name.to_owned())
}

#[async_trait]
impl Provider for Memory {
    fn name(&self) -> &str {
        "memory"
    }

    fn capabilities(&self) -> &[Operation] {
        &[
            Operation::RepoAccess,
            Operation::GrantRepo,
            Operation::RevokeRepo,
            Operation::TeamMembers,
            Operation::AddTeamMember,
            Operation::RemoveTeamMember,
        ]
    }

    async fn repo_access(&self, org: &str, repo: &str) -> Result<Vec<RepoAccess>> {
        Ok(self
            .state()
            .repos
            .get(&key(org, repo))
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
        let mut state = self.state();
        let access = state.repos.entry(key(org, repo)).or_default();
        access.retain(|access| !access.subject.is(subject));
        access.push(RepoAccess {
            id: None,
            subject: subject.clone(),
            permission: permission.clone(),
        });
        Ok(Receipt::default())
    }

    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        if let Some(access) = self.state().repos.get_mut(&key(org, repo)) {
            access.retain(|access| !access.subject.is(subject));
        }
        Ok(Receipt::default())
    }

    async fn team_members(&self, org: &str, team: &str) -> Result<Vec<Member>> {
        Ok(self
            .state()
            .teams
            .get(&key(org, team))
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
        let mut state = self.state();
        let members = state.teams.entry(key(org, team)).or_default();
        members.retain(|member| member.username != user);
        members.push(Member {
            id: user.to_owned(),
            username: user.to_owned(),
            name: None,
            role: Some(role.to_string()),
        });
        Ok(Receipt::default())
    }

    async fn remove_team_member(&self, org: &str, team: &str, user: &str) -> Result<Receipt> {
        if let Some(members) = self.state().teams.get_mut(&key(org, team)) {
            members.retain(|member| member.username != user);
        }
        Ok(Receipt::default())
    }
}
