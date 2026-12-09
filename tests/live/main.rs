//! The providers against real Git hosts, on throwaway accounts that the `JIT_LIVE_*` variables
//! name: invitations, teams, repository access, and a two-minute grant that the scheduler's own
//! expiry task ends. The README's "Live tests" says how to set the accounts up, and runs it:
//!
//! ```shell
//! cargo test --features live-tests --test live -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! A test whose variables aren't set says which and passes. Each team it creates is named
//! `jit-live-…`, and what a test creates or grants is removed afterwards, even when it fails, as
//! are leftovers from a run that crashed.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use laravel::testing::prelude::*;
use laravel_jit::{
    GrantRequest, Invitee, Jit, JitServiceProvider, Permission, Provider, Status, Subject,
    TeamRole, TeamSpec,
};

/// What each team this suite creates is named with.
const PREFIX: &str = "jit-live-";

/// A throwaway account on one host, from the `JIT_LIVE_*` variables.
struct Host {
    provider: &'static str,
    org: String,
    repo: String,
    /// A member of the organization without direct access to the repository.
    user: String,
    /// The provider's settings, as the application reads them.
    envs: Vec<(&'static str, String)>,
}

/// The variables that aren't set, of those a test read.
#[derive(Default)]
struct Vars(Vec<&'static str>);

impl Vars {
    fn get(&mut self, name: &'static str) -> String {
        let value = optional(name);
        if value.is_none() {
            self.0.push(name);
        }
        value.unwrap_or_default()
    }

    /// Whether every variable is set, after saying which `test` needs otherwise.
    fn set(&self, test: &str) -> bool {
        if !self.0.is_empty() {
            eprintln!("skipped {test}: set {} to run it", self.0.join(", "));
        }
        self.0.is_empty()
    }
}

fn optional(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// GitHub, with a token, or else a GitHub App.
fn github(vars: &mut Vars) -> Host {
    let envs = match (
        optional("JIT_LIVE_GITHUB_TOKEN"),
        optional("JIT_LIVE_GITHUB_APP_ID"),
        optional("JIT_LIVE_GITHUB_APP_PRIVATE_KEY"),
    ) {
        (Some(token), _, _) => vec![("GITHUB_TOKEN", token)],
        (None, Some(id), Some(key)) => vec![
            ("GITHUB_TOKEN", String::new()),
            ("GITHUB_APP_ID", id),
            ("GITHUB_APP_PRIVATE_KEY", key),
            (
                "GITHUB_APP_INSTALLATION_ID",
                optional("JIT_LIVE_GITHUB_APP_INSTALLATION_ID").unwrap_or_default(),
            ),
        ],
        _ => {
            vars.0.push(
                "JIT_LIVE_GITHUB_TOKEN (or JIT_LIVE_GITHUB_APP_ID and JIT_LIVE_GITHUB_APP_PRIVATE_KEY)",
            );
            Vec::new()
        }
    };
    Host {
        provider: "github",
        org: vars.get("JIT_LIVE_GITHUB_ORG"),
        repo: vars.get("JIT_LIVE_GITHUB_REPO"),
        user: vars.get("JIT_LIVE_GITHUB_USER"),
        envs,
    }
}

fn gitlab(vars: &mut Vars) -> Host {
    Host {
        provider: "gitlab",
        org: vars.get("JIT_LIVE_GITLAB_GROUP"),
        repo: vars.get("JIT_LIVE_GITLAB_PROJECT"),
        user: vars.get("JIT_LIVE_GITLAB_USER"),
        envs: vec![
            ("GITLAB_URL", vars.get("JIT_LIVE_GITLAB_URL")),
            ("GITLAB_TOKEN", vars.get("JIT_LIVE_GITLAB_TOKEN")),
        ],
    }
}

fn bitbucket(vars: &mut Vars) -> Host {
    Host {
        provider: "bitbucket",
        org: vars.get("JIT_LIVE_BITBUCKET_WORKSPACE"),
        repo: vars.get("JIT_LIVE_BITBUCKET_REPO"),
        user: vars.get("JIT_LIVE_BITBUCKET_USER"),
        envs: vec![
            ("BITBUCKET_EMAIL", vars.get("JIT_LIVE_BITBUCKET_EMAIL")),
            (
                "BITBUCKET_API_TOKEN",
                vars.get("JIT_LIVE_BITBUCKET_API_TOKEN"),
            ),
        ],
    }
}

/// Run `body` in an application with only this host's credentials, on SQLite in memory, then
/// `cleanup` whatever happened, then fail with what went wrong.
async fn run(
    host: &Host,
    body: impl AsyncFnOnce(&Application) -> Result<(), String>,
    cleanup: impl AsyncFnOnce() -> Result<(), String>,
) {
    let mut envs = vec![("DATABASE_URL", "sqlite::memory:".to_owned())];
    envs.extend(host.envs.iter().cloned());
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(envs)
        .with_providers(|providers| {
            providers.add(JitServiceProvider::new());
        })
        .refresh_database()
        .create();
    app.scope(async || {
        let outcome = body(&app).await;
        let cleaned = cleanup().await;
        if let Err(error) = outcome.and(cleaned) {
            panic!("{}: {error}", host.provider);
        }
    })
    .await;
}

/// A name no earlier run used.
fn unique() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("{PREFIX}{millis}")
}

fn check(holds: bool, failure: impl FnOnce() -> String) -> Result<(), String> {
    if holds { Ok(()) } else { Err(failure()) }
}

fn call<T>(result: laravel_jit::Result<T>, what: &str) -> Result<T, String> {
    result.map_err(|error| format!("{what}: {error}"))
}

async fn provider(host: &Host) -> Arc<dyn Provider> {
    laravel_jit::provider(host.provider).await.unwrap()
}

// Invitations: invite, find it pending, cancel it...

async fn invite(host: &Host, invitee: &str) -> Result<(), String> {
    let provider = provider(host).await;
    let email = Invitee::Email(invitee.to_owned());
    let invited = call(
        provider.invite(&host.org, &email, &Permission::Read).await,
        "invite",
    )?;
    let id = invited.id.ok_or_else(|| {
        format!(
            "{invitee} is in {} already; use an address that isn't",
            host.org
        )
    })?;
    let pending = call(
        provider.pending_invitations(&host.org).await,
        "pending_invitations",
    )?;
    check(
        pending
            .iter()
            .any(|invitation| invitation.id.as_deref() == Some(id.as_str())),
        || format!("invitation {id} isn't pending: {pending:?}"),
    )
}

/// Cancel each invitation to `invitee`, and check none is left.
async fn cancel_invitations(host: &Host, invitee: &str) -> Result<(), String> {
    let provider = provider(host).await;
    let pending = async || -> Result<Vec<String>, String> {
        let pending = call(
            provider.pending_invitations(&host.org).await,
            "pending_invitations",
        )?;
        Ok(pending
            .into_iter()
            .filter(|invitation| invitation.invitee.eq_ignore_ascii_case(invitee))
            .filter_map(|invitation| invitation.id)
            .collect())
    };
    for id in pending().await? {
        call(
            provider.cancel_invitation(&host.org, &id).await,
            "cancel_invitation",
        )?;
    }
    let left = pending().await?;
    check(left.is_empty(), || {
        format!("invitations {left:?} are still pending")
    })
}

async fn invitations(host: Host, invitee: String) {
    run(
        &host,
        async |_| {
            cancel_invitations(&host, &invitee).await?;
            invite(&host, &invitee).await
        },
        async || cancel_invitations(&host, &invitee).await,
    )
    .await;
}

// Teams: create one, add the user, remove them, delete it...

async fn role_in(host: &Host, team: &str) -> Result<Option<String>, String> {
    let members = call(
        provider(host).await.team_members(&host.org, team).await,
        "team_members",
    )?;
    Ok(members
        .into_iter()
        .find(|member| member.username.eq_ignore_ascii_case(&host.user))
        .map(|member| member.role.unwrap_or_default()))
}

async fn team(host: &Host) -> Result<(), String> {
    let provider = provider(host).await;
    let spec = TeamSpec::new(unique()).description("laravel-jit's live tests: safe to delete");
    let team = call(provider.create_team(&host.org, &spec).await, "create_team")?;
    let slug = team.slug.as_str();
    let outcome = async {
        call(
            provider
                .add_team_member(&host.org, slug, &host.user, TeamRole::Member)
                .await,
            "add_team_member",
        )?;
        let role = role_in(host, slug).await?;
        check(role.as_deref() == Some("member"), || {
            format!("{} is {role:?} in {slug}, not a member", host.user)
        })?;
        call(
            provider
                .remove_team_member(&host.org, slug, &host.user)
                .await,
            "remove_team_member",
        )?;
        let role = role_in(host, slug).await?;
        check(role.is_none(), || {
            format!("{} is still {role:?} in {slug}", host.user)
        })
    }
    .await;
    let deleted = call(provider.delete_team(&host.org, slug).await, "delete_team");
    outcome.and(deleted.map(drop))
}

/// Delete the teams earlier runs left. GitLab may be deleting them still, so failing to doesn't
/// count.
async fn delete_leftover_teams(host: &Host) -> Result<(), String> {
    let provider = provider(host).await;
    for team in call(provider.teams(&host.org).await, "teams")? {
        if team.name.starts_with(PREFIX) {
            let _ = provider.delete_team(&host.org, &team.slug).await;
        }
    }
    Ok(())
}

async fn teams(host: Host) {
    run(
        &host,
        async |_| {
            delete_leftover_teams(&host).await?;
            team(&host).await
        },
        async || Ok(()),
    )
    .await;
}

// Repository access: grant it, find it in effect, revoke it...

async fn direct(host: &Host) -> Result<Option<Permission>, String> {
    let user = Subject::User(host.user.clone());
    let access = call(
        provider(host)
            .await
            .repo_access(&host.org, &host.repo)
            .await,
        "repo_access",
    )?;
    Ok(access
        .into_iter()
        .find(|access| access.subject.is(&user))
        .map(|access| access.permission))
}

async fn grant_and_check(host: &Host) -> Result<(), String> {
    let provider = provider(host).await;
    let user = Subject::User(host.user.clone());
    for attempt in ["grant_repo", "grant_repo again"] {
        let receipt = call(
            provider
                .grant_repo(&host.org, &host.repo, &user, &Permission::Write)
                .await,
            attempt,
        )?;
        check(receipt.id.is_none(), || {
            format!("{} was invited, so isn't in {}", host.user, host.org)
        })?;
    }
    let direct = direct(host).await?;
    check(direct == Some(Permission::Write), || {
        format!("{} has {direct:?} directly", host.user)
    })?;
    let effective = call(
        provider
            .effective_access(&host.org, &host.repo, &host.user)
            .await,
        "effective_access",
    )?;
    check(
        effective
            .as_ref()
            .is_some_and(|effective| provider.covers(effective, &Permission::Write)),
        || format!("{} has {effective:?} in effect", host.user),
    )
}

/// Take the user's direct access away, and check it's gone.
async fn revoke(host: &Host) -> Result<(), String> {
    let user = Subject::User(host.user.clone());
    call(
        provider(host)
            .await
            .revoke_repo(&host.org, &host.repo, &user)
            .await,
        "revoke_repo",
    )?;
    let direct = direct(host).await?;
    check(direct.is_none(), || {
        format!("{} still has {direct:?} directly", host.user)
    })
}

async fn repo_access(host: Host) {
    run(
        &host,
        async |_| {
            revoke(&host).await?;
            grant_and_check(&host).await
        },
        async || revoke(&host).await,
    )
    .await;
}

// Just-in-time access: a two-minute grant, which the scheduler's expiry task ends...

async fn expiring_grant(host: &Host, app: &Application) -> Result<(), String> {
    let jit = app.resolve::<Jit>().await;
    let grant = jit
        .grant(
            GrantRequest::new(host.provider, &host.org)
                .repo(&host.repo)
                .user(&host.user)
                .permission(Permission::Write)
                .expires_in(2.minutes())
                .reason("laravel-jit's live tests")
                .requester("live-tests"),
        )
        .await
        .map_err(|error| format!("grant: {error}"))?;
    check(grant.status == Status::Active && !grant.preexisting, || {
        format!("the grant is {grant:?}")
    })?;
    let given = direct(host).await?;
    check(given == Some(Permission::Write), || {
        format!("{} has {given:?}, not write", host.user)
    })?;

    let left = grant.expires_at.as_second() - laravel::now().timestamp().as_second();
    laravel::task::sleep((left.max(0) + 5).seconds()).await;
    let ran = app.command("schedule:run").await;
    let ended = jit
        .find(grant.id)
        .await
        .map_err(|error| error.to_string())?
        .ok_or("the grant is gone")?;
    check(ended.status == Status::Expired, || {
        format!(
            "the scheduler left {ended:?}: {}{}",
            ran.output(),
            ran.error_output()
        )
    })?;
    let kept = direct(host).await?;
    check(kept.is_none(), || format!("{} kept {kept:?}", host.user))
}

async fn expiry(host: Host) {
    run(
        &host,
        async |app| {
            revoke(&host).await?;
            expiring_grant(&host, app).await
        },
        async || revoke(&host).await,
    )
    .await;
}

// The tests, by host. Bitbucket's API 2.0 can't invite people or manage groups...

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_invitations() {
    let mut vars = Vars::default();
    let (host, invitee) = (github(&mut vars), vars.get("JIT_LIVE_GITHUB_INVITEE"));
    if vars.set("github_invitations") {
        invitations(host, invitee).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_teams() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_teams") {
        teams(host).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_repo_access() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_repo_access") {
        repo_access(host).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_grant_expires() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_grant_expires") {
        expiry(host).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn gitlab_invitations() {
    let mut vars = Vars::default();
    let (host, invitee) = (gitlab(&mut vars), vars.get("JIT_LIVE_GITLAB_INVITEE"));
    if vars.set("gitlab_invitations") {
        invitations(host, invitee).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn gitlab_teams() {
    let mut vars = Vars::default();
    let host = gitlab(&mut vars);
    if vars.set("gitlab_teams") {
        teams(host).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn gitlab_repo_access() {
    let mut vars = Vars::default();
    let host = gitlab(&mut vars);
    if vars.set("gitlab_repo_access") {
        repo_access(host).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn gitlab_grant_expires() {
    let mut vars = Vars::default();
    let host = gitlab(&mut vars);
    if vars.set("gitlab_grant_expires") {
        expiry(host).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn bitbucket_repo_access() {
    let mut vars = Vars::default();
    let host = bitbucket(&mut vars);
    if vars.set("bitbucket_repo_access") {
        repo_access(host).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn bitbucket_grant_expires() {
    let mut vars = Vars::default();
    let host = bitbucket(&mut vars);
    if vars.set("bitbucket_grant_expires") {
        expiry(host).await;
    }
}
