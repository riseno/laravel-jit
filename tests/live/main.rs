//! The providers against real Git hosts, on throwaway accounts that the `JIT_LIVE_*` variables
//! name: invitations, teams, repository access, and two-minute grants that the scheduler's own
//! expiry task ends, with GitHub's nested teams, a team's repository access, grants that are
//! extended, revoked and drift, and an invitation to a member besides. docs/api.md's "Live tests"
//! says how to set the accounts up, and runs it:
//!
//! ```shell
//! cargo test --features live-tests --test live -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! A test whose variables aren't set says which and passes. Each test first checks the accounts
//! are set up as docs/api.md says, and fails with what to fix if they aren't. Each team it creates
//! is named `jit-live-…`, and what a test creates or grants is removed afterwards, even when it
//! fails, as are leftovers from a run that crashed.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{
    Grant, GrantRequest, Invitee, Jit, JitServiceProvider, Permission, Provider, Status, Subject,
    Team, TeamRole, TeamSpec,
};
use serde_json::Value;

/// What each team this suite creates is named with.
const PREFIX: &str = "jit-live-";

/// A throwaway account on one host, from the `JIT_LIVE_*` variables.
struct Host {
    provider: &'static str,
    org: String,
    repo: String,
    /// The second account, which the tests add to a team and grant access to.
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

/// An application with only this host's credentials, on SQLite in memory.
fn app(host: &Host) -> Application {
    let mut envs = vec![("DATABASE_URL", "sqlite::memory:".to_owned())];
    envs.extend(host.envs.iter().cloned());
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(envs)
        .with_providers(|providers| {
            providers.add(JitServiceProvider::new());
        })
        .refresh_database()
        .create()
}

/// Run `body` in the host's [`app`] once the setup is [`ready`], then `cleanup` whatever
/// happened, then fail with what went wrong.
async fn run(
    host: &Host,
    body: impl AsyncFnOnce(&Application) -> Result<(), String>,
    cleanup: impl AsyncFnOnce() -> Result<(), String>,
) {
    let app = app(host);
    app.scope(async || {
        let outcome = match ready(host).await {
            Ok(()) => body(&app).await,
            unready => unready,
        };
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

// The setup: whether the second account is what docs/api.md asks for...

fn user_var(host: &Host) -> String {
    format!("JIT_LIVE_{}_USER", host.provider.to_uppercase())
}

/// Check the second account is a member of the GitHub organization or Bitbucket workspace but not
/// of the GitLab group, and on GitHub neither an owner nor the token's own account.
async fn ready(host: &Host) -> Result<(), String> {
    let (org, var) = (&host.org, user_var(host));
    let member = call(provider(host).await.members(org).await, "members")?
        .iter()
        .any(|member| member.username.eq_ignore_ascii_case(&host.user));
    if host.provider == "gitlab" {
        check(!member, || {
            format!("{var} is a member of {org}; set it to a user who isn't")
        })?;
    } else {
        check(member, || {
            format!("{var} isn't an active member of {org}; add it as a plain member")
        })?;
    }
    if host.provider == "github" {
        github_ready(host).await
    } else {
        Ok(())
    }
}

/// What only GitHub's own API says, with `JIT_LIVE_GITHUB_TOKEN`: whose token it is, and whether
/// the second account is an owner. A GitHub App's token isn't at hand, so under one an owner has
/// admin on the repository, and the repository tests skip.
async fn github_ready(host: &Host) -> Result<(), String> {
    let Some(token) = github_token(host) else {
        return Ok(());
    };
    let (org, user) = (host.org.as_str(), host.user.as_str());
    let me = github_get(token, "/user", &[]).await?;
    check(
        !me["login"]
            .as_str()
            .is_some_and(|login| login.eq_ignore_ascii_case(user)),
        || {
            format!(
                "JIT_LIVE_GITHUB_USER is {user}, the account JIT_LIVE_GITHUB_TOKEN belongs to; set it to a second account"
            )
        },
    )?;
    let membership = github_get(
        token,
        "/orgs/{org}/memberships/{user}",
        &[("org", org), ("user", user)],
    )
    .await?;
    check(membership["role"] != "admin", || {
        format!("JIT_LIVE_GITHUB_USER is an owner of {org}; make it a plain member")
    })
}

fn github_token(host: &Host) -> Option<&str> {
    host.envs
        .iter()
        .find(|(name, token)| *name == "GITHUB_TOKEN" && !token.is_empty())
        .map(|(_, token)| token.as_str())
}

async fn github_get(token: &str, path: &str, parameters: &[(&str, &str)]) -> Result<Value, String> {
    let response = client::base_url("https://api.github.com")
        .get(path)
        .url_parameters(parameters.to_vec())
        .token(token)
        .accept("application/vnd.github+json")
        .send()
        .await
        .map_err(|error| format!("GET {path}: {error}"))?;
    check(response.successful(), || {
        format!("GET {path}: {} {}", response.status(), response.text())
    })?;
    response
        .json()
        .map_err(|error| format!("GET {path}: {error}"))
}

// Invitations: invite, find it pending, cancel it, and invite a member...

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

/// The IDs of the invitations to `invitee` that wait for an answer.
async fn pending_for(host: &Host, invitee: &str) -> Result<Vec<String>, String> {
    let pending = call(
        provider(host).await.pending_invitations(&host.org).await,
        "pending_invitations",
    )?;
    Ok(pending
        .into_iter()
        .filter(|invitation| invitation.invitee.eq_ignore_ascii_case(invitee))
        .filter_map(|invitation| invitation.id)
        .collect())
}

/// Cancel each invitation to `invitee`, and check none is left.
async fn cancel_invitations(host: &Host, invitee: &str) -> Result<(), String> {
    let provider = provider(host).await;
    for id in pending_for(host, invitee).await? {
        call(
            provider.cancel_invitation(&host.org, &id).await,
            "cancel_invitation",
        )?;
    }
    let left = pending_for(host, invitee).await?;
    check(left.is_empty(), || {
        format!("invitations {left:?} are still pending")
    })
}

/// Run `body` once no invitation to `invitee` waits, then cancel the ones it left.
async fn invitations(
    host: Host,
    invitee: String,
    body: impl AsyncFnOnce(&Host, &str) -> Result<(), String>,
) {
    run(
        &host,
        async |_| {
            cancel_invitations(&host, &invitee).await?;
            body(&host, &invitee).await
        },
        async || cancel_invitations(&host, &invitee).await,
    )
    .await;
}

/// Invite `member`, who's in the organization already, by username: the provider answers with no
/// invitation, as `Invitation::id` says, and none waits for them.
async fn invite_member(host: &Host, member: &str) -> Result<(), String> {
    let invitee = Invitee::Username(member.to_owned());
    let invited = call(
        provider(host)
            .await
            .invite(&host.org, &invitee, &Permission::Read)
            .await,
        "invite",
    )?;
    check(invited.id.is_none(), || {
        format!(
            "{member} was invited to {}, though a member: {invited:?}",
            host.org
        )
    })?;
    let pending = pending_for(host, member).await?;
    check(pending.is_empty(), || {
        format!("invitations {pending:?} to {member} are pending")
    })
}

// Teams: create one, add the user, remove them, delete it; nest one, rename it, grant one...

/// What each team this suite creates says about itself.
const DESCRIPTION: &str = "laravel-jit's live tests: safe to delete";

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

async fn create_team(host: &Host, spec: TeamSpec) -> Result<Team, String> {
    call(
        provider(host)
            .await
            .create_team(&host.org, &spec.description(DESCRIPTION))
            .await,
        "create_team",
    )
}

async fn team(host: &Host) -> Result<(), String> {
    let provider = provider(host).await;
    let team = create_team(host, TeamSpec::new(unique())).await?;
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

/// Delete the teams whose names start with `prefix`, children first, as a child's name is its
/// parent's and more. Each is tried, and the first that can't be deleted fails.
async fn delete_teams(host: &Host, prefix: &str) -> Result<(), String> {
    let provider = provider(host).await;
    let mut teams = call(provider.teams(&host.org).await, "teams")?;
    teams.retain(|team| team.name.starts_with(prefix));
    teams.sort_by_key(|team| std::cmp::Reverse(team.name.len()));
    let mut deleted = Ok(());
    for team in teams {
        let receipt = call(
            provider.delete_team(&host.org, &team.slug).await,
            "delete_team",
        );
        deleted = deleted.and(receipt.map(drop));
    }
    deleted
}

/// Delete the teams earlier runs left. GitLab may be deleting them still, so failing to doesn't
/// count.
async fn delete_leftover_teams(host: &Host) {
    let _ = delete_teams(host, PREFIX).await;
}

async fn teams(host: Host) {
    run(
        &host,
        async |_| {
            delete_leftover_teams(&host).await;
            team(&host).await
        },
        async || Ok(()),
    )
    .await;
}

/// Run `body` with a name for the teams it makes, once the teams earlier runs left are gone, then
/// delete the teams it made.
async fn with_teams(host: Host, body: impl AsyncFnOnce(&Host, &str) -> Result<(), String>) {
    let name = unique();
    run(
        &host,
        async |_| {
            delete_leftover_teams(&host).await;
            body(&host, &name).await
        },
        async || delete_teams(&host, &name).await,
    )
    .await;
}

/// Check the GitHub team `child` is nested under `parent`, which only GitHub's own API says, with
/// `JIT_LIVE_GITHUB_TOKEN`.
async fn check_parent(host: &Host, child: &str, parent: &str) -> Result<(), String> {
    let Some(token) = github_token(host) else {
        eprintln!("github: {child}'s parent isn't checked under a GitHub App");
        return Ok(());
    };
    let team = github_get(
        token,
        "/orgs/{org}/teams/{team}",
        &[("org", &host.org), ("team", child)],
    )
    .await?;
    let found = team["parent"]["slug"].as_str();
    check(found == Some(parent), || {
        format!("{child} is under {found:?}, not {parent}")
    })
}

/// A parent team and a child under it, which is renamed and described anew, and keeps its parent.
async fn nested_teams(host: &Host, name: &str) -> Result<(), String> {
    let parent = create_team(host, TeamSpec::new(name)).await?;
    let child = create_team(
        host,
        TeamSpec::new(format!("{name}-child")).parent(&parent.slug),
    )
    .await?;
    check_parent(host, &child.slug, &parent.slug).await?;

    let provider = provider(host).await;
    let changes = TeamSpec::new(format!("{name}-child-renamed"))
        .description("laravel-jit's live tests: renamed, and safe to delete");
    let updated = call(
        provider.update_team(&host.org, &child.slug, &changes).await,
        "update_team",
    )?;
    let listed = call(provider.teams(&host.org).await, "teams")?
        .into_iter()
        .find(|team| team.id == child.id);
    check(
        listed.as_ref().is_some_and(|team| {
            team.name == changes.name && team.description == changes.description
        }),
        || format!("{} is {listed:?} after update_team", child.slug),
    )?;
    check_parent(host, &updated.slug, &parent.slug).await
}

/// A team's access to the repository, granted and revoked.
async fn team_repo_access(host: &Host, name: &str) -> Result<(), String> {
    let team = Subject::Team(create_team(host, TeamSpec::new(name)).await?.slug);
    let provider = provider(host).await;
    call(
        provider
            .grant_repo(&host.org, &host.repo, &team, &Permission::Write)
            .await,
        "grant_repo",
    )?;
    let listed = access_of(host, &team).await?;
    check(listed == Some(Permission::Write), || {
        format!("{} has {listed:?} on {}, not write", team.name(), host.repo)
    })?;
    call(
        provider.revoke_repo(&host.org, &host.repo, &team).await,
        "revoke_repo",
    )?;
    let listed = access_of(host, &team).await?;
    check(listed.is_none(), || {
        format!("{} still has {listed:?} on {}", team.name(), host.repo)
    })
}

// Repository access: grant it, find it in effect, revoke it...

/// What `subject` has on the repository, as its list of access says.
async fn access_of(host: &Host, subject: &Subject) -> Result<Option<Permission>, String> {
    let access = call(
        provider(host)
            .await
            .repo_access(&host.org, &host.repo)
            .await,
        "repo_access",
    )?;
    Ok(access
        .into_iter()
        .find(|access| access.subject.is(subject))
        .map(|access| access.permission))
}

async fn direct(host: &Host) -> Result<Option<Permission>, String> {
    access_of(host, &Subject::User(host.user.clone())).await
}

async fn effective(host: &Host) -> Result<Option<Permission>, String> {
    call(
        provider(host)
            .await
            .effective_access(&host.org, &host.repo, &host.user)
            .await,
        "effective_access",
    )
}

/// Take away the direct access an earlier run left, then find what the user still has on the
/// repository, from what the test can't take away, and the level above it that the test grants:
/// write, then maintain, then admin. `None`, after saying why, when they have admin already.
async fn baseline(host: &Host) -> Result<Option<(Option<Permission>, Permission)>, String> {
    revoke(host).await?;
    let provider = provider(host).await;
    let held = effective(host).await?;
    // Bitbucket's write is maintain too...
    let levels: &[Permission] = if host.provider == "bitbucket" {
        &[Permission::Write, Permission::Admin]
    } else {
        &[Permission::Write, Permission::Maintain, Permission::Admin]
    };
    let through = match host.provider {
        "github" => "a team or the organization's base permission",
        "gitlab" => "a parent group or a group the project is shared with",
        _ => "a group, the repository's project or a workspace admin's role",
    };
    let (name, var, repo) = (host.provider, user_var(host), &host.repo);
    let above = levels.iter().find(|level| {
        held.as_ref()
            .is_none_or(|held| !provider.covers(held, level))
    });
    let Some(level) = above.cloned() else {
        eprintln!(
            "{name}: skipped, as {var} has admin on {repo} already, through {through}, and no level above it can be granted"
        );
        return Ok(None);
    };
    if let Some(held) = &held {
        eprintln!(
            "{name}: {var} has {held} on {repo} through {through}, which the test can't take away, so it grants {level}"
        );
    }
    Ok(Some((held, level)))
}

/// Check the user has `level` directly, and in effect.
async fn in_effect(host: &Host, level: &Permission) -> Result<(), String> {
    let direct = direct(host).await?;
    check(direct.as_ref() == Some(level), || {
        format!("{} has {direct:?} directly, not {level}", host.user)
    })?;
    let provider = provider(host).await;
    let effective = effective(host).await?;
    check(
        effective
            .as_ref()
            .is_some_and(|effective| provider.covers(effective, level)),
        || format!("{} has {effective:?} in effect, not {level}", host.user),
    )
}

/// Check the user's direct access is gone, and they're back to what they had before the test
/// gave them more.
async fn back_to(host: &Host, held: Option<&Permission>) -> Result<(), String> {
    let kept = direct(host).await?;
    check(kept.is_none(), || format!("{} kept {kept:?}", host.user))?;
    let now = effective(host).await?;
    check(now.as_ref() == held, || {
        format!(
            "{} has {now:?} in effect, not {held:?} as before",
            host.user
        )
    })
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

/// Run `body`, which grants the user access to the repository, then take that access away.
async fn repo_test(host: Host, body: impl AsyncFnOnce(&Host, &Application) -> Result<(), String>) {
    run(
        &host,
        async |app| body(&host, app).await,
        async || revoke(&host).await,
    )
    .await;
}

/// Grant a level above what the user has, twice, then revoke it.
async fn granted_and_revoked(host: &Host, _: &Application) -> Result<(), String> {
    let Some((held, level)) = baseline(host).await? else {
        return Ok(());
    };
    let provider = provider(host).await;
    let user = Subject::User(host.user.clone());
    for attempt in ["grant_repo", "grant_repo again"] {
        let receipt = call(
            provider
                .grant_repo(&host.org, &host.repo, &user, &level)
                .await,
            attempt,
        )?;
        check(receipt.id.is_none(), || {
            format!("{} was invited, so isn't in {}", host.user, host.org)
        })?;
    }
    in_effect(host, &level).await?;
    revoke(host).await?;
    back_to(host, held.as_ref()).await
}

// Just-in-time access: grants that run out, that are extended and revoked, and that drift...

/// A two-minute grant for the user.
fn request(host: &Host) -> GrantRequest {
    GrantRequest::new(host.provider, &host.org)
        .user(&host.user)
        .expires_in(2.minutes())
        .reason("laravel-jit's live tests")
        .requester("live-tests")
}

/// Ask for the grant, and check it applied.
async fn grant(jit: &Jit, request: GrantRequest) -> Result<Grant, String> {
    let grant = jit
        .grant(request)
        .await
        .map_err(|error| format!("grant: {error}"))?;
    check(grant.status == Status::Active && !grant.preexisting, || {
        format!("the grant is {grant:?}")
    })?;
    Ok(grant)
}

async fn find(jit: &Jit, id: i64) -> Result<Grant, String> {
    jit.find(id)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("grant {id} is gone"))
}

async fn revoke_grant(jit: &Jit, id: i64) -> Result<(), String> {
    let revoked = jit
        .revoke(id, "live-tests")
        .await
        .map_err(|error| format!("revoke: {error}"))?;
    check(revoked.status == Status::Revoked, || {
        format!("the revoked grant is {revoked:?}")
    })
}

/// A repository grant a level above what the user has, and with `team`, a grant of a new team's
/// membership, which share their two minutes, until the scheduler's own expiry task ends them.
async fn expiring_grants(host: &Host, app: &Application, team: Option<&str>) -> Result<(), String> {
    let jit = app.resolve::<Jit>().await;
    let repo = baseline(host).await?;
    let mut grants = Vec::new();
    if let Some((_, level)) = &repo {
        grants.push(
            grant(
                &jit,
                request(host).repo(&host.repo).permission(level.clone()),
            )
            .await?,
        );
        in_effect(host, level).await?;
    }
    let team = match team {
        Some(name) => {
            let slug = create_team(host, TeamSpec::new(name)).await?.slug;
            grants.push(grant(&jit, request(host).team(&slug)).await?);
            let role = role_in(host, &slug).await?;
            check(role.as_deref() == Some("member"), || {
                format!("{} is {role:?} in {slug}, not a member", host.user)
            })?;
            Some(slug)
        }
        None => None,
    };
    let Some(last) = grants.iter().filter_map(|grant| grant.expires_at).max() else {
        return Ok(());
    };

    let left = last.as_second() - laravel::now().timestamp().as_second();
    laravel::task::sleep((left.max(0) + 5).seconds()).await;
    let ran = app.command("schedule:run").await;
    for grant in &grants {
        let ended = find(&jit, grant.id).await?;
        check(ended.status == Status::Expired, || {
            format!(
                "the scheduler left {ended:?}: {}{}",
                ran.output(),
                ran.error_output()
            )
        })?;
    }
    if let Some((held, _)) = &repo {
        back_to(host, held.as_ref()).await?;
    }
    if let Some(slug) = &team {
        let role = role_in(host, slug).await?;
        check(role.is_none(), || {
            format!("{} is still {role:?} in {slug}", host.user)
        })?;
    }
    Ok(())
}

/// The grants' expiry, with a team's membership among them for `team`.
async fn expiry(host: Host, team: bool) {
    let name = unique();
    run(
        &host,
        async |app| {
            if team {
                delete_leftover_teams(&host).await;
            }
            expiring_grants(&host, app, team.then_some(name.as_str())).await
        },
        async || {
            let revoked = revoke(&host).await;
            if team {
                revoked.and(delete_teams(&host, &name).await)
            } else {
                revoked
            }
        },
    )
    .await;
}

/// A grant that's extended, and still in effect, then revoked by hand, which puts back what the
/// user had.
async fn extended_and_revoked(host: &Host, app: &Application) -> Result<(), String> {
    let Some((held, level)) = baseline(host).await? else {
        return Ok(());
    };
    let jit = app.resolve::<Jit>().await;
    let granted = grant(
        &jit,
        request(host).repo(&host.repo).permission(level.clone()),
    )
    .await?;
    let later = granted
        .expires_at
        .ok_or("the grant has no expiry")?
        .checked_add(5.minutes())
        .map_err(|error| error.to_string())?;
    jit.extend_grant(granted.id, later, "live-tests")
        .await
        .map_err(|error| format!("extend_grant: {error}"))?;
    let stored = find(&jit, granted.id).await?;
    check(
        stored.status == Status::Active
            && stored.expires_at.map(|at| at.as_second()) == Some(later.as_second()),
        || format!("the extended grant is {stored:?}, not active until {later}"),
    )?;
    in_effect(host, &level).await?;
    revoke_grant(&jit, granted.id).await?;
    back_to(host, held.as_ref()).await
}

/// A grant whose access is taken away behind its back: reconcile, which only reads, reports it,
/// and reports nothing once the grant is revoked.
async fn drift(host: &Host, app: &Application) -> Result<(), String> {
    let Some((_, level)) = baseline(host).await? else {
        return Ok(());
    };
    let jit = app.resolve::<Jit>().await;
    let granted = grant(&jit, request(host).repo(&host.repo).permission(level)).await?;
    revoke(host).await?;
    let reconcile = async || {
        jit.reconcile()
            .await
            .map_err(|error| format!("reconcile: {error}"))
    };
    let found = reconcile().await?;
    check(
        matches!(found.as_slice(), [drift] if drift.grant.id == granted.id
            && drift.expected == granted.access()
            && drift.actual == "none"),
        || {
            format!(
                "reconcile found {found:?}, not that {} is gone",
                granted.access()
            )
        },
    )?;
    let stored = find(&jit, granted.id).await?;
    check(stored.status == Status::Active, || {
        format!("reconcile changed the grant to {stored:?}")
    })?;
    revoke_grant(&jit, granted.id).await?;
    let found = reconcile().await?;
    check(found.is_empty(), || {
        format!("reconcile still found {found:?}")
    })
}

// The setup and the repository tests' levels against `client::fake()`, which `cargo test
// --all-features` runs...

fn fake_host() -> Host {
    Host {
        provider: "github",
        org: "acme".into(),
        repo: "api".into(),
        user: "octocat".into(),
        envs: vec![("GITHUB_TOKEN", "ghp_test".into())],
    }
}

/// A fake GitHub where the token is `token_of`'s, `octocat` is in `acme` with `role`, or isn't
/// for `None`, and `api` gives them `base` besides their direct role: `admin`, as an earlier run
/// left it. A route it doesn't know gets a `599`.
#[must_use = "the fake answers only while it's kept"]
fn fake_github(
    token_of: &'static str,
    role: Option<&'static str>,
    base: &'static str,
) -> client::HttpFake {
    let direct = Mutex::new(Some("admin".to_owned()));
    client::fake().with("*", move |request: &client::Request| {
        let path = request.url().trim_start_matches("https://api.github.com");
        let mut direct = direct.lock().unwrap();
        let body = match (request.method().as_str(), path) {
            ("GET", "/orgs/acme/members?per_page=100") if role.is_some() => {
                json!([{ "login": "octocat" }])
            }
            ("GET", "/orgs/acme/members?per_page=100") => json!([]),
            ("GET", "/user") => json!({ "login": token_of }),
            ("GET", "/orgs/acme/memberships/octocat") => json!({ "state": "active", "role": role }),
            ("GET", "/users/octocat" | "/user/583231") => {
                json!({ "id": 583231, "login": "octocat" })
            }
            ("GET", "/repos/acme/api") => json!({ "id": 1, "name": "api" }),
            ("POST", "/orgs/acme/invitations") => {
                return client::response().status(422).json(json!({
                    "message": "Validation Failed",
                    "errors": [{ "message": "Invitee is already a part of this organization" }],
                }));
            }
            ("GET", "/orgs/acme/invitations?per_page=100") => json!([]),
            ("PUT", "/repos/acme/api/collaborators/octocat") => {
                let sent: Value = request.json().unwrap();
                // GitHub reads back `push` as `write`...
                let role = match sent["permission"].as_str().unwrap() {
                    "push" => "write",
                    role => role,
                };
                *direct = Some(role.to_owned());
                return client::response().status(204);
            }
            ("DELETE", "/repos/acme/api/collaborators/octocat") => {
                *direct = None;
                return client::response().status(204);
            }
            (
                "GET",
                "/repos/acme/api/invitations?per_page=100" | "/repos/acme/api/teams?per_page=100",
            ) => json!([]),
            ("GET", "/repos/acme/api/collaborators?affiliation=direct&per_page=100") => json!(
                direct
                    .iter()
                    .map(|role| json!({ "login": "octocat", "role_name": role }))
                    .collect::<Vec<_>>()
            ),
            // The highest role from every source, which the direct one is here when there is one...
            ("GET", "/repos/acme/api/collaborators/octocat/permission") => {
                json!({ "role_name": direct.as_deref().unwrap_or(base) })
            }
            (method, path) => {
                return client::response()
                    .status(599)
                    .body(format!("no route for {method} {path}"));
            }
        };
        client::response().json(body)
    })
}

#[laravel::test]
async fn the_setup_check_names_the_fix() {
    let host = fake_host();
    for (token_of, role, error) in [
        ("ops", Some("member"), None),
        (
            "ops",
            None,
            Some("JIT_LIVE_GITHUB_USER isn't an active member of acme; add it as a plain member"),
        ),
        (
            "octocat",
            Some("admin"),
            Some(
                "JIT_LIVE_GITHUB_USER is octocat, the account JIT_LIVE_GITHUB_TOKEN belongs to; set it to a second account",
            ),
        ),
        (
            "ops",
            Some("admin"),
            Some("JIT_LIVE_GITHUB_USER is an owner of acme; make it a plain member"),
        ),
    ] {
        app(&host)
            .scope(async || {
                let http = fake_github(token_of, role, "write");
                assert_eq!(ready(&host).await.err().as_deref(), error);
                // The fake answered, so nothing reached GitHub...
                assert_eq!(sent(&http)[0], "GET /orgs/acme/members?per_page=100");
            })
            .await;
    }
}

#[laravel::test]
async fn the_repository_tests_grant_a_level_above_what_they_cant_take_away() {
    let host = fake_host();
    for (base, held, level) in [
        ("none", None, Some(Permission::Write)),
        ("read", Some(Permission::Read), Some(Permission::Write)),
        ("write", Some(Permission::Write), Some(Permission::Maintain)),
        (
            "maintain",
            Some(Permission::Maintain),
            Some(Permission::Admin),
        ),
        ("admin", Some(Permission::Admin), None),
    ] {
        let app = app(&host);
        app.scope(async || {
            let http = fake_github("ops", Some("member"), base);
            let found = baseline(&host).await.unwrap();
            assert_eq!(found, level.clone().map(|level| (held.clone(), level)));
            granted_and_revoked(&host, &app).await.unwrap();
            // The earlier run's direct admin went first, through the fake...
            let first = sent(&http)
                .into_iter()
                .find(|route| !route.starts_with("GET "));
            assert_eq!(
                first.as_deref(),
                Some("DELETE /repos/acme/api/collaborators/octocat")
            );
        })
        .await;
    }
}

#[laravel::test]
async fn the_grant_tests_extend_revoke_and_find_drift() {
    let host = fake_host();
    let app = app(&host);
    app.scope(async || {
        let http = fake_github("ops", Some("member"), "write");
        extended_and_revoked(&host, &app).await.unwrap();
        drift(&host, &app).await.unwrap();
        // Each grant gave maintain over the base permission's write, through the fake...
        let grants = sent(&http)
            .into_iter()
            .filter(|route| route == "PUT /repos/acme/api/collaborators/octocat")
            .count();
        assert_eq!(grants, 2);
    })
    .await;
}

#[laravel::test]
async fn inviting_a_member_leaves_nothing_pending() {
    let host = fake_host();
    app(&host)
        .scope(async || {
            let http = fake_github("ops", Some("member"), "write");
            invite_member(&host, "octocat").await.unwrap();
            assert!(sent(&http).contains(&"POST /orgs/acme/invitations".to_owned()));
        })
        .await;
}

/// A fake GitHub with `acme`'s teams, which start with an earlier run's parent and child, and
/// their access to `api`. A team's slug is its name, as it is for the suite's names.
#[must_use = "the fake answers only while it's kept"]
fn fake_teams() -> client::HttpFake {
    let teams = Mutex::new(vec![
        json!({ "id": 1, "slug": "jit-live-1", "name": "jit-live-1", "parent": null }),
        json!({ "id": 2, "slug": "jit-live-1-child", "name": "jit-live-1-child", "parent": { "slug": "jit-live-1" } }),
    ]);
    client::fake().with("*", move |request: &client::Request| {
        let path = request.url().trim_start_matches("https://api.github.com");
        let sent: Value = request.json().unwrap_or_default();
        let mut teams = teams.lock().unwrap();
        let body = match (request.method().as_str(), path) {
            ("GET", "/orgs/acme/teams?per_page=100") => json!(*teams),
            ("GET", "/repos/acme/api/collaborators?affiliation=direct&per_page=100") => json!([]),
            ("GET", "/repos/acme/api/teams?per_page=100") => {
                json!(
                    teams
                        .iter()
                        .filter(|team| team["permission"].is_string())
                        .collect::<Vec<_>>()
                )
            }
            ("POST", "/orgs/acme/teams") => {
                let id = teams
                    .iter()
                    .filter_map(|team| team["id"].as_u64())
                    .max()
                    .unwrap_or(0)
                    + 1;
                let parent = teams
                    .iter()
                    .find(|team| team["id"] == sent["parent_team_id"])
                    .map(|team| json!({ "slug": team["slug"] }));
                let team = json!({
                    "id": id,
                    "slug": sent["name"],
                    "name": sent["name"],
                    "description": sent["description"],
                    "parent": parent,
                });
                teams.push(team.clone());
                team
            }
            (method, path) => {
                let Some(rest) = path.strip_prefix("/orgs/acme/teams/") else {
                    return client::response()
                        .status(599)
                        .body(format!("no route for {method} {path}"));
                };
                let (slug, repo) = match rest.split_once('/') {
                    Some((slug, "repos/acme/api")) => (slug, true),
                    _ => (rest, false),
                };
                let Some(at) = teams.iter().position(|team| team["slug"] == slug) else {
                    return client::response().status(404);
                };
                match (method, repo) {
                    ("GET", false) => teams[at].clone(),
                    ("PATCH", false) => {
                        for field in ["name", "description"] {
                            teams[at][field] = sent[field].clone();
                        }
                        teams[at]["slug"] = sent["name"].clone();
                        teams[at].clone()
                    }
                    ("DELETE", false) => {
                        teams.remove(at);
                        return client::response().status(204);
                    }
                    ("PUT", true) => {
                        teams[at]["permission"] = sent["permission"].clone();
                        return client::response().status(204);
                    }
                    ("DELETE", true) => {
                        teams[at]["permission"] = Value::Null;
                        return client::response().status(204);
                    }
                    _ => {
                        return client::response()
                            .status(599)
                            .body(format!("no route for {method} {path}"));
                    }
                }
            }
        };
        client::response().json(body)
    })
}

#[laravel::test]
async fn the_team_tests_nest_rename_grant_and_delete_children_first() {
    let host = fake_host();
    app(&host)
        .scope(async || {
            let http = fake_teams();
            delete_leftover_teams(&host).await;
            nested_teams(&host, "jit-live-2").await.unwrap();
            team_repo_access(&host, "jit-live-3").await.unwrap();
            delete_teams(&host, "jit-live-2").await.unwrap();
            delete_teams(&host, "jit-live-3").await.unwrap();

            let deleted: Vec<String> = sent(&http)
                .into_iter()
                .filter(|route| {
                    route.starts_with("DELETE /orgs/acme/teams/") && !route.contains("/repos/")
                })
                .collect();
            assert_eq!(
                deleted,
                [
                    "DELETE /orgs/acme/teams/jit-live-1-child",
                    "DELETE /orgs/acme/teams/jit-live-1",
                    "DELETE /orgs/acme/teams/jit-live-2-child-renamed",
                    "DELETE /orgs/acme/teams/jit-live-2",
                    "DELETE /orgs/acme/teams/jit-live-3",
                ]
            );
            let left = provider(&host).await.teams("acme").await.unwrap();
            assert!(left.is_empty(), "{left:?}");
        })
        .await;
}

/// The routes the fake answered, as `METHOD /path?query`.
fn sent(http: &client::HttpFake) -> Vec<String> {
    http.sent()
        .iter()
        .map(|request| {
            let path = request.url().trim_start_matches("https://api.github.com");
            format!("{} {path}", request.method())
        })
        .collect()
}

// The tests, by host. Bitbucket's API 2.0 can't invite people or manage groups...

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_invitations() {
    let mut vars = Vars::default();
    let (host, invitee) = (github(&mut vars), vars.get("JIT_LIVE_GITHUB_INVITEE"));
    if vars.set("github_invitations") {
        invitations(host, invitee, invite).await;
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
        repo_test(host, granted_and_revoked).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_grant_expires() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_grant_expires") {
        expiry(host, true).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_invite_a_member() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_invite_a_member") {
        let member = host.user.clone();
        invitations(host, member, invite_member).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_nested_teams() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_nested_teams") {
        with_teams(host, nested_teams).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_team_repo_access() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_team_repo_access") {
        with_teams(host, team_repo_access).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_grant_extended_and_revoked() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_grant_extended_and_revoked") {
        repo_test(host, extended_and_revoked).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn github_reconcile_drift() {
    let mut vars = Vars::default();
    let host = github(&mut vars);
    if vars.set("github_reconcile_drift") {
        repo_test(host, drift).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn gitlab_invitations() {
    let mut vars = Vars::default();
    let (host, invitee) = (gitlab(&mut vars), vars.get("JIT_LIVE_GITLAB_INVITEE"));
    if vars.set("gitlab_invitations") {
        invitations(host, invitee, invite).await;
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
        repo_test(host, granted_and_revoked).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn gitlab_grant_expires() {
    let mut vars = Vars::default();
    let host = gitlab(&mut vars);
    if vars.set("gitlab_grant_expires") {
        expiry(host, false).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn bitbucket_repo_access() {
    let mut vars = Vars::default();
    let host = bitbucket(&mut vars);
    if vars.set("bitbucket_repo_access") {
        repo_test(host, granted_and_revoked).await;
    }
}

#[laravel::test]
#[ignore = "live: talks to the Git hosts the JIT_LIVE_* variables name"]
async fn bitbucket_grant_expires() {
    let mut vars = Vars::default();
    let host = bitbucket(&mut vars);
    if vars.set("bitbucket_grant_expires") {
        expiry(host, false).await;
    }
}
