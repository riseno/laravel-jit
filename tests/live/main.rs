//! The providers against real Git hosts, on throwaway accounts that the `JIT_LIVE_*` variables
//! name: invitations, teams, repository access, and a two-minute grant that the scheduler's own
//! expiry task ends. The README's "Live tests" says how to set the accounts up, and runs it:
//!
//! ```shell
//! cargo test --features live-tests --test live -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! A test whose variables aren't set says which and passes. Each test first checks the accounts
//! are set up as the README says, and fails with what to fix if they aren't. Each team it creates
//! is named `jit-live-…`, and what a test creates or grants is removed afterwards, even when it
//! fails, as are leftovers from a run that crashed.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{
    GrantRequest, Invitee, Jit, JitServiceProvider, Permission, Provider, Status, Subject,
    TeamRole, TeamSpec,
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

// The setup: whether the second account is what the README asks for...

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
    let Some((_, token)) = host
        .envs
        .iter()
        .find(|(name, token)| *name == "GITHUB_TOKEN" && !token.is_empty())
    else {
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

async fn grant_and_check(host: &Host, level: &Permission) -> Result<(), String> {
    let provider = provider(host).await;
    let user = Subject::User(host.user.clone());
    for attempt in ["grant_repo", "grant_repo again"] {
        let receipt = call(
            provider
                .grant_repo(&host.org, &host.repo, &user, level)
                .await,
            attempt,
        )?;
        check(receipt.id.is_none(), || {
            format!("{} was invited, so isn't in {}", host.user, host.org)
        })?;
    }
    let direct = direct(host).await?;
    check(direct.as_ref() == Some(level), || {
        format!("{} has {direct:?} directly, not {level}", host.user)
    })?;
    let effective = effective(host).await?;
    check(
        effective
            .as_ref()
            .is_some_and(|effective| provider.covers(effective, level)),
        || format!("{} has {effective:?} in effect, not {level}", host.user),
    )
}

/// Check the user is back to what they had before the test gave them more.
async fn back_to(host: &Host, held: Option<&Permission>) -> Result<(), String> {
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

async fn repo_access(host: Host) {
    run(
        &host,
        async |_| {
            let Some((held, level)) = baseline(&host).await? else {
                return Ok(());
            };
            grant_and_check(&host, &level).await?;
            revoke(&host).await?;
            back_to(&host, held.as_ref()).await
        },
        async || revoke(&host).await,
    )
    .await;
}

// Just-in-time access: a two-minute grant, which the scheduler's expiry task ends...

async fn expiring_grant(host: &Host, app: &Application, level: &Permission) -> Result<(), String> {
    let jit = app.resolve::<Jit>().await;
    let grant = jit
        .grant(
            GrantRequest::new(host.provider, &host.org)
                .repo(&host.repo)
                .user(&host.user)
                .permission(level.clone())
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
    check(given.as_ref() == Some(level), || {
        format!("{} has {given:?}, not {level}", host.user)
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
            let Some((held, level)) = baseline(&host).await? else {
                return Ok(());
            };
            expiring_grant(&host, app, &level).await?;
            back_to(&host, held.as_ref()).await
        },
        async || revoke(&host).await,
    )
    .await;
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
                assert_eq!(
                    http.sent()[0].url(),
                    "https://api.github.com/orgs/acme/members?per_page=100"
                );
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
        app(&host)
            .scope(async || {
                let http = fake_github("ops", Some("member"), base);
                let found = baseline(&host).await.unwrap();
                assert_eq!(found, level.clone().map(|level| (held.clone(), level)));
                if let Some((held, level)) = found {
                    grant_and_check(&host, &level).await.unwrap();
                    revoke(&host).await.unwrap();
                    back_to(&host, held.as_ref()).await.unwrap();
                }
                // The earlier run's direct admin went first, through the fake...
                let first = &http.sent()[0];
                assert_eq!(
                    (first.method().as_str(), first.url()),
                    (
                        "DELETE",
                        "https://api.github.com/repos/acme/api/collaborators/octocat"
                    )
                );
            })
            .await;
    }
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
