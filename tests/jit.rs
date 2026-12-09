//! Just-in-time access: grants that apply, wait for approval, expire, move and end early, the
//! access they leave alone, retries, dry runs, the audit log and its events, and reconcile.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{Memory, answer, ok, provider, routes, status};
use laravel::event;
use laravel::http::{Method, client};
use laravel::notification;
use laravel::testing::prelude::*;
use laravel_jit::{
    Action, ApprovalRequested, AuditEntry, Grant, GrantRequest, Invitee, Jit, JitServiceProvider,
    Permission, Provider, Status, Subject, TeamRole,
};

fn memory_app() -> Application {
    common::with_memory(&Memory::default()).create()
}

fn approval_app() -> Application {
    common::with_memory(&Memory::default())
        .with_envs([
            ("JIT_REQUIRE_APPROVAL", "true"),
            ("JIT_APPROVERS", "security@example.com, lead@example.com"),
        ])
        .create()
}

/// Someone who may or may not approve grants, as an application's user would be.
struct Lead {
    may_approve: bool,
}

impl laravel::auth::Authorizable for Lead {}

/// The application's policy for grants.
struct GrantPolicy;

impl GrantPolicy {
    fn approve(lead: &Lead, _grant: &Grant) -> bool {
        lead.may_approve
    }
}

const LEAD: Lead = Lead { may_approve: true };

fn request() -> GrantRequest {
    GrantRequest::new("memory", "acme")
        .repo("api")
        .user("octocat")
        .permission(Permission::Write)
        .expires_in(2.hours())
        .reason("INC-4521: hotfix the billing export")
        .requester("taylor@example.com")
}

async fn jit(app: &Application) -> Inject<Jit> {
    app.resolve::<Jit>().await
}

async fn memory() -> Arc<dyn Provider> {
    provider("memory").await
}

/// What `user` has on `repo` in the in-memory host.
async fn access(repo: &str, user: &str) -> Option<Permission> {
    memory()
        .await
        .repo_access("acme", repo)
        .await
        .unwrap()
        .into_iter()
        .find(|access| access.subject.is(&Subject::User(user.into())))
        .map(|access| access.permission)
}

async fn role(team: &str, user: &str) -> Option<String> {
    memory()
        .await
        .team_members("acme", team)
        .await
        .unwrap()
        .into_iter()
        .find(|member| member.username == user)
        .and_then(|member| member.role)
}

async fn actions(jit: &Jit, grant: i64) -> Vec<Action> {
    jit.audit(Some(grant))
        .await
        .unwrap()
        .iter()
        .map(|entry| entry.action)
        .collect()
}

fn status_of(error: &laravel::Error) -> u16 {
    error.status().as_u16()
}

#[laravel::test(app = memory_app)]
async fn a_grant_applies_at_once_and_ends_when_it_runs_out(app: Application) {
    let events = event::fake();
    let jit = jit(&app).await;

    let grant = jit.grant(request()).await.unwrap();

    assert_eq!(grant.status, Status::Active);
    assert_eq!(grant.prior, None);
    assert!(!grant.preexisting);
    assert!(grant.applied_at.is_some());
    assert_eq!(access("api", "octocat").await, Some(Permission::Write));

    // Not yet...
    app.travel(119.minutes());
    assert!(jit.expire().await.unwrap().expired.is_empty());
    assert_eq!(access("api", "octocat").await, Some(Permission::Write));

    app.travel(2.minutes());
    let expiry = jit.expire().await.unwrap();
    assert_eq!(expiry.expired.len(), 1);
    assert_eq!(expiry.expired[0].status, Status::Expired);
    assert!(expiry.expired[0].ended_at.is_some());
    assert_eq!(access("api", "octocat").await, None);

    // Running it again ends nothing twice...
    assert!(jit.expire().await.unwrap().expired.is_empty());

    let entries = jit.audit(Some(grant.id)).await.unwrap();
    let lines: Vec<(Action, &str, Option<&str>, Option<&str>)> = entries
        .iter()
        .map(|entry| {
            (
                entry.action,
                entry.actor.as_str(),
                entry.before.as_deref(),
                entry.after.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        lines,
        [
            (Action::Requested, "taylor@example.com", None, Some("write")),
            (
                Action::Applied,
                "taylor@example.com",
                Some("none"),
                Some("write")
            ),
            (Action::Expired, "scheduler", Some("write"), Some("none")),
        ]
    );
    assert!(entries.iter().all(|entry| {
        entry.provider == "memory"
            && entry.org == "acme"
            && entry.target.as_deref() == Some("repo api")
            && entry.subject.as_deref() == Some("user octocat")
            && !entry.dry_run
    }));

    // Each entry went out as an event...
    let dispatched: Vec<Action> = events
        .dispatched::<AuditEntry>()
        .iter()
        .map(|entry| entry.action)
        .collect();
    assert_eq!(
        dispatched,
        [Action::Requested, Action::Applied, Action::Expired]
    );
}

#[laravel::test(app = memory_app)]
async fn access_the_subject_had_already_is_left_alone(app: Application) {
    let jit = jit(&app).await;
    let octocat = Subject::User("octocat".into());
    memory()
        .await
        .grant_repo("acme", "api", &octocat, &Permission::Admin)
        .await
        .unwrap();

    let grant = jit.grant(request()).await.unwrap();

    assert!(grant.preexisting);
    assert_eq!(grant.prior.as_deref(), Some("admin"));
    assert_eq!(access("api", "octocat").await, Some(Permission::Admin));

    app.travel(3.hours());
    jit.expire().await.unwrap();
    assert_eq!(access("api", "octocat").await, Some(Permission::Admin));
    let entries = jit.audit(Some(grant.id)).await.unwrap();
    assert_eq!(entries[1].before.as_deref(), Some("admin"));
    assert_eq!(entries[1].after.as_deref(), Some("admin"));
    assert_eq!(entries[2].action, Action::Expired);
    assert_eq!(entries[2].after.as_deref(), Some("admin"));
}

#[laravel::test(app = memory_app)]
async fn a_lower_prior_permission_is_put_back(app: Application) {
    let jit = jit(&app).await;
    memory()
        .await
        .grant_repo(
            "acme",
            "api",
            &Subject::User("octocat".into()),
            &Permission::Read,
        )
        .await
        .unwrap();

    let grant = jit.grant(request()).await.unwrap();
    assert_eq!(grant.prior.as_deref(), Some("read"));
    assert!(!grant.preexisting);
    assert_eq!(access("api", "octocat").await, Some(Permission::Write));

    app.travel(3.hours());
    jit.expire().await.unwrap();
    assert_eq!(access("api", "octocat").await, Some(Permission::Read));
}

#[laravel::test(app = memory_app)]
async fn team_grants_add_members_and_put_their_role_back(app: Application) {
    let jit = jit(&app).await;
    memory()
        .await
        .add_team_member("acme", "oncall", "octocat", TeamRole::Member)
        .await
        .unwrap();
    let team = || {
        GrantRequest::new("memory", "acme")
            .team("oncall")
            .user("octocat")
            .reason("On call this week")
            .requester("taylor@example.com")
    };

    // A member asking for member access has it already...
    let member = jit
        .grant(team().permission(Permission::Write))
        .await
        .unwrap();
    assert!(member.preexisting);
    assert_eq!(member.access(), "member");

    let maintainer = jit
        .grant(team().permission(Permission::Maintain))
        .await
        .unwrap();
    assert_eq!(maintainer.access(), "maintainer");
    assert_eq!(maintainer.prior.as_deref(), Some("member"));
    assert_eq!(
        role("oncall", "octocat").await.as_deref(),
        Some("maintainer")
    );

    jit.revoke(maintainer.id, "taylor@example.com")
        .await
        .unwrap();
    assert_eq!(role("oncall", "octocat").await.as_deref(), Some("member"));

    let newcomer = jit
        .grant(team().user("hubot").permission(Permission::Read))
        .await
        .unwrap();
    assert_eq!(role("oncall", "hubot").await.as_deref(), Some("member"));
    jit.revoke(newcomer.id, "taylor@example.com").await.unwrap();
    assert_eq!(role("oncall", "hubot").await, None);
}

#[laravel::test(app = approval_app)]
async fn a_grant_can_wait_for_an_approver(app: Application) {
    let notifications = notification::fake();
    let jit = jit(&app).await;

    let grant = jit.grant(request()).await.unwrap();

    assert_eq!(grant.status, Status::Pending);
    assert_eq!(access("api", "octocat").await, None);
    notifications.assert_sent_times::<ApprovalRequested>(2);
    notifications.assert_sent_where::<ApprovalRequested>(|sent| {
        sent.notification().grant.id == grant.id
            && sent
                .mail()
                .is_some_and(|mail| mail.subject() == "Approve write for user octocat on repo api?")
    });

    // The policy decides who may approve...
    let refused = jit
        .approve(
            grant.id,
            &Lead { may_approve: false },
            "eve@example.com",
            GrantPolicy::approve,
        )
        .await
        .unwrap_err();
    assert_eq!(status_of(&refused), 403);
    // ...and nobody approves their own request.
    let own = jit
        .approve(grant.id, &LEAD, "Taylor@Example.com", GrantPolicy::approve)
        .await
        .unwrap_err();
    assert_eq!(status_of(&own), 403);
    assert_eq!(access("api", "octocat").await, None);

    let approved = jit
        .approve(grant.id, &LEAD, "lead@example.com", GrantPolicy::approve)
        .await
        .unwrap();
    assert_eq!(approved.status, Status::Active);
    assert_eq!(approved.approver.as_deref(), Some("lead@example.com"));
    assert_eq!(access("api", "octocat").await, Some(Permission::Write));
    assert_eq!(
        actions(&jit, grant.id).await,
        [Action::Requested, Action::Approved, Action::Applied]
    );

    let again = jit
        .approve(grant.id, &LEAD, "lead@example.com", GrantPolicy::approve)
        .await
        .unwrap_err();
    assert_eq!(status_of(&again), 409);
}

#[laravel::test(app = approval_app)]
async fn a_denied_grant_never_applies(app: Application) {
    let jit = jit(&app).await;
    let grant = jit.grant(request()).await.unwrap();

    let denied = jit
        .deny(
            grant.id,
            &LEAD,
            "lead@example.com",
            GrantPolicy::approve,
            "Use the read replica",
        )
        .await
        .unwrap();

    assert_eq!(denied.status, Status::Denied);
    assert_eq!(access("api", "octocat").await, None);
    let entries = jit.audit(Some(grant.id)).await.unwrap();
    assert_eq!(entries[1].action, Action::Denied);
    assert_eq!(entries[1].actor, "lead@example.com");
    assert_eq!(entries[1].after.as_deref(), Some("Use the read replica"));

    let late = jit
        .approve(grant.id, &LEAD, "lead@example.com", GrantPolicy::approve)
        .await
        .unwrap_err();
    assert_eq!(status_of(&late), 409);
    let refused = jit
        .deny(
            grant.id,
            &Lead { may_approve: false },
            "eve@example.com",
            GrantPolicy::approve,
            "no",
        )
        .await
        .unwrap_err();
    assert_eq!(status_of(&refused), 403);
}

#[laravel::test(app = approval_app)]
async fn a_pending_grant_that_runs_out_is_withdrawn(app: Application) {
    let jit = jit(&app).await;
    let grant = jit.grant(request()).await.unwrap();

    app.travel(3.hours());
    let expiry = jit.expire().await.unwrap();

    assert_eq!(expiry.expired[0].id, grant.id);
    assert_eq!(
        jit.find(grant.id).await.unwrap().unwrap().status,
        Status::Expired
    );
    let late = jit
        .approve(grant.id, &LEAD, "lead@example.com", GrantPolicy::approve)
        .await
        .unwrap_err();
    assert_eq!(status_of(&late), 409);
}

#[laravel::test]
async fn a_rule_can_decide_which_grants_wait() {
    let host = Memory::default();
    let app = common::configure_with(
        JitServiceProvider::new()
            .extend("memory", move |_| host.clone())
            .approval_when(|request| request.permission.covers(&Permission::Admin)),
    )
    .create();
    app.scope(async || {
        let jit = jit(&app).await;
        let write = jit.grant(request()).await.unwrap();
        let admin = jit
            .grant(request().permission(Permission::Admin))
            .await
            .unwrap();
        assert_eq!(write.status, Status::Active);
        assert_eq!(admin.status, Status::Pending);
    })
    .await;
}

#[laravel::test(app = memory_app)]
async fn a_grant_can_be_extended(app: Application) {
    // The database keeps microseconds, and Linux's clock has nanoseconds...
    app.freeze_second();
    let jit = jit(&app).await;
    let grant = jit.grant(request()).await.unwrap();
    let later = laravel::now().timestamp().checked_add(5.hours()).unwrap();

    let extended = jit
        .extend_grant(grant.id, later, "lead@example.com")
        .await
        .unwrap();

    assert_eq!(extended.expires_at, later);
    let entries = jit.audit(Some(grant.id)).await.unwrap();
    let entry = entries.last().unwrap();
    assert_eq!(entry.action, Action::Extended);
    assert_eq!(entry.before, Some(grant.expires_at.to_string()));
    assert_eq!(entry.after, Some(later.to_string()));

    app.travel(3.hours());
    assert!(jit.expire().await.unwrap().expired.is_empty());
    assert_eq!(access("api", "octocat").await, Some(Permission::Write));
    app.travel(3.hours());
    assert_eq!(jit.expire().await.unwrap().expired.len(), 1);

    // Past `JIT_MAX_DURATION`, or once it has ended, it can't be...
    let far = laravel::now().timestamp().checked_add(25.hours()).unwrap();
    let error = jit.extend_grant(grant.id, far, "lead").await.unwrap_err();
    assert_eq!(status_of(&error), 422);
    let soon = laravel::now().timestamp().checked_add(1.hour()).unwrap();
    let error = jit.extend_grant(grant.id, soon, "lead").await.unwrap_err();
    assert_eq!(status_of(&error), 409);
}

#[laravel::test(app = approval_app)]
async fn a_grant_can_be_revoked_early(app: Application) {
    let jit = jit(&app).await;
    let pending = jit.grant(request()).await.unwrap();

    // A pending grant is withdrawn without asking the provider...
    let withdrawn = jit.revoke(pending.id, "taylor@example.com").await.unwrap();
    assert_eq!(withdrawn.status, Status::Revoked);

    let active = jit.grant(request()).await.unwrap();
    jit.approve(active.id, &LEAD, "lead@example.com", GrantPolicy::approve)
        .await
        .unwrap();
    let revoked = jit.revoke(active.id, "lead@example.com").await.unwrap();
    assert_eq!(revoked.status, Status::Revoked);
    assert_eq!(access("api", "octocat").await, None);
    let entries = jit.audit(Some(active.id)).await.unwrap();
    assert_eq!(entries.last().unwrap().action, Action::Revoked);
    assert_eq!(entries.last().unwrap().actor, "lead@example.com");

    // Revoking it again changes nothing...
    let again = jit.revoke(active.id, "lead@example.com").await.unwrap();
    assert_eq!(again, revoked);
    assert_eq!(
        jit.audit(Some(active.id)).await.unwrap().len(),
        entries.len()
    );
}

#[laravel::test(app = memory_app)]
async fn grants_are_checked_before_theyre_stored(app: Application) {
    let jit = jit(&app).await;
    let refused = |request: GrantRequest| {
        let jit = &jit;
        async move { status_of(&jit.grant(request).await.unwrap_err()) }
    };

    assert_eq!(refused(request().reason("")).await, 422);
    assert_eq!(refused(request().requester(" ")).await, 422);
    assert_eq!(
        refused(
            request()
                .team("oncall")
                .subject(Subject::Team("sre".into()))
        )
        .await,
        422
    );
    let past = laravel::now().timestamp().checked_sub(1.minute()).unwrap();
    assert_eq!(refused(request().expires_at(past)).await, 422);
    assert_eq!(refused(request().expires_in(2.days())).await, 422);
    assert_eq!(
        refused(GrantRequest {
            target: None,
            ..request()
        })
        .await,
        422
    );
    // Bitbucket can't manage groups' members...
    assert_eq!(
        refused(
            GrantRequest::new("bitbucket", "acme")
                .team("developers")
                .user("x")
                .reason("r")
                .requester("q")
        )
        .await,
        501
    );
    assert_eq!(refused(GrantRequest::new("sourcehut", "acme")).await, 404);
    assert!(jit.grants(&[]).await.unwrap().is_empty());
}

#[laravel::test(app = memory_app)]
async fn a_dry_run_records_without_asking_the_provider(app: Application) {
    let jit = jit(&app).await;

    let grant = jit.grant(request().dry_run()).await.unwrap();

    assert!(grant.dry_run);
    assert_eq!(grant.status, Status::Active);
    assert_eq!(access("api", "octocat").await, None);
    app.travel(3.hours());
    assert_eq!(jit.expire().await.unwrap().expired.len(), 1);
    let entries = jit.audit(Some(grant.id)).await.unwrap();
    assert_eq!(
        entries.iter().map(|entry| entry.action).collect::<Vec<_>>(),
        [Action::Requested, Action::Applied, Action::Expired]
    );
    assert!(entries.iter().all(|entry| entry.dry_run));
    // The entries say what would have changed...
    let changes: Vec<(Option<&str>, Option<&str>)> = entries[1..]
        .iter()
        .map(|entry| (entry.before.as_deref(), entry.after.as_deref()))
        .collect();
    assert_eq!(
        changes,
        [(Some("none"), Some("write")), (Some("write"), Some("none"))]
    );
}

fn dry_run_app() -> Application {
    common::configure().with_env("JIT_DRY_RUN", "true").create()
}

#[laravel::test(app = dry_run_app)]
async fn jit_dry_run_keeps_every_change_off_the_providers(app: Application) {
    let http = client::fake();
    let jit = jit(&app).await;

    let grant = jit
        .grant(GrantRequest {
            provider: "github".into(),
            ..request()
        })
        .await
        .unwrap();
    let invitation = jit
        .invite(
            "github",
            "acme",
            &Invitee::Email("taylor@example.com".into()),
            &Permission::Write,
            "lead",
        )
        .await
        .unwrap();

    assert!(grant.dry_run);
    assert_eq!(invitation, None);
    http.assert_nothing_sent();
    let invited = jit.audit(None).await.unwrap().pop().unwrap();
    assert_eq!(invited.action, Action::Invited);
    assert_eq!(invited.subject.as_deref(), Some("taylor@example.com"));
    assert!(invited.dry_run);
}

/// GitHub, with a collaborator endpoint that fails the first `DELETE` with a `500`.
fn flaky_github() -> client::HttpFake {
    let deletes = AtomicUsize::new(0);
    client::fake()
        .with(
            "api.github.com/repos/acme/api/collaborators/octocat",
            move |request: &client::Request| {
                if request.method() != Method::DELETE {
                    return status(204).header("x-github-request-id", "PUT-REQ");
                }
                match deletes.fetch_add(1, Ordering::SeqCst) {
                    0 => answer(500, json!({ "message": "Server Error" })),
                    _ => status(204).header("x-github-request-id", "DELETE-REQ"),
                }
            },
        )
        .with(
            "*",
            routes(&[
                (
                    "GET /repos/acme/api/collaborators?affiliation=direct&per_page=100",
                    ok(json!([])),
                ),
                ("GET /repos/acme/api/teams?per_page=100", ok(json!([]))),
                (
                    "GET /repos/acme/api/invitations?per_page=100",
                    ok(json!([])),
                ),
            ]),
        )
}

#[laravel::test(app = common::create)]
async fn a_failure_to_end_access_is_retried_by_the_next_run(app: Application) {
    let _http = flaky_github();
    let jit = jit(&app).await;
    let grant = jit
        .grant(GrantRequest {
            provider: "github".into(),
            ..request()
        })
        .await
        .unwrap();
    assert_eq!(grant.status, Status::Active);

    app.travel(3.hours());
    let first = jit.expire().await.unwrap();
    assert!(first.expired.is_empty());
    assert_eq!(first.failed.len(), 1);
    assert!(first.failed[0].1.contains("500"), "{}", first.failed[0].1);
    let failed = jit.find(grant.id).await.unwrap().unwrap();
    assert_eq!(failed.status, Status::Active);
    assert_eq!(failed.attempts, 1);
    assert!(failed.last_error.unwrap().contains("Server Error"));

    let second = jit.expire().await.unwrap();
    assert_eq!(second.expired.len(), 1);
    assert!(second.failed.is_empty());

    let entries = jit.audit(Some(grant.id)).await.unwrap();
    let lines: Vec<(Action, Option<&str>)> = entries
        .iter()
        .map(|entry| (entry.action, entry.response_id.as_deref()))
        .collect();
    assert_eq!(
        lines,
        [
            (Action::Requested, None),
            (Action::Applied, Some("PUT-REQ")),
            (Action::Failed, None),
            (Action::Expired, Some("DELETE-REQ")),
        ]
    );
}

#[laravel::test(app = common::create)]
async fn a_grant_the_provider_refuses_fails(app: Application) {
    let _http = client::fake()
        .with(
            "api.github.com/repos/acme/api/collaborators/octocat",
            answer(
                422,
                json!({ "message": "Cannot assign member permission of read" }),
            ),
        )
        .with(
            "*",
            routes(&[
                (
                    "GET /repos/acme/api/collaborators?affiliation=direct&per_page=100",
                    ok(json!([])),
                ),
                ("GET /repos/acme/api/teams?per_page=100", ok(json!([]))),
            ]),
        );
    let jit = jit(&app).await;

    let error = jit
        .grant(GrantRequest {
            provider: "github".into(),
            ..request()
        })
        .await
        .unwrap_err();

    assert!(error.to_string().contains("Cannot assign"), "{error}");
    let grant = jit.grants(&[Status::Failed]).await.unwrap().pop().unwrap();
    assert!(grant.last_error.unwrap().contains("Cannot assign"));
    assert_eq!(
        actions(&jit, grant.id).await,
        [Action::Requested, Action::Failed]
    );
}

#[laravel::test(app = memory_app)]
async fn reconcile_reports_where_the_provider_disagrees(app: Application) {
    let jit = jit(&app).await;
    let memory = memory().await;

    let removed = jit.grant(request()).await.unwrap();
    memory
        .revoke_repo("acme", "api", &Subject::User("octocat".into()))
        .await
        .unwrap();

    let lingering = jit
        .grant(request().repo("web").user("hubot"))
        .await
        .unwrap();
    jit.revoke(lingering.id, "lead").await.unwrap();
    memory
        .grant_repo(
            "acme",
            "web",
            &Subject::User("hubot".into()),
            &Permission::Write,
        )
        .await
        .unwrap();

    jit.grant(request().repo("docs")).await.unwrap();
    jit.grant(request().repo("ops").dry_run()).await.unwrap();

    let drift = jit.reconcile().await.unwrap();
    let drift: Vec<(i64, &str, &str)> = drift
        .iter()
        .map(|drift| {
            (
                drift.grant.id,
                drift.expected.as_str(),
                drift.actual.as_str(),
            )
        })
        .collect();
    assert_eq!(
        drift,
        [
            (removed.id, "write", "none"),
            (lingering.id, "none", "write")
        ]
    );
}
