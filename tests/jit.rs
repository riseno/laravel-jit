//! Just-in-time access: grants that apply, wait for approval, expire, move and end early, the
//! access they leave alone, retries, dry runs, the audit log and its events, and reconcile.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{Memory, answer, ok, provider, routes, status};
use laravel::auth::Access;
use laravel::event;
use laravel::http::{Method, client};
use laravel::notification;
use laravel::testing::prelude::*;
use laravel_jit::{
    Action, ApprovalRequested, AuditEntry, Grant, GrantRequest, GrantStuck, Invitee, Jit,
    JitServiceProvider, Operation, Permission, Provider, SCHEDULER, Status, Subject, TeamRole,
    async_trait,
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

    async fn frozen(_lead: &Lead, _grant: &Grant) -> Access {
        Access::deny("Approvals are frozen for the release.")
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

    // Approving it again changes nothing, and someone else can't...
    let again = jit
        .approve(grant.id, &LEAD, "lead@example.com", GrantPolicy::approve)
        .await
        .unwrap();
    assert_eq!(again, approved);
    let other = jit
        .approve(
            grant.id,
            &LEAD,
            "security@example.com",
            GrantPolicy::approve,
        )
        .await
        .unwrap_err();
    assert_eq!(status_of(&other), 409);
    assert_eq!(
        actions(&jit, grant.id).await,
        [Action::Requested, Action::Approved, Action::Applied]
    );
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

    assert_eq!(extended.expires_at, Some(later));
    let entries = jit.audit(Some(grant.id)).await.unwrap();
    let entry = entries.last().unwrap();
    assert_eq!(entry.action, Action::Extended);
    assert_eq!(entry.before, grant.expires_at.map(|at| at.to_string()));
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
async fn an_extension_doesnt_skip_approval(app: Application) {
    let jit = jit(&app).await;
    let pending = jit.grant(request()).await.unwrap();
    let approved = jit.grant(request().repo("web")).await.unwrap();
    let approved = jit
        .approve(approved.id, &LEAD, "lead@example.com", GrantPolicy::approve)
        .await
        .unwrap();
    let later = laravel::now().timestamp().checked_add(5.hours()).unwrap();

    for grant in [&pending, &approved] {
        let error = jit
            .extend_grant(grant.id, later, "taylor@example.com")
            .await
            .unwrap_err();
        assert_eq!(status_of(&error), 409);
        assert!(error.to_string().contains("request a new grant"), "{error}");
        assert_eq!(&jit.find(grant.id).await.unwrap().unwrap(), grant);
        assert!(!actions(&jit, grant.id).await.contains(&Action::Extended));
    }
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
    // A host that can't manage a team's members takes no team grant...
    app.resolve::<Jit>().await.extend("bare", Bare);
    assert_eq!(
        refused(
            GrantRequest::new("bare", "acme")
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

    // The scheduler's next run, a minute later...
    app.travel(1.minute());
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

// Overlapping grants: two grants for the same subject on the same target...

async fn give(repo: &str, user: &str, permission: Permission) {
    memory()
        .await
        .grant_repo("acme", repo, &Subject::User(user.into()), &permission)
        .await
        .unwrap();
}

#[laravel::test(app = memory_app)]
async fn an_overlapping_grant_keeps_the_access_it_gives_when_the_other_ends(app: Application) {
    let jit = jit(&app).await;
    let first = jit.grant(request().expires_in(1.hour())).await.unwrap();
    let second = jit.grant(request().expires_in(2.hours())).await.unwrap();

    app.travel(61.minutes());
    let expiry = jit.expire().await.unwrap();
    assert_eq!(expiry.expired[0].id, first.id);
    assert_eq!(access("api", "octocat").await, Some(Permission::Write));

    app.travel(1.hour());
    assert_eq!(jit.expire().await.unwrap().expired[0].id, second.id);
    assert_eq!(access("api", "octocat").await, None);
}

#[laravel::test(app = memory_app)]
async fn a_higher_overlapping_grant_falls_back_to_the_other_grants_level(app: Application) {
    let jit = jit(&app).await;
    give("api", "octocat", Permission::Read).await;
    give("web", "octocat", Permission::Read).await;

    // The higher grant first, ending first...
    jit.grant(request().permission(Permission::Admin).expires_in(1.hour()))
        .await
        .unwrap();
    jit.grant(request().expires_in(2.hours())).await.unwrap();
    // ...and the lower grant first, ending first.
    jit.grant(request().repo("web").expires_in(1.hour()))
        .await
        .unwrap();
    jit.grant(
        request()
            .repo("web")
            .permission(Permission::Admin)
            .expires_in(2.hours()),
    )
    .await
    .unwrap();

    app.travel(61.minutes());
    jit.expire().await.unwrap();
    assert_eq!(access("api", "octocat").await, Some(Permission::Write));
    assert_eq!(access("web", "octocat").await, Some(Permission::Admin));

    app.travel(1.hour());
    jit.expire().await.unwrap();
    assert_eq!(access("api", "octocat").await, Some(Permission::Read));
    assert_eq!(access("web", "octocat").await, Some(Permission::Read));
}

#[laravel::test(app = memory_app)]
async fn overlapping_team_grants_keep_the_role_the_other_gives(app: Application) {
    let jit = jit(&app).await;
    let team = |user: &str, permission: Permission, hours: i64| {
        GrantRequest::new("memory", "acme")
            .team("oncall")
            .user(user)
            .permission(permission)
            .expires_in(hours.hours())
            .reason("On call this week")
            .requester("taylor@example.com")
    };
    // A maintainer until the first hour, a member until the second...
    jit.grant(team("octocat", Permission::Maintain, 1))
        .await
        .unwrap();
    jit.grant(team("octocat", Permission::Write, 2))
        .await
        .unwrap();
    // ...and a member until the first, a maintainer until the second.
    jit.grant(team("hubot", Permission::Write, 1))
        .await
        .unwrap();
    jit.grant(team("hubot", Permission::Maintain, 2))
        .await
        .unwrap();

    app.travel(61.minutes());
    jit.expire().await.unwrap();
    assert_eq!(role("oncall", "octocat").await.as_deref(), Some("member"));
    assert_eq!(role("oncall", "hubot").await.as_deref(), Some("maintainer"));

    app.travel(1.hour());
    jit.expire().await.unwrap();
    assert_eq!(role("oncall", "octocat").await, None);
    assert_eq!(role("oncall", "hubot").await, None);
}

#[laravel::test(app = memory_app)]
async fn reconcile_compares_overlapping_grants_with_what_they_had_before(app: Application) {
    let jit = jit(&app).await;
    jit.grant(request().expires_in(1.hour())).await.unwrap();
    let admin = jit
        .grant(
            request()
                .permission(Permission::Admin)
                .expires_in(2.hours()),
        )
        .await
        .unwrap();
    assert_eq!(jit.reconcile().await.unwrap(), []);

    app.travel(61.minutes());
    jit.expire().await.unwrap();
    assert_eq!(access("api", "octocat").await, Some(Permission::Admin));
    assert_eq!(jit.reconcile().await.unwrap(), []);

    app.travel(1.hour());
    jit.expire().await.unwrap();
    assert_eq!(access("api", "octocat").await, None);
    assert_eq!(jit.reconcile().await.unwrap(), []);

    // Access that comes back after both have ended is drift...
    give("api", "octocat", Permission::Write).await;
    let drift = jit.reconcile().await.unwrap();
    assert_eq!(drift.len(), 1);
    assert_eq!(drift[0].grant.id, admin.id);
    assert_eq!(
        (drift[0].expected.as_str(), drift[0].actual.as_str()),
        ("none", "write")
    );
}

// Races: the provider is asked once, whoever ends the grant...

/// GitHub's answers where octocat starts without access to `api`, `web` or `docs`, each with
/// a request ID.
fn github_host_routes() -> impl Fn(&client::Request) -> client::FakeResponse + Send + Sync + use<> {
    let mut answers = Vec::new();
    for repo in ["api", "web", "docs"] {
        let id = repo.to_uppercase();
        answers.extend([
            (
                format!("GET /repos/acme/{repo}/collaborators?affiliation=direct&per_page=100"),
                ok(json!([])),
            ),
            (
                format!("GET /repos/acme/{repo}/teams?per_page=100"),
                ok(json!([])),
            ),
            (
                format!("GET /repos/acme/{repo}/invitations?per_page=100"),
                ok(json!([])),
            ),
            (
                format!("PUT /repos/acme/{repo}/collaborators/octocat"),
                status(204).header("x-github-request-id", &format!("PUT-{id}")),
            ),
            (
                format!("DELETE /repos/acme/{repo}/collaborators/octocat"),
                status(204).header("x-github-request-id", &format!("DELETE-{id}")),
            ),
        ]);
    }
    let answers: Vec<(&str, client::FakeResponse)> = answers
        .iter()
        .map(|(route, response)| (route.as_str(), response.clone()))
        .collect();
    routes(&answers)
}

fn github_host() -> client::HttpFake {
    client::fake().with("*", github_host_routes())
}

fn on_github() -> GrantRequest {
    GrantRequest {
        provider: "github".into(),
        ..request()
    }
}

fn deletes(http: &client::HttpFake, repo: &str) -> usize {
    let route = format!("DELETE /repos/acme/{repo}/collaborators/octocat");
    common::sent(http)
        .iter()
        .filter(|sent| **sent == route)
        .count()
}

#[laravel::test(app = common::create)]
async fn expiry_and_a_revoke_at_once_end_the_access_once(app: Application) {
    let http = github_host();
    let jit = jit(&app).await;
    let grant = jit.grant(on_github()).await.unwrap();

    app.travel(3.hours());
    let (expiry, revoked) = tokio::join!(jit.expire(), jit.revoke(grant.id, "lead@example.com"));

    let (expiry, revoked) = (expiry.unwrap(), revoked.unwrap());
    assert_eq!(deletes(&http, "api"), 1);
    let stored = jit.find(grant.id).await.unwrap().unwrap();
    assert!(
        matches!(stored.status, Status::Expired | Status::Revoked),
        "{stored:?}"
    );
    assert_eq!(revoked, stored);
    assert!(expiry.failed.is_empty());
    assert_eq!(
        expiry.expired.len(),
        usize::from(stored.status == Status::Expired)
    );
    let ended: Vec<Action> = actions(&jit, grant.id)
        .await
        .into_iter()
        .filter(|action| matches!(action, Action::Expired | Action::Revoked))
        .collect();
    assert_eq!(ended.len(), 1);
}

#[laravel::test(app = common::create)]
async fn two_expiry_runs_at_once_end_each_grant_once(app: Application) {
    let http = github_host();
    let jit = jit(&app).await;
    let api = jit.grant(on_github()).await.unwrap();
    let web = jit.grant(on_github().repo("web")).await.unwrap();

    app.travel(3.hours());
    let (first, second) = tokio::join!(jit.expire(), jit.expire());

    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!((deletes(&http, "api"), deletes(&http, "web")), (1, 1));
    let mut expired: Vec<i64> = first
        .expired
        .iter()
        .chain(&second.expired)
        .map(|grant| grant.id)
        .collect();
    expired.sort_unstable();
    assert_eq!(expired, [api.id, web.id]);
    assert!(first.failed.is_empty() && second.failed.is_empty());
    for id in [api.id, web.id] {
        assert_eq!(jit.find(id).await.unwrap().unwrap().status, Status::Expired);
        assert_eq!(actions(&jit, id).await.last(), Some(&Action::Expired));
    }
}

#[laravel::test(app = common::create)]
async fn expiry_backs_off_while_the_provider_is_down_and_alerts_once(app: Application) {
    let events = event::fake();
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let http = {
        let down = Arc::clone(&down);
        client::fake()
            .with(
                "api.github.com/repos/acme/api/collaborators/octocat",
                move |request: &client::Request| {
                    if request.method() == Method::DELETE && down.load(Ordering::SeqCst) {
                        answer(500, json!({ "message": "Server Error" }))
                    } else {
                        status(204)
                    }
                },
            )
            .with("*", github_host_routes())
    };
    let jit = jit(&app).await;
    let grant = jit.grant(on_github()).await.unwrap();
    app.travel(2.hours());

    // The scheduler's run each minute, and whether it asked GitHub...
    let mut asked = Vec::new();
    for _ in 0..8 {
        let before = deletes(&http, "api");
        let expiry = jit.expire().await.unwrap();
        asked.push(deletes(&http, "api") > before);
        assert!(expiry.expired.is_empty());
        assert_eq!(
            jit.find(grant.id).await.unwrap().unwrap().status,
            Status::Active
        );
        app.travel(1.minute());
    }
    // ...a minute after the first refusal, then two, then four.
    assert_eq!(asked, [true, true, false, true, false, false, false, true]);
    let stuck = events.dispatched::<GrantStuck>();
    assert_eq!(stuck.len(), 1);
    assert_eq!(stuck[0].grant.id, grant.id);
    assert_eq!(stuck[0].grant.attempts, 3);
    assert!(
        stuck[0]
            .grant
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("Server Error"))
    );

    // Once GitHub is back, the next run that's due ends it...
    down.store(false, Ordering::SeqCst);
    app.travel(7.minutes());
    let expiry = jit.expire().await.unwrap();
    assert_eq!(expiry.expired.len(), 1);
    let ended = jit.find(grant.id).await.unwrap().unwrap();
    assert_eq!((ended.status, ended.attempts), (Status::Expired, 4));
    let failures = actions(&jit, grant.id)
        .await
        .into_iter()
        .filter(|action| *action == Action::Failed)
        .count();
    assert_eq!(failures, 4);
    events.assert_dispatched_times::<GrantStuck>(1);
}

// Approval security...

#[laravel::test]
async fn a_requester_approves_their_own_grant_only_when_a_rule_allows_it() {
    let host = Memory::default();
    let app = common::configure_with(
        JitServiceProvider::new()
            .extend("memory", move |_| host.clone())
            .self_approval_when(|grant| grant.permission == Permission::Read),
    )
    .with_env("JIT_REQUIRE_APPROVAL", "true")
    .create();
    app.scope(async || {
        let jit = jit(&app).await;
        let write = jit.grant(request()).await.unwrap();
        let read = jit
            .grant(request().repo("docs").permission(Permission::Read))
            .await
            .unwrap();

        for actor in ["taylor@example.com", " Taylor@Example.com "] {
            let own = jit
                .approve(write.id, &LEAD, actor, GrantPolicy::approve)
                .await
                .unwrap_err();
            assert_eq!(status_of(&own), 403);
        }
        assert_eq!(access("api", "octocat").await, None);
        assert_eq!(actions(&jit, write.id).await, [Action::Requested]);

        let approved = jit
            .approve(read.id, &LEAD, "taylor@example.com", GrantPolicy::approve)
            .await
            .unwrap();
        assert_eq!(approved.status, Status::Active);
        assert_eq!(approved.approver.as_deref(), Some("taylor@example.com"));
        assert_eq!(access("docs", "octocat").await, Some(Permission::Read));
    })
    .await;
}

#[laravel::test(app = approval_app)]
async fn an_approver_the_policy_refuses_changes_nothing(app: Application) {
    let jit = jit(&app).await;
    let grant = jit.grant(request()).await.unwrap();

    let refused = [
        jit.approve(
            grant.id,
            &Lead { may_approve: false },
            "eve@example.com",
            GrantPolicy::approve,
        )
        .await,
        jit.approve(grant.id, &LEAD, "lead@example.com", GrantPolicy::frozen)
            .await,
        jit.deny(
            grant.id,
            &LEAD,
            "lead@example.com",
            GrantPolicy::frozen,
            "Not now",
        )
        .await,
    ];

    for (refused, message) in refused.into_iter().zip([
        "This action is unauthorized.",
        "Approvals are frozen for the release.",
        "Approvals are frozen for the release.",
    ]) {
        let error = refused.unwrap_err();
        assert_eq!(status_of(&error), 403);
        assert!(error.to_string().contains(message), "{error}");
    }
    let stored = jit.find(grant.id).await.unwrap().unwrap();
    assert_eq!((stored.status, stored.approver), (Status::Pending, None));
    assert_eq!(actions(&jit, grant.id).await, [Action::Requested]);
    assert_eq!(access("api", "octocat").await, None);
}

#[laravel::test(app = approval_app)]
async fn a_denied_or_expired_grant_cant_be_approved(app: Application) {
    let jit = jit(&app).await;
    let denied = jit.grant(request()).await.unwrap();
    jit.deny(
        denied.id,
        &LEAD,
        "lead@example.com",
        GrantPolicy::approve,
        "No",
    )
    .await
    .unwrap();
    let waiting = jit.grant(request().repo("web")).await.unwrap();
    let approved = jit.grant(request().repo("docs")).await.unwrap();
    jit.approve(approved.id, &LEAD, "lead@example.com", GrantPolicy::approve)
        .await
        .unwrap();
    let approve = |id: i64| {
        let jit = &jit;
        async move {
            status_of(
                &jit.approve(id, &LEAD, "lead@example.com", GrantPolicy::approve)
                    .await
                    .unwrap_err(),
            )
        }
    };

    // Even by whoever denied it...
    assert_eq!(approve(denied.id).await, 409);

    // Run out, before the expiry job has withdrawn it, and after...
    app.travel(3.hours());
    assert_eq!(approve(waiting.id).await, 409);
    assert_eq!(
        jit.find(waiting.id).await.unwrap().unwrap().status,
        Status::Pending
    );
    jit.expire().await.unwrap();
    assert_eq!(approve(waiting.id).await, 409);
    assert_eq!(approve(approved.id).await, 409);

    for (repo, grant) in [("api", &denied), ("web", &waiting)] {
        assert_eq!(access(repo, "octocat").await, None);
        assert!(!actions(&jit, grant.id).await.contains(&Action::Applied));
    }
}

fn approval_github_app() -> Application {
    common::configure()
        .with_env("JIT_REQUIRE_APPROVAL", "true")
        .create()
}

#[laravel::test(app = approval_github_app)]
async fn approving_twice_applies_once(app: Application) {
    let http = github_host();
    let jit = jit(&app).await;
    let grant = jit.grant(on_github()).await.unwrap();
    let approve = || jit.approve(grant.id, &LEAD, "lead@example.com", GrantPolicy::approve);

    let (first, second) = tokio::join!(approve(), approve());
    let third = approve().await.unwrap();

    let stored = jit.find(grant.id).await.unwrap().unwrap();
    assert_eq!(stored.status, Status::Active);
    assert_eq!(third, stored);
    for approved in [first.unwrap(), second.unwrap()] {
        assert_eq!(approved.id, grant.id);
        assert!(matches!(approved.status, Status::Applying | Status::Active));
    }
    let puts = common::sent(&http)
        .iter()
        .filter(|sent| sent.starts_with("PUT "))
        .count();
    assert_eq!(puts, 1);
    assert_eq!(
        actions(&jit, grant.id).await,
        [Action::Requested, Action::Approved, Action::Applied]
    );
}

// The audit log and its events...

#[laravel::test(app = approval_github_app)]
async fn every_action_is_audited_and_dispatched_with_its_details(app: Application) {
    app.freeze_second();
    let events = event::fake();
    let _http = client::fake()
        .with(
            "api.github.com/repos/acme/docs/collaborators/octocat",
            answer(
                422,
                json!({ "message": "Cannot assign member permission of write" }),
            ),
        )
        .with(
            "api.github.com/repos/acme/web/collaborators/octocat",
            |request: &client::Request| {
                if request.method() == Method::DELETE {
                    answer(500, json!({ "message": "Server Error" }))
                } else {
                    status(204).header("x-github-request-id", "PUT-WEB")
                }
            },
        )
        .with("*", github_host_routes());
    let jit = jit(&app).await;
    let approve = |id: i64| jit.approve(id, &LEAD, "lead@example.com", GrantPolicy::approve);
    let started = laravel::now().timestamp();

    let revoked = jit.grant(on_github()).await.unwrap();
    approve(revoked.id).await.unwrap();
    jit.revoke(revoked.id, "lead@example.com").await.unwrap();
    let denied = jit.grant(on_github().repo("ops")).await.unwrap();
    jit.deny(
        denied.id,
        &LEAD,
        "lead@example.com",
        GrantPolicy::approve,
        "Use the read replica",
    )
    .await
    .unwrap();
    let refused = jit.grant(on_github().repo("docs")).await.unwrap();
    assert_eq!(status_of(&approve(refused.id).await.unwrap_err()), 422);
    let stuck = jit.grant(on_github().repo("web")).await.unwrap();
    approve(stuck.id).await.unwrap();
    let expired = jit.grant(on_github()).await.unwrap();
    approve(expired.id).await.unwrap();
    let lapsed = jit.grant(on_github().repo("lapsed")).await.unwrap();
    app.travel(3.hours());
    let ended = laravel::now().timestamp();
    jit.expire().await.unwrap();

    let error = async |id: i64| jit.find(id).await.unwrap().unwrap().last_error.unwrap();
    let (refusal, outage) = (error(refused.id).await, error(stuck.id).await);
    assert!(refusal.contains("Cannot assign"), "{refusal}");
    assert!(outage.contains("Server Error"), "{outage}");
    let (requester, lead) = ("taylor@example.com", "lead@example.com");
    #[rustfmt::skip]
    let expected = [
        (revoked.id, Action::Requested, requester, "api", None, Some("write"), None, started),
        (revoked.id, Action::Approved, lead, "api", Some("pending"), Some("applying"), None, started),
        (revoked.id, Action::Applied, lead, "api", Some("none"), Some("write"), Some("PUT-API"), started),
        (revoked.id, Action::Revoked, lead, "api", Some("write"), Some("none"), Some("DELETE-API"), started),
        (denied.id, Action::Requested, requester, "ops", None, Some("write"), None, started),
        (denied.id, Action::Denied, lead, "ops", Some("pending"), Some("Use the read replica"), None, started),
        (refused.id, Action::Requested, requester, "docs", None, Some("write"), None, started),
        (refused.id, Action::Approved, lead, "docs", Some("pending"), Some("applying"), None, started),
        (refused.id, Action::Failed, lead, "docs", None, Some(refusal.as_str()), None, started),
        (stuck.id, Action::Requested, requester, "web", None, Some("write"), None, started),
        (stuck.id, Action::Approved, lead, "web", Some("pending"), Some("applying"), None, started),
        (stuck.id, Action::Applied, lead, "web", Some("none"), Some("write"), Some("PUT-WEB"), started),
        (expired.id, Action::Requested, requester, "api", None, Some("write"), None, started),
        (expired.id, Action::Approved, lead, "api", Some("pending"), Some("applying"), None, started),
        (expired.id, Action::Applied, lead, "api", Some("none"), Some("write"), Some("PUT-API"), started),
        (lapsed.id, Action::Requested, requester, "lapsed", None, Some("write"), None, started),
        (stuck.id, Action::Failed, SCHEDULER, "web", Some("write"), Some(outage.as_str()), None, ended),
        (expired.id, Action::Expired, SCHEDULER, "api", Some("write"), Some("none"), Some("DELETE-API"), ended),
        (lapsed.id, Action::Expired, SCHEDULER, "lapsed", Some("pending"), Some("expired"), None, ended),
    ];

    let entries = jit.audit(None).await.unwrap();
    let lines: Vec<_> = entries
        .iter()
        .map(|entry| {
            (
                entry.grant_id.unwrap(),
                entry.action,
                entry.actor.as_str(),
                entry
                    .target
                    .as_deref()
                    .unwrap()
                    .strip_prefix("repo ")
                    .unwrap(),
                entry.before.as_deref(),
                entry.after.as_deref(),
                entry.response_id.as_deref(),
                entry.created_at,
            )
        })
        .collect();
    assert_eq!(lines, expected);
    assert!(entries.iter().all(|entry| {
        entry.provider == "github"
            && entry.org == "acme"
            && entry.subject.as_deref() == Some("user octocat")
            && !entry.dry_run
    }));
    // ...and every entry went out as an event, as it was saved.
    let dispatched: Vec<AuditEntry> = events
        .dispatched::<AuditEntry>()
        .iter()
        .map(|entry| (**entry).clone())
        .collect();
    assert_eq!(dispatched, entries);
}

/// A host that can do nothing.
struct Bare;

#[async_trait]
impl Provider for Bare {
    fn name(&self) -> &str {
        "bare"
    }

    fn capabilities(&self) -> &[Operation] {
        &[]
    }
}
