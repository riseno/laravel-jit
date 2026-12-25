//! The `jit:*` commands.

mod common;

use common::{Memory, answer, provider};
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{Action, Jit, Permission, Status, Subject};

fn memory_app() -> Application {
    common::with_memory(&Memory::default()).create()
}

const GRANT: &str = "jit:grant memory acme --repo api --user octocat --permission write --for 2h --reason INC-4521 --requester taylor@example.com";

#[laravel::test(app = memory_app)]
async fn capabilities_list_each_operation_by_provider(app: Application) {
    app.command("jit:capabilities")
        .await
        .assert_successful()
        .assert_output_contains("grant_repo")
        .assert_output_contains("bitbucket, github, gitlab, memory")
        .assert_output_contains("create_team");
    app.command("jit:capabilities bitbucket")
        .await
        .assert_successful()
        .assert_output_contains("team_members");
}

#[laravel::test(app = memory_app)]
async fn grant_list_revoke(app: Application) {
    app.command(GRANT)
        .await
        .assert_successful()
        .assert_error_output_contains("write for user octocat on repo api");
    let jit = app.resolve::<Jit>().await;
    let grant = jit.grants(&[Status::Active]).await.unwrap().pop().unwrap();
    assert_eq!(grant.requester, "taylor@example.com");
    assert_eq!(grant.reason, "INC-4521");

    app.command("jit:list")
        .await
        .assert_successful()
        .assert_output_contains("user octocat")
        .assert_output_contains("active");

    app.command(&format!("jit:revoke {} --actor lead@example.com", grant.id))
        .await
        .assert_successful()
        .assert_error_output_contains("is revoked");
    let entries = jit.audit(Some(grant.id)).await.unwrap();
    assert_eq!(entries.last().unwrap().action, Action::Revoked);
    assert_eq!(entries.last().unwrap().actor, "lead@example.com");

    app.command("jit:list")
        .await
        .assert_successful()
        .assert_output_missing("octocat");
    app.command("jit:list --status revoked")
        .await
        .assert_successful()
        .assert_output_contains("octocat");
}

#[laravel::test(app = memory_app)]
async fn a_grant_needs_a_target_and_a_reason(app: Application) {
    app.command("jit:grant memory acme --user octocat --reason x")
        .await
        .assert_failed();
    app.command("jit:grant memory acme --repo api --user octocat")
        .await
        .assert_failed();
}

#[laravel::test(app = memory_app)]
async fn expire_ends_what_has_run_out(app: Application) {
    app.command(GRANT).await.assert_successful();

    app.travel(3.hours());
    app.command("jit:expire")
        .await
        .assert_successful()
        .assert_error_output_contains("1 grants expired, 0 failed.");

    let access = provider("memory")
        .await
        .repo_access("acme", "api")
        .await
        .unwrap();
    assert!(access.is_empty());
}

#[laravel::test(app = memory_app)]
async fn reconcile_fails_when_grants_drift(app: Application) {
    app.command(GRANT).await.assert_successful();
    app.command("jit:reconcile")
        .await
        .assert_successful()
        .assert_error_output_contains("The providers match the grants.");

    provider("memory")
        .await
        .grant_repo(
            "acme",
            "api",
            &Subject::User("octocat".into()),
            &Permission::Read,
        )
        .await
        .unwrap();
    app.command("jit:reconcile")
        .await
        .assert_exit_code(1)
        .assert_output_contains("read")
        .assert_error_output_contains("1 grants drifted.");
}

#[laravel::test(app = common::create)]
async fn invite_sends_the_invitation_and_audits_it(app: Application) {
    let http = client::fake().with(
        "api.github.com/orgs/acme/invitations",
        answer(
            201,
            json!({ "id": 9, "email": "taylor@example.com", "role": "direct_member" }),
        )
        .header("x-github-request-id", "INV-1"),
    );

    app.command("jit:invite github acme taylor@example.com --actor lead@example.com")
        .await
        .assert_successful()
        .assert_error_output_contains("Invited taylor@example.com to acme.");

    http.assert_sent_count(1);
    let entry = app
        .resolve::<Jit>()
        .await
        .audit(None)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(entry.action, Action::Invited);
    assert_eq!(entry.actor, "lead@example.com");
    assert_eq!(entry.response_id.as_deref(), Some("INV-1"));
}

#[laravel::test(app = common::create)]
async fn the_scheduler_runs_expiry_every_minute(app: Application) {
    let listed = app.command("schedule:list --json").await;
    listed.assert_successful();
    let tasks: Vec<serde_json::Value> = serde_json::from_str(listed.output().trim()).unwrap();
    let task = tasks
        .iter()
        .find(|task| task["command"] == "jit:expire")
        .unwrap_or_else(|| panic!("no jit:expire task in {tasks:?}"));
    assert_eq!(task["expression"], "* * * * *");
}

fn forever_app() -> Application {
    common::with_memory(&Memory::default())
        .with_envs([("JIT_ALLOW_FOREVER", "true")])
        .create()
}

#[laravel::test(app = forever_app)]
async fn a_grant_forever_is_listed_and_removed(app: Application) {
    let forever = GRANT.replace("--for 2h", "--forever");
    app.command(&format!("{forever} --for 2h"))
        .await
        .assert_failed();
    app.command(&forever)
        .await
        .assert_successful()
        .assert_error_output_contains("with no expiry");
    app.command("jit:list")
        .await
        .assert_successful()
        .assert_output_contains("never");

    let jit = app.resolve::<Jit>().await;
    let grant = jit.grants(&[Status::Active]).await.unwrap().pop().unwrap();
    app.command(&format!("jit:revoke {} --remove", grant.id))
        .await
        .assert_successful();
    assert!(jit.find(grant.id).await.unwrap().unwrap().remove_prior);
}
