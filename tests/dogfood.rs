//! What building an application's Git connectors on the package found: each operation those
//! connectors had to work around.

mod common;

use common::{answer, ok, provider, request, routes, sent, status};
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use laravel_jit::{
    Error, GitHubConfig, GitLabConfig, Jit, Permission, Repository, Subject, TeamRole,
};
use serde_json::json;

fn octocat() -> Subject {
    Subject::User("octocat".into())
}

#[laravel::test(app = common::create)]
async fn a_project_is_found_by_its_id_in_one_request(_app: Application) {
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /api/v4/projects/42",
                ok(json!({ "id": 42, "path_with_namespace": "acme/tools/api",
                    "visibility": "private", "archived": false })),
            ),
            ("GET /api/v4/projects/43", status(404)),
        ]),
    );
    let gitlab = provider("gitlab").await;

    let found = gitlab.find_repository("42").await.unwrap();
    assert_eq!(
        found,
        Some(Repository {
            id: "42".into(),
            org: "acme".into(),
            name: "tools/api".into(),
            description: None,
            private: true,
            archived: false,
        })
    );
    http.assert_sent_count(1);
    assert_eq!(gitlab.find_repository("43").await.unwrap(), None);
    // A path isn't an ID, and isn't looked up as one...
    assert!(gitlab.find_repository("acme/api").await.is_err());
    http.assert_sent_count(2);
}

#[laravel::test(app = common::create)]
async fn a_list_of_permissions_that_fails_doesnt_lose_the_other(_app: Application) {
    let refused = || answer(422, json!({ "message": "Upgrade your plan" }));
    let _http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /orgs/acme/repository-fine-grained-permissions",
                ok(json!([{ "name": "add_label" }])),
            ),
            (
                "GET /orgs/acme/organization-fine-grained-permissions",
                refused(),
            ),
            (
                "GET /orgs/other/repository-fine-grained-permissions",
                refused(),
            ),
            (
                "GET /orgs/other/organization-fine-grained-permissions",
                refused(),
            ),
        ]),
    );
    let github = provider("github").await;

    let found = github.role_permissions("acme").await.unwrap();
    assert_eq!(found.items[0].name, "add_label");
    let failed = found.failed.expect("the organization's list failed");
    assert!(failed.organization);
    assert!(failed.error.is_status(422), "{:?}", failed.error);

    // With neither, it's the error...
    let error = github.role_permissions("other").await.unwrap_err();
    assert!(error.is_status(422), "{error:?}");
}

#[laravel::test(app = common::create)]
async fn members_have_a_name_to_show(_app: Application) {
    let _http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /orgs/acme/members?per_page=100",
                ok(json!([{ "id": 1, "login": "octocat" }])),
            ),
            (
                "GET /api/v4/groups/acme/members?per_page=100",
                ok(
                    json!([{ "id": 2, "username": "taylor", "name": "Taylor Otwell",
                    "access_level": 30 }]),
                ),
            ),
            (
                "GET /2.0/workspaces/acme/members?pagelen=100",
                ok(json!({ "values": [
                    { "user": { "account_id": "a:1", "uuid": "{1}", "nickname": "Tay",
                        "display_name": "Taylor Otwell" } },
                    { "user": { "account_id": "a:2", "uuid": "{2}",
                        "display_name": "Abigail" } },
                ] })),
            ),
        ]),
    );
    let names = async |name: &str| {
        let members = provider(name).await.members("acme").await.unwrap();
        members
            .into_iter()
            .map(|member| member.name.unwrap_or_default())
            .collect::<Vec<_>>()
    };

    assert_eq!(names("github").await, ["octocat"]);
    assert_eq!(names("gitlab").await, ["Taylor Otwell"]);
    assert_eq!(names("bitbucket").await, ["Tay", "Abigail"]);
}

#[laravel::test(app = common::create)]
async fn a_direct_grant_can_be_checked_not_to_lower(_app: Application) {
    let github = provider("github").await;
    let custom = |name: &str| Permission::Native(name.into());

    for (held, wanted) in [
        (Permission::Read, Permission::Write),
        (Permission::Write, Permission::Write),
        (Permission::Read, custom("deployer")),
        (custom("deployer"), Permission::Admin),
        (custom("deployer"), custom("deployer")),
    ] {
        // Admin over a custom role gives all of it, and so does a custom role over Read...
        github.check_not_lowering(&held, &wanted).unwrap();
    }
    for (held, wanted) in [
        (Permission::Admin, Permission::Write),
        (Permission::Admin, custom("deployer")),
        (Permission::Maintain, custom("deployer")),
        (custom("deployer"), Permission::Write),
        (custom("deployer"), custom("triager")),
    ] {
        let error = github.check_not_lowering(&held, &wanted).unwrap_err();
        assert!(matches!(error, Error::Invalid(_)), "{held} {wanted}");
        assert!(error.to_string().contains("would lower them"), "{error}");
    }

    // So `Jit::grant` leaves an admin as they are...
    assert!(github.covers(&Permission::Admin, &custom("deployer")));

    let gitlab = provider("gitlab").await;
    gitlab
        .check_not_lowering(&custom("reporter"), &custom("developer:7"))
        .unwrap();
    assert!(
        gitlab
            .check_not_lowering(&Permission::Maintain, &custom("developer:7"))
            .is_err()
    );
}

#[laravel::test(app = common::create)]
async fn a_receipt_says_when_it_was_so_already(_app: Application) {
    let _http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /repos/acme/api/collaborators?affiliation=direct&per_page=100",
                ok(json!([{ "id": 1, "login": "octocat", "role_name": "write" }])),
            ),
            ("GET /repos/acme/api/teams?per_page=100", ok(json!([]))),
            (
                "GET /repos/acme/api/invitations?per_page=100",
                ok(json!([])),
            ),
            ("PUT /repos/acme/api/collaborators/octocat", status(204)),
            ("DELETE /repos/acme/api/collaborators/octocat", status(204)),
            ("DELETE /repos/acme/api/collaborators/pusher", status(204)),
            (
                "GET /orgs/acme/teams/oncall/memberships/octocat",
                ok(json!({ "state": "active", "role": "member" })),
            ),
            (
                "GET /orgs/acme/teams/oncall/memberships/pusher",
                status(404),
            ),
            (
                "DELETE /orgs/acme/teams/oncall/memberships/octocat",
                status(204),
            ),
            (
                "DELETE /orgs/acme/teams/oncall/memberships/pusher",
                status(204),
            ),
        ]),
    );
    let github = provider("github").await;
    let pusher = Subject::User("pusher".into());

    for (permission, already) in [(Permission::Write, true), (Permission::Admin, false)] {
        let receipt = github
            .grant_repo("acme", "api", &octocat(), &permission)
            .await
            .unwrap();
        assert_eq!(receipt.already, already, "{permission}");
    }
    let revoked = async |user: &Subject| {
        let receipt = github.revoke_repo("acme", "api", user).await.unwrap();
        receipt.already
    };
    assert!(!revoked(&octocat()).await);
    // GitHub answers `204` for someone who had nothing too...
    assert!(revoked(&pusher).await);
    for (user, already) in [("octocat", false), ("pusher", true)] {
        let receipt = github
            .remove_team_member("acme", "oncall", user)
            .await
            .unwrap();
        assert_eq!(receipt.already, already, "{user}");
    }
}

#[laravel::test(app = common::create)]
async fn gitlab_says_when_a_member_or_share_is_there_already(_app: Application) {
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "POST /api/v4/projects/acme%2Fapi/members",
                answer(409, json!({ "message": "Member already exists" })),
            ),
            (
                "GET /api/v4/projects/acme%2Fapi/members/12",
                ok(json!({ "access_level": 30 })),
            ),
            (
                "PUT /api/v4/projects/acme%2Fapi/members/12",
                ok(json!({ "access_level": 30 })),
            ),
            ("GET /api/v4/groups/acme%2Fplatform", ok(json!({ "id": 5 }))),
            (
                "POST /api/v4/projects/acme%2Fapi/share",
                answer(409, json!({ "message": "Group already shared" })),
            ),
            (
                "GET /api/v4/projects/acme%2Fapi",
                ok(json!({ "shared_with_groups": [
                    { "group_id": 5, "group_full_path": "acme/platform",
                        "group_access_level": 30 }] })),
            ),
        ]),
    );
    let gitlab = provider("gitlab").await;
    let user = Subject::User("12".into());
    let team = Subject::Team("acme/platform".into());

    for (permission, already) in [(Permission::Write, true), (Permission::Maintain, false)] {
        let receipt = gitlab
            .grant_repo("acme", "api", &user, &permission)
            .await
            .unwrap();
        assert_eq!(receipt.already, already, "{permission}");
    }
    let shared = gitlab
        .grant_repo("acme", "api", &team, &Permission::Write)
        .await
        .unwrap();
    assert!(shared.already);
    // Not shared again, which would take the group's access away for a moment...
    assert!(!sent(&http).iter().any(|route| route.starts_with("DELETE ")));
}

#[laravel::test(app = common::create)]
async fn the_fake_says_when_it_was_so_already(app: Application) {
    let jit = app.resolve::<Jit>().await;
    jit.fake();
    let github = jit.provider("github").unwrap();
    let grant = async || {
        let receipt = github
            .grant_repo("acme", "api", &octocat(), &Permission::Write)
            .await;
        receipt.unwrap().already
    };
    let revoke = async || {
        let receipt = github.revoke_repo("acme", "api", &octocat()).await;
        receipt.unwrap().already
    };
    let join = async || {
        let receipt = github
            .add_team_member("acme", "oncall", "octocat", TeamRole::Member)
            .await;
        receipt.unwrap().already
    };

    assert_eq!((grant().await, grant().await), (false, true));
    assert_eq!((revoke().await, revoke().await), (false, true));
    assert_eq!((join().await, join().await), (false, true));
}

#[laravel::test(app = common::create)]
async fn githubs_secondary_rate_limit_is_a_rate_limit(app: Application) {
    let limited = || {
        answer(
            403,
            json!({ "message": "You have exceeded a secondary rate limit." }),
        )
        .header("x-ratelimit-remaining", "4990")
        .header("x-ratelimit-reset", "4102444800")
    };
    let _http = client::fake().with(
        "*",
        routes(&[
            ("GET /orgs/acme/members?per_page=100", limited()),
            (
                "GET /orgs/slow/members?per_page=100",
                limited().header("retry-after", "3600"),
            ),
        ]),
    );
    let github = provider("github").await;
    app.freeze_time();

    // Without `Retry-After`, GitHub asks for a minute, not until the hourly reset...
    for (org, wait) in [("acme", 1.minute()), ("slow", 1.hour())] {
        let error = github.members(org).await.unwrap_err();
        let at = laravel::now().timestamp().checked_add(wait).unwrap();
        assert!(
            matches!(&error, Error::RateLimited { reset_at: Some(reset), .. } if *reset == at),
            "{org}: {error:?}"
        );
    }
}

/// gitlab.com, where a group's owner sees their enterprise users' addresses.
#[laravel::test(app = common::create)]
async fn an_enterprise_user_with_a_private_address_is_found_among_the_members(app: Application) {
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /api/v4/users?search=taylor%40example.com&per_page=10",
                ok(json!([])),
            ),
            (
                "GET /api/v4/groups/acme/members?query=taylor%40example.com&per_page=100",
                ok(json!([
                    { "id": 2, "username": "other", "email": "taylor@example.com.evil.test" },
                    { "id": 3, "username": "taylor", "name": "Taylor",
                        "email": "Taylor@example.com" },
                ])),
            ),
            (
                "GET /api/v4/groups/taylor/members?query=taylor%40example.com&per_page=100",
                status(404),
            ),
        ]),
    );
    let jit = app.resolve::<Jit>().await;
    let cloud = jit.build(GitLabConfig::token("t")).unwrap();

    let found = cloud.find_user("acme", "taylor@example.com").await;
    assert_eq!(found.unwrap().unwrap().id, "3");
    // Not a group, such as a user's own namespace, or none named...
    for org in ["taylor", ""] {
        let found = cloud.find_user(org, "taylor@example.com").await;
        assert_eq!(found.unwrap(), None, "{org}");
    }
    // A self-managed GitLab's members' addresses may be ones nobody confirmed...
    let own = provider("gitlab").await;
    let before = sent(&http).len();
    assert_eq!(
        own.find_user("acme", "taylor@example.com").await.unwrap(),
        None
    );
    assert_eq!(sent(&http).len(), before + 1);
    let asked = request(
        &http,
        "GET /api/v4/groups/acme/members?query=taylor%40example.com&per_page=100",
    );
    assert!(asked.url().starts_with("https://gitlab.com/"));
}

#[laravel::test(app = common::create)]
async fn the_fake_records_what_was_forgotten(app: Application) {
    let jit = app.resolve::<Jit>().await;
    let fake = jit.fake();

    jit.forget(GitLabConfig::token("tenant-a"));

    fake.assert_forgotten(GitLabConfig::token("tenant-a"));
    let other = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fake.assert_forgotten(GitHubConfig::app(1, "key", 2));
    }));
    assert!(other.is_err());
}
