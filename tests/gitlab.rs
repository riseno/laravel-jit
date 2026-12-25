//! The GitLab provider against `client::fake()`, on a self-hosted GitLab at `GITLAB_URL`: each
//! operation's request, pagination, rate limits and idempotent grants.

mod common;

use common::{GITLAB_TOKEN, answer, ok, provider, request, routes, sent, status};
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{Error, Invitee, Operation, Permission, Subject, TeamRole, TeamSpec};
use serde_json::Value;

fn body(request: &client::Request) -> Value {
    request.json().unwrap()
}

/// The route that finds octocat's user ID.
fn octocat() -> (&'static str, client::FakeResponse) {
    (
        "GET /api/v4/users?username=octocat",
        ok(json!([{ "id": 12, "username": "octocat" }])),
    )
}

#[laravel::test(app = common::create)]
async fn requests_go_to_the_configured_gitlab_with_the_token(_app: Application) {
    let http = client::fake().with(
        "*",
        routes(&[(
            "GET /api/v4/groups/acme/subgroups?per_page=100",
            ok(json!([{ "id": 9, "path": "oncall", "name": "On-call", "description": "" }])),
        )]),
    );

    let teams = provider("gitlab").await.teams("acme").await.unwrap();

    assert_eq!(teams[0].slug, "oncall");
    assert_eq!(teams[0].description, None);
    let sent = request(&http, "GET /api/v4/groups/acme/subgroups?per_page=100");
    assert!(sent.url().starts_with("https://gitlab.test/api/v4/"));
    assert!(sent.has_header("authorization", &format!("Bearer {GITLAB_TOKEN}")));
}

#[laravel::test(app = common::create)]
async fn members_and_invitations(_app: Application) {
    let next =
        r#"<https://gitlab.test/api/v4/groups/acme/members?page=2&per_page=100>; rel="next""#;
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "POST /api/v4/groups/acme/invitations",
                answer(201, json!({ "status": "success" })),
            ),
            octocat(),
            (
                "GET /api/v4/groups/acme/members?per_page=100",
                ok(json!([{ "id": 1, "username": "taylor", "access_level": 50 }]))
                    .header("link", next),
            ),
            (
                "GET /api/v4/groups/acme/members?page=2&per_page=100",
                ok(json!([{ "id": 12, "username": "octocat", "access_level": 15 }])),
            ),
            (
                "GET /api/v4/groups/acme/invitations?per_page=100",
                ok(json!([{ "invite_email": "taylor@example.com", "access_level": 30 }])),
            ),
            (
                "DELETE /api/v4/groups/acme/invitations/taylor%40example.com",
                status(204),
            ),
            ("DELETE /api/v4/groups/acme/members/12", status(204)),
        ]),
    );
    let gitlab = provider("gitlab").await;

    let invitation = gitlab
        .invite(
            "acme",
            &Invitee::Email("taylor@example.com".into()),
            &Permission::Write,
        )
        .await
        .unwrap();
    assert_eq!(invitation.id.as_deref(), Some("taylor@example.com"));
    assert_eq!(
        body(&request(&http, "POST /api/v4/groups/acme/invitations")),
        json!({ "email": "taylor@example.com", "access_level": 30 })
    );

    // A user GitLab knows joins at once, by their ID...
    let joined = gitlab
        .invite(
            "acme",
            &Invitee::Username("octocat".into()),
            &Permission::Native("planner".into()),
        )
        .await
        .unwrap();
    assert_eq!(joined.id, None);
    assert_eq!(
        body(&request(&http, "POST /api/v4/groups/acme/invitations")),
        json!({ "user_id": 12, "access_level": 15 })
    );

    let members = gitlab.members("acme").await.unwrap();
    let members: Vec<(&str, Option<&str>)> = members
        .iter()
        .map(|member| (member.username.as_str(), member.role.as_deref()))
        .collect();
    assert_eq!(
        members,
        [("taylor", Some("admin")), ("octocat", Some("planner"))]
    );

    let pending = gitlab.pending_invitations("acme").await.unwrap();
    assert_eq!(pending[0].id.as_deref(), Some("taylor@example.com"));
    assert_eq!(pending[0].role.as_deref(), Some("write"));

    gitlab
        .cancel_invitation("acme", "taylor@example.com")
        .await
        .unwrap();
    gitlab.remove_member("acme", "octocat").await.unwrap();
}

#[laravel::test(app = common::create)]
async fn an_invitation_gitlab_refuses_is_an_error_unless_its_already_there(_app: Application) {
    let _http = client::fake()
        .with(
            "gitlab.test/api/v4/groups/acme/invitations",
            client::sequence()
                .push(answer(
                    201,
                    json!({
                        "status": "error",
                        "message": { "taylor@example.com": "Invite email has already been taken" },
                    }),
                ))
                .push(answer(
                    201,
                    json!({
                        "status": "error",
                        "message": { "nobody@example.com": "Email is blocked by the sign-up restrictions" },
                    }),
                )),
        )
        .prevent_stray_requests();
    let gitlab = provider("gitlab").await;

    let again = gitlab
        .invite(
            "acme",
            &Invitee::Email("taylor@example.com".into()),
            &Permission::Write,
        )
        .await
        .unwrap();
    assert_eq!(again.id, None);

    let error = gitlab
        .invite(
            "acme",
            &Invitee::Email("nobody@example.com".into()),
            &Permission::Write,
        )
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("sign-up restrictions"),
        "{error}"
    );
}

#[laravel::test(app = common::create)]
async fn subgroups_are_teams(_app: Application) {
    let oncall = json!({ "id": 9, "path": "on-call", "name": "On-call", "description": "Pager" });
    let http = client::fake().with(
        "*",
        routes(&[
            ("GET /api/v4/groups/acme", ok(json!({ "id": 5 }))),
            ("POST /api/v4/groups", answer(201, oncall.clone())),
            ("PUT /api/v4/groups/acme%2Fon-call", ok(oncall.clone())),
            ("DELETE /api/v4/groups/acme%2Fon-call", status(202)),
            (
                "GET /api/v4/groups/acme%2Fon-call/members?per_page=100",
                ok(json!([
                    { "id": 1, "username": "taylor", "access_level": 40 },
                    { "id": 12, "username": "octocat", "access_level": 30 },
                ])),
            ),
            octocat(),
            (
                "POST /api/v4/groups/acme%2Fon-call/members",
                answer(409, json!({ "message": "Member already exists" })),
            ),
            (
                "PUT /api/v4/groups/acme%2Fon-call/members/12",
                ok(json!({ "access_level": 40 })),
            ),
            (
                "DELETE /api/v4/groups/acme%2Fon-call/members/12",
                status(204),
            ),
        ]),
    );
    let gitlab = provider("gitlab").await;

    let team = gitlab
        .create_team("acme", &TeamSpec::new("On-call").description("Pager"))
        .await
        .unwrap();
    assert_eq!(team.slug, "on-call");
    assert_eq!(
        body(&request(&http, "POST /api/v4/groups")),
        json!({
            "name": "On-call",
            "path": "on-call",
            "parent_id": 5,
            "description": "Pager",
            "visibility": "private",
        })
    );
    gitlab
        .update_team(
            "acme",
            "on-call",
            &TeamSpec::new("On call").description("Pager"),
        )
        .await
        .unwrap();
    assert_eq!(
        body(&request(&http, "PUT /api/v4/groups/acme%2Fon-call")),
        json!({ "name": "On call", "description": "Pager" })
    );
    // A description that isn't given is left out, as GitLab would clear it for a `null`...
    gitlab
        .create_team("acme", &TeamSpec::new("On-call"))
        .await
        .unwrap();
    assert_eq!(
        body(&request(&http, "POST /api/v4/groups")),
        json!({
            "name": "On-call",
            "path": "on-call",
            "parent_id": 5,
            "visibility": "private",
        })
    );
    gitlab
        .update_team("acme", "on-call", &TeamSpec::new("On call"))
        .await
        .unwrap();
    assert_eq!(
        body(&request(&http, "PUT /api/v4/groups/acme%2Fon-call")),
        json!({ "name": "On call" })
    );

    let members = gitlab.team_members("acme", "on-call").await.unwrap();
    let roles: Vec<Option<&str>> = members
        .iter()
        .map(|member| member.role.as_deref())
        .collect();
    assert_eq!(roles, [Some("maintainer"), Some("member")]);

    // Adding a member who's there already changes their level...
    gitlab
        .add_team_member("acme", "on-call", "octocat", TeamRole::Maintainer)
        .await
        .unwrap();
    assert_eq!(
        body(&request(
            &http,
            "POST /api/v4/groups/acme%2Fon-call/members"
        )),
        json!({ "user_id": 12, "access_level": 40 })
    );
    assert_eq!(
        body(&request(
            &http,
            "PUT /api/v4/groups/acme%2Fon-call/members/12"
        )),
        json!({ "access_level": 40 })
    );
    gitlab
        .remove_team_member("acme", "on-call", "octocat")
        .await
        .unwrap();
    gitlab.delete_team("acme", "on-call").await.unwrap();
}

#[laravel::test(app = common::create)]
async fn projects_are_repositories(_app: Application) {
    let http = client::fake()
        .with(
            "gitlab.test/api/v4/projects/acme%2Fapi/share",
            client::sequence()
                .push(answer(409, json!({ "message": "The project is already shared with this group" })))
                .push(answer(201, json!({ "id": 1 }))),
        )
        .with(
        "*",
        routes(&[
            (
                "GET /api/v4/projects/acme%2Fapi/members?per_page=100",
                ok(json!([
                    { "id": 1, "username": "taylor", "access_level": 50 },
                    { "id": 12, "username": "octocat", "access_level": 25 },
                ])),
            ),
            (
                "GET /api/v4/projects/acme%2Fapi",
                ok(json!({
                    "id": 3,
                    "shared_with_groups": [
                        { "group_id": 9, "group_full_path": "acme/platform", "group_access_level": 30 },
                    ],
                })),
            ),
            octocat(),
            ("POST /api/v4/projects/acme%2Fapi/members", answer(201, json!({ "id": 12 }))),
            ("GET /api/v4/groups/acme%2Fplatform", ok(json!({ "id": 9 }))),
            ("DELETE /api/v4/projects/acme%2Fapi/share/9", status(204)),
            ("DELETE /api/v4/projects/acme%2Fapi/members/12", status(204)),
            (
                "GET /api/v4/projects/acme%2Fapi/members/all/12",
                ok(json!({ "id": 12, "access_level": 40 })),
            ),
        ]),
    );
    let gitlab = provider("gitlab").await;

    let access = gitlab.repo_access("acme", "api").await.unwrap();
    let access: Vec<(String, Permission)> = access
        .into_iter()
        .map(|access| (access.subject.to_string(), access.permission))
        .collect();
    assert_eq!(
        access,
        [
            ("user taylor".to_owned(), Permission::Admin),
            (
                "user octocat".to_owned(),
                Permission::Native("security_manager".into())
            ),
            ("team acme/platform".to_owned(), Permission::Write),
        ]
    );

    gitlab
        .grant_repo(
            "acme",
            "api",
            &Subject::User("octocat".into()),
            &Permission::Write,
        )
        .await
        .unwrap();
    assert_eq!(
        body(&request(&http, "POST /api/v4/projects/acme%2Fapi/members")),
        json!({ "user_id": 12, "access_level": 30 })
    );

    // Sharing with a group that has it already shares it again, at the new level...
    let platform = Subject::Team("acme/platform".into());
    gitlab
        .grant_repo("acme", "api", &platform, &Permission::Maintain)
        .await
        .unwrap();
    assert_eq!(
        sent(&http)
            .into_iter()
            .filter(|route| route.contains("/share"))
            .collect::<Vec<_>>(),
        [
            "POST /api/v4/projects/acme%2Fapi/share",
            "DELETE /api/v4/projects/acme%2Fapi/share/9",
            "POST /api/v4/projects/acme%2Fapi/share",
        ]
    );
    assert_eq!(
        body(&request(&http, "POST /api/v4/projects/acme%2Fapi/share")),
        json!({ "group_id": 9, "group_access": 40 })
    );

    gitlab.revoke_repo("acme", "api", &platform).await.unwrap();
    gitlab
        .revoke_repo("acme", "api", &Subject::User("octocat".into()))
        .await
        .unwrap();
    assert_eq!(
        gitlab
            .effective_access("acme", "api", "octocat")
            .await
            .unwrap(),
        Some(Permission::Maintain)
    );
}

#[laravel::test(app = common::create)]
async fn a_member_who_exists_already_is_updated(_app: Application) {
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "POST /api/v4/projects/acme%2Fapi/members",
                answer(409, json!({ "message": "Member already exists" })),
            ),
            (
                "PUT /api/v4/projects/acme%2Fapi/members/12",
                ok(json!({ "access_level": 20 })),
            ),
        ]),
    );

    provider("gitlab")
        .await
        .grant_repo(
            "acme",
            "api",
            &Subject::User("12".into()),
            &Permission::Read,
        )
        .await
        .unwrap();

    // A numeric user is an ID, so it isn't looked up...
    assert_eq!(
        sent(&http),
        [
            "POST /api/v4/projects/acme%2Fapi/members",
            "GET /api/v4/projects/acme%2Fapi/members/12",
            "PUT /api/v4/projects/acme%2Fapi/members/12",
        ]
    );
}

#[laravel::test(app = common::create)]
async fn a_rate_limit_is_waited_out_or_reported(_app: Application) {
    let http = client::fake()
        .with(
            "gitlab.test/api/v4/groups/acme/members*",
            client::sequence()
                .push(status(429).header("retry-after", "1"))
                .push(ok(json!([])))
                .push(
                    status(429)
                        .header("ratelimit-remaining", "0")
                        .header("ratelimit-reset", "1798761600")
                        .header("retry-after", "3600"),
                ),
        )
        .prevent_stray_requests();
    let gitlab = provider("gitlab").await;

    assert_eq!(gitlab.members("acme").await.unwrap(), []);
    http.assert_sent_count(2);

    // An hour's wait doesn't fit in the request's minute...
    let error = gitlab.members("acme").await.unwrap_err();
    assert!(
        matches!(&error, Error::RateLimited { reset_at: Some(at), .. } if at.to_string() == "2027-01-01T00:00:00Z"),
        "{error:?}"
    );
    http.assert_sent_count(3);
}

#[laravel::test(app = common::create)]
async fn unknown_native_levels_are_refused_before_any_request(_app: Application) {
    let http = client::fake();

    let error = provider("gitlab")
        .await
        .grant_repo(
            "acme",
            "api",
            &Subject::User("12".into()),
            &Permission::Native("root".into()),
        )
        .await
        .unwrap_err();

    assert!(matches!(error, Error::Invalid(_)), "{error:?}");
    http.assert_nothing_sent();
}

#[laravel::test(app = common::create)]
async fn gitlab_supports_all_but_what_it_lacks(_app: Application) {
    let gitlab = provider("gitlab").await;
    let missing: Vec<_> = Operation::ALL
        .into_iter()
        .filter(|operation| !gitlab.supports(*operation))
        .collect();
    assert_eq!(
        missing,
        [
            Operation::Projects,
            Operation::InviteToTeams,
            Operation::RepoInvitation,
            Operation::FailedInvitations
        ]
    );
}

#[laravel::test(app = common::create)]
async fn lists_follow_x_next_page_when_theres_no_link(_app: Application) {
    let page = |id: u64, username: &str, next: &str| {
        ok(json!([{ "id": id, "username": username, "access_level": 30 }]))
            .header("x-next-page", next)
    };
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /api/v4/groups/acme/members?per_page=100",
                page(1, "taylor", "2"),
            ),
            (
                "GET /api/v4/groups/acme/members?per_page=100&page=2",
                page(12, "octocat", "3"),
            ),
            // The last page's is blank...
            (
                "GET /api/v4/groups/acme/members?per_page=100&page=3",
                page(13, "hubot", ""),
            ),
        ]),
    );

    let members = provider("gitlab").await.members("acme").await.unwrap();

    let usernames: Vec<&str> = members
        .iter()
        .map(|member| member.username.as_str())
        .collect();
    assert_eq!(usernames, ["taylor", "octocat", "hubot"]);
    assert_eq!(sent(&http).len(), 3);
    assert!(
        request(&http, "GET /api/v4/groups/acme/members?per_page=100&page=3")
            .has_header("authorization", &format!("Bearer {GITLAB_TOKEN}"))
    );
}
