//! Catalogs, finding a user by email, health checks, invitations, memberships that end, Bitbucket
//! groups, and the fake's answers to all of them. Every host is `client::fake()`.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{
    answer, ok, provider, request, request as request_to, route_of, routes, rsa_key, sent, status,
};
use laravel::http::client::{self, HttpFake};
use laravel::testing::prelude::*;
use laravel::time::civil::date;
use laravel_jit::{
    BitbucketConfig, Error, GitHubConfig, GrantRequest, InvitationStatus, Invitee, Jit, Operation,
    Permission, Status, Subject, TeamRole,
};

const ACCOUNT: &str = "557058:abc";
const EMAIL: &str = "taylor@example.com";

fn host(answers: &[(&str, client::FakeResponse)]) -> HttpFake {
    client::fake().with("*", routes(answers))
}

#[laravel::test(app = common::create)]
async fn github_lists_repositories_a_page_at_a_time(_app: Application) {
    let next = r#"<https://api.github.com/organizations/1/repos?page=2>; rel="next""#;
    let _http = host(&[
        (
            "GET /orgs/acme/repos?per_page=100&sort=full_name&page=1",
            ok(
                json!([{ "id": 2, "name": "api", "private": true, "archived": false,
                        "description": "The API" }]),
            )
            .header("link", next),
        ),
        (
            "GET /orgs/acme/repos?per_page=100&sort=full_name&page=2",
            ok(json!([{ "id": 3, "name": "old", "private": false, "archived": true }])),
        ),
    ]);
    let github = provider("github").await;

    let first = github.repositories("acme", None).await.unwrap();
    assert_eq!(first.next.as_deref(), Some("2"));
    let repo = &first.items[0];
    assert_eq!((&*repo.id, &*repo.org, &*repo.name), ("2", "acme", "api"));
    assert!(repo.private && !repo.archived);
    assert_eq!(repo.description.as_deref(), Some("The API"));

    let last = github
        .repositories("acme", first.next.as_deref())
        .await
        .unwrap();
    assert_eq!(last.next, None);
    assert!(last.items[0].archived);
}

#[laravel::test(app = common::create)]
async fn a_cursor_is_only_a_page_number(_app: Application) {
    let http = client::fake().prevent_stray_requests();
    for name in ["github", "gitlab", "bitbucket"] {
        let provider = provider(name).await;
        for cursor in ["https://evil.test/", "0", "-1", "2&q=x", ""] {
            let error = provider
                .repositories("acme", Some(cursor))
                .await
                .unwrap_err();
            assert!(matches!(error, Error::Invalid(_)), "{error:?}");
        }
    }
    http.assert_nothing_sent();
}

#[laravel::test(app = common::create)]
async fn gitlab_lists_projects_and_groups_across_the_account(_app: Application) {
    let project = |id: i64, path: &str, visibility: &str| json!({ "id": id, "path_with_namespace": path, "visibility": visibility, "description": "" });
    let _http = host(&[
        (
            "GET /api/v4/groups/acme/projects?include_subgroups=true&with_shared=false&per_page=100&order_by=path&sort=asc&page=1",
            ok(json!([project(1, "acme/backend/api", "private")])).header("x-next-page", "2"),
        ),
        (
            "GET /api/v4/projects?membership=true&per_page=100&order_by=path&sort=asc&page=1",
            ok(json!([
                project(1, "acme/backend/api", "private"),
                project(2, "octocat/site", "public")
            ])),
        ),
        (
            "GET /api/v4/groups?per_page=100&order_by=path&sort=asc&page=1",
            ok(
                json!([{ "id": 5, "path": "backend", "full_path": "acme/backend", "name": "Backend" }]),
            ),
        ),
    ]);
    let gitlab = provider("gitlab").await;

    let own = gitlab.repositories("acme", None).await.unwrap();
    assert_eq!(own.next.as_deref(), Some("2"));
    assert_eq!(own.items[0].name, "backend/api");
    assert!(own.items[0].private);

    let all = gitlab.all_repositories(None).await.unwrap();
    assert_eq!(all.next, None);
    let names: Vec<_> = all
        .items
        .iter()
        .map(|repo| (repo.org.as_str(), repo.name.as_str(), repo.private))
        .collect();
    assert_eq!(
        names,
        [("acme", "backend/api", true), ("octocat", "site", false)]
    );

    let groups = gitlab.all_groups(None).await.unwrap();
    assert_eq!(groups.items[0].slug, "acme/backend");
}

#[laravel::test(app = common::create)]
async fn bitbucket_lists_repositories_and_projects(_app: Application) {
    let _http = host(&[
        (
            "GET /2.0/repositories/acme?pagelen=100&sort=slug&page=1",
            ok(json!({
                "values": [{ "uuid": "{r}", "slug": "api", "is_private": true }],
                "next": "https://api.bitbucket.org/2.0/repositories/acme?page=2",
            })),
        ),
        (
            "GET /2.0/workspaces/acme/projects?pagelen=100&sort=key&page=1",
            ok(json!({ "values": [{ "key": "CORE", "name": "Core", "is_private": false }] })),
        ),
    ]);
    let bitbucket = provider("bitbucket").await;

    let repos = bitbucket.repositories("acme", None).await.unwrap();
    assert_eq!(repos.next.as_deref(), Some("2"));
    assert_eq!(repos.items[0].name, "api");
    let projects = bitbucket.projects("acme", None).await.unwrap();
    assert_eq!((&*projects.items[0].key, projects.next), ("CORE", None));
}

#[laravel::test(app = common::create)]
async fn a_list_the_host_refuses_is_an_error(_app: Application) {
    let _http = client::fake().with("*", status(403));
    for name in ["github", "gitlab", "bitbucket"] {
        let error = provider(name)
            .await
            .repositories("acme", None)
            .await
            .unwrap_err();
        assert!(error.is_status(403), "{error:?}");
    }
}

#[laravel::test(app = common::create)]
async fn a_user_is_found_only_by_an_address_the_host_confirms(_app: Application) {
    let _http = host(&[
        (
            "GET /search/users?q=%22taylor%40example.com%22+in%3Aemail&per_page=10",
            ok(json!({ "items": [{ "login": "pusher" }, { "login": "octocat" }] })),
        ),
        (
            "GET /users/pusher",
            ok(json!({ "id": 2, "login": "pusher", "email": null })),
        ),
        (
            "GET /users/octocat",
            ok(json!({ "id": 1, "login": "octocat", "email": "Taylor@example.com" })),
        ),
        // GitLab's search also matches a name, which anyone can set to someone's address...
        (
            "GET /api/v4/users?search=taylor%40example.com&per_page=10",
            ok(json!([{ "id": 9, "username": "impostor", "name": EMAIL },
                      { "id": 1, "username": "octocat" }])),
        ),
        (
            "GET /api/v4/users/9",
            ok(json!({ "id": 9, "username": "impostor", "public_email": "" })),
        ),
        (
            "GET /api/v4/users/1",
            ok(json!({ "id": 1, "username": "octocat", "public_email": EMAIL })),
        ),
        (
            "GET /2.0/workspaces/acme/members?q=user.email+IN+%28%22taylor%40example.com%22%29&fields=%2Bvalues.user.email",
            ok(
                json!({ "values": [{ "user": { "uuid": "{u}", "account_id": ACCOUNT, "email": EMAIL } }] }),
            ),
        ),
    ]);

    for (name, username) in [
        ("github", "octocat"),
        ("gitlab", "octocat"),
        ("bitbucket", ACCOUNT),
    ] {
        let found = provider(name).await.find_user("acme", EMAIL).await;
        assert_eq!(found.unwrap().unwrap().username, username, "{name}");
    }
}

#[laravel::test(app = common::create)]
async fn nobody_is_found_by_a_near_match(_app: Application) {
    let _http = client::fake()
        .with("api.github.com/search/*", json!({ "items": [] }))
        .with(
            "gitlab.test/api/v4/users?*",
            json!([{ "id": 9, "username": "impostor", "name": EMAIL }]),
        )
        .with(
            "gitlab.test/api/v4/users/9",
            json!({ "id": 9, "username": "impostor" }),
        )
        // A filter that was ignored answers everyone...
        .with(
            "api.bitbucket.org/*",
            json!({ "values": [{ "user": { "account_id": ACCOUNT } }] }),
        );
    for name in ["github", "gitlab", "bitbucket"] {
        let found = provider(name).await.find_user("acme", EMAIL).await;
        assert_eq!(found.unwrap(), None, "{name}");
    }
}

#[laravel::test(app = common::create)]
async fn what_isnt_an_address_cant_change_the_search(_app: Application) {
    let http = client::fake().prevent_stray_requests();
    for name in ["github", "gitlab", "bitbucket"] {
        for email in ["octocat", "a@x.com\" OR \"", "a b@x.com", "@x.com", ""] {
            let error = provider(name)
                .await
                .find_user("acme", email)
                .await
                .unwrap_err();
            assert!(matches!(error, Error::Invalid(_)), "{name}: {error:?}");
        }
    }
    http.assert_nothing_sent();
}

#[laravel::test(app = common::create)]
async fn a_github_apps_installation_is_checked(app: Application) {
    let installation = |account: &str, members: &str| {
        ok(
            json!({ "account": { "login": account }, "suspended_at": null,
                   "permissions": { "members": members, "administration": "write" } }),
        )
    };
    let _http = host(&[
        ("GET /app/installations/1", installation("acme", "write")),
        ("GET /app/installations/2", installation("other", "read")),
        ("GET /app/installations/3", status(401)),
    ]);
    let jit = app.resolve::<Jit>().await;
    let key = rsa_key();
    let app_on = |installation: i64| {
        jit.build(GitHubConfig::app(7, key.clone(), installation))
            .unwrap()
    };

    let health = app_on(1).health("acme").await.unwrap();
    assert!(health.is_healthy(), "{health:?}");
    assert_eq!(health.account, "acme");
    assert!(health.permissions.contains(&"members:write".to_owned()));

    let health = app_on(2).health("acme").await.unwrap();
    assert_eq!(health.problems.len(), 2, "{health:?}");

    let error = app_on(3).health("acme").await.unwrap_err();
    assert!(matches!(error, Error::Unauthorized { .. }), "{error:?}");
}

#[laravel::test(app = common::create)]
async fn tokens_are_checked(_app: Application) {
    let _http = host(&[
        (
            "GET /user",
            ok(json!({ "login": "bot" })).header("x-oauth-scopes", "repo, read:org"),
        ),
        ("GET /orgs/acme", ok(json!({ "login": "acme" }))),
        (
            "GET /api/v4/personal_access_tokens/self",
            ok(json!({ "scopes": ["read_api"], "expires_at": "2027-03-01", "active": true })),
        ),
        ("GET /api/v4/user", ok(json!({ "username": "bot" }))),
        ("GET /2.0/workspaces/acme", ok(json!({ "slug": "acme" }))),
        ("GET /2.0/repositories/acme?pagelen=1", ok(json!({}))),
        ("GET /2.0/workspaces/acme/projects?pagelen=1", status(403)),
        ("GET /1.0/groups/acme/", ok(json!([]))),
    ]);

    let github = provider("github").await.health("acme").await.unwrap();
    assert_eq!(github.problems, ["the token lacks the `admin:org` scope"]);

    let gitlab = provider("gitlab").await.health("acme").await.unwrap();
    assert_eq!(gitlab.account, "bot");
    assert_eq!(gitlab.expires_on, Some(date(2027, 3, 1)));
    assert_eq!(gitlab.problems, ["the token lacks the `api` scope"]);

    let bitbucket = provider("bitbucket").await.health("acme").await.unwrap();
    assert_eq!(
        bitbucket.problems,
        ["the credentials can't read the workspace's projects"]
    );
}

#[laravel::test(app = common::create)]
async fn credentials_the_host_refuses_fail_the_check(_app: Application) {
    let _http = client::fake().with("*", status(401));
    for name in ["github", "gitlab", "bitbucket"] {
        let error = provider(name).await.health("acme").await.unwrap_err();
        assert!(matches!(error, Error::Unauthorized { .. }), "{error:?}");
    }
}

#[laravel::test(app = common::create)]
async fn an_invitation_into_teams_sends_their_ids(_app: Application) {
    let http = host(&[
        ("GET /orgs/acme/teams/oncall", ok(json!({ "id": 9 }))),
        ("GET /orgs/acme/teams/gone", status(404)),
        (
            "POST /orgs/acme/invitations",
            answer(201, json!({ "id": 4, "email": EMAIL })),
        ),
    ]);
    let github = provider("github").await;
    let invitee = Invitee::Email(EMAIL.into());

    let invitation = github
        .invite_to_teams("acme", &invitee, &Permission::Write, &["oncall"])
        .await
        .unwrap();
    assert_eq!(invitation.id.as_deref(), Some("4"));
    assert_eq!(
        request(&http, "POST /orgs/acme/invitations")
            .json::<serde_json::Value>()
            .unwrap(),
        json!({ "email": EMAIL, "role": "direct_member", "team_ids": [9] })
    );

    // A team that isn't there stops the invitation...
    let error = github
        .invite_to_teams("acme", &invitee, &Permission::Write, &["gone"])
        .await
        .unwrap_err();
    assert!(error.is_status(404), "{error:?}");
    assert_eq!(
        sent(&http).iter().filter(|r| r.starts_with("POST")).count(),
        1
    );
}

#[laravel::test(app = common::create)]
async fn a_repository_invitations_status(_app: Application) {
    let _http = host(&[
        (
            "GET /repos/acme/api/invitations?per_page=100",
            ok(json!([{ "id": 1, "expired": false }, { "id": 2, "expired": true }])),
        ),
        (
            "GET /repos/acme/api/collaborators?affiliation=direct&per_page=100",
            ok(json!([{ "id": 1, "login": "octocat", "role_name": "write" }])),
        ),
        ("GET /repos/acme/api/teams?per_page=100", ok(json!([]))),
    ]);
    let github = provider("github").await;
    for (id, user, expected) in [
        ("1", "octocat", InvitationStatus::Pending),
        ("2", "octocat", InvitationStatus::Expired),
        ("3", "OctoCat", InvitationStatus::Accepted),
        ("3", "pusher", InvitationStatus::Cancelled),
    ] {
        let found = github.repo_invitation("acme", "api", id, user).await;
        assert_eq!(found.unwrap(), expected, "{id} {user}");
    }
}

#[laravel::test(app = common::create)]
async fn an_invitation_that_cant_be_read_has_no_status(_app: Application) {
    let _http = client::fake().with("*", status(404));
    let error = provider("github")
        .await
        .repo_invitation("acme", "api", "1", "octocat")
        .await
        .unwrap_err();
    assert!(error.is_status(404), "{error:?}");
}

#[laravel::test(app = common::create)]
async fn gitlab_memberships_end_when_told(_app: Application) {
    let http = host(&[
        ("POST /api/v4/groups/acme%2Fbackend/members", status(409)),
        ("PUT /api/v4/groups/acme%2Fbackend/members/1", ok(json!({}))),
        (
            "POST /api/v4/projects/acme%2Fapi/members",
            answer(201, json!({})),
        ),
        ("GET /api/v4/groups/sre", ok(json!({ "id": 8 }))),
        (
            "POST /api/v4/projects/acme%2Fapi/share",
            answer(201, json!({})),
        ),
    ]);
    let gitlab = provider("gitlab").await;
    let body = |route: &str| request(&http, route).json::<serde_json::Value>().unwrap();
    let ends = date(2027, 1, 31);

    gitlab
        .add_member("acme/backend", "1", &Permission::Read, Some(ends))
        .await
        .unwrap();
    assert_eq!(
        body("PUT /api/v4/groups/acme%2Fbackend/members/1"),
        json!({ "access_level": 20, "expires_at": "2027-01-31" })
    );
    // Without a date, the one there is stays...
    gitlab
        .add_member("acme/backend", "1", &Permission::Admin, None)
        .await
        .unwrap();
    assert_eq!(
        body("PUT /api/v4/groups/acme%2Fbackend/members/1"),
        json!({ "access_level": 50 })
    );

    let octocat = Subject::User("1".into());
    gitlab
        .grant_repo_until("acme", "api", &octocat, &Permission::Write, ends)
        .await
        .unwrap();
    assert_eq!(
        body("POST /api/v4/projects/acme%2Fapi/members"),
        json!({ "user_id": 1, "access_level": 30, "expires_at": "2027-01-31" })
    );
    gitlab
        .grant_repo_until(
            "acme",
            "api",
            &Subject::Team("sre".into()),
            &Permission::Write,
            ends,
        )
        .await
        .unwrap();
    assert_eq!(
        body("POST /api/v4/projects/acme%2Fapi/share"),
        json!({ "group_id": 8, "group_access": 30, "expires_at": "2027-01-31" })
    );
}

#[laravel::test(app = common::create)]
async fn a_share_keeps_its_expiry_when_its_level_changes(_app: Application) {
    let shared = json!({ "shared_with_groups": [{ "group_id": 8, "group_full_path": "sre",
        "group_access_level": 20, "expires_at": "2027-01-31" }] });
    let http = client::fake()
        .with("gitlab.test/api/v4/groups/sre", json!({ "id": 8 }))
        .with(
            "gitlab.test/api/v4/projects/acme%2Fapi/share",
            client::sequence()
                .push(409)
                .push(answer(400, json!({ "message": "no" })))
                .push(201),
        )
        .with("gitlab.test/api/v4/projects/acme%2Fapi/share/8", 204)
        .with("gitlab.test/api/v4/projects/acme%2Fapi", shared);

    provider("gitlab")
        .await
        .grant_repo(
            "acme",
            "api",
            &Subject::Team("sre".into()),
            &Permission::Admin,
        )
        .await
        .unwrap_err();

    // The refused level and the one put back both end when the share did...
    let shares: Vec<serde_json::Value> = http
        .sent()
        .iter()
        .filter(|request| request.method() == "POST")
        .map(|request| request.json().unwrap())
        .collect();
    assert_eq!(shares.len(), 3);
    assert_eq!(shares[1]["expires_at"], "2027-01-31");
    assert_eq!(
        shares[2],
        json!({ "group_id": 8, "group_access": 20, "expires_at": "2027-01-31" })
    );
}

fn workspace_members() -> client::FakeResponse {
    ok(json!({ "values": [{ "user": { "uuid": "{u}", "account_id": ACCOUNT } }] }))
}

#[laravel::test(app = common::create)]
async fn bitbucket_groups_are_read_and_changed_through_api_1(_app: Application) {
    let member = "PUT /1.0/groups/acme/developers/members/557058%3Aabc/";
    let http = host(&[
        (
            "GET /1.0/groups/acme/",
            ok(json!([{ "slug": "developers", "name": "Developers" }])),
        ),
        (
            "GET /1.0/groups/acme/developers/members/",
            ok(json!([{ "uuid": "{u}", "account_id": ACCOUNT }])),
        ),
        (
            "GET /2.0/workspaces/acme/members?pagelen=100",
            workspace_members(),
        ),
        (member, ok(json!({}))),
        (
            "DELETE /1.0/groups/acme/developers/members/557058%3Aabc/",
            status(204),
        ),
    ]);
    let bitbucket = provider("bitbucket").await;

    let teams = bitbucket.teams("acme").await.unwrap();
    assert_eq!(teams[0].slug, "developers");
    let members = bitbucket.team_members("acme", "developers").await.unwrap();
    assert_eq!(members[0].username, ACCOUNT);
    bitbucket
        .add_team_member("acme", "developers", ACCOUNT, TeamRole::Member)
        .await
        .unwrap();
    bitbucket
        .remove_team_member("acme", "developers", ACCOUNT)
        .await
        .unwrap();
    assert!(
        request(&http, member)
            .url()
            .starts_with("https://api.bitbucket.org/1.0/")
    );
}

#[laravel::test(app = common::create)]
async fn a_bitbucket_group_change_that_cant_be_made_is_refused(_app: Application) {
    let http = host(&[
        (
            "GET /2.0/workspaces/acme/members?pagelen=100",
            workspace_members(),
        ),
        (
            "PUT /1.0/groups/acme/developers/members/557058%3Aabc/",
            status(409),
        ),
        // A `404` for a member who's still listed isn't a removal...
        (
            "DELETE /1.0/groups/acme/developers/members/%7Bu%7D/",
            status(404),
        ),
        (
            "GET /1.0/groups/acme/developers/members/",
            ok(json!([{ "uuid": "{u}", "account_id": ACCOUNT }])),
        ),
    ]);
    let bitbucket = provider("bitbucket").await;

    // ...while adding someone who's in already is fine.
    bitbucket
        .add_team_member("acme", "developers", ACCOUNT, TeamRole::Member)
        .await
        .unwrap();
    let outsider = bitbucket
        .add_team_member("acme", "developers", "557058:out", TeamRole::Member)
        .await
        .unwrap_err();
    assert!(matches!(outsider, Error::Invalid(_)), "{outsider:?}");
    let maintainer = bitbucket
        .add_team_member("acme", "developers", ACCOUNT, TeamRole::Maintainer)
        .await
        .unwrap_err();
    assert!(matches!(maintainer, Error::Invalid(_)), "{maintainer:?}");
    let error = bitbucket
        .remove_team_member("acme", "developers", "{u}")
        .await
        .unwrap_err();
    assert!(error.is_status(404), "{error:?}");
    assert_eq!(
        sent(&http).iter().filter(|r| r.starts_with("PUT")).count(),
        1
    );
}

#[laravel::test(app = common::create)]
async fn the_fake_answers_every_operation(app: Application) {
    let http = client::fake().prevent_stray_requests();
    let jit = app.resolve::<Jit>().await;
    let fake = jit.fake();
    let ends = date(2027, 1, 31);
    let octocat = Subject::User("octocat".into());
    let github = jit.provider("github").unwrap();
    let gitlab = jit.provider("gitlab").unwrap();
    let bitbucket = jit
        .build(BitbucketConfig::api_token("a@example.com", "bb"))
        .unwrap();

    assert!(github.health("acme").await.unwrap().is_healthy());
    assert!(github.find_user("acme", EMAIL).await.unwrap().is_some());
    github.repositories("acme", None).await.unwrap();
    bitbucket.projects("acme", None).await.unwrap();
    gitlab.all_repositories(None).await.unwrap();
    assert_eq!(gitlab.find_repository("42").await.unwrap(), None);
    gitlab.all_groups(None).await.unwrap();
    github
        .invite_to_teams(
            "acme",
            &Invitee::Email(EMAIL.into()),
            &Permission::Write,
            &["oncall"],
        )
        .await
        .unwrap();
    assert_eq!(github.pending_invitations("acme").await.unwrap().len(), 1);
    gitlab
        .add_member("acme", "octocat", &Permission::Read, Some(ends))
        .await
        .unwrap();
    gitlab
        .grant_repo_until("acme", "api", &octocat, &Permission::Write, ends)
        .await
        .unwrap();
    github
        .grant_repo("acme", "api", &octocat, &Permission::Write)
        .await
        .unwrap();
    for (user, expected) in [
        ("octocat", InvitationStatus::Accepted),
        ("pusher", InvitationStatus::Cancelled),
    ] {
        let found = github.repo_invitation("acme", "api", "1", user).await;
        assert_eq!(found.unwrap(), expected);
    }

    fake.assert_sent(|call| {
        call.operation == Operation::GrantRepoUntil && call.expires_on == Some(ends)
    });
    fake.assert_sent(|call| {
        call.operation == Operation::AddMember && call.expires_on == Some(ends)
    });
    fake.assert_sent(|call| {
        call.operation == Operation::InviteToTeams && call.target.as_deref() == Some("oncall")
    });
    for operation in &Operation::ALL[16..27] {
        assert!(
            fake.calls().iter().any(|call| call.operation == *operation),
            "{operation} wasn't recorded"
        );
    }
    // What the host can't do, the fake can't either...
    let error = github.all_groups(None).await.unwrap_err();
    assert!(matches!(error, Error::Unsupported { .. }), "{error:?}");
    http.assert_nothing_sent();
}

#[laravel::test(app = common::create)]
async fn a_bitbucket_group_can_be_granted_for_a_while(app: Application) {
    let member = "/1.0/groups/acme/developers/members/557058%3Aabc/";
    let http = host(&[
        ("GET /1.0/groups/acme/developers/members/", ok(json!([]))),
        (
            "GET /2.0/workspaces/acme/members?pagelen=100",
            workspace_members(),
        ),
        (&format!("PUT {member}"), ok(json!({}))),
        (&format!("DELETE {member}"), status(204)),
    ]);
    let jit = app.resolve::<Jit>().await;
    let request = GrantRequest::new("bitbucket", "acme")
        .team("developers")
        .user(ACCOUNT)
        .reason("INC-1")
        .requester("taylor@example.com");

    let grant = jit.grant(request.clone()).await.unwrap();
    assert_eq!(grant.status, Status::Active);
    let revoked = jit.revoke(grant.id, "taylor").await.unwrap();
    assert_eq!(revoked.status, Status::Revoked);
    request_to(&http, &format!("DELETE {member}"));

    // A group has no maintainers, so such a grant fails and gives nothing...
    let puts = || sent(&http).iter().filter(|r| r.starts_with("PUT")).count();
    let before = puts();
    let maintainer = jit.grant(request.permission(Permission::Admin)).await;
    assert!(maintainer.is_err());
    assert_eq!(puts(), before);
}

#[laravel::test(app = common::create)]
async fn failed_organization_invitations_say_why(_app: Application) {
    let _http = host(&[(
        "GET /orgs/acme/failed_invitations?per_page=100",
        ok(json!([{ "id": 4, "email": EMAIL, "failed_reason": "Invitation expired" }])),
    )]);
    let failed = provider("github")
        .await
        .failed_invitations("acme")
        .await
        .unwrap();
    assert_eq!(failed[0].id.as_deref(), Some("4"));
    assert_eq!(failed[0].invitee, EMAIL);
    assert_eq!(
        failed[0].failed_reason.as_deref(),
        Some("Invitation expired")
    );
}

#[laravel::test(app = common::create)]
async fn gitlab_invites_to_projects_and_until_a_date(_app: Application) {
    let http = host(&[
        (
            "POST /api/v4/projects/acme%2Fapi/invitations",
            answer(201, json!({ "status": "success" })),
        ),
        (
            "POST /api/v4/groups/acme/invitations",
            answer(201, json!({ "status": "success" })),
        ),
        (
            "POST /api/v4/projects/acme%2Fweb/invitations",
            answer(
                201,
                json!({ "status": "error", "message": { EMAIL: "Access level is not included in the list" } }),
            ),
        ),
        (
            "GET /api/v4/projects/acme%2Fapi/invitations?per_page=100",
            ok(json!([{ "invite_email": EMAIL, "access_level": 30 }])),
        ),
        (
            "DELETE /api/v4/projects/acme%2Fapi/invitations/taylor%40example.com",
            status(204),
        ),
        // Still listed, so the `404` wasn't a withdrawal...
        (
            "DELETE /api/v4/projects/acme%2Fapi/invitations/TAYLOR%40example.com",
            status(404),
        ),
    ]);
    let gitlab = provider("gitlab").await;
    let invitee = Invitee::Email(EMAIL.into());
    let ends = date(2027, 1, 31);
    let body = |route: &str| request(&http, route).json::<serde_json::Value>().unwrap();

    let invited = gitlab
        .invite_to_repo("acme", "api", &invitee, &Permission::Write, Some(ends))
        .await
        .unwrap();
    assert_eq!(invited.id.as_deref(), Some(EMAIL));
    assert_eq!(
        body("POST /api/v4/projects/acme%2Fapi/invitations"),
        json!({ "email": EMAIL, "access_level": 30, "expires_at": "2027-01-31" })
    );
    gitlab
        .invite_until("acme", &invitee, &Permission::Read, ends)
        .await
        .unwrap();
    assert_eq!(
        body("POST /api/v4/groups/acme/invitations"),
        json!({ "email": EMAIL, "access_level": 20, "expires_at": "2027-01-31" })
    );
    let refused = gitlab
        .invite_to_repo("acme", "web", &invitee, &Permission::Read, None)
        .await;
    assert!(matches!(refused, Err(Error::Api { .. })), "{refused:?}");

    let pending = gitlab.repo_invitations("acme", "api").await.unwrap();
    assert_eq!(pending[0].role.as_deref(), Some("write"));
    gitlab
        .cancel_repo_invitation("acme", "api", EMAIL)
        .await
        .unwrap();
    let kept = gitlab
        .cancel_repo_invitation("acme", "api", "TAYLOR@example.com")
        .await
        .unwrap_err();
    assert!(kept.is_status(404), "{kept:?}");
}

#[laravel::test(app = common::create)]
async fn github_lists_and_withdraws_repository_invitations(_app: Application) {
    let _http = host(&[
        (
            "GET /repos/acme/api/invitations?per_page=100",
            ok(
                json!([{ "id": 1, "invitee": { "login": "octocat" }, "permissions": "write", "expired": true }]),
            ),
        ),
        ("DELETE /repos/acme/api/invitations/2", status(404)),
        ("DELETE /repos/acme/api/invitations/1", status(403)),
    ]);
    let github = provider("github").await;

    let pending = github.repo_invitations("acme", "api").await.unwrap();
    assert_eq!(pending[0].invitee, "octocat");
    assert_eq!(pending[0].failed_reason.as_deref(), Some("expired"));
    // One that's gone isn't an error, and a refusal is...
    github
        .cancel_repo_invitation("acme", "api", "2")
        .await
        .unwrap();
    let refused = github.cancel_repo_invitation("acme", "api", "1").await;
    assert!(refused.unwrap_err().is_status(403));
}

#[laravel::test(app = common::create)]
async fn custom_roles_and_their_permissions(app: Application) {
    let _http = host(&[
        (
            "GET /orgs/acme/custom-repository-roles",
            ok(
                json!({ "total_count": 1, "custom_roles": [{ "id": 8, "name": "deployer",
                "base_role": "write", "permissions": ["delete_issue"] }] }),
            ),
        ),
        (
            "GET /orgs/acme/repository-fine-grained-permissions",
            ok(json!([{ "name": "delete_issue", "description": "Delete issues" }])),
        ),
        (
            "GET /orgs/acme/organization-fine-grained-permissions",
            ok(json!([{ "name": "read_audit_log" }])),
        ),
        // A self-managed GitLab lists its own, and gitlab.com a group's...
        (
            "GET /api/v4/member_roles?per_page=100",
            ok(
                json!([{ "id": 7, "name": "Reviewer", "base_access_level": 30, "read_code": true,
                "admin_web_hook": false, "group_id": null }]),
            ),
        ),
        (
            "GET /api/v4/groups/acme/member_roles?per_page=100",
            ok(json!([])),
        ),
        (
            "POST /api/graphql",
            ok(json!({ "data": { "memberRolePermissions": { "nodes": [
                { "value": "READ_CODE", "description": "Read code" }] } } })),
        ),
    ]);
    let github = provider("github").await;
    let roles = github.custom_roles("acme").await.unwrap();
    assert_eq!(roles[0].base, Permission::Write);
    assert_eq!(roles[0].permission, Permission::Native("deployer".into()));
    let permissions = github.role_permissions("acme").await.unwrap();
    assert_eq!(permissions.items.len(), 2);
    assert!(permissions.items[1].organization);

    let gitlab = provider("gitlab").await;
    let roles = gitlab.custom_roles("acme").await.unwrap();
    assert_eq!(roles[0].permissions, ["read_code"]);
    assert_eq!(
        roles[0].permission,
        Permission::Native("developer:7".into())
    );
    assert_eq!(
        gitlab.role_permissions("acme").await.unwrap().items[0].name,
        "read_code"
    );
    let cloud = app
        .resolve::<Jit>()
        .await
        .build(laravel_jit::GitLabConfig::token("t"))
        .unwrap();
    assert!(cloud.custom_roles("acme").await.unwrap().is_empty());
}

#[laravel::test(app = common::create)]
async fn a_plan_without_custom_roles_is_an_error(_app: Application) {
    let _http = client::fake()
        .with(
            "gitlab.test/api/graphql",
            json!({ "errors": [{ "message": "no" }] }),
        )
        .with("*", status(404));
    for name in ["github", "gitlab"] {
        let provider = provider(name).await;
        let error = provider.custom_roles("acme").await.unwrap_err();
        assert!(error.is_status(404), "{error:?}");
        assert!(provider.role_permissions("acme").await.is_err());
    }
}

#[laravel::test(app = common::create)]
async fn a_gitlab_custom_role_is_given_and_put_back(app: Application) {
    let members = "/api/v4/projects/acme%2Fapi/members";
    let listed = |level: u16, role: serde_json::Value| {
        ok(json!([{ "id": 1, "username": "octocat", "access_level": level, "member_role": role }]))
    };
    let rest = routes(&[
        ("GET /api/v4/projects/acme%2Fapi", ok(json!({ "id": 3 }))),
        (
            "GET /api/v4/projects/3",
            ok(json!({ "path_with_namespace": "acme/api" })),
        ),
        (&format!("POST {members}"), status(409)),
        (&format!("PUT {members}/1"), ok(json!({}))),
    ]);
    // The member has a custom role until the grant changes it...
    let changed = AtomicBool::new(false);
    let listing = format!("GET {members}?per_page=100");
    let http = client::fake().with("*", move |sent: &client::Request| {
        if route_of(sent) != listing {
            changed.fetch_or(sent.method() == "PUT", Ordering::SeqCst);
            return rest(sent);
        }
        if changed.load(Ordering::SeqCst) {
            listed(40, serde_json::Value::Null)
        } else {
            listed(30, json!({ "id": 7 }))
        }
    });
    let jit = app.resolve::<Jit>().await;
    let grant = jit
        .grant(
            GrantRequest::new("gitlab", "acme")
                .repo("api")
                .user("1")
                .permission(Permission::Maintain)
                .reason("INC-1")
                .requester("taylor@example.com"),
        )
        .await
        .unwrap();
    assert_eq!(grant.prior.as_deref(), Some("developer:7"));
    let put = format!("PUT {members}/1");
    let body = || request(&http, &put).json::<serde_json::Value>().unwrap();
    assert_eq!(body(), json!({ "access_level": 40 }));

    jit.revoke(grant.id, "taylor").await.unwrap();
    assert_eq!(body(), json!({ "access_level": 30, "member_role_id": 7 }));
}

#[laravel::test(app = common::create)]
async fn a_gitlab_custom_role_never_lowers_someone(app: Application) {
    let members = "/api/v4/projects/acme%2Fapi/members?per_page=100";
    let jit = app.resolve::<Jit>().await;
    for (level, role) in [(40, json!(null)), (40, json!({ "id": 3 }))] {
        let http = host(&[
            ("GET /api/v4/projects/acme%2Fapi", ok(json!({ "id": 3 }))),
            (
                "GET /api/v4/projects/3",
                ok(json!({ "path_with_namespace": "acme/api" })),
            ),
            (
                &format!("GET {members}"),
                ok(
                    json!([{ "id": 1, "username": "octocat", "access_level": level,
                            "member_role": role }]),
                ),
            ),
        ]);
        let error = jit
            .grant(
                GrantRequest::new("gitlab", "acme")
                    .repo("api")
                    .user("1")
                    .permission(Permission::Native("developer:7".into()))
                    .reason("INC-1")
                    .requester("taylor@example.com"),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("less access"), "{error}");
        assert!(sent(&http).iter().all(|route| route.starts_with("GET")));
        assert_eq!(jit.grants(&[]).await.unwrap()[0].status, Status::Failed);
    }
}

#[laravel::test(app = common::create)]
async fn a_custom_role_isnt_shared_with_a_group(_app: Application) {
    let http = host(&[("GET /api/v4/groups/sre", ok(json!({ "id": 8 })))]);
    let gitlab = provider("gitlab").await;
    let role = Permission::Native("developer:7".into());
    let error = gitlab
        .grant_repo("acme", "api", &Subject::Team("sre".into()), &role)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Invalid(_)), "{error:?}");
    assert!(sent(&http).iter().all(|route| route.starts_with("GET")));
    // Only the same role, or an owner, has what a custom role gives...
    assert!(gitlab.covers(&role, &Permission::Write));
    assert!(!gitlab.covers(&Permission::Maintain, &role));
    assert!(gitlab.covers(&Permission::Admin, &role));
    assert_eq!(gitlab.parse_permission("30:7"), role);
}

#[laravel::test(app = common::create)]
async fn a_token_is_rotated_once(_app: Application) {
    let http = client::fake()
        .with(
            "gitlab.test/api/v4/personal_access_tokens/self/rotate",
            json!({ "token": "glpat-new", "expires_at": "2027-03-01" }),
        )
        .with(
            "gitlab.test/api/v4/groups/acme/access_tokens/self/rotate",
            status(503),
        );
    let gitlab = provider("gitlab").await;

    // A `503` isn't retried: a second rotation would revoke every token of the family...
    let error = gitlab.rotate_token(Some("acme"), None).await.unwrap_err();
    assert!(error.is_status(503), "{error:?}");
    http.assert_sent_count(1);

    // ...and as nothing was rotated, asking again is fine.
    let rotated = gitlab
        .rotate_token(None, Some(date(2027, 3, 1)))
        .await
        .unwrap();
    assert_eq!(rotated.token, "glpat-new");
    assert_eq!(rotated.expires_on, Some(date(2027, 3, 1)));
    assert!(!format!("{rotated:?}").contains("glpat-new"));
    http.assert_sent_count(2);
}

#[laravel::test(app = common::create)]
async fn the_fake_answers_the_rest(app: Application) {
    let http = client::fake().prevent_stray_requests();
    let jit = app.resolve::<Jit>().await;
    let fake = jit.fake();
    let github = jit.provider("github").unwrap();
    let gitlab = jit.provider("gitlab").unwrap();
    let invitee = Invitee::Email(EMAIL.into());
    let ends = date(2027, 1, 31);

    gitlab
        .invite_until("acme", &invitee, &Permission::Read, ends)
        .await
        .unwrap();
    gitlab
        .invite_to_repo("acme", "api", &invitee, &Permission::Read, None)
        .await
        .unwrap();
    assert_eq!(
        gitlab.repo_invitations("acme", "api").await.unwrap().len(),
        1
    );
    gitlab
        .cancel_repo_invitation("acme", "api", EMAIL)
        .await
        .unwrap();
    assert!(
        gitlab
            .repo_invitations("acme", "api")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(github.failed_invitations("acme").await.unwrap().is_empty());
    assert!(github.custom_roles("acme").await.unwrap().is_empty());
    assert!(
        github
            .role_permissions("acme")
            .await
            .unwrap()
            .items
            .is_empty()
    );
    let rotated = gitlab.rotate_token(None, None).await.unwrap();
    assert_eq!(rotated.token, "fake-token");

    for operation in &Operation::ALL[27..] {
        assert!(
            fake.calls().iter().any(|call| call.operation == *operation),
            "{operation} wasn't recorded"
        );
    }
    let error = github.rotate_token(None, None).await.unwrap_err();
    assert!(matches!(error, Error::Unsupported { .. }), "{error:?}");
    http.assert_nothing_sent();
}
