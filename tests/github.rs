//! The GitHub provider against `client::fake()`: each operation's request, pagination, rate
//! limits, idempotent grants and a GitHub App's installation tokens.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::{
    GITHUB_TOKEN, answer, ok, provider, request, request as request_to, routes, rsa_key, sent,
    status,
};
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{
    Error, GrantRequest, Invitee, Jit, Operation, Permission, Status, Subject, TeamRole, TeamSpec,
};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaKeyPair, UnparsedPublicKey};
use serde_json::Value;

fn body(request: &client::Request) -> Value {
    request.json().unwrap()
}

#[laravel::test(app = common::create)]
async fn every_request_carries_the_token_and_the_api_version(_app: Application) {
    let http = client::fake().with(
        "*",
        routes(&[("DELETE /orgs/acme/memberships/octocat", status(204))]),
    );

    provider("github")
        .await
        .remove_member("acme", "octocat")
        .await
        .unwrap();

    let sent = request(&http, "DELETE /orgs/acme/memberships/octocat");
    assert_eq!(
        sent.url(),
        "https://api.github.com/orgs/acme/memberships/octocat"
    );
    assert!(sent.has_header("authorization", &format!("Bearer {GITHUB_TOKEN}")));
    assert!(sent.has_header("accept", "application/vnd.github+json"));
    assert!(sent.has_header("x-github-api-version", "2026-03-10"));
}

#[laravel::test(app = common::create)]
async fn members_and_invitations(_app: Application) {
    let invited = json!({ "id": 1, "email": "taylor@example.com", "role": "direct_member" });
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "POST /orgs/acme/invitations",
                answer(201, invited.clone()).header("x-github-request-id", "A1B2:3C4D"),
            ),
            (
                "GET /users/octocat",
                ok(json!({ "id": 583231, "login": "octocat" })),
            ),
            (
                "GET /orgs/acme/invitations?per_page=100",
                ok(json!([invited])),
            ),
            ("DELETE /orgs/acme/invitations/1", status(204)),
            ("DELETE /orgs/acme/invitations/2", status(404)),
            ("DELETE /orgs/acme/memberships/octocat", status(204)),
        ]),
    );
    let github = provider("github").await;

    let invitation = github
        .invite(
            "acme",
            &Invitee::Email("taylor@example.com".into()),
            &Permission::Write,
        )
        .await
        .unwrap();
    assert_eq!(invitation.id.as_deref(), Some("1"));
    assert_eq!(invitation.invitee, "taylor@example.com");
    assert_eq!(invitation.request_id.as_deref(), Some("A1B2:3C4D"));
    assert_eq!(
        body(&request(&http, "POST /orgs/acme/invitations")),
        json!({ "email": "taylor@example.com", "role": "direct_member" })
    );

    // A username is looked up for its ID, and admin makes an owner...
    github
        .invite(
            "acme",
            &Invitee::Username("octocat".into()),
            &Permission::Admin,
        )
        .await
        .unwrap();
    assert_eq!(
        body(&request(&http, "POST /orgs/acme/invitations")),
        json!({ "invitee_id": 583231, "role": "admin" })
    );
    github
        .invite("acme", &Invitee::Id("42".into()), &Permission::Read)
        .await
        .unwrap();
    assert_eq!(
        body(&request(&http, "POST /orgs/acme/invitations")),
        json!({ "invitee_id": 42, "role": "direct_member" })
    );

    let pending = github.pending_invitations("acme").await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].role.as_deref(), Some("direct_member"));

    github.cancel_invitation("acme", "1").await.unwrap();
    // Cancelling one that's gone isn't an error...
    github.cancel_invitation("acme", "2").await.unwrap();
    github.remove_member("acme", "octocat").await.unwrap();
}

#[laravel::test(app = common::create)]
async fn inviting_a_member_again_isnt_an_error(_app: Application) {
    let _http = client::fake().with(
        "*",
        routes(&[(
            "POST /orgs/acme/invitations",
            answer(
                422,
                json!({
                    "message": "Validation Failed",
                    "errors": [{ "message": "Invitee is already a part of this organization" }],
                }),
            ),
        )]),
    );

    let invitation = provider("github")
        .await
        .invite(
            "acme",
            &Invitee::Email("taylor@example.com".into()),
            &Permission::Write,
        )
        .await
        .unwrap();
    assert_eq!(invitation.id, None);
}

#[laravel::test(app = common::create)]
async fn lists_follow_every_page(_app: Application) {
    let next = r#"<https://api.github.com/organizations/1/members?per_page=100&page=2>; rel="next", <https://api.github.com/organizations/1/members?per_page=100&page=2>; rel="last""#;
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /orgs/acme/members?per_page=100",
                ok(json!([{ "id": 1, "login": "taylor" }])).header("link", next),
            ),
            (
                "GET /organizations/1/members?per_page=100&page=2",
                ok(json!([{ "id": 2, "login": "octocat" }])),
            ),
        ]),
    );

    let members = provider("github").await.members("acme").await.unwrap();

    let logins: Vec<&str> = members
        .iter()
        .map(|member| member.username.as_str())
        .collect();
    assert_eq!(logins, ["taylor", "octocat"]);
    assert_eq!(members[1].id, "2");
    // The next page carries the token too...
    assert!(
        request(&http, "GET /organizations/1/members?per_page=100&page=2")
            .has_header("authorization", &format!("Bearer {GITHUB_TOKEN}"))
    );
}

#[laravel::test(app = common::create)]
async fn teams_and_their_members(_app: Application) {
    let oncall = json!({ "id": 7, "slug": "oncall", "name": "On-call", "description": "Pager" });
    let http = client::fake().with(
        "*",
        routes(&[
            ("GET /orgs/acme/teams?per_page=100", ok(json!([oncall]))),
            ("POST /orgs/acme/teams", answer(201, oncall.clone())),
            ("DELETE /orgs/acme/teams/oncall", status(204)),
            (
                "GET /orgs/acme/teams/oncall/members?role=maintainer&per_page=100",
                ok(json!([{ "id": 1, "login": "taylor", "inherited": false }])),
            ),
            (
                "GET /orgs/acme/teams/oncall/members?role=member&per_page=100",
                ok(json!([
                    { "id": 2, "login": "octocat" },
                    { "id": 3, "login": "child-team-member", "inherited": true },
                ])),
            ),
            (
                "GET /orgs/acme/memberships/octocat",
                ok(json!({ "role": "member", "state": "active" })),
            ),
            (
                "PUT /orgs/acme/teams/oncall/memberships/octocat",
                ok(json!({ "role": "maintainer", "state": "active" })),
            ),
            (
                "DELETE /orgs/acme/teams/oncall/memberships/octocat",
                status(204),
            ),
        ]),
    );
    let github = provider("github").await;

    let teams = github.teams("acme").await.unwrap();
    assert_eq!(teams[0].slug, "oncall");
    assert_eq!(teams[0].description.as_deref(), Some("Pager"));

    let created = github
        .create_team("acme", &TeamSpec::new("On-call"))
        .await
        .unwrap();
    assert_eq!(created.id, "7");

    let members = github.team_members("acme", "oncall").await.unwrap();
    let roles: Vec<(&str, Option<&str>)> = members
        .iter()
        .map(|member| (member.username.as_str(), member.role.as_deref()))
        .collect();
    // A child team's member isn't the team's own...
    assert_eq!(
        roles,
        [("taylor", Some("maintainer")), ("octocat", Some("member"))]
    );

    github
        .add_team_member("acme", "oncall", "octocat", TeamRole::Maintainer)
        .await
        .unwrap();
    assert_eq!(
        body(&request(
            &http,
            "PUT /orgs/acme/teams/oncall/memberships/octocat"
        )),
        json!({ "role": "maintainer" })
    );
    github
        .remove_team_member("acme", "oncall", "octocat")
        .await
        .unwrap();
    github.delete_team("acme", "oncall").await.unwrap();
}

#[laravel::test(app = common::create)]
async fn team_bodies_send_only_what_is_set(_app: Application) {
    let oncall = json!({ "id": 7, "slug": "oncall", "name": "On-call" });
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /orgs/acme/teams/eng",
                ok(json!({ "id": 3, "slug": "eng" })),
            ),
            ("POST /orgs/acme/teams", answer(201, oncall.clone())),
            ("PATCH /orgs/acme/teams/oncall", ok(oncall)),
        ]),
    );
    let github = provider("github").await;
    let created = || body(&request(&http, "POST /orgs/acme/teams"));
    let updated = || body(&request(&http, "PATCH /orgs/acme/teams/oncall"));

    // GitHub takes the parent's ID, and refuses a `null` for a setting that isn't given. API
    // version 2026-03-10 removed the team's `permission`, so none is sent...
    github
        .create_team(
            "acme",
            &TeamSpec::new("On-call").description("Pager").parent("eng"),
        )
        .await
        .unwrap();
    assert_eq!(
        created(),
        json!({
            "name": "On-call",
            "description": "Pager",
            "privacy": "closed",
            "parent_team_id": 3,
        })
    );
    github
        .create_team("acme", &TeamSpec::new("On-call"))
        .await
        .unwrap();
    assert_eq!(created(), json!({ "name": "On-call", "privacy": "closed" }));

    github
        .update_team(
            "acme",
            "oncall",
            &TeamSpec::new("On call").description("Pager"),
        )
        .await
        .unwrap();
    assert_eq!(
        updated(),
        json!({ "name": "On call", "description": "Pager" })
    );
    github
        .update_team("acme", "oncall", &TeamSpec::new("On call"))
        .await
        .unwrap();
    assert_eq!(updated(), json!({ "name": "On call" }));
    assert_eq!(
        sent(&http),
        [
            "GET /orgs/acme/teams/eng",
            "POST /orgs/acme/teams",
            "POST /orgs/acme/teams",
            "PATCH /orgs/acme/teams/oncall",
            "PATCH /orgs/acme/teams/oncall",
        ]
    );
}

#[laravel::test(app = common::create)]
async fn repository_access(_app: Application) {
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /repos/acme/api/collaborators?affiliation=direct&per_page=100",
                ok(json!([
                    { "id": 1, "login": "taylor", "role_name": "admin" },
                    { "id": 2, "login": "octocat", "role_name": "moderate" },
                ])),
            ),
            (
                "GET /repos/acme/api/teams?per_page=100",
                ok(json!([{ "id": 7, "slug": "oncall", "permission": "push" }])),
            ),
            (
                "PUT /repos/acme/api/collaborators/octocat",
                status(204).header("x-github-request-id", "PUT-1"),
            ),
            (
                "PUT /repos/acme/api/collaborators/outsider",
                answer(201, json!({ "id": 42, "invitee": { "login": "outsider" } })),
            ),
            ("PUT /orgs/acme/teams/oncall/repos/acme/api", status(204)),
            ("DELETE /orgs/acme/teams/oncall/repos/acme/api", status(404)),
            ("DELETE /orgs/acme/teams/sre/repos/acme/api", status(404)),
            ("DELETE /repos/acme/api/collaborators/outsider", status(204)),
            (
                "GET /repos/acme/api/invitations?per_page=100",
                ok(json!([
                    { "id": 42, "invitee": { "login": "outsider" } },
                    { "id": 43, "invitee": { "login": "someone-else" } },
                ])),
            ),
            ("DELETE /repos/acme/api/invitations/42", status(204)),
            (
                "GET /repos/acme/api/collaborators/octocat/permission",
                ok(json!({ "permission": "write", "role_name": "maintain" })),
            ),
            (
                "GET /repos/acme/api/collaborators/nobody/permission",
                status(404),
            ),
        ]),
    );
    let github = provider("github").await;

    let access = github.repo_access("acme", "api").await.unwrap();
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
                Permission::Native("moderate".into())
            ),
            ("team oncall".to_owned(), Permission::Write),
        ]
    );

    let octocat = Subject::User("octocat".into());
    let receipt = github
        .grant_repo("acme", "api", &octocat, &Permission::Write)
        .await
        .unwrap();
    assert_eq!(receipt.request_id.as_deref(), Some("PUT-1"));
    assert_eq!(
        body(&request(&http, "PUT /repos/acme/api/collaborators/octocat")),
        json!({ "permission": "push" })
    );
    // Granting it again is the same request, and fine...
    github
        .grant_repo("acme", "api", &octocat, &Permission::Write)
        .await
        .unwrap();

    // Someone outside the organization gets an invitation...
    let outsider = Subject::User("outsider".into());
    let receipt = github
        .grant_repo("acme", "api", &outsider, &Permission::Read)
        .await
        .unwrap();
    assert_eq!(receipt.id.as_deref(), Some("42"));

    github
        .grant_repo(
            "acme",
            "api",
            &Subject::Team("oncall".into()),
            &Permission::Maintain,
        )
        .await
        .unwrap();
    assert_eq!(
        body(&request(
            &http,
            "PUT /orgs/acme/teams/oncall/repos/acme/api"
        )),
        json!({ "permission": "maintain" })
    );
    // A `404` for what's still listed is about the credentials, not the access...
    let hidden = github
        .revoke_repo("acme", "api", &Subject::Team("oncall".into()))
        .await
        .unwrap_err();
    assert!(matches!(hidden, Error::NotFound { .. }), "{hidden:?}");
    // ...and removing what's gone isn't an error.
    github
        .revoke_repo("acme", "api", &Subject::Team("sre".into()))
        .await
        .unwrap();

    // Removing a user withdraws the invitation they didn't accept, and only theirs.
    github.revoke_repo("acme", "api", &outsider).await.unwrap();
    let deleted: Vec<String> = sent(&http)
        .into_iter()
        .filter(|route| route.starts_with("DELETE /repos/acme/api/invitations"))
        .collect();
    assert_eq!(deleted, ["DELETE /repos/acme/api/invitations/42"]);

    assert_eq!(
        github
            .effective_access("acme", "api", "octocat")
            .await
            .unwrap(),
        Some(Permission::Maintain)
    );
    assert_eq!(
        github
            .effective_access("acme", "api", "nobody")
            .await
            .unwrap(),
        None
    );
}

#[laravel::test(app = common::create)]
async fn a_rate_limit_is_waited_out_when_it_says_how_long(_app: Application) {
    let http = client::fake()
        .with(
            "api.github.com/orgs/acme/members*",
            client::sequence()
                .push(status(429).header("retry-after", "2"))
                .push(ok(json!([{ "id": 1, "login": "taylor" }]))),
        )
        .prevent_stray_requests();

    let members = provider("github").await.members("acme").await.unwrap();

    assert_eq!(members.len(), 1);
    http.assert_sent_count(2);
}

#[laravel::test(app = common::create)]
async fn a_spent_rate_limit_fails_with_its_reset(_app: Application) {
    let http = client::fake()
        .with(
            "api.github.com/*",
            status(403)
                .header("x-ratelimit-remaining", "0")
                .header("x-ratelimit-reset", "1798761600"),
        )
        .prevent_stray_requests();

    let error = provider("github").await.members("acme").await.unwrap_err();

    let Error::RateLimited { provider, reset_at } = error else {
        panic!("expected a rate limit, got {error:?}");
    };
    assert_eq!(provider, "github");
    assert_eq!(reset_at.unwrap().to_string(), "2027-01-01T00:00:00Z");
    // A spent hourly limit isn't retried within the request...
    http.assert_sent_count(1);
}

#[laravel::test(app = common::create)]
async fn changes_that_could_happen_twice_arent_retried(_app: Application) {
    let http = client::fake()
        .with("api.github.com/orgs/acme/invitations", status(502))
        .with(
            "api.github.com/orgs/acme/memberships/octocat",
            client::sequence().push(503).push(204),
        )
        .prevent_stray_requests();
    let github = provider("github").await;

    let error = github
        .invite(
            "acme",
            &Invitee::Email("taylor@example.com".into()),
            &Permission::Write,
        )
        .await
        .unwrap_err();
    assert!(error.is_status(502), "{error:?}");
    http.assert_sent_count(1);

    // A `503` means the server didn't act, so even a change is sent again...
    github.remove_member("acme", "octocat").await.unwrap();
    http.assert_sent_count(3);
}

#[laravel::test(app = common::create)]
async fn github_supports_all_but_what_it_lacks(_app: Application) {
    let github = provider("github").await;
    let missing: Vec<_> = Operation::ALL
        .into_iter()
        .filter(|operation| !github.supports(*operation))
        .collect();
    assert_eq!(
        missing,
        [
            Operation::Projects,
            Operation::AllRepositories,
            Operation::FindRepository,
            Operation::AllGroups,
            Operation::AddMember,
            Operation::GrantRepoUntil,
            Operation::InviteUntil,
            Operation::InviteToRepo,
            Operation::RotateToken
        ]
    );
}

#[laravel::test]
async fn without_credentials_it_says_what_to_set() {
    let app = common::configure().with_env("GITHUB_TOKEN", "").create();
    app.scope(async || {
        let error = provider("github").await.members("acme").await.unwrap_err();
        assert!(matches!(error, Error::NotConfigured { .. }), "{error:?}");
        assert!(error.to_string().contains("GITHUB_TOKEN"), "{error}");
    })
    .await;
}

fn key_pair(pem: &str) -> RsaKeyPair {
    let der = STANDARD
        .decode(
            pem.lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap();
    if pem.contains("BEGIN RSA PRIVATE KEY") {
        RsaKeyPair::from_der(&der).unwrap()
    } else {
        RsaKeyPair::from_pkcs8(&der).unwrap()
    }
}

#[laravel::test]
async fn a_github_app_trades_a_signed_jwt_for_installation_tokens() {
    let pem = rsa_key();
    let app = common::configure()
        .with_envs([
            ("GITHUB_TOKEN", String::new()),
            ("GITHUB_APP_ID", "123456".to_owned()),
            // As a `.env` holds it, on one line...
            ("GITHUB_APP_PRIVATE_KEY", pem.replace('\n', "\\n")),
        ])
        .create();
    app.scope(async || {
        let expires_at = laravel::now().timestamp().checked_add(1.hour()).unwrap();
        let http = client::fake().with(
            "*",
            routes(&[
                ("GET /orgs/acme/installation", ok(json!({ "id": 77 }))),
                (
                    "POST /app/installations/77/access_tokens",
                    answer(
                        201,
                        json!({ "token": "ghs_installation", "expires_at": expires_at }),
                    ),
                ),
                ("GET /orgs/acme/members?per_page=100", ok(json!([]))),
            ]),
        );
        let github = provider("github").await;

        github.members("acme").await.unwrap();
        github.members("acme").await.unwrap();
        assert_eq!(
            sent(&http),
            [
                "GET /orgs/acme/installation",
                "POST /app/installations/77/access_tokens",
                "GET /orgs/acme/members?per_page=100",
                "GET /orgs/acme/members?per_page=100",
            ]
        );
        assert!(
            request(&http, "GET /orgs/acme/members?per_page=100")
                .has_header("authorization", "Bearer ghs_installation")
        );

        let issued = request(&http, "POST /app/installations/77/access_tokens");
        let jwt = issued
            .header("authorization")
            .and_then(|header| header.strip_prefix("Bearer "))
            .unwrap();
        let [header, payload, signature]: [&str; 3] =
            jwt.split('.').collect::<Vec<_>>().try_into().unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert_eq!(claims["iss"], "123456");
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            600
        );
        UnparsedPublicKey::new(
            &RSA_PKCS1_2048_8192_SHA256,
            key_pair(&pem).public().as_ref(),
        )
        .verify(
            format!("{header}.{payload}").as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .expect("the JWT is signed with the App's key");

        // A token about to run out is traded for a new one...
        app.travel(59.minutes());
        github.members("acme").await.unwrap();
        let issued = sent(&http)
            .iter()
            .filter(|route| route.starts_with("POST /app/installations"))
            .count();
        assert_eq!(issued, 2);
    })
    .await;
}

#[laravel::test]
async fn a_broken_app_key_fails_its_calls() {
    let app = common::configure()
        .with_envs([
            ("GITHUB_APP_ID", "123456"),
            (
                "GITHUB_APP_PRIVATE_KEY",
                "-----BEGIN RSA PRIVATE KEY-----\\nAAAA\\n-----END RSA PRIVATE KEY-----",
            ),
        ])
        .create();
    app.scope(async || {
        let http = client::fake();
        let error = provider("github").await.teams("acme").await.unwrap_err();
        assert!(matches!(error, Error::Invalid(_)), "{error:?}");
        http.assert_nothing_sent();
    })
    .await;
}

// The README's test, as it is there, with this crate's test app...
#[laravel::test(app = common::create)]
async fn a_hotfix_grant_gives_write_access(app: Application) {
    let http = client::fake()
        .with(
            "api.github.com/user*/*",
            json!({ "id": 1, "login": "octocat" }),
        )
        .with(
            "api.github.com/repos/acme/api",
            json!({ "id": 2, "name": "api" }),
        )
        .with("api.github.com/repos/acme/api/collaborators?*", json!([]))
        .with("api.github.com/repos/acme/api/teams?*", json!([]))
        .with("api.github.com/repos/acme/api/collaborators/octocat", 204)
        .prevent_stray_requests();

    let grant = app
        .resolve::<Jit>()
        .await
        .grant(
            GrantRequest::new("github", "acme")
                .repo("api")
                .user("octocat")
                .permission(Permission::Write)
                .reason("INC-4521")
                .requester("taylor@example.com"),
        )
        .await
        .unwrap();

    assert_eq!(grant.status, Status::Active);
    http.assert_sent(|request| request.method() == "PUT" && request.data()["permission"] == "push");
}

/// GitHub's `moderate` role, in API version 2026-03-10's docs: between triage and write.
#[laravel::test(app = common::create)]
async fn moderate_ranks_between_triage_and_write(app: Application) {
    let github = provider("github").await;
    let moderate = Permission::Native("moderate".into());
    assert!(github.covers(&moderate, &Permission::Triage));
    assert!(!github.covers(&moderate, &Permission::Write));
    assert!(github.covers(&Permission::Write, &moderate));
    assert!(!github.covers(&Permission::Triage, &moderate));
    assert!(!github.covers(&Permission::Native("security-manager".into()), &moderate));

    let direct = |triager: &str| {
        ok(json!([
            { "login": "pusher", "role_name": "write" },
            { "login": "triager", "role_name": triager },
        ]))
    };
    let http = client::fake()
        .with(
            "api.github.com/repos/acme/api/collaborators?*",
            client::sequence()
                // Two grants' plans, and the read before the change...
                .push(direct("triage"))
                .push(direct("triage"))
                .push(direct("triage"))
                .push(direct("moderate")),
        )
        .with(
            "*",
            routes(&[
                ("GET /repos/acme/api/teams?per_page=100", ok(json!([]))),
                ("PUT /repos/acme/api/collaborators/triager", status(204)),
            ]),
        );
    let jit = app.resolve::<Jit>().await;
    let request = |user: &str| {
        GrantRequest::new("github", "acme")
            .repo("api")
            .user(user)
            .permission(moderate.clone())
            .reason("Moderate the launch discussion")
            .requester("taylor@example.com")
    };

    // A writer can moderate already, so nothing is sent for them...
    assert!(jit.grant(request("pusher")).await.unwrap().preexisting);
    let raised = jit.grant(request("triager")).await.unwrap();
    assert_eq!(raised.prior.as_deref(), Some("triage"));
    let put = request_to(&http, "PUT /repos/acme/api/collaborators/triager");
    assert_eq!(body(&put), json!({ "permission": "moderate" }));
    assert!(put.has_header("x-github-api-version", "2026-03-10"));

    app.travel(2.hours());
    jit.expire().await.unwrap();
    assert_eq!(
        body(&request_to(
            &http,
            "PUT /repos/acme/api/collaborators/triager"
        )),
        json!({ "permission": "triage" })
    );
    assert!(
        !sent(&http)
            .iter()
            .any(|route| !route.starts_with("GET ") && route.contains("pusher"))
    );
}
