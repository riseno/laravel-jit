//! The Bitbucket Cloud provider against `client::fake()`: its three kinds of credentials, each
//! operation's request, pagination, idempotent grants, and `Unsupported` for what API 2.0 lacks.

mod common;

use std::sync::{Arc, Mutex};

use common::{ok, provider, request, routes, sent, status};
use laravel::http::{Method, client};
use laravel::testing::prelude::*;
use laravel_jit::{
    Bitbucket, Error, GrantRequest, Invitee, Jit, Operation, Permission, Subject, TeamRole,
    TeamSpec,
};
use serde_json::Value;

const ACCOUNT: &str = "557058:2f6c2d1c-6b1a-4c3e-9a5b-0f5d1a2b3c4d";

#[laravel::test(app = common::create)]
async fn an_api_token_signs_in_with_its_email(_app: Application) {
    let http = client::fake().with(
        "*",
        routes(&[(
            "GET /2.0/workspaces/acme/members?pagelen=100",
            ok(json!({ "values": [] })),
        )]),
    );

    provider("bitbucket").await.members("acme").await.unwrap();

    let sent = request(&http, "GET /2.0/workspaces/acme/members?pagelen=100");
    assert!(sent.url().starts_with("https://api.bitbucket.org/2.0/"));
    // `ops@example.com:ATATT-test`, as Basic auth...
    assert!(sent.has_header(
        "authorization",
        "Basic b3BzQGV4YW1wbGUuY29tOkFUQVRULXRlc3Q="
    ));
}

#[laravel::test]
async fn an_oauth_consumer_trades_its_secret_for_a_token_it_keeps() {
    let app = common::configure()
        .with_envs([
            ("BITBUCKET_EMAIL", ""),
            ("BITBUCKET_CONSUMER_KEY", "consumer"),
            ("BITBUCKET_CONSUMER_SECRET", "s3cret"),
        ])
        .create();
    app.scope(async || {
        let http = client::fake()
            .with(
                "bitbucket.org/site/oauth2/access_token",
                ok(json!({ "access_token": "bb-access", "expires_in": 7200, "token_type": "bearer" })),
            )
            .with(
                "*",
                routes(&[(
                    "GET /2.0/workspaces/acme/members?pagelen=100",
                    ok(json!({ "values": [] })),
                )]),
            );
        let bitbucket = provider("bitbucket").await;

        bitbucket.members("acme").await.unwrap();
        bitbucket.members("acme").await.unwrap();

        assert_eq!(
            sent(&http),
            [
                "POST /site/oauth2/access_token",
                "GET /2.0/workspaces/acme/members?pagelen=100",
                "GET /2.0/workspaces/acme/members?pagelen=100",
            ]
        );
        let token = request(&http, "POST /site/oauth2/access_token");
        assert!(token.has_header("authorization", "Basic Y29uc3VtZXI6czNjcmV0"));
        assert_eq!(token.data(), json!({ "grant_type": "client_credentials" }));
        assert!(
            request(&http, "GET /2.0/workspaces/acme/members?pagelen=100")
                .has_header("authorization", "Bearer bb-access")
        );
    })
    .await;
}

#[laravel::test]
async fn an_access_token_is_a_bearer_token() {
    let app = common::configure()
        .with_envs([
            ("BITBUCKET_EMAIL", ""),
            ("BITBUCKET_API_TOKEN", ""),
            ("BITBUCKET_TOKEN", "workspace-token"),
        ])
        .create();
    app.scope(async || {
        let http = client::fake().with("*", ok(json!({ "values": [] })));
        provider("bitbucket").await.members("acme").await.unwrap();
        assert!(http.sent()[0].has_header("authorization", "Bearer workspace-token"));
    })
    .await;
}

#[laravel::test(app = common::create)]
async fn members_follow_each_pages_next(_app: Application) {
    let _http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /2.0/workspaces/acme/members?pagelen=100",
                ok(json!({
                    "values": [{ "user": { "account_id": ACCOUNT, "uuid": "{a1}", "display_name": "Taylor" } }],
                    "next": "https://api.bitbucket.org/2.0/workspaces/acme/members?pagelen=100&page=2",
                })),
            ),
            (
                "GET /2.0/workspaces/acme/members?pagelen=100&page=2",
                ok(json!({
                    "values": [{ "user": { "account_id": "557058:other", "uuid": "{b2}" } }],
                })),
            ),
        ]),
    );

    let members = provider("bitbucket").await.members("acme").await.unwrap();

    let members: Vec<(&str, &str)> = members
        .iter()
        .map(|member| (member.username.as_str(), member.id.as_str()))
        .collect();
    assert_eq!(members, [(ACCOUNT, "{a1}"), ("557058:other", "{b2}")]);
}

#[laravel::test(app = common::create)]
async fn repository_and_project_permissions(_app: Application) {
    let user = format!("/permissions-config/users/{}", ACCOUNT.replace(':', "%3A"));
    let repo_user = format!("PUT /2.0/repositories/acme/api{user}");
    let repo_user_delete = format!("DELETE /2.0/repositories/acme/api{user}");
    let http = client::fake().with(
        "*",
        routes(&[
            (
                "GET /2.0/repositories/acme/api/permissions-config/users?pagelen=100",
                ok(json!({ "values": [{ "permission": "admin", "user": { "account_id": ACCOUNT } }] })),
            ),
            (
                "GET /2.0/repositories/acme/api/permissions-config/groups?pagelen=100",
                ok(json!({ "values": [{ "permission": "write", "group": { "slug": "developers" } }] })),
            ),
            (&repo_user, ok(json!({ "permission": "write" })).header("x-request-id", "bb-req-1")),
            (&repo_user_delete, status(204)),
            (
                "PUT /2.0/workspaces/acme/projects/CORE/permissions-config/groups/developers",
                ok(json!({ "permission": "create-repo" })),
            ),
            (
                "GET /2.0/workspaces/acme/permissions/repositories/api?q=user.account_id%3D%22557058%3A2f6c2d1c-6b1a-4c3e-9a5b-0f5d1a2b3c4d%22",
                ok(json!({ "values": [{ "permission": "write" }] })),
            ),
        ]),
    );
    let bitbucket = provider("bitbucket").await;

    let access = bitbucket.repo_access("acme", "api").await.unwrap();
    let access: Vec<(String, Permission)> = access
        .into_iter()
        .map(|access| (access.subject.to_string(), access.permission))
        .collect();
    assert_eq!(
        access,
        [
            (format!("user {ACCOUNT}"), Permission::Admin),
            ("team developers".to_owned(), Permission::Write),
        ]
    );

    let taylor = Subject::User(ACCOUNT.to_owned());
    let receipt = bitbucket
        .grant_repo("acme", "api", &taylor, &Permission::Maintain)
        .await
        .unwrap();
    assert_eq!(receipt.request_id.as_deref(), Some("bb-req-1"));
    // Maintain is as much as write, on Bitbucket...
    assert_eq!(
        request(&http, &repo_user)
            .json::<serde_json::Value>()
            .unwrap(),
        json!({ "permission": "write" })
    );
    // Granting it again is the same request, which Bitbucket answers the same way...
    bitbucket
        .grant_repo("acme", "api", &taylor, &Permission::Write)
        .await
        .unwrap();
    bitbucket.revoke_repo("acme", "api", &taylor).await.unwrap();

    bitbucket
        .grant_repo(
            "acme",
            "project:CORE",
            &Subject::Team("developers".into()),
            &Permission::Native("create-repo".into()),
        )
        .await
        .unwrap();
    assert_eq!(
        bitbucket
            .effective_access("acme", "api", ACCOUNT)
            .await
            .unwrap(),
        Some(Permission::Write)
    );
}

#[laravel::test(app = common::create)]
async fn what_api_2_0_lacks_is_unsupported_without_a_request(_app: Application) {
    let http = client::fake();
    let bitbucket = provider("bitbucket").await;
    let spec = TeamSpec::new("Developers");
    let unsupported = |result: Result<(), Error>, expected: Operation| match result {
        Err(Error::Unsupported {
            provider,
            operation,
        }) => {
            assert_eq!(provider, "bitbucket");
            assert_eq!(operation, expected);
            assert!(!bitbucket.supports(operation));
        }
        other => panic!("expected {expected} to be unsupported, got {other:?}"),
    };

    let invitee = Invitee::Email("taylor@example.com".into());
    unsupported(
        bitbucket
            .invite("acme", &invitee, &Permission::Read)
            .await
            .map(drop),
        Operation::Invite,
    );
    unsupported(
        bitbucket.remove_member("acme", ACCOUNT).await.map(drop),
        Operation::RemoveMember,
    );
    unsupported(
        bitbucket.pending_invitations("acme").await.map(drop),
        Operation::PendingInvitations,
    );
    unsupported(
        bitbucket.cancel_invitation("acme", "1").await.map(drop),
        Operation::CancelInvitation,
    );
    unsupported(bitbucket.teams("acme").await.map(drop), Operation::Teams);
    unsupported(
        bitbucket.create_team("acme", &spec).await.map(drop),
        Operation::CreateTeam,
    );
    unsupported(
        bitbucket
            .update_team("acme", "developers", &spec)
            .await
            .map(drop),
        Operation::UpdateTeam,
    );
    unsupported(
        bitbucket.delete_team("acme", "developers").await.map(drop),
        Operation::DeleteTeam,
    );
    unsupported(
        bitbucket.team_members("acme", "developers").await.map(drop),
        Operation::TeamMembers,
    );
    unsupported(
        bitbucket
            .add_team_member("acme", "developers", ACCOUNT, TeamRole::Member)
            .await
            .map(drop),
        Operation::AddTeamMember,
    );
    unsupported(
        bitbucket
            .remove_team_member("acme", "developers", ACCOUNT)
            .await
            .map(drop),
        Operation::RemoveTeamMember,
    );
    http.assert_nothing_sent();

    // The capability list agrees...
    assert_eq!(
        Operation::ALL
            .into_iter()
            .filter(|operation| bitbucket.supports(*operation))
            .collect::<Vec<_>>(),
        Bitbucket::CAPABILITIES
    );
}

#[laravel::test(app = common::create)]
async fn a_rate_limit_is_retried(_app: Application) {
    let http = client::fake()
        .with(
            "api.bitbucket.org/2.0/workspaces/acme/members*",
            client::sequence()
                .push(status(429).header("retry-after", "1"))
                .push(ok(json!({ "values": [] }))),
        )
        .prevent_stray_requests();

    provider("bitbucket").await.members("acme").await.unwrap();

    http.assert_sent_count(2);
}

#[laravel::test(app = common::create)]
async fn granting_a_permission_again_changes_nothing(app: Application) {
    // ACCOUNT has write on `api` already, and on `web` what the grants give...
    let held = Arc::new(Mutex::new(None::<String>));
    let state = Arc::clone(&held);
    let http = client::fake()
        .with(
            "api.bitbucket.org/2.0/repositories/acme/web/permissions-config/users*",
            move |request: &client::Request| {
                let mut held = state.lock().unwrap();
                match *request.method() {
                    Method::PUT => {
                        let body: Value = request.json().unwrap();
                        *held = body["permission"].as_str().map(str::to_owned);
                        ok(body)
                    }
                    Method::DELETE => {
                        *held = None;
                        status(204)
                    }
                    _ => ok(json!({
                        "values": held.iter().map(|permission| json!({
                            "permission": permission,
                            "user": { "account_id": ACCOUNT },
                        })).collect::<Vec<_>>(),
                    })),
                }
            },
        )
        .with(
            "*",
            routes(&[
                (
                    "GET /2.0/repositories/acme/api/permissions-config/users?pagelen=100",
                    ok(json!({ "values": [{ "permission": "write", "user": { "account_id": ACCOUNT } }] })),
                ),
                ("GET /2.0/repositories/acme/api/permissions-config/groups?pagelen=100", ok(json!({ "values": [] }))),
                ("GET /2.0/repositories/acme/web/permissions-config/groups?pagelen=100", ok(json!({ "values": [] }))),
            ]),
        );
    let jit = app.resolve::<Jit>().await;
    let grant = |repo: &str| {
        jit.grant(
            GrantRequest::new("bitbucket", "acme")
                .repo(repo)
                .user(ACCOUNT)
                .permission(Permission::Write)
                .reason("INC-4521")
                .requester("taylor@example.com"),
        )
    };

    let had = grant("api").await.unwrap();
    let first = grant("web").await.unwrap();
    let again = grant("web").await.unwrap();
    assert!(had.preexisting);
    assert!(!first.preexisting && !again.preexisting);
    assert_eq!(held.lock().unwrap().as_deref(), Some("write"));

    app.travel(2.hours());
    assert_eq!(jit.expire().await.unwrap().expired.len(), 3);
    assert_eq!(*held.lock().unwrap(), None);
    // One change to give `web`, one for each grant that ends to take it away, and none to
    // `api`...
    let changes: Vec<String> = sent(&http)
        .into_iter()
        .filter(|route| !route.starts_with("GET "))
        .map(|route| {
            route
                .split("/permissions-config")
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        changes,
        [
            "PUT /2.0/repositories/acme/web",
            "DELETE /2.0/repositories/acme/web",
            "DELETE /2.0/repositories/acme/web"
        ]
    );
}
