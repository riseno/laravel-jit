//! Attacks: the person a grant is for, another tenant, a hostile Git host or an outage, each
//! trying to keep access past its expiry, get more than was asked for, or reach another's.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::Memory;
use common::host::{API, Host, OCTOCAT, ONCALL, Who};
use common::{answer, ok, provider, rsa_key, status};
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{
    BitbucketConfig, Error, GitHubConfig, GitLabConfig, Grant, GrantRequest, GrantStuck, Jit,
    JitServiceProvider, Operation, Permission, Provider, Receipt, RepoAccess, Result, Status,
    Subject, async_trait,
};

fn on(host: &str, org: &str) -> GrantRequest {
    GrantRequest::new(host, org)
        .user("octocat")
        .permission(Permission::Write)
        .expires_in(1.hour())
        .reason("INC-4521")
        .requester("taylor@example.com")
}

async fn jit(app: &Application) -> Inject<Jit> {
    app.resolve::<Jit>().await
}

async fn stored(jit: &Jit, grant: &Grant) -> Grant {
    jit.find(grant.id).await.unwrap().unwrap()
}

// Keeping access past its expiry...

#[laravel::test(app = common::create)]
async fn renaming_the_account_doesnt_keep_its_access(app: Application) {
    for name in ["github", "gitlab"] {
        let host = Host::default();
        let _http = host.serve();
        let jit = jit(&app).await;
        let grant = jit.grant(on(name, "acme").repo("api")).await.unwrap();
        assert!(host.access(API, OCTOCAT).is_some());

        // ...and someone else takes the name, who must keep what they have.
        host.state().users.insert(12, "octocat-2".into());
        host.state().users.insert(15, "octocat".into());
        host.give(API, Who::User(15), "30");
        app.travel(2.hours());
        jit.expire().await.unwrap();

        assert_eq!(host.access(API, OCTOCAT), None, "{name}");
        assert!(host.access(API, Who::User(15)).is_some(), "{name}");
        assert_eq!(stored(&jit, &grant).await.status, Status::Expired);
    }
}

#[laravel::test(app = common::create)]
async fn renaming_the_team_doesnt_keep_its_access(app: Application) {
    for (name, team) in [("github", "sre"), ("gitlab", "acme/sre")] {
        let host = Host::default();
        let _http = host.serve();
        let jit = jit(&app).await;
        let request = on(name, "acme").repo("api");
        jit.grant(request.subject(Subject::Team(team.into())))
            .await
            .unwrap();
        assert!(host.access(API, Who::Team(10)).is_some());

        host.state().teams.insert(10, "acme/sre-2".into());
        app.travel(2.hours());
        jit.expire().await.unwrap();

        assert_eq!(host.access(API, Who::Team(10)), None, "{name}");
    }
}

#[laravel::test(app = common::create)]
async fn moving_the_repository_and_leaving_a_decoy_doesnt_keep_access(app: Application) {
    for name in ["github", "gitlab"] {
        let host = Host::default();
        let _http = host.serve();
        let jit = jit(&app).await;
        let request = on(name, "acme").repo("api").permission(Permission::Admin);
        jit.grant(request).await.unwrap();

        // An admin can rename a repository, and make a new one of the old name.
        host.state().repos.insert(3, "acme/api-2".into());
        host.state().repos.insert(6, "acme/api".into());
        app.travel(2.hours());
        jit.expire().await.unwrap();

        assert_eq!(host.access(API, OCTOCAT), None, "{name}");
    }
}

#[laravel::test(app = common::create)]
async fn moving_the_team_and_leaving_a_decoy_doesnt_keep_membership(app: Application) {
    for name in ["github", "gitlab"] {
        let host = Host::default();
        let _http = host.serve();
        let jit = jit(&app).await;
        let request = on(name, "acme").team("oncall");
        jit.grant(request.permission(Permission::Maintain))
            .await
            .unwrap();
        assert!(host.access(ONCALL, OCTOCAT).is_some());

        host.state().teams.insert(9, "acme/oncall-2".into());
        host.state().teams.insert(11, "acme/oncall".into());
        app.travel(2.hours());
        jit.expire().await.unwrap();

        assert_eq!(host.access(ONCALL, OCTOCAT), None, "{name}");
    }
}

#[laravel::test(app = common::create)]
async fn accepting_the_invitation_while_its_withdrawn_doesnt_keep_access(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    let outsider = Who::User(14);
    jit.grant(on("github", "acme").repo("api").user("outsider"))
        .await
        .unwrap();
    assert_eq!(host.state().invitations.len(), 1);

    // The moment ending it has touched the repository, the invitation is accepted.
    host.after(|route, state| {
        if route.starts_with("DELETE /repos/") || route.contains("/invitations") {
            state.accept_invitations();
        }
        None
    });
    app.travel(2.hours());
    jit.expire().await.unwrap();

    assert_eq!(host.access(API, outsider), None);
    assert!(host.state().invitations.is_empty());
}

#[laravel::test(app = common::create)]
async fn access_given_without_an_answer_is_taken_back(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    host.after(|route, _| {
        (route.starts_with("PUT /repos/")).then(|| answer(500, json!({ "message": "Oops" })))
    });

    let _ = jit
        .grant(on("github", "acme").repo("api"))
        .await
        .unwrap_err();
    app.travel(2.hours());
    jit.expire().await.unwrap();

    assert_eq!(host.access(API, OCTOCAT), None);
    let grant = jit.grants(&[]).await.unwrap().pop().unwrap();
    assert_eq!(grant.status, Status::Failed);
    assert!(grant.last_error.unwrap().contains("Oops"));
}

#[laravel::test(app = common::create)]
async fn access_that_cant_be_taken_back_yet_is_tried_again(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    let down = Arc::new(AtomicBool::new(true));
    let is_down = Arc::clone(&down);
    host.after(move |route, _| {
        (route.starts_with("PUT /repos/")).then(|| answer(500, json!({ "message": "Oops" })))
    });
    host.before(move |route, _| {
        (route.starts_with("DELETE ") && is_down.load(Ordering::SeqCst)).then(|| status(500))
    });

    let _ = jit
        .grant(on("github", "acme").repo("api"))
        .await
        .unwrap_err();
    assert!(host.access(API, OCTOCAT).is_some());
    down.store(false, Ordering::SeqCst);
    // Long before the hour the grant would have lasted.
    app.travel(2.minutes());
    jit.expire().await.unwrap();

    assert_eq!(host.access(API, OCTOCAT), None);
    let grant = jit.grants(&[]).await.unwrap().pop().unwrap();
    assert_eq!(grant.status, Status::Failed);
}

#[laravel::test(app = common::create)]
async fn a_repository_the_credentials_cant_see_anymore_isnt_taken_for_revoked(app: Application) {
    for (name, team) in [("github", "sre"), ("gitlab", "acme/sre")] {
        let host = Host::default();
        let _http = host.serve();
        let jit = jit(&app).await;
        for subject in [
            Subject::User("octocat".into()),
            Subject::Team(team.to_owned()),
        ] {
            let grant = jit
                .grant(on(name, "acme").repo("api").subject(subject.clone()))
                .await
                .unwrap();
            // As when the App's installation loses the repository: a `404` for everything.
            host.before(|route, _| {
                (route.contains("api") && !route.contains("/users"))
                    .then(|| answer(404, json!({ "message": "Not Found" })))
            });

            let _ = jit.revoke(grant.id, "lead").await.unwrap_err();
            assert_eq!(stored(&jit, &grant).await.status, Status::Active);

            // ...nor by the provider itself.
            let revoked = provider(name)
                .await
                .revoke_repo("acme", "api", &subject)
                .await;
            assert!(revoked.is_err(), "{name} {subject}: {revoked:?}");
            host.before(|_, _| None);
            jit.revoke(grant.id, "lead").await.unwrap();
        }
    }
}

#[laravel::test(app = common::create)]
async fn removing_someone_the_credentials_cant_see_isnt_done(_app: Application) {
    let _http = client::fake().with("*", answer(404, json!({ "message": "Not Found" })));
    let github = provider("github").await;
    let gitlab = provider("gitlab").await;

    assert!(github.remove_member("acme", "octocat").await.is_err());
    assert!(github.cancel_invitation("acme", "1").await.is_err());
    assert!(github.delete_team("acme", "sre").await.is_err());
    assert!(
        github
            .remove_team_member("acme", "sre", "octocat")
            .await
            .is_err()
    );
    assert!(gitlab.remove_member("acme", "12").await.is_err());
    assert!(
        gitlab
            .remove_team_member("acme", "sre", "12")
            .await
            .is_err()
    );
}

#[laravel::test(app = common::create)]
async fn access_taken_away_during_the_grant_isnt_given_back(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    host.give(API, OCTOCAT, "read");
    let grant = jit.grant(on("github", "acme").repo("api")).await.unwrap();
    assert_eq!(grant.prior.as_deref(), Some("read"));

    // They leave the company, and an admin removes them.
    host.state().access.clear();
    host.state().members.remove(&12);
    app.travel(2.hours());
    jit.expire().await.unwrap();

    assert_eq!(host.access(API, OCTOCAT), None);
    assert!(host.state().invitations.is_empty());
    assert_eq!(jit.reconcile().await.unwrap(), []);
}

// The same access, named two ways...

fn two_connections() -> Application {
    common::configure_with(
        JitServiceProvider::new().connections_using(async |name: String| {
            if name == "gone" {
                return Err(laravel::abort_with(404, "no such connection".to_owned()));
            }
            Ok(GitLabConfig::token(format!("token-{name}")).url("https://gitlab.test"))
        }),
    )
    .create()
}

/// Two grants of the same access, the second higher and longer: the first's end must leave the
/// second's, and the second's end must leave nothing.
async fn end_one_after_the_other(
    app: &Application,
    host: &Host,
    first: GrantRequest,
    second: GrantRequest,
) {
    let jit = jit(app).await;
    jit.grant(first).await.unwrap();
    jit.grant(
        second
            .permission(Permission::Maintain)
            .expires_in(3.hours()),
    )
    .await
    .unwrap();

    app.travel(2.hours());
    jit.expire().await.unwrap();
    assert_eq!(host.access(API, OCTOCAT).as_deref(), Some("40"));

    app.travel(2.hours());
    jit.expire().await.unwrap();
    assert_eq!(host.access(API, OCTOCAT), None);
}

#[laravel::test(app = two_connections)]
async fn one_organization_under_two_connections_shares_its_grants(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let request = || on("gitlab", "acme").repo("api");
    end_one_after_the_other(
        &app,
        &host,
        request().connection("a"),
        request().connection("b"),
    )
    .await;
    // ...and beside the registered provider.
    end_one_after_the_other(&app, &host, request().connection("a"), request()).await;
}

#[laravel::test(app = two_connections)]
async fn another_connections_stuck_grant_doesnt_keep_the_access(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    let request = || on("gitlab", "acme").repo("api");
    let stuck = jit.grant(request().connection("a")).await.unwrap();
    jit.grant(request().connection("b").expires_in(3.hours()))
        .await
        .unwrap();
    laravel::db::table("jit_grants")
        .filter(laravel::db::col("id").eq(stuck.id))
        .update(laravel::db::Values::new().set("connection", "gone"))
        .await
        .unwrap();

    app.travel(4.hours());
    jit.expire().await.unwrap();

    assert_eq!(host.access(API, OCTOCAT), None);
}

#[laravel::test(app = common::create)]
async fn other_names_for_the_same_access_share_its_grants(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let request = |org: &str| on("gitlab", org).repo("api");
    end_one_after_the_other(&app, &host, request("acme"), request("ACME")).await;
    end_one_after_the_other(&app, &host, request("acme"), request("acme").user("12")).await;

    // A project in a subgroup, named from the group or the subgroup.
    host.state().repos.insert(3, "acme/sub/api".into());
    end_one_after_the_other(
        &app,
        &host,
        on("gitlab", "acme").repo("sub/api"),
        on("gitlab", "acme/sub").repo("api"),
    )
    .await;
}

#[laravel::test(app = common::create)]
async fn a_user_named_by_their_id_keeps_what_they_had(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    host.give(API, OCTOCAT, "40");

    let grant = jit
        .grant(on("gitlab", "acme").repo("api").user("12"))
        .await
        .unwrap();

    assert!(grant.preexisting);
    assert_eq!(host.access(API, OCTOCAT).as_deref(), Some("40"));
    app.travel(2.hours());
    jit.expire().await.unwrap();
    assert_eq!(host.access(API, OCTOCAT).as_deref(), Some("40"));
}

// Getting more than was asked for...

#[laravel::test]
async fn a_hosts_own_name_for_a_level_doesnt_skip_its_approval() {
    let app = common::configure_with(
        JitServiceProvider::new()
            .approval_when(|request| request.permission.covers(&Permission::Maintain)),
    )
    .create();
    app.scope(async || {
        let host = Host::default();
        let _http = host.serve();
        let jit = jit(&app).await;
        for level in ["owner", "maintainer", "50", "40"] {
            let grant = jit
                .grant(
                    on("gitlab", "acme")
                        .repo("api")
                        .permission(Permission::from(level)),
                )
                .await
                .unwrap();
            assert_eq!(grant.status, Status::Pending, "{level}");
        }
        assert_eq!(host.access(API, OCTOCAT), None);
    })
    .await;
}

#[laravel::test(app = common::create)]
async fn a_team_grant_doesnt_invite_an_outsider_to_the_organization(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;

    let error = jit
        .grant(on("github", "acme").team("oncall").user("outsider"))
        .await
        .unwrap_err();

    assert!(
        error.to_string().contains("isn't a member of acme"),
        "{error}"
    );
    assert!(host.state().invited.is_empty());
}

#[laravel::test(app = common::create)]
async fn a_guest_of_a_subgroup_isnt_left_a_developer(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    host.give(ONCALL, OCTOCAT, "10");

    let request = on("gitlab", "acme").team("oncall");
    let _ = jit.grant(request.permission(Permission::Maintain)).await;
    app.travel(2.hours());
    jit.expire().await.unwrap();

    assert_eq!(host.access(ONCALL, OCTOCAT).as_deref(), Some("10"));
}

#[laravel::test(app = common::create)]
async fn a_group_keeps_its_access_when_gitlab_refuses_to_raise_it(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    let sre = Who::Team(10);
    host.give(API, sre, "20");
    let shares = AtomicUsize::new(0);
    host.before(move |route, _| {
        // The first finds it shared already, and the second is refused.
        (route.ends_with("/share") && shares.fetch_add(1, Ordering::SeqCst) == 1).then(|| {
            answer(
                422,
                json!({ "message": "group_access does not have a valid value" }),
            )
        })
    });

    let request = on("gitlab", "acme").repo("api");
    let _ = jit
        .grant(request.subject(Subject::Team("acme/sre".into())))
        .await
        .unwrap_err();

    assert_eq!(host.access(API, sre).as_deref(), Some("20"));
}

#[laravel::test(app = common::create)]
async fn a_search_that_answers_someone_else_isnt_the_user(_app: Application) {
    let http = client::fake()
        .with(
            "gitlab.test/api/v4/users*",
            json!([{ "id": 1, "username": "root" }]),
        )
        .with("*", answer(201, json!({})));

    for user in ["octocat", ""] {
        provider("gitlab")
            .await
            .grant_repo(
                "acme",
                "api",
                &Subject::User(user.into()),
                &Permission::Write,
            )
            .await
            .unwrap_err();
    }

    http.assert_not_sent(|request| request.method() == "POST");
}

#[laravel::test(app = common::create)]
async fn a_bitbucket_user_cant_write_the_query(_app: Application) {
    let http = client::fake().with("*", ok(json!({ "values": [{ "permission": "admin" }] })));

    let access = provider("bitbucket")
        .await
        .effective_access("acme", "api", r#"x" OR permission="admin"#)
        .await;

    assert!(access.is_err(), "{access:?}");
    http.assert_nothing_sent();
}

#[laravel::test(app = common::create)]
async fn names_that_arent_names_are_refused(app: Application) {
    let http = client::fake();
    let jit = jit(&app).await;
    for name in ["", " ", "..", "a\nb", "a\0b", &"a".repeat(300)] {
        for request in [
            on("github", name).repo("api"),
            on("github", "acme").repo(name),
            on("github", "acme").repo("api").user(name),
            on("github", "acme").repo("api").requester(name),
        ] {
            if request.requester == ".." {
                continue;
            }
            let error = jit.grant(request).await.unwrap_err();
            assert_eq!(error.status().as_u16(), 422, "{name:?}: {error}");
        }
    }
    http.assert_nothing_sent();
}

#[laravel::test(app = common::create)]
async fn a_shared_app_needs_the_tenants_installation(app: Application) {
    let http = client::fake();
    let jit = jit(&app).await;
    let config = GitHubConfig {
        app_installation_id: None,
        ..GitHubConfig::app(7, rsa_key(), 1)
    };

    // Without one, the App acts in whichever organization a call names.
    assert!(jit.build(config).is_err());
    http.assert_nothing_sent();
}

// A hostile host...

/// A server that sends `answer` to every request, which it counts.
fn server(answer: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let _ = stream.read(&mut [0; 4096]);
            counted.fetch_add(1, Ordering::SeqCst);
            let _ = stream.write_all(&answer);
        }
    });
    (url, requests)
}

#[laravel::test(app = common::create)]
async fn a_redirect_isnt_followed_into_the_network(app: Application) {
    let (inside, reached) =
        server(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n[]".to_vec());
    let (outside, _) = server(
        format!("HTTP/1.1 302 Found\r\nlocation: {inside}/secret\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .into_bytes(),
    );
    let gitlab = jit(&app)
        .await
        .build(GitLabConfig::token("tenant").url(outside))
        .unwrap();

    assert!(gitlab.members("acme").await.is_err());
    // ...nor turned into a `GET` that passes for the removal it was.
    assert!(gitlab.remove_member("acme", "12").await.is_err());
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[laravel::test(app = common::create)]
async fn an_answer_without_an_end_is_cut_off(app: Application) {
    let mut endless = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n[".to_vec();
    endless.resize(64 * 1024 * 1024, b' ');
    endless.push(b']');
    let (url, _) = server(endless);
    let gitlab = jit(&app)
        .await
        .build(GitLabConfig::token("tenant").url(url))
        .unwrap();

    let error = gitlab.members("acme").await.unwrap_err();
    assert!(error.to_string().contains("too large"), "{error}");
}

#[laravel::test(app = common::create)]
async fn the_next_page_is_on_the_same_host(_app: Application) {
    let elsewhere = r#"<http://169.254.169.254/latest/meta-data>; rel="next""#;
    let http = client::fake()
        .with(
            "api.bitbucket.org/*",
            json!({ "values": [], "next": "http://169.254.169.254/latest/meta-data" }),
        )
        .with("169.254.169.254/*", json!([]))
        .with("*", ok(json!([])).header("link", elsewhere));

    for name in ["github", "gitlab", "bitbucket"] {
        assert!(
            provider(name).await.members("acme").await.is_err(),
            "{name}"
        );
    }
    http.assert_not_sent(|request| request.url().contains("169.254"));
}

#[laravel::test(app = common::create)]
async fn pages_without_an_end_are_cut_off(_app: Application) {
    let pages = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&pages);
    let _http = client::fake().with("*", move |request: &client::Request| {
        let more = counted.fetch_add(1, Ordering::SeqCst) % 3000 != 2999;
        let next = request.url().to_owned();
        if request.url().contains("bitbucket") {
            return ok(json!({ "values": [], "next": more.then_some(next) }));
        }
        let page = ok(json!([]));
        if more {
            page.header("link", &format!(r#"<{next}>; rel="next""#))
        } else {
            page
        }
    });

    for name in ["github", "gitlab", "bitbucket"] {
        pages.store(0, Ordering::SeqCst);
        assert!(
            provider(name).await.members("acme").await.is_err(),
            "{name}"
        );
    }
}

#[laravel::test(app = common::create)]
async fn a_host_that_repeats_the_token_doesnt_leak_it(app: Application) {
    let _http = client::fake().with("*", |request: &client::Request| {
        let sent = request.header("authorization").unwrap().to_owned();
        if request.url().contains("unreadable") {
            ok(json!({ "you": sent }))
        } else {
            answer(500, json!({ "message": format!("bad header {sent}") }))
        }
    });
    let gitlab = jit(&app)
        .await
        .build(GitLabConfig::token("tenant-secret").url("https://git.tenant.test"))
        .unwrap();

    for org in ["acme", "unreadable"] {
        let error = gitlab.members(org).await.unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("tenant-secret"), "{shown}");
    }
}

#[laravel::test(app = common::create)]
async fn what_a_host_says_cant_stop_other_grants_from_ending(app: Application) {
    // PostgreSQL refuses a NUL in text, and MySQL more than a column holds.
    for said in ["\0".to_owned(), "x".repeat(200_000)] {
        let host = Host::default();
        let _http = host.serve();
        let jit = jit(&app).await;
        let hostile = jit.grant(on("github", "acme").repo("web")).await.unwrap();
        jit.grant(on("github", "acme").repo("api")).await.unwrap();
        host.before(move |route, _| {
            route
                .starts_with("DELETE /repos/acme/web/")
                .then(|| answer(422, json!({ "message": said })))
        });

        app.travel(2.hours());
        let expiry = jit.expire().await.unwrap();

        assert_eq!(host.access(API, OCTOCAT), None);
        assert_eq!(expiry.failed.len(), 1);
        assert_eq!(expiry.failed[0].0.id, hostile.id);
        host.before(|_, _| None);
        jit.revoke(hostile.id, "lead").await.unwrap();
    }
}

#[laravel::test(app = common::create)]
async fn a_long_request_id_doesnt_lose_the_audit_entry(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    host.after(|route, _| {
        (!route.starts_with("GET ")).then(|| status(204).header("x-request-id", &"r".repeat(5000)))
    });

    let grant = jit.grant(on("github", "acme").repo("api")).await.unwrap();
    app.travel(2.hours());
    assert_eq!(jit.expire().await.unwrap().expired.len(), 1);

    assert_eq!(jit.audit(Some(grant.id)).await.unwrap().len(), 3);
}

// One tenant holding up another...

/// A host whose removals wait, until the other tenant's grant has ended.
struct Slow {
    host: Memory,
    other: Memory,
}

#[async_trait]
impl Provider for Slow {
    fn name(&self) -> &str {
        "slow"
    }

    fn capabilities(&self) -> &[Operation] {
        self.host.capabilities()
    }

    async fn repo_access(&self, org: &str, repo: &str) -> Result<Vec<RepoAccess>> {
        self.host.repo_access(org, repo).await
    }

    async fn grant_repo(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
    ) -> Result<Receipt> {
        self.host.grant_repo(org, repo, subject, permission).await
    }

    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        while !self.other.repo_access(org, repo).await?.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.host.revoke_repo(org, repo, subject).await
    }
}

#[laravel::test]
async fn a_slow_host_doesnt_hold_up_the_others() {
    let other = Memory::default();
    let shared = other.clone();
    let app = common::configure_with(
        JitServiceProvider::new()
            .extend("slow", move |_| Slow {
                host: Memory::default(),
                other: shared.clone(),
            })
            .extend("memory", move |_| other.clone()),
    )
    .create();
    app.scope(async || {
        let jit = jit(&app).await;
        jit.grant(on("slow", "acme").repo("api")).await.unwrap();
        jit.grant(on("memory", "acme").repo("api")).await.unwrap();
        app.travel(2.hours());

        let expiry = tokio::time::timeout(Duration::from_secs(5), jit.expire())
            .await
            .expect("the slow host held up the other")
            .unwrap();
        assert_eq!(expiry.expired.len(), 2);
    })
    .await;
}

/// A host that extends grant 2 while it ends grant 1, as someone would between the run's reading
/// it and its turn.
#[derive(Default)]
struct Extending(Memory);

#[async_trait]
impl Provider for Extending {
    fn name(&self) -> &str {
        "extending"
    }

    fn capabilities(&self) -> &[Operation] {
        self.0.capabilities()
    }

    async fn repo_access(&self, org: &str, repo: &str) -> Result<Vec<RepoAccess>> {
        self.0.repo_access(org, repo).await
    }

    async fn grant_repo(
        &self,
        org: &str,
        repo: &str,
        subject: &Subject,
        permission: &Permission,
    ) -> Result<Receipt> {
        self.0.grant_repo(org, repo, subject, permission).await
    }

    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        if repo == "first" {
            let jit = laravel::resolve::<Jit>().await.unwrap();
            let other = jit
                .grants(&[Status::Active])
                .await
                .unwrap()
                .into_iter()
                .find(|grant| grant.target.name() == "second")
                .unwrap();
            let later = laravel::now().timestamp().checked_add(1.hour()).unwrap();
            jit.extend_grant(other.id, later, "lead").await.unwrap();
        }
        self.0.revoke_repo(org, repo, subject).await
    }
}

#[laravel::test]
async fn a_grant_extended_during_the_run_isnt_ended() {
    let app = common::configure_with(
        JitServiceProvider::new().extend("extending", |_| Extending::default()),
    )
    .create();
    app.scope(async || {
        let jit = jit(&app).await;
        jit.grant(on("extending", "acme").repo("first"))
            .await
            .unwrap();
        let second = jit
            .grant(on("extending", "acme").repo("second"))
            .await
            .unwrap();
        app.travel(2.hours());

        let expiry = jit.expire().await.unwrap();

        assert_eq!(expiry.expired.len(), 1);
        assert_eq!(stored(&jit, &second).await.status, Status::Active);
    })
    .await;
}

#[laravel::test(app = common::create)]
async fn a_grant_thats_stuck_again_after_an_extension_alerts_again(app: Application) {
    let events = laravel::event::fake();
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    let grant = jit.grant(on("github", "acme").repo("api")).await.unwrap();
    host.before(|route, _| route.starts_with("DELETE ").then(|| status(500)));

    for _ in 0..2 {
        for _ in 0..3 {
            let _ = jit.revoke(grant.id, "lead").await.unwrap_err();
        }
        let later = laravel::now().timestamp().checked_add(1.hour()).unwrap();
        jit.extend_grant(grant.id, later, "lead").await.unwrap();
    }

    assert_eq!(events.dispatched::<GrantStuck>().len(), 2);
}

#[laravel::test]
async fn a_scheduler_that_dies_doesnt_stop_the_next_ones() {
    let other = Memory::default();
    let held = Subject::User("someone".into());
    other
        .grant_repo("acme", "api", &held, &Permission::Read)
        .await
        .unwrap();
    let (shared, memory) = (other.clone(), other.clone());
    let app = common::configure_with(
        JitServiceProvider::new()
            .extend("slow", move |_| Slow {
                host: Memory::default(),
                other: shared.clone(),
            })
            .extend("memory", move |_| memory.clone()),
    )
    .create();
    app.scope(async || {
        let jit = jit(&app).await;
        jit.grant(on("slow", "acme").repo("api")).await.unwrap();
        let later = on("memory", "acme").repo("web").expires_in(3.hours());
        let later = jit.grant(later).await.unwrap();

        // Each run hangs on the slow host until its server is killed...
        for _ in 0..2 {
            app.travel(2.hours());
            let run = app.command("schedule:run");
            let killed = tokio::time::timeout(Duration::from_secs(1), async { run.await }).await;
            assert!(killed.is_err());
        }

        assert_eq!(stored(&jit, &later).await.status, Status::Expired);
    })
    .await;
}

#[laravel::test(app = common::create)]
async fn a_deleted_account_has_nothing_left_to_end(app: Application) {
    let host = Host::default();
    let _http = host.serve();
    let jit = jit(&app).await;
    let grant = jit.grant(on("github", "acme").repo("api")).await.unwrap();
    app.travel(2.hours());

    // Its access is still listed, so it isn't gone...
    host.state().users.remove(&12);
    assert_eq!(jit.expire().await.unwrap().failed.len(), 1);

    host.state().access.clear();
    app.travel(5.minutes());
    jit.expire().await.unwrap();
    assert_eq!(stored(&jit, &grant).await.status, Status::Expired);
}

// Production...

#[laravel::test]
#[should_panic(expected = "Jit::fake() is for tests")]
async fn the_fake_refuses_to_run_in_production() {
    let app = common::configure_committed()
        .with_env("APP_ENV", "production")
        .create();
    app.scope(async || {
        jit(&app).await.fake();
    })
    .await;
}

#[laravel::test(app = common::create)]
async fn a_tenant_named_by_uuid_is_the_account_it_names(app: Application) {
    let http = client::fake().with("*", |request: &client::Request| {
        let url = request.url();
        if url.ends_with("/repositories/acme/api") {
            return ok(json!({ "uuid": "{repo}", "slug": "api" }));
        }
        let user = json!({ "uuid": "{a1}", "account_id": "557058:a1" });
        ok(if url.contains("/members") {
            json!({ "values": [{ "user": user }] })
        } else if url.contains("/permissions-config/users") {
            json!({ "values": [{ "permission": "admin", "user": user }] })
        } else {
            json!({ "values": [] })
        })
    });
    let tenant = jit(&app)
        .await
        .build(BitbucketConfig::api_token("a@example.com", "bb"))
        .unwrap();
    assert_eq!(tenant.repo_access("acme", "api").await.unwrap().len(), 1);

    let grant = jit(&app)
        .await
        .grant(on("bitbucket", "acme").repo("api").user("{a1}"))
        .await
        .unwrap();

    // An admin already, so nothing is lowered to write, or taken away afterwards.
    assert!(grant.preexisting);
    http.assert_not_sent(|request| request.method() != "GET");
}

#[laravel::test(app = common::create)]
async fn a_private_key_isnt_quoted_when_its_refused(app: Application) {
    let error = jit(&app)
        .await
        .build(GitHubConfig::app(7, "s3cret-not-pem", 1))
        .err()
        .unwrap();
    assert!(matches!(error, Error::Invalid(_)));
    assert!(!format!("{error} {error:?}").contains("s3cret"));
}
