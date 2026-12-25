//! Credentials passed at runtime, one tenant's apart from another's, and the fake applications
//! test with.

mod common;

use common::{GITHUB_TOKEN, answer, ok, rsa_key, status};
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{
    BitbucketConfig, Error, GitHubConfig, GitLabConfig, GrantRequest, Jit, Operation, Permission,
    Status, Subject,
};
use std::sync::Arc;

fn refusal<T>(result: laravel_jit::Result<T>) -> Error {
    match result {
        Ok(_) => panic!("the credentials were accepted"),
        Err(error) => error,
    }
}

#[laravel::test(app = common::create)]
async fn each_tenants_requests_carry_only_its_own_credentials(app: Application) {
    let http = client::fake().with("*", ok(json!([])));
    let jit = app.resolve::<Jit>().await;

    for token in ["tenant-a", "tenant-b"] {
        jit.build(GitLabConfig::token(token).url("https://git.tenant.test"))
            .unwrap()
            .members("acme")
            .await
            .unwrap();
    }
    jit.build(BitbucketConfig::api_token("a@example.com", "bb-a"))
        .unwrap()
        .members("acme")
        .await
        .unwrap();

    let sent: Vec<_> = http.sent();
    assert!(sent[0].has_header("authorization", "Bearer tenant-a"));
    assert!(sent[1].has_header("authorization", "Bearer tenant-b"));
    assert!(sent[0].url().starts_with("https://git.tenant.test/api/v4/"));
    // `a@example.com:bb-a`, not the environment's account.
    assert!(sent[2].has_header("authorization", "Basic YUBleGFtcGxlLmNvbTpiYi1h"));
}

#[laravel::test(app = common::create)]
async fn a_provider_is_kept_for_its_credentials_until_forgotten(app: Application) {
    let jit = app.resolve::<Jit>().await;
    let a = jit.build(GitLabConfig::token("a")).unwrap();

    assert!(Arc::ptr_eq(
        &a,
        &jit.build(GitLabConfig::token("a")).unwrap()
    ));
    assert!(!Arc::ptr_eq(
        &a,
        &jit.build(GitLabConfig::token("b")).unwrap()
    ));
    let elsewhere = GitLabConfig::token("a").url("https://git.tenant.test");
    assert!(!Arc::ptr_eq(&a, &jit.build(elsewhere).unwrap()));

    jit.forget(GitLabConfig::token("a"));
    assert!(!Arc::ptr_eq(
        &a,
        &jit.build(GitLabConfig::token("a")).unwrap()
    ));
}

#[laravel::test(app = common::create)]
async fn each_installation_has_its_own_token_issued_once(app: Application) {
    let key = rsa_key();
    let token = |token: &str| {
        answer(
            201,
            json!({ "token": token, "expires_at": "2099-01-01T00:00:00Z" }),
        )
    };
    let http = client::fake()
        .with(
            "api.github.com/app/installations/1/access_tokens",
            token("ghs_one"),
        )
        .with(
            "api.github.com/app/installations/2/access_tokens",
            token("ghs_two"),
        )
        .with("api.github.com/orgs/acme/members/*", status(204));
    let jit = app.resolve::<Jit>().await;

    for installation in [1, 2, 1] {
        jit.build(GitHubConfig::app(7, &key, installation))
            .unwrap()
            .remove_member("acme", "octocat")
            .await
            .unwrap();
    }

    let bearers: Vec<_> = http
        .sent()
        .into_iter()
        .filter(|request| request.url().ends_with("/members/octocat"))
        .map(|request| request.header("authorization").unwrap().to_owned())
        .collect();
    assert_eq!(
        bearers,
        ["Bearer ghs_one", "Bearer ghs_two", "Bearer ghs_one"]
    );
    assert_eq!(http.sent().len(), 5, "one token per installation");
}

#[laravel::test(app = common::create)]
async fn incomplete_credentials_are_refused_and_never_filled_from_the_environment(
    app: Application,
) {
    let http = client::fake();
    let jit = app.resolve::<Jit>().await;

    let error = refusal(jit.build(GitLabConfig::token(" ")));
    assert!(matches!(error, Error::NotConfigured { .. }), "{error}");
    assert!(error.to_string().contains("Jit::build"), "{error}");

    // The environment has `GITHUB_TOKEN`, which a tenant without a key mustn't get.
    let error = refusal(jit.build(GitHubConfig::app("", "", 1)));
    assert!(!error.to_string().contains(GITHUB_TOKEN));

    let error = refusal(jit.build(GitHubConfig::app(7, "/etc/app.pem", 1)));
    assert!(error.to_string().contains("not a file's path"), "{error}");

    let error = refusal(jit.build(GitHubConfig::app(7, "-----BEGIN nothing", " ")));
    assert!(
        error.to_string().contains("installation ID is blank"),
        "{error}"
    );

    let secret = "-----BEGIN PRIVATE KEY-----\nc2VjcmV0LWtleQ==\n-----END PRIVATE KEY-----";
    let error = refusal(jit.build(GitHubConfig::app(7, secret, 1)));
    assert!(error.to_string().contains("Generate a new one"), "{error}");
    assert!(!error.to_string().contains("c2VjcmV0"), "{error}");

    http.assert_nothing_sent();
}

#[test]
fn debug_output_redacts_every_secret() {
    let github = GitHubConfig {
        token: Some("s3cret-token".into()),
        ..GitHubConfig::app(7, "s3cret-key", 1)
    };
    let bitbucket = BitbucketConfig {
        token: Some("s3cret-bearer".into()),
        consumer_secret: Some("s3cret-consumer".into()),
        ..BitbucketConfig::api_token("a@example.com", "s3cret-api")
    };
    let shown = format!(
        "{:?} {:?} {:?}",
        laravel_jit::Credentials::from(github),
        GitLabConfig::token("s3cret-gitlab"),
        bitbucket,
    );

    assert!(!shown.contains("s3cret"), "{shown}");
    assert!(shown.contains("[redacted]") && shown.contains("a@example.com"));
}

#[laravel::test(app = common::create)]
async fn the_fake_answers_built_providers_and_grants_without_requests(app: Application) {
    let http = client::fake().prevent_stray_requests();
    let jit = app.resolve::<Jit>().await;
    let fake = jit.fake();
    fake.assert_nothing_sent();

    let octocat = Subject::User("octocat".into());
    let tenant = jit
        .build(GitHubConfig::app(7, "not a real key", 1))
        .unwrap();
    tenant
        .grant_repo("acme", "api", &octocat, &Permission::Write)
        .await
        .unwrap();

    fake.assert_sent(|call| {
        call.operation == Operation::GrantRepo
            && call.permission == Some(Permission::Write)
            && call.used(GitHubConfig::app(7, "not a real key", 1))
            && !call.used(GitHubConfig::app(7, "not a real key", 2))
    });
    assert_eq!(
        tenant
            .effective_access("acme", "api", "octocat")
            .await
            .unwrap(),
        Some(Permission::Write)
    );

    let grant = jit
        .grant(
            GrantRequest::new("github", "acme")
                .repo("web")
                .user("octocat")
                .permission(Permission::Read)
                .reason("INC-1")
                .requester("taylor@example.com"),
        )
        .await
        .unwrap();
    assert_eq!(grant.status, Status::Active);
    assert_eq!(
        jit.revoke(grant.id, "taylor").await.unwrap().status,
        Status::Revoked
    );
    fake.assert_sent(|call| call.operation == Operation::RevokeRepo);

    // What the real host can't do, the fake can't either.
    let bitbucket = jit
        .build(BitbucketConfig::api_token("a@example.com", "bb"))
        .unwrap();
    assert!(matches!(
        bitbucket.teams("acme").await,
        Err(Error::Unsupported { .. })
    ));
    http.assert_nothing_sent();
}

#[laravel::test(app = common::create)]
async fn a_tenants_grant_goes_to_their_gitlab(app: Application) {
    let jit = app.resolve::<Jit>().await;
    let fake = jit.fake();

    jit.build(GitLabConfig::token("tenant-a"))
        .unwrap()
        .grant_repo(
            "acme",
            "api",
            &Subject::User("octocat".into()),
            &Permission::Write,
        )
        .await
        .unwrap();

    fake.assert_sent(|call| {
        call.operation == Operation::GrantRepo && call.used(GitLabConfig::token("tenant-a"))
    });
}
