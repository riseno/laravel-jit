//! A tenant's host URL is where the server connects, with the tenant's token: it mustn't reach the
//! server's own network, by an address or by a name that resolves into it.

mod common;

use std::io::ErrorKind;
use std::net::TcpListener;

use laravel::testing::prelude::*;
use laravel_jit::{
    BitbucketConfig, Credentials, Error, GitHubConfig, GitLabConfig, Jit, JitServiceProvider,
};

/// Something listening on this server, and whether anything has connected to it.
fn inside() -> (u16, impl Fn() -> bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (
        port,
        move || !matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
    )
}

fn every_provider(url: &str) -> [Credentials; 3] {
    let github = GitHubConfig {
        token: Some("tenant".into()),
        app_id: None,
        app_private_key: None,
        app_installation_id: None,
        url: url.to_owned(),
    };
    [
        github.into(),
        GitLabConfig::token("tenant").url(url).into(),
        BitbucketConfig::api_token("a@example.com", "tenant")
            .url(url)
            .into(),
    ]
}

#[laravel::test(app = common::create)]
async fn a_tenants_url_cant_be_an_address_inside(app: Application) {
    let jit = app.resolve::<Jit>().await;
    let (port, reached) = inside();

    for host in [
        "127.0.0.1",
        "127.1",
        "2130706433",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "[::]",
        "[fd00::1]",
        "[fe80::1]",
        "[::ffff:169.254.169.254]",
        "[fec0::1]",
        "[::ffff:0:127.0.0.1]",
        "[3fff::1]",
        "[2001:2::1]",
        "[100::1]",
        "[2001:10::1]",
        "[5f00::1]",
    ] {
        for credentials in every_provider(&format!("https://{host}:{port}")) {
            let refused = jit.build(credentials);
            assert!(matches!(refused, Err(Error::Invalid(_))), "{host}");
        }
    }
    assert!(!reached());
}

#[laravel::test(app = common::create)]
async fn a_tenants_url_is_https_with_a_host_of_its_own(app: Application) {
    let jit = app.resolve::<Jit>().await;

    for url in [
        "http://git.tenant.test",
        "https://user:password@git.tenant.test",
        // The HTTP client would put a request's parameters into the host.
        "https://{org}.tenant.test",
        "git.tenant.test",
    ] {
        for credentials in every_provider(url) {
            assert!(jit.build(credentials).is_err(), "{url}");
        }
    }
}

#[laravel::test(app = common::create)]
async fn a_name_that_resolves_inside_is_never_connected_to(app: Application) {
    let jit = app.resolve::<Jit>().await;
    let (port, reached) = inside();

    for credentials in every_provider(&format!("https://localhost:{port}")) {
        let provider = jit.build(credentials).unwrap();
        // A read, which is retried, and a change.
        assert!(provider.members("acme").await.is_err());
        assert!(provider.remove_member("acme", "12").await.is_err());
    }
    assert!(!reached());
}

fn local_hosts() -> Application {
    common::configure_with(JitServiceProvider::new().allow_local_hosts()).create()
}

#[laravel::test(app = local_hosts)]
async fn allowing_local_hosts_still_refuses_a_brace_or_a_user_name(app: Application) {
    let jit = app.resolve::<Jit>().await;

    for url in [
        "https://{org}.tenant.test",
        "http://user:password@localhost",
        "https://user@git.tenant.test",
        "git.tenant.test",
    ] {
        for credentials in every_provider(url) {
            let refused = jit.build(credentials);
            assert!(matches!(refused, Err(Error::Invalid(_))), "{url}");
        }
    }
}

#[laravel::test(app = local_hosts)]
async fn an_application_may_allow_hosts_on_its_own_network(app: Application) {
    let jit = app.resolve::<Jit>().await;
    let (port, reached) = inside();
    // Nothing answers, so don't wait for it.
    let provider = jit
        .build(GitLabConfig::token("tenant").url(format!("http://localhost:{port}")))
        .unwrap();

    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        provider.members("acme"),
    )
    .await;
    assert!(reached());
}
