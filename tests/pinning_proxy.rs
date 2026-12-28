//! An egress proxy in the environment would look a tenant's host up itself, past the check. In its
//! own binary, as it sets the environment.

mod common;

use std::net::TcpListener;

use laravel_jit::{GitLabConfig, Jit};

#[test]
fn an_egress_proxy_carries_nothing_past_the_check() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let address = format!("http://{}", proxy.local_addr().unwrap());
    // SAFETY: this binary's only test, and no other thread has started.
    unsafe { std::env::set_var("HTTPS_PROXY", address) };

    let app = common::create();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(app.scope(async || {
            let jit = laravel::resolve::<Jit>().await.unwrap();
            let gitlab = jit
                .build(GitLabConfig::token("tenant").url("https://git.nowhere.invalid"))
                .unwrap();
            assert!(gitlab.remove_member("acme", "12").await.is_err());
        }));
    assert!(proxy.accept().is_err(), "the request went to the proxy");
}
