//! A test app with every provider configured, on SQLite in memory, the in-memory provider from
//! the demo, and a fake Git host that answers each request by its method and path.

#![allow(dead_code, reason = "each test file uses some of these")]

#[path = "../../examples/jit-demo/memory.rs"]
pub mod memory;

use laravel::foundation::ApplicationBuilder;
use laravel::http::client::{self, FakeResponse, Request};
use laravel::testing::prelude::*;
use laravel_jit::{JitServiceProvider, Provider};
use serde_json::Value;
use std::sync::Arc;

pub use memory::Memory;

pub const GITHUB_TOKEN: &str = "ghp_test";
pub const GITLAB_TOKEN: &str = "glpat-test";

pub fn configure() -> ApplicationBuilder {
    configure_with(JitServiceProvider::new())
}

pub fn configure_with(provider: JitServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("GITHUB_TOKEN", GITHUB_TOKEN),
            ("GITLAB_URL", "https://gitlab.test"),
            ("GITLAB_TOKEN", GITLAB_TOKEN),
            ("BITBUCKET_EMAIL", "ops@example.com"),
            ("BITBUCKET_API_TOKEN", "ATATT-test"),
        ])
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .refresh_database()
}

pub fn create() -> Application {
    configure().create()
}

/// The app with the in-memory provider registered as `memory`, sharing its state with `host`.
pub fn with_memory(host: &Memory) -> ApplicationBuilder {
    let host = host.clone();
    configure_with(JitServiceProvider::new().extend("memory", move |_| host.clone()))
}

pub async fn provider(name: &str) -> Arc<dyn Provider> {
    laravel_jit::provider(name).await.unwrap()
}

/// A JSON answer.
pub fn ok(body: Value) -> FakeResponse {
    client::response().json(body)
}

/// An answer with this status and no body.
pub fn status(code: u16) -> FakeResponse {
    client::response().status(code)
}

/// A JSON answer with this status.
pub fn answer(code: u16, body: Value) -> FakeResponse {
    client::response().status(code).json(body)
}

/// What a request is, for the routes: its method, and its URL after the host.
pub fn route_of(request: &Request) -> String {
    let url = request.url();
    let path = url
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
        .unwrap_or("/");
    format!("{} {path}", request.method())
}

/// Answer each request with the route that names it, as in `GET /orgs/acme/members?per_page=100`,
/// and anything else with `599`, so a test sees a request it didn't expect.
pub fn routes(
    routes: &[(&str, FakeResponse)],
) -> impl Fn(&Request) -> FakeResponse + Send + Sync + use<> {
    let routes: Vec<(String, FakeResponse)> = routes
        .iter()
        .map(|(route, response)| ((*route).to_owned(), response.clone()))
        .collect();
    move |request: &Request| {
        let route = route_of(request);
        routes
            .iter()
            .find(|(known, _)| *known == route)
            .map_or_else(
                || status(599).body(format!("no route for {route}")),
                |(_, response)| response.clone(),
            )
    }
}

/// The routes every request was sent to, in order.
pub fn sent(http: &client::HttpFake) -> Vec<String> {
    http.sent().iter().map(route_of).collect()
}

/// The last request sent to this route.
pub fn request(http: &client::HttpFake, route: &str) -> Request {
    http.sent()
        .into_iter()
        .rev()
        .find(|request| route_of(request) == route)
        .unwrap_or_else(|| panic!("nothing was sent to {route}: {:?}", sent(http)))
}

/// A throwaway RSA key from `openssl`, PKCS #1 from LibreSSL or PKCS #8 from OpenSSL 3, so no
/// private key sits in the repository.
pub fn rsa_key() -> String {
    let output = std::process::Command::new("openssl")
        .args(["genrsa", "2048"])
        .output()
        .expect("openssl makes the test's RSA key");
    assert!(output.status.success(), "openssl genrsa failed");
    String::from_utf8(output.stdout).unwrap()
}
