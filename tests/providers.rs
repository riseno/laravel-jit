//! What every built-in provider shares: refusals as typed errors, and credentials that stay out
//! of every span and log line, through each provider's calls and a GitHub App's token exchange.

mod common;

use std::cell::RefCell;
use std::io;
use std::sync::{Arc, Mutex, Once, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{answer, ok, provider, routes, rsa_key, status};
use laravel::http::{Method, client};
use laravel::testing::prelude::*;
use laravel_jit::{
    Error, GitLabConfig, GrantRequest, Invitee, Jit, Permission, Provider, Subject, TeamRole,
    TeamSpec,
};
use tracing_subscriber::fmt::format::FmtSpan;

#[laravel::test(app = common::create)]
async fn refusals_are_typed_errors_on_every_provider(_app: Application) {
    for (name, host) in [
        ("github", "api.github.com/*"),
        ("gitlab", "gitlab.test/*"),
        ("bitbucket", "api.bitbucket.org/*"),
    ] {
        let body = |message: &str| match name {
            "bitbucket" => json!({ "type": "error", "error": { "message": message } }),
            _ => json!({ "message": message }),
        };
        let mut answers = client::sequence();
        for (code, message) in [
            (401, "Bad credentials"),
            (403, "Resource not accessible by integration"),
            (404, "Not Found"),
            (409, "Conflict"),
            (422, "Validation Failed"),
        ] {
            answers = answers.push(answer(code, body(message)));
        }
        let _http = client::fake().with(host, answers).prevent_stray_requests();
        let provider = provider(name).await;

        let mut errors = Vec::new();
        for _ in 0..5 {
            errors.push(provider.members("acme").await.unwrap_err());
        }

        let [unauthorized, forbidden, missing, conflict, rejected]: [Error; 5] =
            errors.try_into().unwrap();
        assert!(
            matches!(&unauthorized, Error::Unauthorized { provider, message } if provider == name && message == "Bad credentials"),
            "{unauthorized:?}"
        );
        assert!(
            matches!(&forbidden, Error::Forbidden { message, .. } if message == "Resource not accessible by integration"),
            "{forbidden:?}"
        );
        assert!(matches!(&missing, Error::NotFound { .. }), "{missing:?}");
        assert!(matches!(&conflict, Error::Conflict { .. }), "{conflict:?}");
        assert!(matches!(&rejected, Error::Rejected { .. }), "{rejected:?}");
        assert_eq!(
            unauthorized.to_string(),
            format!(
                "{name} didn't accept the credentials (401): Bad credentials. Check the token, API token or App key, and replace it if it expired or was revoked"
            )
        );
        // ...each says what it was, and responds with a status that fits.
        for (error, code, responds) in [
            (unauthorized, 401, 502),
            (forbidden, 403, 502),
            (missing, 404, 404),
            (conflict, 409, 409),
            (rejected, 422, 422),
        ] {
            assert!(error.is_status(code), "{error:?}");
            assert!(error.to_string().contains(&format!("({code})")), "{error}");
            assert_eq!(laravel::Error::from(error).status().as_u16(), responds);
        }
    }
}

/// Every span and log line, at every level, as text.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

thread_local! {
    static CAPTURE: RefCell<Option<Captured>> = const { RefCell::new(None) };
}

/// Writes to the capture of the thread that writes, if it started one.
struct ThisThread;

impl io::Write for ThisThread {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        CAPTURE.with_borrow(|captured| {
            if let Some(Captured(buffer)) = captured {
                buffer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(bytes);
            }
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Captured {
    /// Capture what this test's thread traces and logs from now on. One subscriber takes
    /// everything for every test, so no callsite is ever cached as one nobody wants, as a
    /// subscriber of one thread's would race the others' tests to.
    fn start() -> Self {
        static SUBSCRIBER: Once = Once::new();
        SUBSCRIBER.call_once(|| {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_span_events(FmtSpan::FULL)
                .with_ansi(false)
                .with_writer(|| ThisThread)
                .init();
        });
        let captured = Self::default();
        CAPTURE.set(Some(captured.clone()));
        captured
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

/// Fail on the lines of `text` that hold a secret.
fn assert_kept_out(text: &str, secrets: &[String]) {
    for secret in secrets {
        let leaked: Vec<&str> = text
            .lines()
            .filter(|line| line.contains(secret.as_str()))
            .collect();
        assert!(
            leaked.is_empty(),
            "`{secret}` leaked:\n{}",
            leaked.join("\n")
        );
    }
}

/// What each call answers or fails with, as an application would log it.
fn outcome<T: std::fmt::Debug>(result: laravel_jit::Result<T>) -> String {
    match result {
        Ok(value) => format!("{value:?}"),
        Err(error) => format!("{error} {error:?}"),
    }
}

/// The calls each provider makes for its operations, some of which fail.
async fn exercise(provider: &dyn Provider) -> Vec<String> {
    let octocat = Subject::User("octocat".into());
    let invitee = Invitee::Email("taylor@example.com".into());
    vec![
        outcome(provider.members("acme").await),
        outcome(provider.teams("acme").await),
        outcome(
            provider
                .create_team("acme", &TeamSpec::new("On-call"))
                .await,
        ),
        outcome(
            provider
                .add_team_member("acme", "oncall", "octocat", TeamRole::Member)
                .await,
        ),
        outcome(provider.invite("acme", &invitee, &Permission::Write).await),
        outcome(provider.pending_invitations("acme").await),
        outcome(
            provider
                .cancel_invitation("acme", "taylor@example.com")
                .await,
        ),
        outcome(provider.repo_access("acme", "api").await),
        outcome(
            provider
                .grant_repo("acme", "api", &octocat, &Permission::Write)
                .await,
        ),
        outcome(provider.revoke_repo("acme", "api", &octocat).await),
        outcome(provider.effective_access("acme", "api", "octocat").await),
        outcome(provider.find_user("acme", "taylor@example.com").await),
        outcome(provider.health("acme").await),
        outcome(provider.repositories("acme", None).await),
        outcome(provider.projects("acme", None).await),
        outcome(provider.all_repositories(None).await),
        outcome(provider.all_groups(None).await),
        outcome(
            provider
                .add_member("acme", "octocat", &Permission::Read, None)
                .await,
        ),
        outcome(
            provider
                .invite_to_teams("acme", &invitee, &Permission::Read, &["oncall"])
                .await,
        ),
        outcome(
            provider
                .repo_invitation("acme", "api", "1", "octocat")
                .await,
        ),
        outcome(provider.team_members("acme", "developers").await),
        outcome(provider.failed_invitations("acme").await),
        outcome(
            provider
                .invite_to_repo("acme", "api", &invitee, &Permission::Read, None)
                .await,
        ),
        outcome(provider.repo_invitations("acme", "api").await),
        outcome(
            provider
                .cancel_repo_invitation("acme", "api", "taylor@example.com")
                .await,
        ),
        outcome(provider.custom_roles("acme").await),
        outcome(provider.role_permissions("acme").await),
        outcome(provider.rotate_token(None, None).await),
    ]
}

const GITHUB_TOKEN: &str = "ghp_leakcheckGitHubToken0123456789";
const GITLAB_TOKEN: &str = "glpat-leakcheckGitLabToken01234";
const BITBUCKET_API_TOKEN: &str = "ATATT3xleakcheckBitbucketApiToken0123";

fn with_tokens() -> Application {
    common::configure()
        .with_envs([
            ("GITHUB_TOKEN", GITHUB_TOKEN),
            ("GITLAB_TOKEN", GITLAB_TOKEN),
            ("BITBUCKET_EMAIL", "ops@example.com"),
            ("BITBUCKET_API_TOKEN", BITBUCKET_API_TOKEN),
        ])
        .create()
}

#[laravel::test(app = with_tokens)]
async fn tokens_stay_out_of_every_span_and_log_line(app: Application) {
    let captured = Captured::start();
    let _http = client::fake()
        .with(
            "api.github.com/repos/acme/api/collaborators/octocat",
            |request: &client::Request| match *request.method() {
                Method::DELETE => answer(500, json!({ "message": "Server Error" })),
                _ => status(204),
            },
        )
        .with(
            "*",
            routes(&[
                (
                    "GET /orgs/acme/members?per_page=100",
                    ok(json!([{ "id": 1, "login": "taylor" }])),
                ),
                (
                    "GET /orgs/acme/teams?per_page=100",
                    status(401).body(r#"{"message":"Bad credentials"}"#),
                ),
                (
                    "GET /repos/acme/api/collaborators?affiliation=direct&per_page=100",
                    ok(json!([])),
                ),
                ("GET /repos/acme/api/teams?per_page=100", ok(json!([]))),
                (
                    "GET /api/v4/groups/acme/members?per_page=100",
                    ok(json!([])),
                ),
                (
                    "GET /api/v4/users?username=octocat",
                    ok(json!([{ "id": 12 }])),
                ),
                (
                    "POST /api/v4/projects/acme%2Fapi/members",
                    answer(403, json!({ "message": "403 Forbidden" })),
                ),
                (
                    "GET /2.0/workspaces/acme/members?pagelen=100",
                    ok(json!({ "values": [] })),
                ),
                (
                    "GET /2.0/repositories/acme/api/permissions-config/users?pagelen=100",
                    status(401),
                ),
            ]),
        );
    let mut seen = Vec::new();
    for name in ["github", "gitlab", "bitbucket"] {
        seen.extend(exercise(&*provider(name).await).await);
    }
    // ...and the same calls with credentials passed at runtime...
    let jit = app.resolve::<Jit>().await;
    let tenant = jit
        .build(GitLabConfig::token(TENANT_TOKEN).url("https://gitlab.test"))
        .unwrap();
    seen.extend(exercise(&*tenant).await);
    // A grant whose access the provider refuses to end, which the expiry run logs...
    jit.grant(
        GrantRequest::new("github", "acme")
            .repo("api")
            .user("octocat")
            .permission(Permission::Write)
            .reason("INC-4521")
            .requester("taylor@example.com"),
    )
    .await
    .unwrap();
    app.travel(2.hours());
    let expiry = jit.expire().await.unwrap();
    assert_eq!(expiry.failed.len(), 1);

    let text = captured.text();
    // The capture saw the requests and the expiry run's warning...
    assert!(text.contains("http_client"), "{text}");
    assert!(text.contains("couldn't be ended"), "{text}");
    let basic = STANDARD.encode(format!("ops@example.com:{BITBUCKET_API_TOKEN}"));
    let secrets = [
        GITHUB_TOKEN,
        GITLAB_TOKEN,
        TENANT_TOKEN,
        BITBUCKET_API_TOKEN,
        &basic,
    ]
    .map(str::to_owned);
    assert_kept_out(&text, &secrets);
    assert_kept_out(&seen.join("\n"), &secrets);
    let audit = format!(
        "{:?} {:?}",
        jit.audit(None).await.unwrap(),
        jit.grants(&[]).await.unwrap()
    );
    assert_kept_out(&audit, &secrets);
}

const TENANT_TOKEN: &str = "glpat-leakcheckTenantToken";
const INSTALLATION_TOKEN: &str = "ghs_leakcheckInstallationToken0123";
const UNREADABLE_TOKEN: &str = "ghs_leakcheckUnreadableToken01234";
const CONSUMER_SECRET: &str = "leakcheckBitbucketConsumerSecret";
const CONSUMER_TOKEN: &str = "leakcheckBitbucketAccessToken0123";

#[laravel::test]
async fn an_apps_key_jwt_and_tokens_stay_out_of_every_span_and_log_line() {
    let pem = rsa_key();
    let app = common::configure()
        .with_envs([
            ("GITHUB_TOKEN", String::new()),
            ("GITHUB_APP_ID", "123456".to_owned()),
            ("GITHUB_APP_PRIVATE_KEY", pem.replace('\n', "\\n")),
            ("BITBUCKET_EMAIL", String::new()),
            ("BITBUCKET_CONSUMER_KEY", "consumer".to_owned()),
            ("BITBUCKET_CONSUMER_SECRET", CONSUMER_SECRET.to_owned()),
        ])
        .create();
    app.scope(async || {
        let captured = Captured::start();
        let expires_at = laravel::now().timestamp().checked_add(1.hour()).unwrap();
        let http = client::fake()
            .with(
                "api.github.com/app/installations/77/access_tokens",
                client::sequence()
                    .push(answer(
                        201,
                        json!({ "token": INSTALLATION_TOKEN, "expires_at": expires_at }),
                    ))
                    // An answer the provider can't read, such as one in a shape GitHub changed...
                    .push(answer(
                        201,
                        json!({ "token": UNREADABLE_TOKEN, "expires_at": "in an hour" }),
                    )),
            )
            .with(
                "bitbucket.org/site/oauth2/access_token",
                client::sequence()
                    .push(ok(
                        json!({ "access_token": CONSUMER_TOKEN, "expires_in": "two hours" }),
                    ))
                    .push(ok(
                        json!({ "access_token": CONSUMER_TOKEN, "expires_in": 7200 }),
                    )),
            )
            .with(
                "*",
                routes(&[
                    ("GET /orgs/acme/installation", ok(json!({ "id": 77 }))),
                    ("GET /orgs/acme/members?per_page=100", ok(json!([]))),
                    (
                        "GET /repos/acme/api/collaborators?affiliation=direct&per_page=100",
                        ok(json!([])),
                    ),
                    ("GET /repos/acme/api/teams?per_page=100", ok(json!([]))),
                    ("PUT /repos/acme/api/collaborators/octocat", status(204)),
                    (
                        "GET /2.0/workspaces/acme/members?pagelen=100",
                        ok(json!({ "values": [] })),
                    ),
                ]),
            );
        let (github, bitbucket) = (provider("github").await, provider("bitbucket").await);
        let jit = app.resolve::<Jit>().await;

        let mut seen = exercise(&*github).await;
        jit.grant(
            GrantRequest::new("github", "acme")
                .repo("api")
                .user("octocat")
                .permission(Permission::Write)
                .reason("INC-4521")
                .requester("taylor@example.com"),
        )
        .await
        .unwrap();
        // The installation token runs out, and the one that replaces it can't be read...
        app.travel(2.hours());
        let expiry = jit.expire().await.unwrap();
        assert_eq!(expiry.failed.len(), 1);
        seen.push(expiry.failed[0].1.clone());
        seen.push(outcome(bitbucket.members("acme").await));
        seen.extend(exercise(&*bitbucket).await);

        let text = captured.text();
        assert!(
            text.contains("Issued a GitHub App installation token"),
            "{text}"
        );
        // Both unreadable answers failed, without their bodies...
        let unreadable = seen
            .iter()
            .filter(|line| line.contains("its answer can't be read"))
            .count();
        assert_eq!(unreadable, 2, "{seen:#?}");
        let jwts: Vec<String> = http
            .sent()
            .iter()
            .filter(|request| {
                request.url().contains("/app/installations/")
                    || request.url().contains("/installation")
            })
            .filter_map(|request| {
                request
                    .header("authorization")?
                    .strip_prefix("Bearer ")
                    .map(str::to_owned)
            })
            .collect();
        assert!(!jwts.is_empty());
        let key_lines = pem
            .lines()
            .filter(|line| !line.starts_with("-----") && line.len() > 16)
            .map(str::to_owned);
        let consumer = STANDARD.encode(format!("consumer:{CONSUMER_SECRET}"));
        let secrets: Vec<String> = [
            INSTALLATION_TOKEN,
            UNREADABLE_TOKEN,
            CONSUMER_SECRET,
            CONSUMER_TOKEN,
            &consumer,
        ]
        .map(str::to_owned)
        .into_iter()
        .chain(jwts)
        .chain(key_lines)
        .collect();
        assert_kept_out(&text, &secrets);
        assert_kept_out(&seen.join("\n"), &secrets);
        let audit = format!(
            "{:?} {:?}",
            jit.audit(None).await.unwrap(),
            jit.grants(&[]).await.unwrap()
        );
        assert_kept_out(&audit, &secrets);
    })
    .await;
}
