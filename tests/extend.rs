//! Third-party providers: registered with the service provider, from configuration, or on the
//! manager while the application runs, and found by name like the built-in ones.

mod common;

use common::Memory;
use laravel::config::Section;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{
    Error, Jit, JitServiceProvider, Member, Operation, Permission, Provider, Result, Subject,
    async_trait,
};
use serde_json::Value;

// The README's provider, as it is there...

#[derive(Clone, Section)]
pub struct GiteaConfig {
    #[env("GITEA_URL", default = "https://gitea.example.com")]
    pub url: String,
    #[env("GITEA_TOKEN")]
    pub token: Option<String>,
}

pub struct Gitea {
    config: GiteaConfig,
}

#[async_trait]
impl Provider for Gitea {
    fn name(&self) -> &str {
        "gitea"
    }

    fn capabilities(&self) -> &[Operation] {
        &[Operation::Members]
    }

    async fn members(&self, org: &str) -> Result<Vec<Member>> {
        let members: Vec<Value> =
            client::get(format!("{}/api/v1/orgs/{{org}}/members", self.config.url))
                .url_parameters([("org", org)])
                .token(self.config.token.as_deref().unwrap_or_default())
                .ensure_successful()
                .await
                .and_then(|response| response.json())
                .map_err(|source| laravel_jit::Error::Http {
                    provider: "gitea".into(),
                    source,
                })?;
        Ok(members
            .iter()
            .map(|member| Member {
                id: member["id"].to_string(),
                username: member["login"].as_str().unwrap_or_default().to_owned(),
                name: None,
                role: None,
            })
            .collect())
    }
}

fn with_gitea() -> Application {
    common::configure_with(JitServiceProvider::new().extend("gitea", |config| Gitea {
        config: config.section::<GiteaConfig>().clone(),
    }))
    // An application's own sections load by themselves; a test crate's need discovering...
    .with_config(|config, env| {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    })
    .with_envs([
        ("GITEA_URL", "https://git.acme.test"),
        ("GITEA_TOKEN", "gitea-token"),
    ])
    .create()
}

#[laravel::test(app = with_gitea)]
async fn a_registered_provider_is_found_by_name_with_its_configuration(app: Application) {
    let http = client::fake().with(
        "git.acme.test/api/v1/orgs/acme/members",
        json!([{ "id": 1, "login": "taylor" }]),
    );
    let gitea = laravel_jit::provider("gitea").await.unwrap();
    let members = gitea.members("acme").await.unwrap();
    assert_eq!(members[0].username, "taylor");
    http.assert_sent(|request| request.has_header("authorization", "Bearer gitea-token"));

    // The built-in providers are still there, beside it...
    let jit = app.resolve::<Jit>().await;
    let names: Vec<String> = jit.providers().into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["bitbucket", "gitea", "github", "gitlab"]);
}

#[laravel::test(app = with_gitea)]
async fn what_a_provider_doesnt_implement_is_unsupported(_app: Application) {
    let gitea = laravel_jit::provider("gitea").await.unwrap();

    let error = gitea
        .grant_repo(
            "acme",
            "api",
            &Subject::User("taylor".into()),
            &Permission::Write,
        )
        .await
        .unwrap_err();

    assert!(
        matches!(
            &error,
            Error::Unsupported { provider, operation: Operation::GrantRepo } if provider == "gitea"
        ),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "gitea doesn't support grant_repo: check `Provider::supports` or `jit:capabilities gitea` first, and make this change on the host itself"
    );
    assert!(!gitea.supports(Operation::GrantRepo));
}

#[laravel::test(app = common::create)]
async fn providers_can_be_added_while_the_application_runs(app: Application) {
    let jit = app.resolve::<Jit>().await;
    let host = Memory::default();

    // Replacing a built-in one, too...
    jit.extend("github", host.clone());

    let github = jit.provider("github").unwrap();
    assert_eq!(github.name(), "memory");
    github
        .grant_repo(
            "acme",
            "api",
            &Subject::User("taylor".into()),
            &Permission::Write,
        )
        .await
        .unwrap();
    assert_eq!(host.repo_access("acme", "api").await.unwrap().len(), 1);
}

#[laravel::test(app = common::create)]
async fn an_unknown_provider_is_an_error(_app: Application) {
    let Err(error) = laravel_jit::provider("sourcehut").await else {
        panic!("sourcehut isn't registered");
    };
    assert_eq!(error.status(), 404);
    assert!(error.to_string().contains("`sourcehut`"), "{error}");
}
