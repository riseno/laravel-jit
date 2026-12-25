//! Grants with no expiry, grants of several days, ending one by removing the access rather than
//! putting back what was there, and a provider used without grants at all.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::Memory;
use laravel::testing::prelude::*;
use laravel_jit::{
    Error, Grant, GrantRequest, Jit, JitServiceProvider, Operation, Permission, Provider, Receipt,
    RepoAccess, Result, Status, Subject, async_trait,
};

/// The in-memory host, which refuses changes while `down`.
#[derive(Clone, Default)]
struct Flaky {
    host: Memory,
    down: Arc<AtomicBool>,
}

impl Flaky {
    fn up(&self) -> Result<()> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::Invalid("the host is down".into()));
        }
        Ok(())
    }
}

#[async_trait]
impl Provider for Flaky {
    fn name(&self) -> &str {
        "flaky"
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
        self.up()?;
        self.host.grant_repo(org, repo, subject, permission).await
    }

    async fn revoke_repo(&self, org: &str, repo: &str, subject: &Subject) -> Result<Receipt> {
        self.up()?;
        self.host.revoke_repo(org, repo, subject).await
    }
}

fn app_with(envs: &[(&str, &str)], host: &Memory) -> Application {
    common::with_memory(host)
        .with_envs(envs.iter().copied())
        .create()
}

fn forever_app() -> (Application, Memory) {
    let host = Memory::default();
    (app_with(&[("JIT_ALLOW_FOREVER", "true")], &host), host)
}

fn request() -> GrantRequest {
    GrantRequest::new("memory", "acme")
        .repo("api")
        .user("octocat")
        .permission(Permission::Write)
        .reason("INC-1")
        .requester("taylor@example.com")
}

fn octocat() -> Subject {
    Subject::User("octocat".into())
}

async fn access(host: &Memory) -> Option<Permission> {
    let listed = host.repo_access("acme", "api").await.unwrap();
    listed
        .into_iter()
        .find(|access| access.subject.is(&octocat()))
        .map(|access| access.permission)
}

async fn give(host: &Memory, permission: Permission) {
    host.grant_repo("acme", "api", &octocat(), &permission)
        .await
        .unwrap();
}

async fn refused(jit: &Jit, request: GrantRequest) {
    let error = jit.grant(request).await.unwrap_err();
    assert!(
        error.to_string().contains("expir") || error.to_string().contains("FOREVER"),
        "{error}"
    );
    assert!(jit.grants(&[]).await.unwrap().is_empty());
}

#[laravel::test]
async fn forever_is_off_unless_the_app_allows_it() {
    let host = Memory::default();
    let app = app_with(&[], &host);
    app.scope(async || {
        let jit = app.resolve::<Jit>().await;
        refused(&jit, request().forever()).await;
        assert_eq!(access(&host).await, None);
    })
    .await;
}

#[laravel::test]
async fn a_grant_forever_stays_until_its_revoked() {
    let (app, host) = forever_app();
    app.scope(async || {
        let jit = app.resolve::<Jit>().await;
        refused(&jit, request().forever().expires_in(1.hour())).await;

        let grant = jit.grant(request().forever()).await.unwrap();
        assert_eq!((grant.status, grant.expires_at), (Status::Active, None));

        app.travel(3650.hours());
        assert!(jit.expire().await.unwrap().expired.is_empty());
        assert!(jit.reconcile().await.unwrap().is_empty());
        assert_eq!(access(&host).await, Some(Permission::Write));

        // A shorter grant beside it leaves what it gives...
        let short = jit
            .grant(request().permission(Permission::Admin))
            .await
            .unwrap();
        app.travel(2.hours());
        assert_eq!(jit.expire().await.unwrap().expired[0].id, short.id);
        assert_eq!(access(&host).await, Some(Permission::Write));

        jit.revoke(grant.id, "taylor").await.unwrap();
        assert_eq!(access(&host).await, None);
    })
    .await;
}

#[laravel::test]
async fn a_grant_of_days_needs_only_a_longer_maximum() {
    let host = Memory::default();
    let app = app_with(&[("JIT_MAX_DURATION", "43200")], &host);
    app.scope(async || {
        let jit = app.resolve::<Jit>().await;
        refused(&jit, request().expires_in(31.days())).await;
        refused(&jit, request().forever()).await;

        let grant = jit.grant(request().expires_in(7.days())).await.unwrap();
        app.travel(167.hours());
        assert!(jit.expire().await.unwrap().expired.is_empty());
        app.travel(2.hours());
        assert_eq!(jit.expire().await.unwrap().expired[0].id, grant.id);
        assert_eq!(access(&host).await, None);
    })
    .await;
}

/// A grant over access they had already.
async fn over(host: &Memory, jit: &Jit, had: Permission, wanted: Permission) -> Grant {
    give(host, had).await;
    jit.grant(request().permission(wanted)).await.unwrap()
}

#[laravel::test]
async fn revoking_restores_and_removing_doesnt() {
    let (app, host) = forever_app();
    app.scope(async || {
        let jit = app.resolve::<Jit>().await;

        let grant = over(&host, &jit, Permission::Read, Permission::Write).await;
        jit.revoke(grant.id, "taylor").await.unwrap();
        assert_eq!(access(&host).await, Some(Permission::Read));

        let grant = over(&host, &jit, Permission::Read, Permission::Write).await;
        let ended = jit.revoke_and_remove(grant.id, "taylor").await.unwrap();
        assert_eq!(ended.status, Status::Revoked);
        assert!(ended.remove_prior);
        assert_eq!(access(&host).await, None);
        assert!(jit.reconcile().await.unwrap().is_empty());

        // Even access they had already, which the grant didn't change...
        let grant = over(&host, &jit, Permission::Admin, Permission::Write).await;
        assert!(grant.preexisting);
        jit.revoke_and_remove(grant.id, "taylor").await.unwrap();
        assert_eq!(access(&host).await, None);
    })
    .await;
}

#[laravel::test]
async fn removing_a_grant_that_ended_already_is_a_conflict() {
    let (app, host) = forever_app();
    app.scope(async || {
        let jit = app.resolve::<Jit>().await;
        let grant = over(&host, &jit, Permission::Read, Permission::Write).await;
        jit.revoke(grant.id, "taylor").await.unwrap();
        let error = jit.revoke_and_remove(grant.id, "taylor").await;
        let error = error.unwrap_err();
        assert_eq!(error.status().as_u16(), 409, "{error}");
        assert_eq!(access(&host).await, Some(Permission::Read));

        // One that was removed already is as it was asked to be...
        let grant = over(&host, &jit, Permission::Read, Permission::Write).await;
        jit.revoke_and_remove(grant.id, "taylor").await.unwrap();
        let again = jit.revoke_and_remove(grant.id, "taylor").await.unwrap();
        assert!(again.remove_prior);
    })
    .await;
}

#[laravel::test(app = common::create)]
async fn the_fake_refuses_the_same(app: Application) {
    let jit = app.resolve::<Jit>().await;
    let fake = jit.fake();
    let request = || GrantRequest {
        provider: "gitlab".into(),
        ..request()
    };
    let grant = jit.grant(request()).await.unwrap();
    jit.revoke(grant.id, "taylor").await.unwrap();
    let error = jit.revoke_and_remove(grant.id, "taylor").await;
    assert_eq!(error.unwrap_err().status().as_u16(), 409);

    let gitlab = jit.provider("gitlab").unwrap();
    gitlab
        .grant_repo("acme", "api", &octocat(), &Permission::Maintain)
        .await
        .unwrap();
    let before = fake.calls().len();
    let custom = request().permission(Permission::Native("developer:7".into()));
    let error = jit.grant(custom).await.unwrap_err();
    assert!(error.to_string().contains("less access"), "{error}");
    assert!(
        fake.calls()[before..]
            .iter()
            .all(|call| call.operation != Operation::GrantRepo)
    );
}

#[laravel::test]
async fn removing_keeps_what_their_other_grants_give_and_nothing_before_them() {
    let (app, host) = forever_app();
    app.scope(async || {
        let jit = app.resolve::<Jit>().await;
        for (had, first, second, left) in [
            (
                Permission::Read,
                Permission::Write,
                Permission::Admin,
                Permission::Write,
            ),
            (
                Permission::Admin,
                Permission::Write,
                Permission::Write,
                Permission::Write,
            ),
        ] {
            let kept = over(&host, &jit, had, first).await;
            let removed = jit.grant(request().permission(second)).await.unwrap();
            jit.revoke_and_remove(removed.id, "taylor").await.unwrap();
            assert_eq!(access(&host).await, Some(left));

            // ...and ending the other puts back nothing.
            jit.revoke(kept.id, "taylor").await.unwrap();
            assert_eq!(access(&host).await, None);
        }
    })
    .await;
}

#[laravel::test]
async fn a_removal_the_host_refuses_is_still_a_removal_later() {
    let flaky = Flaky::default();
    let shared = flaky.clone();
    let app =
        common::configure_with(JitServiceProvider::new().extend("flaky", move |_| shared.clone()))
            .create();
    app.scope(async || {
        let jit = app.resolve::<Jit>().await;
        let host = &flaky.host;
        give(host, Permission::Read).await;
        let request = GrantRequest {
            provider: "flaky".into(),
            ..request().permission(Permission::Write)
        };
        let grant = jit.grant(request).await.unwrap();

        flaky.down.store(true, Ordering::SeqCst);
        let refusal = jit.revoke_and_remove(grant.id, "taylor").await;
        assert!(refusal.is_err());
        let stuck = jit.find(grant.id).await.unwrap().unwrap();
        assert_eq!((stuck.status, stuck.attempts), (Status::Active, 1));
        assert_eq!(access(host).await, Some(Permission::Write));

        // The next try, when it runs out, removes too...
        flaky.down.store(false, Ordering::SeqCst);
        app.travel(2.hours());
        assert_eq!(jit.expire().await.unwrap().expired[0].id, grant.id);
        assert_eq!(access(host).await, None);
    })
    .await;
}

/// An application with its own record of who has what calls the provider itself: nothing is
/// stored, and nothing is ended for it.
#[laravel::test(app = common::create)]
async fn a_provider_works_without_grants(app: Application) {
    let http = laravel::http::client::fake().with("*", 204);
    let jit = app.resolve::<Jit>().await;
    jit.provider("github")
        .unwrap()
        .grant_repo("acme", "api", &octocat(), &Permission::Write)
        .await
        .unwrap();

    // The write, after reading what was there, for the receipt's `already`...
    http.assert_sent_count(2);
    assert!(jit.grants(&[]).await.unwrap().is_empty());
    assert!(jit.audit(None).await.unwrap().is_empty());
}
