//! Races between servers, and a server that dies: several `Application`s in one process, each
//! with its own pool, clock and memory cache, sharing one database and one Git host.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};

use common::host::{API, Host, OCTOCAT};
use laravel::db;
use laravel::testing::prelude::*;
use laravel_jit::{Grant, GrantRequest, Jit, Permission, Status};

/// Several servers of one application, on a database and a Git host of their own.
struct Cluster {
    apps: Vec<Application>,
    host: Host,
    database: Database,
}

/// Where a test's database lives, to delete it afterwards.
enum Database {
    File(String),
    /// The server's URL and the database's name.
    Server(String, String),
}

static DATABASES: AtomicU64 = AtomicU64::new(0);

fn new_database() -> (String, Database) {
    let name = format!(
        "jit_{}_{}",
        std::process::id(),
        DATABASES.fetch_add(1, Ordering::Relaxed)
    );
    if let Ok(url) = std::env::var("TEST_DATABASE_URL") {
        let (server, _) = url
            .rsplit_once('/')
            .expect("TEST_DATABASE_URL names a database");
        return (
            format!("{server}/{name}"),
            Database::Server(server.to_owned(), name),
        );
    }
    let file = std::env::temp_dir().join(format!("{name}.sqlite"));
    let file = file.to_string_lossy().into_owned();
    (
        format!("sqlite://{file}?mode=rwc&journal_mode=wal&busy_timeout=20000"),
        Database::File(file),
    )
}

async fn cluster(servers: usize) -> Cluster {
    let (url, database) = new_database();
    let apps: Vec<Application> = (0..servers)
        .map(|_| {
            common::configure_committed()
                .with_envs([("DATABASE_URL", url.as_str()), ("DB_MAX_CONNECTIONS", "4")])
                .create()
        })
        .collect();
    apps[0]
        .command("migrate:fresh --force")
        .await
        .assert_successful();
    Cluster {
        apps,
        host: Host::default(),
        database,
    }
}

impl Cluster {
    /// Run `work` on server `i`, as a request to it would.
    async fn on<T>(&self, i: usize, work: impl AsyncFnOnce(Inject<Jit>) -> T) -> T {
        let app = &self.apps[i];
        app.scope(async || {
            let _http = self.host.serve();
            work(app.resolve::<Jit>().await).await
        })
        .await
    }

    /// Run `work` on every server at once.
    async fn race<T: Send + 'static>(
        &self,
        work: impl Fn(usize, Inject<Jit>) -> Pin<Box<dyn Future<Output = T> + Send>>
        + Send
        + Sync
        + Copy
        + 'static,
    ) -> Vec<T> {
        let tasks: Vec<_> = self
            .apps
            .iter()
            .enumerate()
            .map(|(i, app)| {
                let (app, host) = (app.clone(), self.host.clone());
                tokio::spawn(async move {
                    app.scope(async || {
                        let _http = host.serve();
                        let jit = app.resolve::<Jit>().await;
                        work(i, jit).await
                    })
                    .await
                })
            })
            .collect();
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.expect("a server panicked"));
        }
        results
    }

    fn travel(&self, hours: i64) {
        for app in &self.apps {
            app.travel(hours.hours());
        }
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let (server, name) = match &self.database {
            Database::File(file) => {
                for suffix in ["", "-wal", "-shm"] {
                    let _ = std::fs::remove_file(format!("{file}{suffix}"));
                }
                return;
            }
            Database::Server(server, name) => (server.clone(), name.clone()),
        };
        // On a runtime of its own, as `Drop` can't await, and from another database, as one can't
        // be dropped from inside...
        let dropped = std::thread::spawn(move || {
            let (maintenance, sql) = if server.starts_with("postgres") {
                (
                    "postgres",
                    format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"),
                )
            } else {
                ("mysql", format!("DROP DATABASE IF EXISTS `{name}`"))
            };
            let app = Application::configure()
                .for_testing(env!("CARGO_MANIFEST_DIR"))
                .with_env("DATABASE_URL", format!("{server}/{maintenance}"))
                .create();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(app.scope(async || {
                    db::default_connection()?
                        .query(db::AssertSqlSafe(sql))
                        .statement()
                        .await
                }))
        });
        if let Ok(Err(error)) = dropped.join() {
            eprintln!("couldn't drop the test database: {error}");
        }
    }
}

fn request() -> GrantRequest {
    GrantRequest::new("github", "acme")
        .repo("api")
        .user("octocat")
        .permission(Permission::Write)
        .expires_in(1.hour())
        .reason("INC-4521")
        .requester("taylor@example.com")
}

async fn grant(jit: &Jit) -> Grant {
    jit.grant(request()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn servers_ending_one_grant_at_once_end_it_once() {
    let cluster = cluster(8).await;
    cluster.on(0, async |jit| grant(&jit).await).await;
    cluster.travel(2);

    cluster
        .race(|i, jit| {
            Box::pin(async move {
                if i % 2 == 0 {
                    jit.expire().await.unwrap();
                } else {
                    jit.revoke(1, "lead").await.unwrap();
                }
            })
        })
        .await;

    assert_eq!(cluster.host.access(API, OCTOCAT), None);
    assert_eq!(
        cluster.host.count("DELETE /repos/acme/api/collaborators"),
        1
    );
    let ended = cluster
        .on(0, async |jit| {
            let audit = jit.audit(Some(1)).await.unwrap();
            audit.len()
        })
        .await;
    assert_eq!(ended, 3, "requested, applied, and ended once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn servers_granting_and_ending_at_once_leave_nothing_behind() {
    for _ in 0..3 {
        let cluster = cluster(6).await;
        // Each server grants a level of its own for the same access, and ends it, while the others
        // do the same: a level read from another's grant must never be what's put back.
        cluster
            .race(|i, jit| {
                Box::pin(async move {
                    let level =
                        [Permission::Write, Permission::Maintain, Permission::Admin][i % 3].clone();
                    let grant = jit.grant(request().permission(level)).await.unwrap();
                    jit.revoke(grant.id, "lead").await.unwrap();
                })
            })
            .await;
        assert_eq!(cluster.host.access(API, OCTOCAT), None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_dies_while_it_applies_a_grant_leaves_no_access() {
    let cluster = cluster(2).await;
    // The server dies the moment GitHub has given the access: nothing after that runs.
    cluster.host.after(|route, _| {
        assert!(!route.starts_with("PUT /repos/"), "the server died");
        None
    });
    let (app, host) = (cluster.apps[0].clone(), cluster.host.clone());
    let died = tokio::spawn(async move {
        app.scope(async || {
            let _http = host.serve();
            grant(&*app.resolve::<Jit>().await).await
        })
        .await
    });
    assert!(died.await.unwrap_err().is_panic());
    assert!(cluster.host.access(API, OCTOCAT).is_some());

    // Another server ends it once it runs out, though nothing says it was ever active.
    cluster.travel(2);
    cluster
        .on(1, async |jit| {
            // Twice, as the scheduler would: the cache's background prune can delete the dead
            // server's lapsed lock while the first run takes it over, which skips the grant.
            jit.expire().await.unwrap();
            jit.expire().await.unwrap();
            let grant = jit.find(1).await.unwrap().unwrap();
            assert_eq!(grant.status, Status::Expired);
        })
        .await;
    assert_eq!(cluster.host.access(API, OCTOCAT), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn servers_that_find_a_host_down_at_once_count_one_refusal() {
    let cluster = cluster(6).await;
    cluster.on(0, async |jit| grant(&jit).await).await;
    cluster
        .host
        .before(|route, _| route.starts_with("DELETE ").then(|| common::status(500)));
    cluster.travel(2);

    cluster
        .race(|_, jit| {
            Box::pin(async move {
                jit.expire().await.unwrap();
            })
        })
        .await;

    let grant = cluster
        .on(0, async |jit| jit.find(1).await.unwrap().unwrap())
        .await;
    assert_eq!((grant.status, grant.attempts), (Status::Active, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_while_others_expire_it_is_done_or_says_it_isnt() {
    for _ in 0..3 {
        let cluster = cluster(6).await;
        cluster.host.give(API, OCTOCAT, "read");
        cluster.on(0, async |jit| grant(&jit).await).await;
        cluster.travel(2);

        cluster
            .race(|i, jit| {
                Box::pin(async move {
                    if i % 2 == 0 {
                        jit.expire().await.unwrap();
                    } else {
                        match jit.revoke_and_remove(1, "lead").await {
                            Ok(grant) => assert!(grant.remove_prior),
                            Err(error) => assert_eq!(error.status().as_u16(), 409, "{error}"),
                        }
                    }
                })
            })
            .await;

        // Whoever came first ended it, and the grant says which.
        let grant = cluster
            .on(0, async |jit| jit.find(1).await.unwrap().unwrap())
            .await;
        let left = if grant.remove_prior {
            (Status::Revoked, None)
        } else {
            (Status::Expired, Some("read".to_owned()))
        };
        assert_eq!((grant.status, cluster.host.access(API, OCTOCAT)), left);
        assert_eq!(grant.prior, left.1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_one_grant_while_others_come_and_go_leaves_nothing_behind() {
    for _ in 0..3 {
        let cluster = cluster(6).await;
        cluster.host.give(API, OCTOCAT, "read");
        cluster.on(0, async |jit| grant(&jit).await).await;

        cluster
            .race(|i, jit| {
                Box::pin(async move {
                    if i == 0 {
                        jit.revoke_and_remove(1, "lead").await.unwrap();
                        return;
                    }
                    let level = [Permission::Maintain, Permission::Admin][i % 2].clone();
                    let grant = jit.grant(request().permission(level)).await.unwrap();
                    jit.revoke(grant.id, "lead").await.unwrap();
                })
            })
            .await;

        // Read what they had before is gone for every grant, whichever ended last, and no level a
        // grant gave is left.
        assert_eq!(cluster.host.access(API, OCTOCAT), None);
    }
}
