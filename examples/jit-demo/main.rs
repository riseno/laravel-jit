//! Just-in-time access with a provider of your own, as the README's "Trying it out" runs it.
//!
//! [`Memory`] is a Git host that lives in memory, registered as `memory` beside the built-in
//! providers. `jit:demo` grants `octocat` write access to `acme/api` for a few seconds, waits for
//! it to run out, ends it as the scheduler would, and prints the audit log. Nothing leaves your
//! machine: SQLite in `jit-demo.sqlite` keeps the grants.

mod memory;

use std::process::ExitCode;

use laravel::console::{Console, clap};
use laravel::container::Inject;
use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;
use laravel_jit::{GrantRequest, Jit, JitServiceProvider, Permission, Subject};

use crate::memory::Memory;

fn main() -> ExitCode {
    configure().run()
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_envs([
            ("APP_ENV", "local"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite:jit-demo.sqlite?mode=rwc"),
        ])
        .with_providers(|providers| {
            providers.add(JitServiceProvider::new().extend("memory", |_config| Memory::default()));
        })
        .with_commands(|commands, _| {
            commands.add::<Demo>();
        })
}

/// Grant write access for a few seconds, let it run out, and print what happened.
#[derive(clap::Parser)]
#[command(name = "jit:demo")]
struct Demo {
    /// How many seconds the grant lasts.
    #[arg(long, default_value_t = 3)]
    seconds: i64,
}

#[laravel::console::command]
impl Demo {
    async fn handle(self, console: &mut Console, jit: Inject<Jit>) -> laravel::Result<()> {
        let host = jit.provider("memory")?;
        let grant = jit
            .grant(
                GrantRequest::new("memory", "acme")
                    .repo("api")
                    .user("octocat")
                    .permission(Permission::Write)
                    .expires_in(self.seconds.seconds())
                    .reason("Trying laravel-jit")
                    .requester("you@example.com"),
            )
            .await?;
        console.success(format!(
            "Grant {} gives {} {} on acme/api until {}.",
            grant.id,
            grant.subject,
            grant.access(),
            grant
                .expires_at
                .map_or_else(|| "it's revoked".to_owned(), |at| at.to_string())
        ));
        print_access(console, &*host).await?;

        console.info(format!(
            "Waiting {} seconds for it to run out...",
            self.seconds
        ));
        laravel::task::sleep((self.seconds + 1).seconds()).await;
        let expiry = jit.expire().await?;
        console.success(format!("{} grant ended.", expiry.expired.len()));
        print_access(console, &*host).await?;

        console.table(
            ["Action", "Actor", "Before", "After"],
            jit.audit(Some(grant.id)).await?.iter().map(|entry| {
                [
                    entry.action.to_string(),
                    entry.actor.clone(),
                    entry.before.clone().unwrap_or_default(),
                    entry.after.clone().unwrap_or_default(),
                ]
            }),
        );
        Ok(())
    }
}

async fn print_access(
    console: &mut Console,
    host: &dyn laravel_jit::Provider,
) -> laravel::Result<()> {
    let access = host.repo_access("acme", "api").await?;
    let octocat = access
        .iter()
        .find(|access| access.subject.is(&Subject::User("octocat".into())))
        .map_or_else(
            || "nothing".to_owned(),
            |access| access.permission.to_string(),
        );
    console.line(format!("octocat has {octocat} on acme/api."));
    Ok(())
}
