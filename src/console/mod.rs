use laravel::console::{Console, clap};
use laravel::container::{Inject, Registrar};

use crate::{Invitee, Jit, Operation, Permission};

pub(crate) fn register(app: &mut Registrar) {
    app.commands()
        .add::<InviteCommand>()
        .add::<CapabilitiesCommand>();
    #[cfg(feature = "database")]
    app.commands()
        .add::<grants::GrantCommand>()
        .add::<grants::RevokeCommand>()
        .add::<grants::ExpireCommand>()
        .add::<grants::ListCommand>()
        .add::<grants::ReconcileCommand>();
}

/// Invite someone to an organization.
#[derive(clap::Parser)]
#[command(name = "jit:invite")]
pub struct InviteCommand {
    /// The provider, as in `github`.
    provider: String,
    /// The organization, group or workspace.
    org: String,
    /// An email address, a username, or a numeric user ID.
    invitee: String,
    /// Their role: `read`, `write`, `admin`, or the provider's own.
    #[arg(long, default_value = "write")]
    role: String,
    /// Who the audit log says invited them.
    #[arg(long, default_value = "console")]
    actor: String,
}

#[laravel::console::command]
impl InviteCommand {
    async fn handle(self, console: &mut Console, jit: Inject<Jit>) -> laravel::Result<()> {
        let invitee = Invitee::parse(&self.invitee);
        let invitation = jit
            .invite(
                &self.provider,
                &self.org,
                &invitee,
                &Permission::from(self.role.as_str()),
                &self.actor,
            )
            .await?;
        match invitation {
            None => console.info(format!(
                "Dry run: {invitee} would be invited to {}.",
                self.org
            )),
            Some(invitation) if invitation.id.is_none() => {
                console.info(format!(
                    "{invitee} is in {} now, or had an invitation already.",
                    self.org
                ));
            }
            Some(_) => console.success(format!("Invited {invitee} to {}.", self.org)),
        }
        Ok(())
    }
}

/// Show what each provider supports.
#[derive(clap::Parser)]
#[command(name = "jit:capabilities")]
pub struct CapabilitiesCommand {
    /// Only this provider.
    provider: Option<String>,
}

#[laravel::console::command]
impl CapabilitiesCommand {
    async fn handle(self, console: &mut Console, jit: Inject<Jit>) -> laravel::Result<()> {
        let providers = match &self.provider {
            Some(name) => vec![(name.clone(), jit.provider(name)?)],
            None => jit.providers(),
        };
        console.table(
            ["Operation", "Supported", "Unsupported"],
            Operation::ALL.iter().map(|operation| {
                let (yes, no): (Vec<_>, Vec<_>) = providers
                    .iter()
                    .partition(|(_, provider)| provider.supports(*operation));
                let names = |providers: Vec<&(String, _)>| {
                    providers
                        .iter()
                        .map(|(name, _)| name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                [operation.method().to_owned(), names(yes), names(no)]
            }),
        );
        Ok(())
    }
}

#[cfg(feature = "database")]
mod grants {
    use laravel::console::{Console, clap};
    use laravel::container::Inject;
    use laravel::time::Span;

    use crate::grants::Status;
    use crate::{Grant, GrantRequest, Jit, Permission, Subject};

    /// Grant time-limited access to a repository or a team.
    #[derive(clap::Parser)]
    #[command(name = "jit:grant")]
    pub struct GrantCommand {
        /// The provider, as in `github`.
        provider: String,
        /// The organization, group or workspace.
        org: String,
        /// Whose credentials to use, as the application's `connections_using` resolves it.
        #[arg(long)]
        connection: Option<String>,
        /// The repository to give access to.
        #[arg(long, conflicts_with = "team", required_unless_present = "team")]
        repo: Option<String>,
        /// The team to add the user to.
        #[arg(long)]
        team: Option<String>,
        /// The user who gets access.
        #[arg(long, conflicts_with = "group", required_unless_present = "group")]
        user: Option<String>,
        /// The team that gets access to the repository.
        #[arg(long)]
        group: Option<String>,
        /// `read`, `triage`, `write`, `maintain`, `admin`, or the provider's own. On a team,
        /// `maintain` and `admin` make a maintainer.
        #[arg(long, default_value = "read")]
        permission: String,
        /// How long it lasts, as in `2h` or `30m`. `JIT_DEFAULT_DURATION` by default.
        #[arg(long = "for", value_parser = span)]
        duration: Option<Span>,
        /// No expiry, until it's revoked. `JIT_ALLOW_FOREVER` has to allow it.
        #[arg(long, conflicts_with = "duration")]
        forever: bool,
        /// Why it's needed.
        #[arg(long)]
        reason: String,
        /// Who asks for it.
        #[arg(long, default_value = "console")]
        requester: String,
        /// Record what would change without asking the provider.
        #[arg(long)]
        dry_run: bool,
    }

    #[laravel::console::command]
    impl GrantCommand {
        async fn handle(self, console: &mut Console, jit: Inject<Jit>) -> laravel::Result<u8> {
            let mut request = GrantRequest::new(&self.provider, &self.org)
                .permission(Permission::from(self.permission.as_str()))
                .reason(self.reason)
                .requester(self.requester);
            if let Some(connection) = self.connection {
                request = request.connection(connection);
            }
            request = match (self.repo, self.team) {
                (Some(repo), _) => request.repo(repo),
                (None, Some(team)) => request.team(team),
                (None, None) => request,
            };
            request = match (self.user, self.group) {
                (Some(user), _) => request.user(user),
                (None, Some(group)) => request.subject(Subject::Team(group)),
                (None, None) => request,
            };
            if let Some(duration) = self.duration {
                request = request.expires_in(duration);
            }
            if self.forever {
                request = request.forever();
            }
            if self.dry_run {
                request = request.dry_run();
            }
            let grant = jit.grant(request).await?;
            let message = format!(
                "Grant {}: {} for {} on {}, {}",
                grant.id,
                grant.access(),
                grant.subject,
                grant.target,
                grant.expires_at.map_or_else(
                    || "with no expiry".to_owned(),
                    |expires_at| format!("until {expires_at}")
                )
            );
            match grant.status {
                Status::Pending => console.info(format!("{message}, waits for approval.")),
                _ if grant.dry_run => console.info(format!("{message}, as a dry run.")),
                _ if grant.preexisting => {
                    console.info(format!("{message}, which they had already."))
                }
                _ => console.success(format!("{message}.")),
            }
            Ok(0)
        }
    }

    /// End a grant early.
    #[derive(clap::Parser)]
    #[command(name = "jit:revoke")]
    pub struct RevokeCommand {
        /// The grant's ID.
        id: i64,
        /// Who the audit log says revoked it.
        #[arg(long, default_value = "console")]
        actor: String,
        /// Remove the access, rather than put back what they had before.
        #[arg(long)]
        remove: bool,
    }

    #[laravel::console::command]
    impl RevokeCommand {
        async fn handle(self, console: &mut Console, jit: Inject<Jit>) -> laravel::Result<()> {
            let grant = if self.remove {
                jit.revoke_and_remove(self.id, &self.actor).await?
            } else {
                jit.revoke(self.id, &self.actor).await?
            };
            console.success(format!("Grant {} is {}.", grant.id, grant.status));
            Ok(())
        }
    }

    /// End the grants that have run out, as the scheduler does every minute.
    #[derive(clap::Parser)]
    #[command(name = "jit:expire")]
    pub struct ExpireCommand;

    #[laravel::console::command]
    impl ExpireCommand {
        async fn handle(self, console: &mut Console, jit: Inject<Jit>) -> laravel::Result<u8> {
            let expiry = jit.expire().await?;
            for (grant, error) in &expiry.failed {
                console.error(format!("Grant {} couldn't be ended: {error}", grant.id));
            }
            console.info(format!(
                "{} grants expired, {} failed.",
                expiry.expired.len(),
                expiry.failed.len()
            ));
            Ok(u8::from(!expiry.failed.is_empty()))
        }
    }

    /// List grants: those pending or active, or with `--status`, those in it.
    #[derive(clap::Parser)]
    #[command(name = "jit:list")]
    pub struct ListCommand {
        /// pending, applying, active, denied, expired, revoked or failed. Repeat it for several.
        #[arg(long = "status", value_parser = status)]
        statuses: Vec<Status>,
        /// Every grant.
        #[arg(long, conflicts_with = "statuses")]
        all: bool,
    }

    #[laravel::console::command]
    impl ListCommand {
        async fn handle(self, console: &mut Console, jit: Inject<Jit>) -> laravel::Result<()> {
            let statuses = match (self.all, self.statuses.is_empty()) {
                (true, _) => Vec::new(),
                (false, true) => vec![Status::Pending, Status::Applying, Status::Active],
                (false, false) => self.statuses,
            };
            let grants = jit.grants(&statuses).await?;
            console.table(
                [
                    "ID",
                    "Provider",
                    "Connection",
                    "Org",
                    "Target",
                    "Subject",
                    "Access",
                    "Status",
                    "Expires",
                    "Requester",
                ],
                grants.iter().map(row),
            );
            Ok(())
        }
    }

    /// Compare the grants with the providers, and list where they differ.
    #[derive(clap::Parser)]
    #[command(name = "jit:reconcile")]
    pub struct ReconcileCommand;

    #[laravel::console::command]
    impl ReconcileCommand {
        async fn handle(self, console: &mut Console, jit: Inject<Jit>) -> laravel::Result<u8> {
            let drift = jit.reconcile().await?;
            if drift.is_empty() {
                console.success("The providers match the grants.");
                return Ok(0);
            }
            console.table(
                [
                    "ID",
                    "Provider",
                    "Connection",
                    "Org",
                    "Target",
                    "Subject",
                    "Status",
                    "Expected",
                    "Actual",
                ],
                drift.iter().map(|drift| {
                    let grant = &drift.grant;
                    [
                        grant.id.to_string(),
                        grant.provider.clone(),
                        grant.connection.clone().unwrap_or_default(),
                        grant.org.clone(),
                        grant.target.to_string(),
                        grant.subject.to_string(),
                        grant.status.to_string(),
                        drift.expected.clone(),
                        drift.actual.clone(),
                    ]
                }),
            );
            console.warn(format!("{} grants drifted.", drift.len()));
            Ok(1)
        }
    }

    fn row(grant: &Grant) -> [String; 10] {
        [
            grant.id.to_string(),
            grant.provider.clone(),
            grant.connection.clone().unwrap_or_default(),
            grant.org.clone(),
            grant.target.to_string(),
            grant.subject.to_string(),
            grant.access(),
            grant.status.to_string(),
            grant.expiry(),
            grant.requester.clone(),
        ]
    }

    fn span(text: &str) -> Result<Span, String> {
        text.parse()
            .map_err(|_| "expected a length of time such as 2h or 30m".to_owned())
    }

    fn status(text: &str) -> Result<Status, String> {
        Status::parse(text).ok_or_else(|| {
            "expected pending, applying, active, denied, expired, revoked or failed".to_owned()
        })
    }
}
