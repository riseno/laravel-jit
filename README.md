# laravel-jit

Git hosting access management and just-in-time access for [Laravel Rust](https://laravel.com/rust): GitHub, GitLab and Bitbucket Cloud providers, time-limited grants, approvals and an audit trail.

Requires Rust 1.99 or newer and `laravel-rust` 0.7.0. For `laravel-rust` 0.5, use `laravel-jit = "0.1"`.

## At a glance

```rust
// Setup: src/app.rs, then `migrate`
providers.add(laravel_jit::JitServiceProvider::new());

// A provider, from the environment or from a tenant's credentials
let github = jit.provider("github")?;                       // GITHUB_TOKEN or GITHUB_APP_*
let gitlab = jit.build(GitLabConfig::token(tenant_token))?; // also GitHubConfig::app(..), BitbucketConfig::api_token(..)

// One vocabulary for every host
github.invite("acme", &Invitee::Email("taylor@example.com".into()), &Permission::Write).await?;
github.members("acme").await?;
github.create_team("acme", &TeamSpec::new("backend")).await?;
gitlab.grant_repo("acme", "api", &Subject::Team("acme/backend".into()), &Permission::Maintain).await?;
gitlab.effective_access("acme", "api", "octocat").await?;

// Catalogs, people and credentials
let page = github.repositories("acme", None).await?;        // then page.next
let user = gitlab.find_user("acme", "taylor@example.com").await?;
let health = github.health("acme").await?;                  // health.problems
let roles = github.custom_roles("acme").await?;             // grant one with role.permission
let project = gitlab.find_repository("42").await?;          // by its ID, on GitLab

// Direct changes: check they don't lower anyone, and see whether they changed anything
github.check_not_lowering(&held, &Permission::Write)?;
let receipt = github.revoke_repo("acme", "api", &Subject::User("octocat".into())).await?;
receipt.already;                                            // they had no access to take

// Time-limited access, ended by the scheduler
let request = GrantRequest::new("github", "acme").repo("api").user("octocat")
    .permission(Permission::Write).expires_in(2.hours())
    .reason("INC-4521").requester("taylor@example.com");
let grant = jit.grant(request.clone()).await?;
jit.approve(grant.id, &approver, &approver.email, GrantPolicy::approve).await?; // approver: the signed-in user
jit.revoke(grant.id, "taylor@example.com").await?;       // puts back what they had
jit.revoke_and_remove(grant.id, "taylor@example.com").await?; // or removes it
jit.grant(request.clone().forever()).await?;           // JIT_ALLOW_FOREVER=true
jit.reconcile().await?;                                     // where the hosts disagree
jit.grant(request.connection("organization-42")).await?;    // with that tenant's credentials

// Tests
let fake = jit.fake();
fake.assert_sent(|call| call.operation == Operation::GrantRepo);
```

Every method, permission, command and setting is in [docs/api.md](docs/api.md).

- [Installation](#installation)
- [Providers](#providers)
- [Credentials at runtime](#credentials-at-runtime)
- [Catalogs, people and memberships](#catalogs-people-and-memberships)
- [Without grants](#without-grants)
- [Just-in-time access](#just-in-time-access): [with a tenant's credentials](#grants-with-a-tenants-credentials)
- [Writing a provider](#writing-a-provider)
- [Testing](#testing)
- [Trying it out](#trying-it-out)
- [What isn't supported yet](#what-isnt-supported-yet)

## Installation

```toml
[dependencies]
laravel-jit = "0.2"
```

The default features are `github`, `gitlab`, `bitbucket` and `database`. `database` keeps grants and the audit log in the `jit_grants` and `jit_audit` tables, and needs the application's database driver, such as `laravel-rust`'s `database-postgres`. Without it, the providers work on their own.

Register the service provider in `src/app.rs`, then run `migrate`:

```rust
.with_providers(|providers| {
    providers.add(laravel_jit::JitServiceProvider::new());
})
```

It registers the `Jit` manager in the container, the `jit:*` commands, the migrations, a cache store named `jit` for its locks, in the `jit_locks` table, and a scheduled task that ends grants that have run out, every minute.

## Providers

`laravel_jit::provider(name)`, or `Jit::provider(name)` through `Inject<Jit>`, returns a provider by name:

```rust
use laravel::container::Inject;
use laravel_jit::{Invitee, Jit, Permission, Subject};

pub async fn onboard(jit: Inject<Jit>) -> laravel::Result<()> {
    let github = jit.provider("github")?;
    github
        .invite("acme", &Invitee::Email("taylor@example.com".into()), &Permission::Write)
        .await?;
    github
        .grant_repo("acme", "api", &Subject::Team("backend".into()), &Permission::Maintain)
        .await?;
    Ok(())
}
```

From the environment, set each host's credentials:

```ini
GITHUB_TOKEN=                # a fine-grained or classic personal access token
# or a GitHub App, which takes precedence:
GITHUB_APP_ID=               # the App's ID or client ID
GITHUB_APP_PRIVATE_KEY=      # the PEM, with real or \n line breaks, or the path of the .pem file
GITHUB_APP_INSTALLATION_ID=  # optional: without it, each organization's installation is looked up
GITHUB_API_URL=https://api.github.com   # https://HOST/api/v3 for GitHub Enterprise Server
```

```ini
GITLAB_URL=https://gitlab.com   # or your GitLab
GITLAB_TOKEN=                   # a group, project or personal access token
```

```ini
BITBUCKET_EMAIL=             # the Atlassian account's email
BITBUCKET_API_TOKEN=         # an API token with Bitbucket scopes
# or an OAuth consumer's key and secret
BITBUCKET_CONSUMER_KEY=      # the consumer's Key
BITBUCKET_CONSUMER_SECRET=   # the consumer's Secret
# or a workspace access token, which lists members only
BITBUCKET_TOKEN=
```

The permissions each token or App needs are in [docs/api.md](docs/api.md#credentials-and-permissions). What each host can do differs: an unsupported operation fails with `Error::Unsupported`, never quietly, and `Provider::supports` says which.

## Credentials at runtime

An application with its own customers holds a credential per tenant, not in its environment. `Jit::build` takes one and returns a provider for it:

```rust
use laravel::container::Inject;
use laravel_jit::{BitbucketConfig, GitHubConfig, GitLabConfig, Jit};

pub async fn members(jit: Inject<Jit>, tenant: Tenant) -> laravel::Result<()> {
    // A GitHub App: its ID, its private key's PEM, and the tenant's installation.
    let github = jit.build(GitHubConfig::app(tenant.app_id, tenant.private_key, tenant.installation_id))?;
    // A GitLab token, on gitlab.com or the tenant's own GitLab.
    let gitlab = jit.build(GitLabConfig::token(tenant.gitlab_token).url(tenant.gitlab_url))?;
    // A Bitbucket API token and its account's email.
    let bitbucket = jit.build(BitbucketConfig::api_token(tenant.email, tenant.api_token))?;

    github.members("acme").await?;
    Ok(())
}
```

- A provider is kept for its credentials, by a SHA-256 of them and never the secret itself, so an installation token is issued once and reused. Tenants never share one.
- **Call `jit.forget(..)` when a tenant disconnects, or rotates or replaces a credential**, with the credential as it was, so before you delete it. Nothing else takes their token out of memory while the process runs. It drops it from the process that calls it only, so call it in each process that built one, such as a server and a queue worker, or restart them. `Jit::fake` records it, for `fake.assert_forgotten(..)`.
- Runtime credentials never fall back to the environment's. Incomplete ones fail at `build`.
- A private key passed here must be the PEM. A file path is read only from `GITHUB_APP_PRIVATE_KEY`.
- The `Debug` output of each config shows `[redacted]` for every secret.
- A GitHub App's installation ID isn't a secret, and your App's key works for every one of its installations. Don't take an ID from a tenant's form or the setup redirect alone: check that the person sees that installation, with GitHub's `GET /user/installations` and their own sign-in, or one tenant reaches another's organization.
- `url` is where the secret is sent, and your server connects to it. A `url` that isn't the host's default must be https and public: an address inside your network is refused, and a name is checked by the same lookup each connection goes to, so it can't be repointed after the check (DNS rebinding). `JitServiceProvider::new().allow_local_hosts()` lifts this. Off by default. Keep it off in production if any tenant can give a URL: it's for all of them. Register an internal host of your own from the environment instead. Requests never follow a redirect or a next page to another host.
- Bitbucket has replaced app passwords with API tokens, so there is no app password constructor.

A grant goes through a tenant's credentials by naming its [connection](#grants-with-a-tenants-credentials).

## Catalogs, people and memberships

For an application that shows what can be asked for, and keeps its own record of who has what:

```rust
use laravel::time::civil::date;
use laravel_jit::{InvitationStatus, Invitee, Jit, Permission, Subject, TeamRole};

let github = jit.provider("github")?;
let gitlab = jit.provider("gitlab")?;
let bitbucket = jit.provider("bitbucket")?;

// A page of repositories, then the next, until `next` is `None`.
let mut page = github.repositories("acme", None).await?;
while let Some(cursor) = page.next.take() {
    page = github.repositories("acme", Some(&cursor)).await?;
}
gitlab.all_groups(None).await?;           // every group the token sees; `all_repositories` too
bitbucket.projects("acme", None).await?;  // and `bitbucket.repositories`

// Someone whose address the host confirms, or `None`. Their `name` is what to show.
let user = bitbucket.find_user("acme", "taylor@example.com").await?;

// GitLab: a project by its `Repository::id`, in one request.
if let Some(project) = gitlab.find_repository("42").await? {
    gitlab.repo_access(&project.org, &project.name).await?;
}

// Refused credentials are an error; missing permissions are `health.problems`.
let health = github.health("acme").await?;

// GitHub: an invitation into teams, and where a repository invitation stands.
github
    .invite_to_teams("acme", &Invitee::Email("taylor@example.com".into()), &Permission::Write, &["backend"])
    .await?;
let sent = github
    .grant_repo("acme", "api", &Subject::User("octocat".into()), &Permission::Write)
    .await?;
if let Some(invitation) = sent.id {
    let status: InvitationStatus = github.repo_invitation("acme", "api", &invitation, "octocat").await?;
}

// GitLab ends these memberships itself, on the date.
gitlab.add_member("acme/backend", "octocat", &Permission::Read, Some(date(2027, 1, 31))).await?;
gitlab
    .grant_repo_until("acme", "api", &Subject::User("octocat".into()), &Permission::Write, date(2027, 1, 31))
    .await?;

// Bitbucket groups.
bitbucket.add_team_member("acme", "developers", "557058:abc", TeamRole::Member).await?;
bitbucket.remove_team_member("acme", "developers", "557058:abc").await?;
```

Invitations to one repository, the ones that failed, custom roles and token rotation:

```rust
use laravel::cache;

// GitLab invites to a project by email too, and can end a membership on a date.
gitlab.invite_to_repo("acme", "api", &Invitee::Email("taylor@example.com".into()), &Permission::Write, None).await?;
gitlab.invite_until("acme", &Invitee::Email("jess@example.com".into()), &Permission::Read, date(2027, 1, 31)).await?;
gitlab.repo_invitations("acme", "api").await?;                               // GitHub too
gitlab.cancel_repo_invitation("acme", "api", "taylor@example.com").await?;   // GitHub takes the invitation's ID

// GitHub: invitations that bounced or ran out, with `failed_reason`.
github.failed_invitations("acme").await?;

// A custom role is a permission like any other, in `grant_repo` and `Jit::grant`.
for role in gitlab.custom_roles("acme").await? {
    println!("{}: {}", role.name, role.permission);   // Reviewer: developer:7
}
// What a custom role can hold. GitHub has two lists, and when one can't be read, the other is
// still there: `failed` says which.
let permissions = gitlab.role_permissions("acme").await?;
if let Some(failed) = permissions.failed {
    println!("organization: {}, {}", failed.organization, failed.error);
}

// GitLab: the old token stops working at once, so store the new one first. One server at a time,
// as rotating the old one again has GitLab revoke the new one too.
cache::store("jit")?.lock("rotate:organization-42", 3.minutes()).get(async || {
    let old = GitLabConfig::token(stored_token().await?);   // read under the lock
    let rotated = jit.build(old.clone())?.rotate_token(None, Some(date(2027, 6, 30))).await?;
    store_token(&rotated.token).await?;
    jit.forget(old);
    Ok(())
}).await?;
```

Each change answers a `Receipt`, whose `already` says nothing changed: a permission they had, or access that was gone. To know that, a provider reads what's there first where the host's answer doesn't say, so you don't have to.

On GitLab, `find_user` can't find a private address unless the token is a self-managed administrator's, so someone who accepted an invitation may not be found by email. A group's owner on gitlab.com sees their enterprise users' addresses, which `find_user` searches when `org` names the group. Otherwise, ask for their username.

Withdrawing an invitation doesn't remove someone who accepted it, and a known user or address may join at once: `remove_member` and `revoke_repo` remove them. `find_user` tells whoever sees its answer that an address has an account, so keep it behind your own authorization and a rate limit.

Which host can do what, and who each finds by email, is in [docs/api.md](docs/api.md#capabilities). `Jit::fake` answers all of these.

## Without grants

An application with its own record of who has what, and its own scheduler, can use the providers alone. Leave out the `database` feature and there are no `jit_*` tables, migrations or scheduled task:

```toml
laravel-jit = { version = "0.2", default-features = false, features = ["github", "gitlab", "bitbucket"] }
```

`Jit::provider`, `Jit::build` and `Jit::fake` work as above. With the feature on, calling a provider still stores nothing and schedules nothing: only `Jit::grant` does. What grants do is then yours to do:

- Authorize the call. No approval rule, `JIT_MAX_DURATION` or `JIT_DRY_RUN` applies to it: a provider always asks the host.
- Pass a permission that came as text through `provider.parse_permission(..)` before you check it, so GitLab's `owner` or `50` is `Admin`. A custom role stays `Native`, and `custom_roles` says what it holds.
- `grant_repo` and `add_member` replace what someone has, so they can lower it too: `provider.check_not_lowering(&held, &wanted)?` refuses that, with what `effective_access` or `repo_access` says they hold.
- An `Error::Http`, or an `Error::Api` with a `5xx`, may come after the host made the change. Look, or take it back.
- Read `repo_access` or `team_members` before you give access, if ending it should put something back.
- End access with `revoke_repo` or `remove_team_member`, and try again when the host refuses. Removing what's already gone isn't an error.
- Keep two changes to one person's access apart, and remember that names can change hands: `identify` gives the host's lasting ID, and `current_name` what it's called now.
- Check `Receipt::id`: a GitHub user outside the organization has an invitation, not access, until they accept it.
- Record your own audit trail. Only `Jit::invite` writes one.

## Just-in-time access

### Granting

`Jit::grant` gives a user or team a permission on a repository, or a user a role in a team, until it expires:

```rust
use laravel::container::Inject;
use laravel::prelude::*;
use laravel_jit::{Grant, GrantRequest, Jit, Permission};

pub async fn hotfix(jit: Inject<Jit>) -> laravel::Result<Grant> {
    jit.grant(
        GrantRequest::new("github", "acme")
            .repo("api")
            .user("octocat")
            .permission(Permission::Write)
            .expires_in(2.hours())
            .reason("INC-4521: hotfix the billing export")
            .requester("taylor@example.com"),
    )
    .await
}
```

The permission is a shared one, or the host's own name for one of its levels or custom roles, such as `deployer` on GitHub and `developer:7` on GitLab, the base role and the role's ID. A custom role isn't ranked: only the same role, or on GitLab an owner, counts as having it. So GitLab refuses to grant one to someone whose role there is above its base, such as `developer:7` to a Maintainer, as it would lower them. GitHub's role names don't say their base, so on GitHub that grant lowers them until it ends. A native name for a shared level, such as GitLab's `owner` or `50`, is kept as the shared one, here `Admin`, so approval rules see what it gives.

Use `.team("oncall")` instead of `.repo(..)` for team membership, `.subject(Subject::Team(..))` to give a team access to a repository, and `.expires_at(timestamp)` for a fixed expiry. Without `expires_at` or `expires_in`, a grant lasts `JIT_DEFAULT_DURATION`. It must end within `JIT_MAX_DURATION`, and needs a reason and a requester. On a Bitbucket group, only a `Member` grant works.

For grants of several days, raise `JIT_MAX_DURATION`, as in `10080` for a week. For access with no expiry, ask with `.forever()` and allow it with `JIT_ALLOW_FOREVER=true`, which is off by default:

```rust
jit.grant(request.forever()).await?;   // or `jit:grant .. --forever`
```

It stays until it's revoked, and `Grant::expires_at` is `None`. The scheduler never ends it, unless you revoked it and the host refused: then it tries again. An approval rule sees `request.forever`, and one that's pending can't be approved once `JIT_ALLOW_FOREVER` is off. A pending one waits until someone approves, denies or revokes it.

Before applying a grant, the crate reads the subject's direct access to the target. When they already have what the grant gives, nothing changes, and nothing changes when it ends either. Otherwise the grant records what they had, and ending it puts that back, or removes their access when they had none, or when it was a custom role that's been deleted since. Access through the organization, a parent team or another team isn't touched. If someone lowered or took away what the subject had while the grant ran, ending it doesn't give that back.

A grant keeps the host's lasting IDs for its target and subject, so it still ends once either is renamed, and never touches whoever took the old name. Bitbucket has no such IDs for projects and groups. A repository that has left the organization can't be ended by its credentials: that grant stays active, and [alerts](#expiry-extension-and-revocation).

On GitHub, a team grant is for members of the organization only: GitHub would invite anyone else to all of it, and leaving the team wouldn't undo that.

`Admin` can outlast its grant. An administrator can add deploy keys, webhooks, tokens or other people, which ending their own access doesn't remove. Grant `Maintain` or less where that's enough, and have `Admin` wait for approval.

Grants can overlap: two for the same subject on the same target share what the subject had before the first, and ending one leaves the strongest access the others still give. When a `write` grant ends while an `admin` one is active, the subject keeps `admin`, and when the `admin` one ends first, they drop to `write`, not to what they had before. Ending the last of them puts that back. The same goes for team roles.

One change at a time applies or ends a subject's grants on a target, under a [lock](https://laravel.com/rust/docs/cache#atomic-locks) in the `jit_locks` table, so a revoke and the expiry run at the same moment, on any of your servers, end the access once, whatever your default cache store is. A change waits up to 30 seconds for another, and fails with a `423` after that.

### Grants with a tenant's credentials

A grant is ended later, by the scheduler, so it can't carry a built provider. It names a connection, and your application gives that connection's credentials each time they're needed:

```rust
use laravel_jit::{GitHubConfig, JitServiceProvider};

use crate::models::GitConnection;

providers.add(JitServiceProvider::new().connections_using(async |name: String| {
    let connection = GitConnection::find_by_name(&name).await?;
    Ok(GitHubConfig::app(connection.app_id, connection.private_key, connection.installation_id))
}));
```

```rust
jit.grant(
    GrantRequest::new("github", "acme")
        .connection("organization-42")
        .repo("api")
        .user("octocat")
        .permission(Permission::Write)
        .reason("INC-4521")
        .requester("taylor@example.com"),
)
.await?;
```

- The grant and its audit entries keep the connection's name, never the credentials. Applying, approving, revoking, expiring and reconciling it all use them, and `jit:grant` takes `--connection`.
- A connection never falls back to the environment's credentials. Grants of the same access on the same host overlap, as [above](#granting), whichever connection they go through.
- The resolver runs in the scheduler too, outside any request, so it must find the connection from its name alone. When it fails, or the host refuses, only that connection's grants fail. A grant that can't be ended stays active and is tried again, as [below](#expiry-extension-and-revocation), and `reconcile` lists it as `unknown`.
- When an application serves many tenants, check `grant.connection` belongs to the signed-in tenant before approving, revoking or showing a grant. Leave `JIT_APPROVERS` unset, as it emails one list about every tenant.
- The `jit_*` tables are in the default database. With a database per tenant, call `grant` outside the tenant's, or the scheduler won't find it.

### Approval

A grant waits as `pending` when `JIT_REQUIRE_APPROVAL=true`, or when a rule says so:

```rust
providers.add(
    laravel_jit::JitServiceProvider::new()
        .approval_when(|request| {
            request.forever
                || matches!(request.target, Some(laravel_jit::Target::Team(_)))
                || !laravel_jit::Permission::Write.covers(&request.permission)
        }),
);
```

Here everything `Write` doesn't cover waits, which includes custom roles, whose names don't say what they give. Asking whether the request covers `Maintain` would let those through. Every team waits too: its member has all the team has, whatever the permission asked for, and Bitbucket's `administrators` have the whole workspace.

`JIT_APPROVERS` get an email about each pending grant through Laravel's notifications. An approver approves or denies it through `Jit::approve` and `Jit::deny`, which check a [policy](https://laravel.com/rust/docs/authorization) method of your application's:

```rust
use laravel::auth::policy;
use laravel_jit::Grant;

use crate::models::User;

pub struct GrantPolicy;

#[policy]
impl GrantPolicy {
    pub fn approve(user: &User, _grant: &Grant) -> bool {
        user.is_security_lead
    }
}
```

```rust
use laravel::prelude::*;
use laravel_jit::{Grant, Jit};

use crate::models::User;
use crate::policies::GrantPolicy;

pub async fn approve(
    user: Authenticated<User>,
    Params(id): Params<i64>,
    jit: Inject<Jit>,
) -> laravel::Result<Json<Grant>> {
    Ok(Json(jit.approve(id, &*user, &user.email, GrantPolicy::approve).await?))
}

pub async fn deny(
    user: Authenticated<User>,
    Params(id): Params<i64>,
    jit: Inject<Jit>,
) -> laravel::Result<Json<Grant>> {
    Ok(Json(jit.deny(id, &*user, &user.email, GrantPolicy::approve, "Not needed").await?))
}
```

The third argument is how the audit log names the approver. Nobody approves a grant they requested, ignoring case and spaces, unless a rule says they may:

```rust
providers.add(
    laravel_jit::JitServiceProvider::new()
        .self_approval_when(|grant| grant.permission == laravel_jit::Permission::Read),
);
```

A policy's denial responds as it does anywhere, and nothing changes. A grant that isn't pending, such as one that was denied, or one that ran out while it waited, is a `409`. Only an approved grant is applied, once: approving it again, as the same approver, while it's being applied or active returns it as it is.

### Expiry, extension and revocation

The scheduler runs `Jit::expire` every minute, and `jit:expire` runs it now. It ends each active grant that has run out and withdraws each pending one. When the provider refuses to end a grant's access, the grant stays active with its error and attempts counted, never `expired` while its access is still there, and the failure is logged and reported. A later run tries again: a minute later, then two, then four, doubling up to an hour. After `JIT_ALERT_AFTER` refusals in a row, a `GrantStuck` event with the grant is dispatched, once, for a listener to alert someone:

```rust
use laravel::event::Event;
use laravel_jit::GrantStuck;

Application::configure().with_events(|events, _| {
    events.listen(async |stuck: Event<GrantStuck>| {
        tracing::error!(grant = stuck.grant.id, error = stuck.grant.last_error, "JIT access is stuck");
    });
})
```

Running it twice, even at once on two servers, ends nothing twice. Each connection's grants end apart from the others', so a host that's slow or down holds up only its own.

A grant is `applying` while the host is asked. When the host's answer is lost, the access is taken back at once and the grant is `failed`, or if that doesn't work either, the next runs try. When the server stops halfway, the grant ends when it runs out, or when you revoke it.

`Jit::extend_grant(id, expires_at, actor)` moves an active grant's expiry, within `JIT_MAX_DURATION` of now. A grant that needed approval can't be extended, pending or approved, as that would skip the approval: request a new grant. `Jit::revoke(id, actor)` ends a grant early, or withdraws a pending one, and returns a grant that has ended already as it is. It puts back what the subject had before. `Jit::revoke_and_remove(id, actor)`, or `jit:revoke 12 --remove`, takes their direct access to the target away instead, even what they had before the grant. What their other active grants there give stays, and ending those puts nothing back either. If the host refuses either one, the grant runs out there and then, so the scheduler keeps trying. A grant that had ended already, as when it ran out a moment before, put back what they had, so `revoke_and_remove` fails with a `409`, unless the grant was removed before: take their access away with the provider's `revoke_repo` or `remove_team_member`. None of the three asks a policy, so authorize whoever calls them in your application.

### Dry runs

`.dry_run()` on a request, or `JIT_DRY_RUN=true` for every grant and invitation, records what would change in the grants and the audit log, marked as dry runs, without asking the provider.

### Audit log and events

Every action appends an `AuditEntry` to `jit_audit`: `requested`, `approved`, `denied`, `applied`, `extended`, `revoked`, `expired`, `failed` and `invited`, with the actor, the time, the subject's access before and after, and the provider's request ID, such as `X-GitHub-Request-Id`. The crate never changes or deletes an entry. `Jit::audit(Some(grant_id))` reads a grant's entries.

Each entry is also dispatched as an event, so listeners can forward them:

```rust
use laravel::event::Event;
use laravel_jit::{Action, AuditEntry};

Application::configure().with_events(|events, _| {
    events.listen(async |entry: Event<AuditEntry>| {
        if entry.action == Action::Failed {
            tracing::error!(grant = entry.grant_id, error = entry.after, "JIT access failed");
        }
    });
})
```

A listener's error is reported rather than returned, so it can't stop access from ending.

### Reconciling

`Jit::reconcile`, and `jit:reconcile`, compare the grants with the providers. Each active grant's access should be there, and each grant that ended in the last 24 hours should have left what its subject had before. A grant that's still being applied is drift too, and so is one whose host can't be asked, as `unknown`. `jit:reconcile` lists the drift and exits with `1` when there is any.

## Writing a provider

Implement `Provider` for your host, list what it supports, and register it. Each operation you don't implement fails with `Error::Unsupported`. Go through Laravel's HTTP client, so `client::fake()` works in tests:

```rust
use laravel::config::Section;
use laravel::http::client;
use laravel_jit::{Member, Operation, Provider, Result, async_trait};
use serde_json::Value;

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
```

Register it on the service provider, whose factory runs once with the application's configuration, or on the manager while the application runs:

```rust
providers.add(laravel_jit::JitServiceProvider::new().extend("gitea", |config| Gitea {
    config: config.section::<GiteaConfig>().clone(),
}));

// or, in a `booted` callback or anywhere else:
laravel::resolve::<laravel_jit::Jit>().await?.extend("gitea", gitea);
```

A registration under `github`, `gitlab` or `bitbucket` replaces the built-in provider. A provider that implements `repo_access`, `grant_repo` and `revoke_repo` can take repository grants, and one that implements `team_members`, `add_team_member` and `remove_team_member` can take team grants. Override `covers` when your host's native levels rank, and `parse_permission` when a native name means a shared permission. Override `identify` and `current_name` when names can change hands on your host, so that a grant follows its repository, team and user by ID, and `host` when several can be registered at different addresses. `examples/jit-demo/memory.rs` is a whole provider in a hundred lines.

## Testing

`Jit::fake` answers every provider from memory, registered and built ones, and grants too, so a test needs no credentials and no HTTP fake:

```rust
use laravel::testing::prelude::*;
use laravel_jit::{GitLabConfig, Jit, Operation, Permission, Subject};

#[laravel::test]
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
```

`fake.calls()` lists every `Call`, and `fake.assert_nothing_sent()` asserts there were none. The fake supports what the real provider does, so an unsupported operation still fails. `fake` panics when `APP_ENV` starts with `prod`, in any case, as grants there would be recorded and never made.

To check the requests themselves, use `client::fake()`. Every built-in provider sends its requests through Laravel's HTTP client, so it answers them, and nothing reaches GitHub:

```rust
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{GrantRequest, Jit, Permission, Status};

#[laravel::test]
async fn a_hotfix_grant_gives_write_access(app: Application) {
    let http = client::fake()
        .with(
            "api.github.com/user*/*",
            json!({ "id": 1, "login": "octocat" }),
        )
        .with(
            "api.github.com/repos/acme/api",
            json!({ "id": 2, "name": "api" }),
        )
        .with("api.github.com/repos/acme/api/collaborators?*", json!([]))
        .with("api.github.com/repos/acme/api/teams?*", json!([]))
        .with("api.github.com/repos/acme/api/collaborators/octocat", 204)
        .prevent_stray_requests();

    let grant = app
        .resolve::<Jit>()
        .await
        .grant(
            GrantRequest::new("github", "acme")
                .repo("api")
                .user("octocat")
                .permission(Permission::Write)
                .reason("INC-4521")
                .requester("taylor@example.com"),
        )
        .await
        .unwrap();

    assert_eq!(grant.status, Status::Active);
    http.assert_sent(|request| request.method() == "PUT" && request.data()["permission"] == "push");
}
```

Set `GITHUB_TOKEN` and the other credentials to any value in your test environment. To test grant logic without a host, register an in-memory provider like the demo's under a name of your own, and travel in time with `app.travel(..)` before calling `Jit::expire`.

## Trying it out

`examples/jit-demo` registers `memory`, an in-memory provider, beside the built-in ones. `jit:demo` grants `octocat` write access to `acme/api` for three seconds, waits for it to run out, ends it as the scheduler would, and prints the audit log. CI builds it.

```shell
cargo run --example jit-demo -- migrate
cargo run --example jit-demo -- jit:demo
cargo run --example jit-demo -- jit:capabilities
```

## What isn't supported yet

- Bitbucket Cloud invitations, removing workspace members, and creating, changing or deleting groups: API 2.0 has none of these. Groups' members are changed through API 1.0.
- Creating or changing custom roles, and rotating GitHub or Bitbucket tokens, which have no API for it.
- Bitbucket Data Center and Server, and GitHub's GraphQL API.
- Grants with a Bitbucket workspace access token. Bitbucket's documentation says access tokens can't read or change permissions, and it's untested against the live API: use an API token.
- Grants of organization membership or organization roles. Invitations aren't time-limited.
- Approval endpoints: approving and denying are methods your application's routes call, with its own users and policy.
- GitHub reports a collaborator's highest role from every source, so a collaborator who also has access through a team has that team's role recorded as their prior direct role, and it's what's put back.
- Closing a grant by hand whose repository was deleted or moved to another organization: it's tried again every hour.
- `Jit::grant` can still give a GitHub holder of `Maintain` a custom role whose base is lower. GitHub's role names don't say their base, so that grant lowers them until it ends. `check_not_lowering` refuses it for a direct change.
- `Jit::forget` works per process: the other processes that built a provider for a tenant keep it until they restart.
- Not tried against a real host yet: GitHub's `failed_invitations` and custom roles, GitLab's project invitations, custom roles and `rotate_token`, `find_user` through a group's enterprise users, and Bitbucket's workspace access token.
- Under `laravel-rust` 0.7.0, a write outside a transaction can run twice after a dropped connection: a second `jit_grants` row, a repeated audit entry, `attempts` one higher. This isn't changed yet.

## License

MIT. See [LICENSE](LICENSE).
