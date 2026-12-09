# laravel-jit

Git hosting access management and just-in-time access for [Laravel Rust](https://laravel.com/rust). Providers are the foundation, as drivers are in Socialite: a `Provider` speaks one Git host's API in a vocabulary they all share, and GitHub, GitLab and Bitbucket Cloud come with the default features. Third parties add their own the same way.

On top of the providers, just-in-time access gives time-limited grants to a repository or a team. A grant can wait for an approver, ends itself when it runs out, and never takes away access it didn't give. Every action goes into an append-only audit log and out as an event.

Requires Rust 1.99 or newer and `laravel-rust` 0.3.0.

- [Installation](#installation)
- [Providers](#providers): [GitHub](#github), [GitLab](#gitlab), [Bitbucket Cloud](#bitbucket-cloud)
- [Capabilities](#capabilities)
- [Permissions](#permissions)
- [Just-in-time access](#just-in-time-access)
- [Writing a provider](#writing-a-provider)
- [Testing](#testing): [Live tests](#live-tests)
- [Trying it out](#trying-it-out)
- [What isn't supported yet](#what-isnt-supported-yet)

## Installation

```toml
[dependencies]
laravel-jit = { git = "https://github.com/riseno/laravel-jit" }
```

The default features are `github`, `gitlab`, `bitbucket` and `database`. `database` keeps grants and the audit log in the `jit_grants` and `jit_audit` tables, and needs the application's database driver, such as `laravel-rust`'s `database-postgres`. Without it, the providers work on their own.

Register the service provider in `src/app.rs`, then run `migrate`:

```rust
.with_providers(|providers| {
    providers.add(laravel_jit::JitServiceProvider::new());
})
```

It registers the `Jit` manager in the container, the `jit:*` commands, the migrations, and a scheduled task that ends grants that have run out, every minute on one server.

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

Every provider shares this vocabulary:

| Concept | GitHub | GitLab | Bitbucket Cloud |
| --- | --- | --- | --- |
| Organization | Organization | Group, by full path | Workspace |
| Team | Team, by slug | Subgroup, by path within the group | Group, by slug |
| Repository | Repository | Project, by path within the group | Repository slug, or `project:KEY` for a project's permissions |
| User | Login | Username, or numeric user ID | Account ID, or `{UUID}` |

Granting a permission a user or team already has isn't an error, and neither is removing access that's already gone. Lists follow every page, by the `Link` header, or GitLab's `X-Next-Page` when there's no link. A `429` or `503` with `Retry-After` is retried when the wait fits in the request's minute, and a dropped connection, `502` or `504` is retried for requests that can't change anything twice. A spent rate limit fails with `Error::RateLimited` and its reset time, from GitHub's `X-RateLimit-*` or GitLab's `RateLimit-*` headers. Other refusals fail with a typed error that says what went wrong: `Error::Unauthorized` for a `401`, `Forbidden` for a `403`, `NotFound` for a `404`, `Conflict` for a `409`, `Rejected` for a `422`, and `Api` with the status for the rest, each with the provider's message. `Error::is_status(code)` matches any of them.

Tokens travel in `Authorization` headers, which Laravel's HTTP client redacts, and paths that carry an email address or a Bitbucket account ID are sent with `redact_url`. An access token's answer that can't be read, from a GitHub App's installation or a Bitbucket OAuth consumer, fails without quoting its body, so the token stays out of errors, logs and the audit log. A test captures every span and log line, at every level, through each provider's calls to check it.

### GitHub

REST API v3, version `2026-03-10`, with a personal access token or a GitHub App:

```ini
GITHUB_TOKEN=                # a fine-grained or classic personal access token
# or a GitHub App, which takes precedence:
GITHUB_APP_ID=               # the App's ID or client ID
GITHUB_APP_PRIVATE_KEY=      # the PEM, with real or \n line breaks, or the path of the .pem file
GITHUB_APP_INSTALLATION_ID=  # optional: without it, each organization's installation is looked up
GITHUB_API_URL=https://api.github.com   # https://HOST/api/v3 for GitHub Enterprise Server
```

A GitHub App signs a JSON Web Token with its private key and trades it for an installation token per organization, which the provider keeps until a minute before it expires. Give the App, or a fine-grained token, these permissions, and install the App on the organization:

| Permission | Access | For |
| --- | --- | --- |
| Organization: Members | Read and write | Invitations, members, teams and team members |
| Repository: Administration | Read and write | Collaborators, repository invitations, team repository permissions |
| Repository: Metadata | Read | Required by GitHub for every repository permission |

A classic token needs the `admin:org` and `repo` scopes. Inviting people and removing members takes an organization owner's token.

A user outside the organization gets an invitation to the repository rather than access, which they have once they accept it. Removing a user also withdraws the repository invitations they haven't accepted. GitHub deletes a removed collaborator's private forks of the repository, so revoking access does too.

### GitLab

REST API v4, on gitlab.com or a self-hosted GitLab:

```ini
GITLAB_URL=https://gitlab.com   # or your GitLab
GITLAB_TOKEN=                   # a group, project or personal access token
```

The token needs the `api` scope. A group access token with the Owner role covers the group, its subgroups and its projects. A personal access token acts with its user's roles: Owner of the group for invitations and members, and Maintainer of a project for its members and for sharing it with a group.

An email address gets an invitation, which `cancel_invitation` withdraws by the address. A user GitLab knows joins at once. A team that a project is shared with is a group's full path, and sharing a project with a group again changes its level. Deleting a subgroup schedules it for deletion after GitLab's retention period.

### Bitbucket Cloud

REST API 2.0, with an Atlassian API token, an OAuth consumer, or an access token:

```ini
BITBUCKET_EMAIL=             # the Atlassian account's email
BITBUCKET_API_TOKEN=         # an API token with Bitbucket scopes
# or an OAuth consumer's key and secret
BITBUCKET_CONSUMER_KEY=      # the consumer's Key
BITBUCKET_CONSUMER_SECRET=   # the consumer's Secret
# or a workspace access token, which lists members only
BITBUCKET_TOKEN=
```

Bitbucket documents only API tokens, which replaced app passwords, for reading and changing permissions. Give the token `read:workspace:bitbucket`, `read:repository:bitbucket`, `admin:repository:bitbucket`, `write:permission:bitbucket` and `delete:permission:bitbucket`, and `admin:project:bitbucket` for project permissions. An OAuth consumer trades its key and secret for an hour's access token through the client credentials grant, and its schema lists the `repository:admin` and `project:admin` scopes, but the permission endpoints' own descriptions name only API tokens. Bitbucket doesn't let access tokens read or change permissions at all.

API 2.0 has no endpoints to invite people, remove them from a workspace, or create groups and manage their members, so those operations fail with `Error::Unsupported`. A group can still be given access to a repository or a project.

## Capabilities

What each built-in provider supports, as `Provider::capabilities()` and `jit:capabilities` report it. The rest fail with `Error::Unsupported { provider, operation }`.

| Operation | GitHub | GitLab | Bitbucket Cloud |
| --- | --- | --- | --- |
| `invite` (email, username or ID) | `POST /orgs/{org}/invitations` | `POST /groups/:id/invitations` | Unsupported |
| `remove_member` | `DELETE /orgs/{org}/members/{user}` | `DELETE /groups/:id/members/:user_id` | Unsupported |
| `members` | `GET /orgs/{org}/members` | `GET /groups/:id/members` | `GET /workspaces/{workspace}/members` |
| `pending_invitations` | `GET /orgs/{org}/invitations` | `GET /groups/:id/invitations` | Unsupported |
| `cancel_invitation` | `DELETE /orgs/{org}/invitations/{id}` | `DELETE /groups/:id/invitations/:email` | Unsupported |
| `teams` | `GET /orgs/{org}/teams` | `GET /groups/:id/subgroups` | Unsupported |
| `create_team` | `POST /orgs/{org}/teams` | `POST /groups` with `parent_id` | Unsupported |
| `update_team` | `PATCH /orgs/{org}/teams/{team}` | `PUT /groups/:id` | Unsupported |
| `delete_team` | `DELETE /orgs/{org}/teams/{team}` | `DELETE /groups/:id` | Unsupported |
| `team_members` | `GET /orgs/{org}/teams/{team}/members` | `GET /groups/:id/members` | Unsupported |
| `add_team_member` | `PUT /orgs/{org}/teams/{team}/memberships/{user}` | `POST`, or `PUT` when present, `/groups/:id/members` | Unsupported |
| `remove_team_member` | `DELETE /orgs/{org}/teams/{team}/memberships/{user}` | `DELETE /groups/:id/members/:user_id` | Unsupported |
| `repo_access` | `GET /repos/{org}/{repo}/collaborators?affiliation=direct`, `GET /repos/{org}/{repo}/teams` | `GET /projects/:id/members`, the project's `shared_with_groups` | `GET …/permissions-config/users` and `/groups` |
| `grant_repo` | `PUT /repos/{org}/{repo}/collaborators/{user}`, `PUT /orgs/{org}/teams/{team}/repos/{org}/{repo}` | `POST`, or `PUT` when present, `/projects/:id/members`, `POST /projects/:id/share` | `PUT …/permissions-config/users/{id}` or `/groups/{slug}` |
| `revoke_repo` | `DELETE` the same, and the user's pending repository invitations | `DELETE /projects/:id/members/:user_id`, `DELETE /projects/:id/share/:group_id` | `DELETE` the same |
| `effective_access` | `GET /repos/{org}/{repo}/collaborators/{user}/permission` | `GET /projects/:id/members/all/:user_id` | `GET /workspaces/{workspace}/permissions/repositories/{repo}` |

## Permissions

`Permission` is shared by every provider: `Read`, `Triage`, `Write`, `Maintain` and `Admin`. Each maps to the strongest native level that gives no more than it does, and `Permission::Native("…")` passes a provider's own level through for anything the shared ones can't say.

| Permission | GitHub | GitLab | Bitbucket Cloud |
| --- | --- | --- | --- |
| `Read` | `pull` | Reporter (20) | `read` |
| `Triage` | `triage` | Reporter (20) | `read` |
| `Write` | `push` | Developer (30) | `write` |
| `Maintain` | `maintain` | Maintainer (40) | `write` |
| `Admin` | `admin` | Owner (50) | `admin` |
| Native | `moderate`, or a custom repository role's name | `minimal_access` (5), `guest` (10), `planner` (15), `security_manager` (25), or a number | `create-repo` on a project |

Reading levels back gives the shared permission they map from, so GitLab's Reporter reads as `Read`, and Bitbucket's `write` as `Write`. GitHub's `read` and `write` read as `Read` and `Write`. GitLab ranks its native levels, so a Security Manager already has `Read`, and GitHub ranks its built-in `moderate` role between `Triage` and `Write`, so a writer can moderate already, and a grant of `moderate` to someone with `triage` puts `triage` back when it ends.

A team grant makes its user a team maintainer for `Maintain` and `Admin`, and a member otherwise. On GitLab, a subgroup's member has Developer (30) and a maintainer Maintainer (40). Inviting with `Admin` makes a GitHub organization owner, and a GitLab invitation takes the role's access level.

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

Use `.team("oncall")` instead of `.repo(..)` for team membership, `.subject(Subject::Team(..))` to give a team access to a repository, and `.expires_at(timestamp)` for a fixed expiry. Without either, a grant lasts `JIT_DEFAULT_DURATION`. It must end within `JIT_MAX_DURATION`, and needs a reason and a requester.

Before applying a grant, the crate reads the subject's direct access to the target. When they already have what the grant gives, nothing changes, and nothing changes when it ends either. Otherwise the grant records what they had, and ending it puts that back, or removes their access when they had none. Access through the organization, a parent team or another team isn't touched.

Grants can overlap: two for the same subject on the same target share what the subject had before the first, and ending one leaves the strongest access the others still give. When a `write` grant ends while an `admin` one is active, the subject keeps `admin`, and when the `admin` one ends first, they drop to `write`, not to what they had before. Ending the last of them puts that back. The same goes for team roles.

One change at a time applies or ends a subject's grants on a target, under a lock in the [cache](https://laravel.com/rust/docs/cache#atomic-locks), so a revoke and the expiry run at the same moment end the access once. A change waits up to 30 seconds for another, and fails with a `423` after that. Across servers, use a shared cache store, `database` or `redis`, as the scheduler's `on_one_runner` needs too.

### Approval

A grant waits as `pending` when `JIT_REQUIRE_APPROVAL=true`, or when a rule says so:

```rust
providers.add(
    laravel_jit::JitServiceProvider::new()
        .approval_when(|request| request.permission.covers(&laravel_jit::Permission::Maintain)),
);
```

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

Running it twice, even at once on two servers, ends nothing twice.

`Jit::extend_grant(id, expires_at, actor)` moves a pending or active grant's expiry, within `JIT_MAX_DURATION` of now. `Jit::revoke(id, actor)` ends a grant early, or withdraws a pending one, and returns a grant that has ended already as it is.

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

`Jit::reconcile`, and `jit:reconcile`, compare the grants with the providers. Each active grant's access should be there, and each grant that ended in the last 24 hours should have left what its subject had before. A grant stuck while it was being applied is drift too. `jit:reconcile` lists the drift and exits with `1` when there is any.

### Commands

| Command | Does |
| --- | --- |
| `jit:invite github acme taylor@example.com --role write` | Invites someone to an organization, by email, username or ID |
| `jit:grant github acme --repo api --user octocat --permission write --for 2h --reason "INC-4521"` | Grants access, `--team` for a team's membership, `--group` for a team's repository access, `--dry-run` to record it only |
| `jit:revoke 12` | Ends a grant early |
| `jit:expire` | Ends the grants that have run out |
| `jit:list`, `jit:list --status expired`, `jit:list --all` | Lists the pending and active grants, or those in a status |
| `jit:capabilities`, `jit:capabilities bitbucket` | Shows what each provider supports |
| `jit:reconcile` | Lists where the providers disagree with the grants |

`--actor` and `--requester` name who's at the console, `console` by default.

### Configuration

| Variable | Default | |
| --- | --- | --- |
| `JIT_REQUIRE_APPROVAL` | `false` | Whether every grant waits for approval |
| `JIT_APPROVERS` | | Who gets an email about pending grants, comma-separated |
| `JIT_DEFAULT_DURATION` | `60` | Minutes a grant lasts when it doesn't say |
| `JIT_MAX_DURATION` | `1440` | The most minutes from now a grant may last |
| `JIT_DRY_RUN` | `false` | Record changes without asking the providers |
| `JIT_ALERT_AFTER` | `3` | Refusals in a row to end a grant's access before `GrantStuck` is dispatched |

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

A registration under `github`, `gitlab` or `bitbucket` replaces the built-in provider. A provider that implements `repo_access`, `grant_repo` and `revoke_repo` can take repository grants, and one that implements `team_members`, `add_team_member` and `remove_team_member` can take team grants. Override `covers` when your host's native levels rank. `examples/jit-demo/memory.rs` is a whole provider in a hundred lines.

## Testing

Every built-in provider sends its requests through Laravel's HTTP client, so `client::fake()` answers them, and nothing reaches GitHub:

```rust
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_jit::{GrantRequest, Jit, Permission, Status};

#[laravel::test]
async fn a_hotfix_grant_gives_write_access(app: Application) {
    let http = client::fake()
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

### Live tests

`tests/live` runs the providers against real hosts, on throwaway accounts: per host, an invitation that's listed as pending and cancelled, a team that's created, joined, left and deleted, repository access that's granted, checked in effect and revoked, and a two-minute grant that the scheduler's own expiry task ends. On GitHub it also runs:

| Test | What it checks |
| --- | --- |
| `github_nested_teams` | A parent team and a child under it, whose parent GitHub reports, renamed and described anew with `update_team`, and still under its parent |
| `github_team_repo_access` | A team granted write on the repository, listed at write by `repo_access`, then revoked and gone |
| `github_grant_expires` | Beside the repository grant, a grant of a team's membership, which shares its two minutes, and which the expiry task ends too |
| `github_grant_extended_and_revoked` | A grant that `extend_grant` moves, stored and still in effect, then revoked by hand, which puts back what the account had, such as write through the base permission |
| `github_reconcile_drift` | A grant whose access is removed through the provider, behind the grant's back, which `reconcile` reports as drift, and reports no more once the grant is revoked |
| `github_invite_a_member` | An invitation to the second account by username, a member already, which gives no invitation, as `Invitation::id` says, and leaves none pending |

Each team it creates is named `jit-live-…`, and what a test creates or grants is removed afterwards, even when the test fails, children before their parents, along with leftovers from a run that crashed. It never removes anyone from an organization. Plain `cargo test` never builds it, and CI runs only its tests against a fake GitHub, of the setup checks, the levels it grants, its grants, invitations and teams.

Set up accounts you can lose, never your real organization:

- **GitHub**: a new organization, a private repository in it, a second account that's a plain member of the organization, not an owner and not the token's own account, and an email address that isn't in the organization. Use a fine-grained token whose resource owner is the organization, with Organization **Members: Read and write** and Repository **Administration: Read and write** and **Metadata: Read** on the repository, from an organization owner. A classic token needs `admin:org` and `repo`. A GitHub App needs the same permissions, installed on the organization.
- **GitLab**: a new group, a project in it, a second user who isn't a member of the group or the project, and an email address that isn't. Use a group access token with the Owner role, or an owner's personal access token, with the `api` scope.
- **Bitbucket Cloud**: a new workspace, a repository in it, and a second account that's a member of the workspace without an explicit permission on the repository, by its Atlassian account ID. Use an Atlassian API token of a workspace admin, with `read:workspace:bitbucket`, `read:repository:bitbucket`, `admin:repository:bitbucket`, `write:permission:bitbucket` and `delete:permission:bitbucket`. API 2.0 can't invite people or manage groups, so Bitbucket runs the repository and grant tests only.

| Host | Variables |
| --- | --- |
| GitHub | `JIT_LIVE_GITHUB_ORG`, `JIT_LIVE_GITHUB_REPO`, `JIT_LIVE_GITHUB_USER` (the second account's login), `JIT_LIVE_GITHUB_INVITEE` (the email address), and `JIT_LIVE_GITHUB_TOKEN`, or `JIT_LIVE_GITHUB_APP_ID` and `JIT_LIVE_GITHUB_APP_PRIVATE_KEY` with an optional `JIT_LIVE_GITHUB_APP_INSTALLATION_ID` |
| GitLab | `JIT_LIVE_GITLAB_URL`, `JIT_LIVE_GITLAB_GROUP`, `JIT_LIVE_GITLAB_PROJECT` (its path in the group), `JIT_LIVE_GITLAB_USER` (the second user's username), `JIT_LIVE_GITLAB_INVITEE`, `JIT_LIVE_GITLAB_TOKEN` |
| Bitbucket Cloud | `JIT_LIVE_BITBUCKET_WORKSPACE`, `JIT_LIVE_BITBUCKET_REPO`, `JIT_LIVE_BITBUCKET_USER` (the second account's ID), `JIT_LIVE_BITBUCKET_EMAIL` and `JIT_LIVE_BITBUCKET_API_TOKEN` |

A test whose variables aren't set says which, and passes. Each test first checks the second account's membership, and on GitHub, with a token, that it's neither an owner nor the token's own account, and fails with what to fix, such as `JIT_LIVE_GITHUB_USER is an owner of the org; make it a plain member`.

The repository and grant tests then take away the direct access an earlier run left, and grant one level above what the account still has through what they can't take away, such as a team or the organization's base permission: write over read or nothing, maintain over write, and admin over maintain, or over write on Bitbucket, whose write is maintain too. They check the new level is in effect, and that revoking it, or the grant's expiry, puts back what the account had, not nothing. An account with admin already has nothing above it, so they say so and pass. Under a GitHub App the owner and token checks don't run, so an owner has admin, and these pass the same way.

To run it locally, export the variables, then:

```shell
cargo test --features live-tests --test live -- --ignored --test-threads=1 --nocapture
```

Add `github_`, `gitlab_` or `bitbucket_` after `--ignored` to run one host's. To run it from GitHub, add the variables as repository secrets under **Settings → Secrets and variables → Actions**, then run **Actions → Live → Run workflow**. The grant tests wait for their two minutes, which GitHub's repository and team grants share, so GitHub's tests take about two and a half minutes, and a run with every host about seven.

## Trying it out

`examples/jit-demo` registers `memory`, an in-memory provider, beside the built-in ones. `jit:demo` grants `octocat` write access to `acme/api` for three seconds, waits for it to run out, ends it as the scheduler would, and prints the audit log. CI builds it.

```shell
cargo run --example jit-demo -- migrate
cargo run --example jit-demo -- jit:demo
cargo run --example jit-demo -- jit:capabilities
```

## What isn't supported yet

- Bitbucket Cloud invitations, removing workspace members, and creating, changing or deleting groups and their members: API 2.0 has none of these.
- Bitbucket Data Center and Server, and GitHub's GraphQL API.
- Grants of organization membership or organization roles. Invitations aren't time-limited.
- Approval endpoints: approving and denying are methods your application's routes call, with its own users and policy.
- GitHub reports a collaborator's highest role from every source, so a collaborator who also has access through a team has that team's role recorded as their prior direct role, and it's what's put back.
- A grant whose application was interrupted stays `applying` until someone looks at it. `jit:reconcile` reports it.

## License

MIT. See [LICENSE](LICENSE).
