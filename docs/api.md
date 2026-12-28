# API reference

The [README](../README.md) shows each task. The full signatures are in the [rustdoc](https://docs.rs/laravel-jit).

## Contents

- [Vocabulary](#vocabulary)
- [Credentials and permissions](#credentials-and-permissions)
- [Capabilities](#capabilities)
- [Permissions](#permissions)
- [Writing a provider](#writing-a-provider)
- [Errors](#errors)
- [Commands](#commands)
- [Configuration](#configuration)
- [The fake](#the-fake)
- [Live tests](#live-tests)

## Vocabulary

Every provider shares this vocabulary:

| Concept | GitHub | GitLab | Bitbucket Cloud |
| --- | --- | --- | --- |
| Organization | Organization | Group, by full path | Workspace |
| Team | Team, by slug | Subgroup, by path within the group | Group, by slug |
| Repository | Repository | Project, by path within the group | Repository slug, or `project:KEY` for a project's permissions |
| User | Login | Username, or numeric user ID | Account ID, or `{UUID}` |
| Project (a group of repositories) | | | Project, by key |

Granting a permission a user or team already has isn't an error, and neither is removing access that's already gone. A host answers `404` for what the credentials can't see too, so a removal that gets one reads the list, and fails unless the access is gone from it. Lists follow every page, by the `Link` header, or GitLab's `X-Next-Page` when there's no link, on the same host and up to 1,000 pages. An answer over 10 MB fails, and so does a redirect: set the host's final URL. A `429` or `503` with `Retry-After` is retried when the wait fits in the request's minute, and a dropped connection, `502` or `504` is retried for requests that can't change anything twice. A spent rate limit fails with `Error::RateLimited` and its reset time, from GitHub's `X-RateLimit-*` or GitLab's `RateLimit-*` headers. GitHub's secondary rate limit, a `403` or `429` with `Retry-After` or a message about a rate limit, is `RateLimited` too, until `Retry-After`, or for a minute when it gives none. Other refusals fail with a typed error that says what went wrong: `Error::Unauthorized` for a `401`, `Forbidden` for a `403`, `NotFound` for a `404`, `Conflict` for a `409`, `Rejected` for a `422`, and `Api` with the status for the rest, each with the provider's message. `Error::is_status(code)` matches any of them.

Tokens travel in `Authorization` headers, which Laravel's HTTP client redacts, and paths that carry an email address or a Bitbucket account ID are sent with `redact_url`. An answer that can't be read fails without quoting its body, and a token that a host repeats in an error is replaced, so tokens stay out of errors, logs and the audit log. A test captures every span and log line, at every level, through each provider's calls to check it.

## Credentials and permissions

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

For `health`, a GitHub App's installation is read: it has to be on the organization, not suspended, with `members: write` and `administration: write`. A classic token's scopes must include `admin:org` and `repo`. A fine-grained token doesn't say what it holds, so only whether it reads the organization is checked. `find_user` finds only addresses people made public on their GitHub profile; GitHub has no other lookup. A member's `name` is their login. GitHub answers `204` to a change that was so already, so for a `Receipt`'s `already`, `grant_repo`, `revoke_repo`, `add_team_member` and `remove_team_member` read what's there first. A read that fails doesn't stop the change, and `already` is then `false`.

`custom_roles` and `role_permissions` are GitHub Enterprise Cloud's: another plan answers `404` or `422`, which is the error you get. `role_permissions` reads two lists, and when one fails, it answers the other and says which in `failed`; it's an error only when both do. They need Organization **Custom repository roles: Read**, or the `admin:org` scope. `failed_invitations` needs what invitations do.

Only a member of the organization can be added to a team: `add_team_member` refuses anyone else, as GitHub would invite them to the whole organization. A user outside the organization gets an invitation to the repository rather than access, which they have once they accept it. Removing a user also withdraws the repository invitations they haven't accepted. `remove_member` withdraws their invitation to the organization too, but one sent to an email address stays until `cancel_invitation`. GitHub deletes a removed collaborator's private forks of the repository, so revoking access does too.

### GitLab

REST API v4, on gitlab.com or a self-hosted GitLab:

```ini
GITLAB_URL=https://gitlab.com   # or your GitLab
GITLAB_TOKEN=                   # a group, project or personal access token
```

The token needs the `api` scope. A group access token with the Owner role covers the group, its subgroups and its projects. A personal access token acts with its user's roles: Owner of the group for invitations and members, and Maintainer of a project for its members and for sharing it with a group.

For `health`, the token needs the `api` scope and to be active, and `expires_on` is when it stops. It says nothing about `org`: list its `repositories` to see whether the token reaches it. `find_user` finds public addresses, and with an administrator's token on a self-managed GitLab private ones too, once they're confirmed: anyone can sign up with someone else's. Anyone else's private address can't be looked up, so someone who accepted an invitation may not be found by email. The one exception: a group's owner on gitlab.com sees the addresses of the group's [enterprise users](https://docs.gitlab.com/user/enterprise_user/), and when `org` names that group, its members are searched for the address too. A member's `name` is their GitLab name. `find_repository(id)` is `GET /projects/:id`, and answers `org` as the first part of the project's path, as `all_repositories` does. `repositories` lists a group's projects and its subgroups', `all_repositories` every project the token's user is a member of, and `all_groups` every group it sees.

`add_member` gives a group or subgroup membership any level, and `grant_repo_until` a project one. GitLab removes each on its date. Without a date, a membership that has one keeps it, and a project shared with a group again keeps the share's.

A custom role (Ultimate) is written `developer:7`: its base role and the member role's ID, as `custom_roles` answers it. It's read back the same way, so a grant puts it back when it ends. It goes to users, by `grant_repo`, `add_member` and invitations, not to a group a project is shared with. A team grant refuses a member who has one, as a team role couldn't put it back. `Jit::grant` refuses a custom role for someone whose direct role there, plain or custom, is above its base, as it would lower them: the grant is `failed`. An Owner has all a custom role gives, so theirs changes nothing. `grant_repo`, `add_member` and invitations don't check, as they replace whatever role someone has. An approval rule that lets `Write` and below through holds custom roles back, as `Write` covers none. `custom_roles` reads the group's on gitlab.com, which takes its Owner, and a self-managed instance's own, which takes an administrator. `role_permissions` comes from GraphQL. A role can be deleted once nobody has it, as while a grant replaces it: ending that grant then removes the access. An approver sees only `developer:7`, so show them what `custom_roles` says it holds.

`rotate_token(None, expires_on)` rotates a personal access token, and `rotate_token(Some(group), ..)` a group access token; a project access token isn't covered. The token needs the `api` or `self_rotate` scope. The request is sent once, never retried, as GitLab revokes every token of the family when a revoked one is rotated again. So a provider refuses to rotate its token again once it did, or once an answer was lost, and with several servers, rotate under a lock, as the README shows. If the answer is lost, the new token is too: make another on GitLab. Without `expires_on`, GitLab may give the new token a week. The registered provider and `Jit::build`'s keep the old token, so store the new one, then build with it and `forget` the old.

An email address gets an invitation, which `cancel_invitation` withdraws by the address. A user GitLab knows joins at once, by their address too, and `cancel_invitation` doesn't remove them. An invitation goes to one address: a list is refused. Inviting someone who's a member already sets their role, and their end date to the one given or to none. When GitLab leaves the end date as it was, `invite_until`, and `invite_to_repo` with a date, fail with a `409`. Where an administrator approves promotions, GitLab queues the change and gives nothing: that's an error, and the administrator must reject it, as nothing here ends what they approve later. A team that a project is shared with is a group's full path, such as `acme/backend`, as a bare `backend` is someone else's top-level group, and sharing a project with a group again changes its level. Deleting a subgroup schedules it for deletion after GitLab's retention period.

### Bitbucket Cloud

REST API 2.0, with an Atlassian API token, an OAuth consumer, or an access token:

```ini
BITBUCKET_EMAIL=             # the Atlassian account's email
BITBUCKET_API_TOKEN=         # an API token with Bitbucket scopes
# or an OAuth consumer's key and secret
BITBUCKET_CONSUMER_KEY=      # the consumer's Key
BITBUCKET_CONSUMER_SECRET=   # the consumer's Secret
# or a workspace access token, which lists members only: untested for permissions
BITBUCKET_TOKEN=
```

Bitbucket documents only API tokens, which replaced app passwords, for reading and changing permissions. Give the token `read:workspace:bitbucket`, `read:repository:bitbucket`, `admin:repository:bitbucket`, `write:permission:bitbucket` and `delete:permission:bitbucket`, and `admin:project:bitbucket` for project permissions. An OAuth consumer trades its key and secret for an hour's access token through the client credentials grant, and its schema lists the `repository:admin` and `project:admin` scopes, but the permission endpoints' own descriptions name only API tokens. Bitbucket doesn't let access tokens read or change permissions at all. That's from its documentation: a workspace access token for permissions and grants is untested against the live API.

A member's `name` is their Bitbucket nickname, or else their display name. For a `Receipt`'s `already`, `grant_repo`, `revoke_repo`, `add_team_member` and `remove_team_member` read what's there first.

`project:KEY` gives access to every repository in the project, now and later.

API 2.0 has no endpoints to invite people, remove them from a workspace, or create, change or delete groups, so those operations fail with `Error::Unsupported`. Groups are listed, and their members read, added and removed, through API 1.0 (`/1.0/groups/{workspace}`), which Atlassian keeps for groups; it sits beside `url`'s `/2.0`. Only a workspace member can be added, a group has no maintainers, and managing groups takes a workspace administrator's credentials.

For `health`, the workspace, its repositories, its projects and its groups are each read, and what the credentials can't read is a problem. Bitbucket doesn't say which scopes a token holds, so writing isn't checked. `find_user` needs a workspace administrator's credentials: Bitbucket filters members by email address for nobody else.

### At runtime

| Constructor | For | `url` default |
| --- | --- | --- |
| `GitHubConfig::app(app_id, private_key, installation_id)` | A GitHub App's installation | `https://api.github.com` |
| `GitLabConfig::token(token)` | A group, project or personal access token | `https://gitlab.com` |
| `BitbucketConfig::api_token(email, api_token)` | An Atlassian API token | `https://api.bitbucket.org/2.0` |

Each takes `.url(..)`. One that isn't the default must be https with a public host, and its requests skip the environment's proxy, unless `JitServiceProvider::allow_local_hosts()` is set; the environment's own `GITHUB_API_URL`, `GITLAB_URL` and the like aren't checked. Other ways to sign in, such as a GitHub token or a Bitbucket OAuth consumer, set the config's public fields, as in `GitHubConfig { token: Some(token), app_id: None, app_private_key: None, app_installation_id: None, url }`.

### Grants through a connection

| Method | Does |
| --- | --- |
| `JitServiceProvider::connections_using(async \|name: String\| ..)` | Resolves a connection's name to its credentials, any of the above |
| `GrantRequest::connection(name)` | Grants through them, kept as `Grant::connection` and `AuditEntry::connection` |
| `JitServiceProvider::allow_local_hosts()` | Lets their `url` be on a private network, over http too. Off by default. Keep it off in production if any tenant can give a URL: it's for all of them |

A `url` is judged by its address alone. Some that count as public still lead somewhere inside, such as Azure's wire server at `168.63.129.16`, another cloud's metadata service on a public address, or your server's or load balancer's own public address: block those with egress rules.

## Capabilities

What each built-in provider supports, as `Provider::capabilities()` and `jit:capabilities` report it. The rest fail with `Error::Unsupported { provider, operation }`.

| Operation | GitHub | GitLab | Bitbucket Cloud |
| --- | --- | --- | --- |
| `invite` (email, username or ID) | `POST /orgs/{org}/invitations` | `POST /groups/:id/invitations` | Unsupported |
| `remove_member` | `DELETE /orgs/{org}/memberships/{user}`, which takes an invitation to them back too | `DELETE /groups/:id/members/:user_id` | Unsupported |
| `members` | `GET /orgs/{org}/members` | `GET /groups/:id/members` | `GET /workspaces/{workspace}/members` |
| `pending_invitations` | `GET /orgs/{org}/invitations` | `GET /groups/:id/invitations` | Unsupported |
| `cancel_invitation` | `DELETE /orgs/{org}/invitations/{id}` | `DELETE /groups/:id/invitations/:email` | Unsupported |
| `teams` | `GET /orgs/{org}/teams` | `GET /groups/:id/subgroups` | `GET /1.0/groups/{workspace}/` |
| `create_team` | `POST /orgs/{org}/teams` | `POST /groups` with `parent_id` | Unsupported |
| `update_team` | `PATCH /orgs/{org}/teams/{team}` | `PUT /groups/:id` | Unsupported |
| `delete_team` | `DELETE /orgs/{org}/teams/{team}` | `DELETE /groups/:id` | Unsupported |
| `team_members` | `GET /orgs/{org}/teams/{team}/members` | `GET /groups/:id/members` | `GET /1.0/groups/{workspace}/{group}/members/` |
| `add_team_member` | `PUT /orgs/{org}/teams/{team}/memberships/{user}` | `POST`, or `PUT` when present, `/groups/:id/members` | `PUT /1.0/groups/{workspace}/{group}/members/{user}/` |
| `remove_team_member` | `DELETE /orgs/{org}/teams/{team}/memberships/{user}` | `DELETE /groups/:id/members/:user_id` | `DELETE /1.0/groups/{workspace}/{group}/members/{user}/` |
| `repo_access` | `GET /repos/{org}/{repo}/collaborators?affiliation=direct`, `GET /repos/{org}/{repo}/teams` | `GET /projects/:id/members`, the project's `shared_with_groups` | `GET …/permissions-config/users` and `/groups` |
| `grant_repo` | `PUT /repos/{org}/{repo}/collaborators/{user}`, `PUT /orgs/{org}/teams/{team}/repos/{org}/{repo}` | `POST`, or `PUT` when present, `/projects/:id/members`, `POST /projects/:id/share` | `PUT …/permissions-config/users/{id}` or `/groups/{slug}` |
| `revoke_repo` | `DELETE` the same, and the user's pending repository invitations | `DELETE /projects/:id/members/:user_id`, `DELETE /projects/:id/share/:group_id` | `DELETE` the same |
| `effective_access` | `GET /repos/{org}/{repo}/collaborators/{user}/permission` | `GET /projects/:id/members/all/:user_id` | `GET /workspaces/{workspace}/permissions/repositories/{repo}` |
| `find_user` | `GET /search/users`, then `GET /users/{login}` | `GET /users?search=`, then `GET /users/:id` | `GET /workspaces/{workspace}/members?q=user.email IN (..)` |
| `health` | `GET /app/installations/{id}`, or `GET /user` and `GET /orgs/{org}` | `GET /personal_access_tokens/self`, `GET /user` | `GET /workspaces/{workspace}`, and one of each list |
| `repositories` | `GET /orgs/{org}/repos` | `GET /groups/:id/projects` | `GET /repositories/{workspace}` |
| `projects` | Unsupported | Unsupported: its projects are `repositories` | `GET /workspaces/{workspace}/projects` |
| `all_repositories` | Unsupported | `GET /projects?membership=true` | Unsupported |
| `find_repository` | Unsupported | `GET /projects/:id` | Unsupported |
| `all_groups` | Unsupported | `GET /groups` | Unsupported |
| `add_member` (with a date) | Unsupported | `POST`, or `PUT` when present, `/groups/:id/members` | Unsupported |
| `grant_repo_until` | Unsupported | As `grant_repo`, with `expires_at` | Unsupported |
| `invite_to_teams` | `POST /orgs/{org}/invitations` with `team_ids` | Unsupported: `invite` to the subgroup | Unsupported |
| `repo_invitation` | `GET /repos/{org}/{repo}/invitations`, then the direct collaborators | Unsupported | Unsupported |

| `failed_invitations` | `GET /orgs/{org}/failed_invitations` | Unsupported | Unsupported |
| `invite_until` | Unsupported | `POST /groups/:id/invitations` with `expires_at` | Unsupported |
| `invite_to_repo` | Unsupported: `grant_repo` invites an outsider, by login | `POST /projects/:id/invitations` | Unsupported |
| `repo_invitations` | `GET /repos/{org}/{repo}/invitations` | `GET /projects/:id/invitations` | Unsupported |
| `cancel_repo_invitation` (by) | `DELETE …/invitations/{id}` (ID) | `DELETE /projects/:id/invitations/:email` (address) | Unsupported |
| `custom_roles` | `GET /orgs/{org}/custom-repository-roles` | `GET /groups/:id/member_roles`, or `/member_roles` | Unsupported |
| `role_permissions` | `GET /orgs/{org}/repository-fine-grained-permissions` and `organization-fine-grained-permissions` | GraphQL `memberRolePermissions` | Unsupported |
| `rotate_token` | Unsupported | `POST /personal_access_tokens/self/rotate`, or a group's `access_tokens/self/rotate` | Unsupported |

`repositories`, `projects`, `all_repositories` and `all_groups` answer a `Page` of up to 100: pass its `next` as the cursor, up to page 1,000, past which it fails. `repo_invitation` answers `Pending`, `Expired`, `Accepted` or `Cancelled`, the last for one withdrawn or declined.

## Permissions

`Permission` is shared by every provider: `Read`, `Triage`, `Write`, `Maintain` and `Admin`. Each maps to the strongest native level that gives no more than it does, and `Permission::Native("…")` passes a provider's own level through for anything the shared ones can't say.

| Permission | GitHub | GitLab | Bitbucket Cloud |
| --- | --- | --- | --- |
| `Read` | `pull` | Reporter (20) | `read` |
| `Triage` | `triage` | Reporter (20) | `read` |
| `Write` | `push` | Developer (30) | `write` |
| `Maintain` | `maintain` | Maintainer (40) | `write` |
| `Admin` | `admin` | Owner (50) | `admin` |
| Native | `moderate`, or a custom repository role's name | `minimal_access` (5), `guest` (10), `planner` (15), `security_manager` (25), a number, or a custom role as `developer:7` | `create-repo` on a project |

Reading levels back gives the shared permission they map from, so GitLab's Reporter reads as `Read`, and Bitbucket's `write` as `Write`. GitHub's `read` and `write` read as `Read` and `Write`. GitLab ranks its native levels, so a Security Manager already has `Read`, and GitHub ranks its built-in `moderate` role between `Triage` and `Write`, so a writer can moderate already, and a grant of `moderate` to someone with `triage` puts `triage` back when it ends. A GitHub custom role's name doesn't say which role it adds to, so only `Admin` covers it, and it covers only `Read`: a grant of one to an admin, or of `Read` to someone who holds one, changes nothing.

Before a direct change, `provider.check_not_lowering(&held, &wanted)?` fails with `Error::Invalid` unless `wanted` covers `held`. It's stricter than `Jit::grant`, which may replace what it can't compare, as it puts it back.

A change answers a `Receipt` with the provider's `request_id`, the `id` of what it created, and `already`, `true` when it was so before and nothing changed.

A team grant makes its user a team maintainer for `Maintain` and `Admin`, and a member otherwise. On GitLab, a subgroup's member has Developer (30) and a maintainer Maintainer (40). Inviting with `Admin` makes a GitHub organization owner, and a GitLab invitation takes the role's access level.

## Writing a provider

What a `Provider` can say about its host, besides the operations. Each has a default.

| Method | Says | Default |
| --- | --- | --- |
| `covers(held, wanted)` | Whether one permission gives all another does | The shared permissions' order |
| `check_not_lowering(held, wanted)` | Refuses a direct grant that wouldn't give all they hold, for callers to check before `grant_repo` | `covers(wanted, held)` |
| `parse_permission(name)` | The permission a name means, so that approval rules see a shared one | The shared names, or `Native` |
| `host()` | Which host it is, so that grants of the same access overlap | `name()` |
| `identify(org, named)` | The lasting ID of a repository, team or subject | None, so names are used |
| `current_name(org, named, id)` | What the host calls that ID now | The name it had |

`Named` is a `Repo`, a `Team` or a `Subject`. A `RepoAccess` carries its subject's `id` when the host gives one, which is compared with `identify`'s.

## Errors

Provider calls fail with `laravel_jit::Error`, whose message says what to do next. `?` turns it into `laravel::Error` with the status below.

| Variant | When | Status |
| --- | --- | --- |
| `Unsupported` | The host can't do this | 501 |
| `Connection` | A grant's connection gave no usable credentials | 500 |
| `UnknownProvider` | No provider has that name | 404 |
| `NotConfigured` | Credentials are missing | 500 |
| `Invalid` | The input or a credential can't be used, or the host queued the change | 422 |
| `RateLimited` | The host's rate limit ran out, until `reset_at` | 503 |
| `Unauthorized` | `401`: wrong, expired or revoked credentials | 502 |
| `Forbidden` | `403`: a permission is missing | 502 |
| `NotFound` | `404`: not there, or not visible | 404 |
| `Conflict` | `409` | 409 |
| `Rejected` | `422` | 422 |
| `Api` | Any other status | 502 |
| `Http` | No answer, or one that can't be read | 502 |

## Commands

| Command | Does |
| --- | --- |
| `jit:invite github acme taylor@example.com --role write` | Invites someone to an organization, by email, username or ID |
| `jit:grant github acme --repo api --user octocat --permission write --for 2h --reason "INC-4521"` | Grants access, `--team` for a team's membership, `--group` for a team's repository access, `--forever` for no expiry, `--dry-run` to record it only |
| `jit:revoke 12` | Ends a grant early, `--remove` to take the access away rather than put back what was there |
| `jit:expire` | Ends the grants that have run out |
| `jit:list`, `jit:list --status expired`, `jit:list --all` | Lists the pending and active grants, or those in a status |
| `jit:capabilities`, `jit:capabilities bitbucket` | Shows what each provider supports |
| `jit:reconcile` | Lists where the providers disagree with the grants |

`--actor` and `--requester` name who's at the console, `console` by default.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `JIT_REQUIRE_APPROVAL` | `false` | Whether every grant waits for approval |
| `JIT_APPROVERS` | | Who gets an email about pending grants, comma-separated |
| `JIT_DEFAULT_DURATION` | `60` | Minutes a grant lasts when it doesn't say |
| `JIT_MAX_DURATION` | `1440` | The most minutes from now a grant may last |
| `JIT_ALLOW_FOREVER` | `false` | Whether `.forever()` grants, with no expiry, are allowed |
| `JIT_DRY_RUN` | `false` | Record changes without asking the providers |
| `JIT_ALERT_AFTER` | `3` | Refusals in a row to end a grant's access before `GrantStuck` is dispatched |

## The fake

`Jit::fake()` returns a `JitFake`. From then on `Jit::provider`, `Jit::build` and grants answer from memory, without checking credentials. It panics when `APP_ENV` starts with `prod`, in any case.

| Method | Does |
| --- | --- |
| `calls()` | Every `Call`, in order: `provider`, `operation`, `org`, `target`, `subject`, `permission`, `expires_on` |
| `call.used(credentials)` | Whether the call went through a provider built with exactly these |
| `assert_sent(\|call\| ..)` | Panics unless a call matches |
| `assert_nothing_sent()` | Panics if any was made |

It remembers repository access, team members, teams and invitations. `members` lists nobody, and lists of repositories, projects and groups are empty, and `find_repository` finds none. A `Receipt`'s `already` follows what it remembers. `assert_forgotten(credentials)` checks that `Jit::forget` was called with them. `find_user` finds a user whose username is the address, no invitation has failed, there are no custom roles, `rotate_token` answers `fake-token`, `health` is healthy, and `repo_invitation` is `Accepted` when the user has access, `Cancelled` when not.

## Live tests

`tests/live` runs the providers against real hosts, on throwaway accounts: per host, an invitation that's listed as pending and cancelled, a team that's created, joined, left and deleted, repository access that's granted, checked in effect and revoked, and a two-minute grant that the scheduler's own expiry task ends. On GitHub it also runs:

| Test | What it checks |
| --- | --- |
| `github_nested_teams` | A parent team and a child under it, whose parent GitHub reports, renamed and described anew with `update_team`, and still under its parent |
| `github_team_repo_access` | A team granted write on the repository, listed at write by `repo_access`, then revoked and gone |
| `github_grant_expires` | Beside the repository grant, a grant of a team's membership, which shares its two minutes, and which the expiry task ends too |
| `github_grant_extended_and_revoked` | A grant that `extend_grant` moves, stored and still in effect, then revoked by hand, which puts back what the account had, such as write through the base permission |
| `github_reconcile_drift` | A grant whose access is removed through the provider, behind the grant's back, which `reconcile` reports as drift, and reports no more once the grant is revoked |
| `github_invite_a_member` | An invitation to the second account by username, a member already, which gives no invitation, as `Invitation::id` says, and leaves none pending |

Each team it creates is named `jit-live-…`, and what a test creates or grants is removed afterwards, even when the test fails, children before their parents, along with leftovers from a run that crashed. It never removes anyone from an organization. Plain `cargo test` never builds it, and CI doesn't run it: `.github/workflows/live.yml` does, by hand.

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
