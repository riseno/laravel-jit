# Changelog

## 0.1.0

Unreleased. The first release, for `laravel-rust` 0.5.0.

- GitHub, GitLab and Bitbucket Cloud providers in one vocabulary: invitations, members, teams and repository access. Third parties add their own with `Jit::extend`.
- Credentials at runtime, per tenant, with `Jit::build` and `Jit::forget`: a GitHub App installation, a GitLab token or a Bitbucket API token. A provider is kept per credential, and no secret is shown in `Debug` output.
- Grants through a tenant's credentials: `GrantRequest::connection`, resolved by `JitServiceProvider::connections_using`.
- Time-limited grants with approvals, expiry by the scheduler, reconciling, an append-only audit log, events and `jit:*` commands, with the `database` feature.
- `Jit::fake` for applications' tests.
- Catalogs, a page at a time: `repositories`, Bitbucket's `projects`, and GitLab's `all_repositories` and `all_groups`.
- `find_user` by email address, `health` checks of the credentials, GitHub's `invite_to_teams` and `repo_invitation`.
- GitLab memberships that GitLab ends: `add_member` and `grant_repo_until`.
- Bitbucket group members, listed, added and removed through API 1.0.
- Grants with no expiry, `GrantRequest::forever`, when `JIT_ALLOW_FOREVER` allows them. `Grant::expires_at` is an `Option`.
- `Jit::revoke_and_remove` ends a grant by removing the access rather than putting back what was there. It fails with a `409` for a grant that ended without removing it.
- `failed_invitations` on GitHub; GitLab project invitations with `invite_to_repo`, and `invite_until`; `repo_invitations` and `cancel_repo_invitation`.
- Custom roles: `custom_roles` and `role_permissions` on GitHub and GitLab. GitLab's are written `developer:7`, read back, granted and put back. A grant of one that would lower someone's GitLab role is refused, which `Provider::lowers` decides.
- `rotate_token` for GitLab personal and group access tokens, sent once, and refused on a provider that rotated its token already.
- A revoke the host refuses is tried again by the scheduler, for a grant without an expiry too.
- `Jit::extend_grant` moves only a grant that needed no approval. For one that did, request a new grant, which is approved anew.

One migration set: `jit_grants`, `jit_audit` and `jit_locks`.

Planned for a later release: a way to close by hand a grant whose repository was deleted or moved to another organization. Until then, ending it is tried again every hour.
