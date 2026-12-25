# Changelog

## 0.1.0

Unreleased. The first release, for `laravel-rust` 0.5.0.

- GitHub, GitLab and Bitbucket Cloud providers in one vocabulary: invitations, members, teams and repository access. Third parties add their own with `Jit::extend`.
- Credentials at runtime, per tenant, with `Jit::build` and `Jit::forget`: a GitHub App installation, a GitLab token or a Bitbucket API token. A provider is kept per credential, and no secret is shown in `Debug` output.
- Grants through a tenant's credentials: `GrantRequest::connection`, resolved by `JitServiceProvider::connections_using`.
- Time-limited grants with approvals, expiry by the scheduler, reconciling, an append-only audit log, events and `jit:*` commands, with the `database` feature.
- `Jit::fake` for applications' tests.
- `Jit::extend_grant` moves only a grant that needed no approval. For one that did, request a new grant, which is approved anew.

One migration set: `jit_grants`, `jit_audit` and `jit_locks`.

Planned for a later release: a way to close by hand a grant whose repository was deleted or moved to another organization. Until then, ending it is tried again every hour.
