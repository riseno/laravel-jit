# Changelog

## 0.2.0

Released on 2026-12-27, for `laravel-rust` 0.7.0. laravel-jit 0.1.x stays on `laravel-rust` 0.5.

- Supports `laravel-rust` 0.7.0 (`=0.7.0`). No API changes; nothing else was forced.
- A write outside a transaction can still run twice after a dropped connection, as the README's "What isn't supported yet" says.

## 0.1.0

Released on 2026-12-26, for `laravel-rust` 0.5.0.

Git hosting access management for Laravel Rust: one vocabulary for GitHub, GitLab and Bitbucket Cloud, and time-limited, approved, audited grants of repository and team access that end on their own.

- Providers for GitHub, GitLab and Bitbucket Cloud: invitations, members, teams, repository access, catalogs, custom roles and token rotation where the host has them. Third parties add their own with `Jit::extend`.
- Credentials from the environment, or per tenant at runtime with `Jit::build` and `Jit::forget`, and grants through a tenant's connection with `connections_using`.
- Time-limited grants with approvals and policies, expiry and revocation by the scheduler, drift reports with `reconcile`, an append-only audit log and events, with the `database` feature.
- `Jit::fake` for applications' tests, which panics when `APP_ENV` starts with `prod`.
- `Receipt::already`, `Member::name`, `Provider::check_not_lowering`, and GitHub's secondary rate limit as `Error::RateLimited`.

One migration set: `jit_grants`, `jit_audit` and `jit_locks`. Not yet: a way to close a grant by hand whose repository was deleted or moved away, which is tried again every hour until then, and the other limits in the README's "What isn't supported yet".
