# Changelog

## 0.3.0

Released on 2026-12-28, for `laravel-rust` 0.7.0.

### Security

- A host URL given at runtime (`Jit::build`, and grants through a connection) can't lead the server into its own network, also by DNS rebinding. Such a URL must be https, and an address that's loopback, private, link-local, unique-local, shared (CGNAT), multicast, unspecified or otherwise not public is refused, in IPv4, IPv6 or an IPv4 address inside IPv6. A name is looked up as each connection is made, retries included, refused when any of its addresses isn't public, and the connection goes to an address that was checked, with the URL's host as its `Host` header and TLS name. Only global unicast IPv6 addresses count as public. `GitHub::new`, `GitLab::new` and `Bitbucket::new` don't check `url`: they're for hosts configured from the environment. An address that counts as public but leads inside, such as Azure's `168.63.129.16` or your server's own public address, needs an egress rule. Redirects are still not followed. Before, the crate checked nothing, and an application's own check could be passed by a name that resolved differently the second time.

### Added

- `JitServiceProvider::allow_local_hosts`. Off by default; keep it off in production if any tenant can give a URL.

### Upgrading

- `Jit::build` now fails with `Error::Invalid` for a `url` that isn't the host's default and is `http://`, has a user name or password, or is an address that isn't public. A name that resolves to one fails at the first request, with `Error::Http`. If your application itself names a self-managed host on your network, add `.allow_local_hosts()` to `JitServiceProvider`, or register it from the environment. Don't, if tenants type the URL in. A stored connection that's refused keeps its grants from ending until it's allowed, and they're tried again as with any failing connection.
- Requests to such a URL no longer go through `HTTPS_PROXY`, which would look the host up itself. `allow_local_hosts` keeps the proxy.
- With `allow_local_hosts`, `Jit::build` still refuses a `url` with a brace, a user name or a password, and now one that isn't a URL.
- Providers configured from the environment, those registered with `extend`, and the default hosts behave as before.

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
