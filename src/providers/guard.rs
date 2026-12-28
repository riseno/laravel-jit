//! A host the application was given at runtime, such as a tenant's GitLab, is a public one: the
//! server connects to it with the tenant's token, and mustn't be led into its own network (SSRF).
//! The addresses are checked by the lookup that the connection is made to, so a name can't answer
//! the check with one address and the connection with another (DNS rebinding), as `laravel-sso`
//! does for identity providers.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use laravel::http::client::PendingRequest;
use laravel::http::client::reqwest::{Url, dns};

use crate::{Error, Result};

/// The URL, if requests may go to it: a host of its own and no user or password, and unless
/// `local_hosts`, https and not an address inside. A name's addresses are checked as each
/// connection resolves it, by [`pin`].
pub(crate) fn check(url: &str, local_hosts: bool) -> Result<()> {
    let refused = |why: &str| Err(Error::Invalid(format!("the host's URL {why}")));
    // The HTTP client fills `{placeholders}` with a request's parameters, in the host too.
    if url.contains(['{', '}']) {
        return refused("has a brace in it");
    }
    let Ok(url) = Url::parse(url) else {
        return refused("isn't a URL");
    };
    if !url.username().is_empty() || url.password().is_some() {
        return refused("has a user name or password in it");
    }
    if local_hosts {
        return Ok(());
    }
    if url.scheme() != "https" {
        return refused("isn't https");
    }
    let Some(host) = url.host_str() else {
        return refused("has no host");
    };
    // An address isn't looked up, so it's checked here. A name doesn't parse as one.
    let address = host.trim_start_matches('[').trim_end_matches(']').parse();
    if address.is_ok_and(|ip| !is_public(ip)) {
        return refused("is an address on a private network");
    }
    Ok(())
}

/// With `public_only`, the request connects only to addresses that were looked up and found public, with the URL's
/// host as its `Host` header and TLS name. Not through the environment's proxy, which would
/// resolve the host itself.
pub(crate) fn pin(request: PendingRequest, public_only: bool) -> PendingRequest {
    if !public_only {
        return request;
    }
    pin_to(request, |host: String| async move {
        let addresses = tokio::net::lookup_host((host, 0)).await?;
        Ok(addresses.collect())
    })
}

/// [`pin`] with the lookup to use, which a test gives.
fn pin_to<L, F>(request: PendingRequest, lookup: L) -> PendingRequest
where
    L: Fn(String) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
{
    request.configure_transport(move |transport| {
        transport
            .no_proxy()
            .dns_resolver(PublicOnly(lookup.clone()))
    })
}

/// Resolves a host with its lookup, and refuses it when any of its addresses isn't public, in the
/// words a host with no address gets, so a tenant can't map the network by its names.
struct PublicOnly<L>(L);

impl<L, F> dns::Resolve for PublicOnly<L>
where
    L: Fn(String) -> F + Send + Sync,
    F: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
{
    fn resolve(&self, name: dns::Name) -> dns::Resolving {
        let host = name.as_str().to_owned();
        let looked_up = (self.0)(host.clone());
        Box::pin(async move {
            let addresses = looked_up.await.unwrap_or_default();
            if addresses.is_empty() || addresses.iter().any(|address| !is_public(address.ip())) {
                return Err(format!("{host} isn't a name on the public internet").into());
            }
            Ok(Box::new(addresses.into_iter()) as dns::Addrs)
        })
    }
}

/// Whether an address is on the public internet. IPv4: not loopback, private, link-local (such as
/// a cloud's metadata service at 169.254.169.254), shared, documentation, benchmarking, multicast,
/// reserved or unspecified. IPv6: global unicast only, or a public IPv4 address inside.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                // "This network", with the unspecified address, and what's reserved.
                || a == 0
                || a >= 240
                // Shared address space (carrier-grade NAT), 100.64.0.0/10.
                || (a == 100 && (64..128).contains(&b))
                // Benchmarking, 198.18.0.0/15.
                || (a == 198 && (18..20).contains(&b))
                // IETF protocol assignments, 192.0.0.0/24, and 6to4's relays, 192.88.99.0/24.
                || [a, b, c] == [192, 0, 0]
                || [a, b, c] == [192, 88, 99])
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // An IPv4 address inside, which a gateway or the host's stack may reach for it, is
            // that address: mapped (::ffff:0:0/96), NAT64's (64:ff9b::/96) or 6to4's (2002::/16).
            let v4 = |high: u16, low: u16| {
                let address = (u32::from(high) << 16) | u32::from(low);
                is_public(IpAddr::V4(Ipv4Addr::from(address)))
            };
            match segments {
                [0, 0, 0, 0, 0, 0xffff, high, low] | [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                    return v4(high, low);
                }
                [0x2002, high, low, ..] => return v4(high, low),
                _ => {}
            }
            let [first, second, ..] = segments;
            // Global unicast, 2000::/3, without what's in it that isn't: IETF protocol
            // assignments, 2001::/23 (Teredo, which hides an IPv4 address, benchmarking and
            // ORCHID among them), and documentation, 2001:db8::/32 and 3fff::/20.
            (first & 0xe000) == 0x2000
                && !(first == 0x2001 && (second < 0x200 || second == 0x0db8))
                && !(first == 0x3fff && second < 0x1000)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use dns::Resolve as _;
    use laravel::http::client::{self, reqwest::Method};
    use laravel::testing::prelude::*;

    use super::*;
    use crate::providers::http;

    /// What the connection is given when a lookup answers `answers`.
    async fn resolved(answers: &[&str]) -> Option<Vec<SocketAddr>> {
        let addresses: Vec<SocketAddr> = answers
            .iter()
            .map(|ip| SocketAddr::new(ip.parse().unwrap(), 0))
            .collect();
        let resolver = PublicOnly(move |_| std::future::ready(Ok(addresses.clone())));
        let name = "git.tenant.test".parse().unwrap();
        Some(resolver.resolve(name).await.ok()?.collect())
    }

    #[tokio::test]
    async fn the_connection_goes_to_the_addresses_that_were_checked_or_nowhere() {
        static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
        // A rebinding name: public the first time, inside from then on.
        let resolver = PublicOnly(|_| {
            let ip = match LOOKUPS.fetch_add(1, Ordering::SeqCst) {
                0 => [8, 8, 8, 8],
                _ => [127, 0, 0, 1],
            };
            std::future::ready(Ok(vec![SocketAddr::from((ip, 0))]))
        });
        let resolve = || resolver.resolve("rebind.tenant.test".parse().unwrap());

        // One lookup, checked, is what's connected to: nothing looks the name up again.
        let first: Vec<SocketAddr> = resolve().await.ok().unwrap().collect();
        assert_eq!(first, [SocketAddr::from(([8, 8, 8, 8], 0))]);
        assert_eq!(LOOKUPS.load(Ordering::SeqCst), 1);
        // The next connection, such as a retry's, is checked again.
        assert!(resolve().await.is_err());
    }

    #[tokio::test]
    async fn one_private_address_among_public_ones_refuses_the_name() {
        for answers in [
            &["8.8.8.8", "10.0.0.1"][..],
            &["127.0.0.1", "8.8.8.8"],
            &["2606:4700:4700::1111", "fd00::1"],
            &["8.8.8.8", "::ffff:169.254.169.254"],
            &[],
        ] {
            assert_eq!(resolved(answers).await, None, "{answers:?}");
        }
        assert_eq!(resolved(&["8.8.8.8", "1.1.1.1"]).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_name_that_rebinds_under_a_real_request_never_reaches_this_server() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let port = server.local_addr().unwrap().port();
        let lookups = Arc::new(AtomicUsize::new(0));
        let counted = lookups.clone();
        // Public the first time (global unicast that nothing answers), this server from then on.
        let lookup = move |_| {
            let ip: IpAddr = match counted.fetch_add(1, Ordering::SeqCst) {
                0 => "2000::1".parse().unwrap(),
                _ => Ipv4Addr::LOCALHOST.into(),
            };
            std::future::ready(Ok(vec![SocketAddr::new(ip, 0)]))
        };
        // The HTTP client is the application's.
        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create();
        app.scope(async || {
            let request = client::base_url(format!("https://rebind.tenant.test:{port}"))
                .request(Method::GET, "/")
                .configure_transport(|t| t.connect_timeout(Duration::from_millis(500)));
            assert!(http::send("gitlab", pin_to(request, lookup)).await.is_err());
        })
        .await;
        // Each try looked the name up once, and connected to nothing but what that lookup gave.
        assert_eq!(lookups.load(Ordering::SeqCst), 3);
        assert!(matches!(server.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }

    #[test]
    fn only_public_addresses_count_as_public() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.0.1",
            "192.88.99.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::7f00:1",
            "2001:db8::1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a00:1",
            "2002:a9fe:a9fe::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "64:ff9b:1::808:808",
            "::808:808",
            "fec0::1",
            "::ffff:0:127.0.0.1",
            "3fff::1",
            "2001:2::1",
            "100::1",
            "2001:10::1",
            "5f00::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} counted as public");
        }
        for ip in [
            "8.8.8.8",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip} counted as private");
        }
    }
}
