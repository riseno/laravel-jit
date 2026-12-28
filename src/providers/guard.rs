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

/// The URL, if requests may go to it: https, a host of its own, no user or password, and not an
/// address inside. A name's addresses are checked as each connection resolves it, by [`pin`].
pub(crate) fn check(url: &str) -> Result<()> {
    let refused = |why: &str| Err(Error::Invalid(format!("the host's URL {why}")));
    // The HTTP client fills `{placeholders}` with a request's parameters, in the host too.
    if url.contains(['{', '}']) {
        return refused("has a brace in it");
    }
    let Ok(url) = Url::parse(url) else {
        return refused("isn't a URL");
    };
    if url.scheme() != "https" {
        return refused("isn't https");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return refused("has a user name or password in it");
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
    request.configure_transport(|transport| {
        transport
            .no_proxy()
            .dns_resolver(PublicOnly(|host: String| async move {
                let addresses = tokio::net::lookup_host((host, 0)).await?;
                Ok(addresses.collect())
            }))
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

/// Whether an address is on the public internet: not loopback, private, link-local (such as a
/// cloud's metadata service at 169.254.169.254), shared, documentation, benchmarking, multicast,
/// reserved or unspecified.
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
            // that address: mapped (::ffff:0:0/96), compatible (::/96, with :: and ::1), NAT64's
            // (64:ff9b::/96) or 6to4's (2002::/16).
            let v4 = |high: u16, low: u16| {
                let address = (u32::from(high) << 16) | u32::from(low);
                is_public(IpAddr::V4(Ipv4Addr::from(address)))
            };
            match segments {
                [0, 0, 0, 0, 0, 0 | 0xffff, high, low] | [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                    return v4(high, low);
                }
                [0x2002, high, low, ..] => return v4(high, low),
                _ => {}
            }
            let [first, second, third, ..] = segments;
            !(ip.is_multicast()
                // Unique local, fc00::/7, and link-local, fe80::/10.
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                // Teredo, 2001::/32, whose IPv4 address is hidden, and documentation, 2001:db8::/32.
                || (first == 0x2001 && (second == 0 || second == 0x0db8))
                // NAT64 for local use, 64:ff9b:1::/48.
                || (first == 0x64 && second == 0xff9b && third == 1))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use dns::Resolve as _;

    use super::*;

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
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} counted as public");
        }
        for ip in [
            "8.8.8.8",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip} counted as private");
        }
    }
}
