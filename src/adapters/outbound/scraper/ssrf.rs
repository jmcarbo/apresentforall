use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

use crate::domain::errors::DomainError;
use crate::domain::rules::validate_http_url;

/// Marker error returned from `SsrfSafeResolver` when DNS resolves to a forbidden address.
#[derive(Debug)]
pub struct SsrfBlockedError(pub String);

impl fmt::Display for SsrfBlockedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for SsrfBlockedError {}

/// Single-resolution SSRF-safe DNS resolver injected directly into `reqwest`.
///
/// Eliminates DNS rebinding TOCTOU: resolves DNS exactly once, validates every returned
/// IP address against `is_forbidden_ip`, and hands only verified `SocketAddr`s to reqwest.
pub struct SsrfSafeResolver {
    pub allow_private_urls: bool,
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.allow_private_urls;
        let host = name.as_str().to_owned();

        Box::pin(async move {
            if !allow_private && is_forbidden_hostname(&host) {
                return Err(Box::new(SsrfBlockedError(
                    "private or loopback hostnames are not allowed".to_owned(),
                )) as Box<dyn StdError + Send + Sync>);
            }

            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn StdError + Send + Sync>)?
                .collect();

            if resolved.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS resolution returned no addresses",
                )) as Box<dyn StdError + Send + Sync>);
            }

            if !allow_private {
                for addr in &resolved {
                    if is_forbidden_ip(addr.ip()) {
                        return Err(Box::new(SsrfBlockedError(
                            "URL resolves to a forbidden private, loopback, or link-local IP address"
                                .to_owned(),
                        )) as Box<dyn StdError + Send + Sync>);
                    }
                }
            }

            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

pub const MAX_REDIRECT_URL_LEN: usize = 4_096;

/// Pre-validates URL scheme, bounded URL length, absence of embedded credentials (userinfo),
/// forbidden hostnames (including trailing-dot FQDNs), and literal IP addresses (which hyper
/// connects to without invoking `dns::Resolve`).
pub fn validate_url_precheck(
    url: &Url,
    allow_private_urls: bool,
    allow_long_redirect: bool,
) -> Result<(), DomainError> {
    if !allow_long_redirect {
        validate_http_url(url.as_str(), "url")?;
    } else {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(DomainError::ValidationError(
                "url must use http:// or https://".to_owned(),
            ));
        }
        if url.as_str().len() > MAX_REDIRECT_URL_LEN {
            return Err(DomainError::ValidationError(
                "redirect URL exceeded maximum allowed length".to_owned(),
            ));
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(DomainError::ValidationError(
            "URLs containing embedded credentials are not allowed".to_owned(),
        ));
    }

    if allow_private_urls {
        return Ok(());
    }

    if let Some(port) = url.port()
        && !matches!(port, 80 | 443)
    {
        return Err(DomainError::ValidationError(
            "only standard HTTP/HTTPS ports (80 and 443) are allowed".to_owned(),
        ));
    }

    let host = url.host().ok_or_else(|| {
        DomainError::ValidationError("url must contain a valid host".to_owned())
    })?;

    match host {
        Host::Ipv4(v4) => {
            if is_forbidden_ip(IpAddr::V4(v4)) {
                return Err(DomainError::ValidationError(
                    "private, loopback, or link-local IP addresses are not allowed".to_owned(),
                ));
            }
        }
        Host::Ipv6(v6) => {
            if is_forbidden_ip(IpAddr::V6(v6)) {
                return Err(DomainError::ValidationError(
                    "private, loopback, or link-local IP addresses are not allowed".to_owned(),
                ));
            }
        }
        Host::Domain(domain) => {
            if is_forbidden_hostname(domain) {
                return Err(DomainError::ValidationError(
                    "private or loopback URLs are not allowed".to_owned(),
                ));
            }
        }
    }

    Ok(())
}

/// Checks whether a hostname is a local/private reserved name or unqualified single-label host,
/// stripping trailing FQDN dots first.
pub fn is_forbidden_hostname(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    normalized.is_empty()
        || !normalized.contains('.')
        || normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".localdomain")
        || normalized.ends_with(".internal")
        || normalized.ends_with(".flycast")
        || normalized.ends_with(".home.arpa")
        || normalized.ends_with(".lan")
        || normalized.ends_with(".corp")
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || octets[0] == 0 // 0.0.0.0/8
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // IETF Protocol Assignments 192.0.0.0/24
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99) // Deprecated 6to4 relay anycast 192.88.99.0/24
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)) // Benchmarking 198.18.0.0/15
        || octets[0] >= 240 // Reserved 240.0.0.0/4
}

/// Positive-allowlist IPv6 SSRF guard:
/// Allows only public IPv4-mapped (`::ffff:0:0/96`), public NAT64 well-known (`64:ff9b::/96`),
/// and Global Unicast (`2000::/3`) addresses outside IANA special-purpose sub-ranges.
fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }

    // IPv4-mapped IPv6 addresses (::ffff:0:0/96)
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }

    // Deprecated IPv4-compatible IPv6 addresses (::/96, e.g. ::127.0.0.1) — always forbid
    if v6.to_ipv4().is_some() {
        return true;
    }

    let segs = v6.segments();

    // NAT64 well-known prefix (64:ff9b::/96): allow only if embedded IPv4 is public
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_forbidden_ipv4(embedded);
    }

    // Require Global Unicast (2000::/3). Rejects ULA (fc00::/7), link-local (fe80::/10),
    // site-local (fec0::/10), reserved fe00::/9, SIIT, SRv6 (5f00::/16), discard (100::/64),
    // NAT64 local-use (64:ff9b:1::/48), and all other non-global allocations.
    if (segs[0] & 0xe000) != 0x2000 {
        return true;
    }

    // Block IANA special-purpose sub-ranges inside 2000::/3:
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000; // 2001::/32
    let is_pcp_anycast = segs[0] == 0x2001 && segs[1] == 0x0001; // 2001:1::/32
    let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0; // 2001:2::/48
    let is_amt = segs[0] == 0x2001 && segs[1] == 0x0003; // 2001:3::/32
    let is_as112_v6 = segs[0] == 0x2001 && segs[1] == 0x0004 && segs[2] == 0x0112; // 2001:4:112::/48
    let is_orchid_v1 = segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010; // 2001:10::/28
    let is_orchid_v2 = segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020; // 2001:20::/28
    let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
    let is_6to4 = segs[0] == 0x2002; // 2002::/16
    let is_rfc9637_doc = segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000; // 3fff::/20

    is_teredo
        || is_pcp_anycast
        || is_benchmarking
        || is_amt
        || is_as112_v6
        || is_orchid_v1
        || is_orchid_v2
        || is_documentation
        || is_6to4
        || is_rfc9637_doc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_private_loopback_nat64_and_special_ipv4_ipv6_ranges() {
        let blocked = [
            "0.0.0.1",
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe00::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "fec0::1",
            "ff02::1",
            "5f00::1",
            "3fff::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:127.0.0.1",
            "::127.0.0.1",
            "::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "2001:1::1",
            "2001:2::1",
            "2001:3::1",
            "2001:10::1",
            "2001:20::1",
            "100::1",
            "2001:db8::1",
        ];
        for ip in blocked {
            assert!(
                is_forbidden_ip(ip.parse().unwrap()),
                "expected {ip} to be blocked"
            );
        }

        let allowed = [
            "93.184.216.34",
            "100.128.0.1",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "64:ff9b::93.184.216.34",
            "::ffff:93.184.216.34",
        ];
        for ip in allowed {
            assert!(
                !is_forbidden_ip(ip.parse().unwrap()),
                "expected {ip} to be allowed"
            );
        }
    }

    #[test]
    fn ssrf_blocks_trailing_dot_fqdn_single_label_internal_ports_and_embedded_userinfo() {
        for bad in [
            "localhost",
            "localhost.",
            "LOCALHOST..",
            "postgres",
            "redis",
            "metadata",
            "sub.localhost.",
            "printer.local.",
            "db.localdomain",
            "app.flycast",
            "router.home.arpa",
            "nas.lan",
            "intranet.corp",
            "metadata.google.internal.",
        ] {
            assert!(
                is_forbidden_hostname(bad),
                "expected hostname {bad} to be blocked"
            );
        }

        assert!(!is_forbidden_hostname("shop.example.com"));
        assert!(!is_forbidden_hostname("shop.example.com."));

        let cred_url = Url::parse("https://www.amazon.es@169.254.169.254/dp/B00004RFRU").unwrap();
        assert!(matches!(
            validate_url_precheck(&cred_url, false, false),
            Err(DomainError::ValidationError(_))
        ));

        let cred_public = Url::parse("https://user:pass@www.amazon.es/dp/B00004RFRU").unwrap();
        assert!(matches!(
            validate_url_precheck(&cred_public, true, false),
            Err(DomainError::ValidationError(_))
        ));

        let nonstandard_port = Url::parse("https://shop.example.com:6379/item").unwrap();
        assert!(matches!(
            validate_url_precheck(&nonstandard_port, false, false),
            Err(DomainError::ValidationError(_))
        ));
        assert!(validate_url_precheck(&nonstandard_port, true, false).is_ok());

        let std_https = Url::parse("https://shop.example.com:443/item").unwrap();
        assert!(validate_url_precheck(&std_https, false, false).is_ok());
    }
}
