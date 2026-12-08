//! One HTTP client for the key server, Dokploy and the sops download.

use std::net::SocketAddr;
use std::time::Duration;

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

pub fn validate_https_url(url: &str, label: &str) -> crate::Result<()> {
    let uri: Uri = url
        .parse()
        .map_err(|e| format!("invalid {label} URL {url}: {e}"))?;
    let Some(scheme) = uri.scheme_str() else {
        return crate::fail(format!("invalid {label} URL {url}: missing scheme"));
    };
    if scheme.eq_ignore_ascii_case("https") {
        if uri.host().is_none() {
            return crate::fail(format!("invalid {label} URL {url}: missing host"));
        }
        return Ok(());
    }
    if scheme.eq_ignore_ascii_case("http") {
        let Some(host) = uri.host() else {
            return crate::fail(format!("invalid {label} URL {url}: missing host"));
        };
        let host_no_brackets = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host_no_brackets
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if loopback || std::env::var("KEYKO_ALLOW_INSECURE_HTTP").as_deref() == Ok("1") {
            return Ok(());
        }
        return crate::fail(format!(
            "refusing plain HTTP {label} {url}: use https://, or set KEYKO_ALLOW_INSECURE_HTTP=1 for local testing"
        ));
    }
    crate::fail(format!(
        "unsupported {label} URL scheme {scheme:?} in {url}; use https://"
    ))
}

pub fn validate_server_url(url: &str) -> crate::Result<()> {
    validate_https_url(url, "key server")
}

/// Tailscale's MagicDNS resolver, reachable from any machine on the tailnet.
const MAGIC_DNS: &str = "100.100.100.100:53";

/// HTTP statuses come back as responses, not errors, so callers can read error bodies.
fn build_agent(https_only: bool) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .https_only(https_only)
        .timeout_global(Some(Duration::from_secs(60)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .user_agent(concat!("keyko/", env!("CARGO_PKG_VERSION")))
        .build();
    ureq::Agent::with_parts(config, DefaultConnector::new(), TailnetResolver)
}

pub fn https_agent() -> ureq::Agent {
    build_agent(true)
}

pub fn agent_for(url: &str) -> ureq::Agent {
    let is_https = url
        .trim_start()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    build_agent(is_https)
}

/// HTTP client for `keyko audit` (public endpoints, short timeouts, explicit redirect inspection).
pub fn audit_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(10)))
        .timeout_connect(Some(Duration::from_secs(5)))
        .user_agent(concat!("keyko/", env!("CARGO_PKG_VERSION")))
        .build();
    config.into()
}

/// The system resolver, then MagicDNS for `*.ts.net` names the system resolver cannot find.
#[derive(Debug)]
struct TailnetResolver;

/// The MagicDNS resolver: KEYKO_MAGIC_DNS (`host:port`, for tests), else 100.100.100.100:53.
fn magic_dns() -> String {
    std::env::var("KEYKO_MAGIC_DNS")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| MAGIC_DNS.to_string())
}

pub fn is_tailnet_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.ends_with(".ts.net")
}

impl Resolver for TailnetResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let system = match DefaultResolver::default().resolve(uri, config, timeout) {
            Ok(addrs) => return Ok(addrs),
            Err(e) => e,
        };
        let Some(host) = uri.host().filter(|h| is_tailnet_host(h)) else {
            return Err(system);
        };
        let port = uri
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("http") {
                80
            } else {
                443
            });
        let server = magic_dns();
        let found = server
            .parse::<SocketAddr>()
            .map_err(|e| std::io::Error::other(format!("bad address {server}: {e}")))
            .and_then(|s| crate::dns::lookup(s, host, Duration::from_secs(3)));
        match found {
            Ok(ips) if !ips.is_empty() => {
                // ResolvedSocketAddrs holds at most 16.
                let mut addrs = self.empty();
                for ip in ips.into_iter().take(16) {
                    addrs.push(SocketAddr::new(ip, port));
                }
                Ok(addrs)
            }
            Ok(_) => Err(not_found(host, &system, &server, "no such name")),
            Err(e) => Err(not_found(host, &system, &server, &e.to_string())),
        }
    }
}

fn not_found(host: &str, system: &ureq::Error, server: &str, magic: &str) -> ureq::Error {
    ureq::Error::Io(std::io::Error::other(format!(
        "cannot resolve {host}: the system resolver says {system}, and Tailscale's MagicDNS \
         at {server} says {magic}"
    )))
}

/// The `error` field of a JSON error body, or the body itself.
pub fn error_text(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
        .unwrap_or_else(|| body.trim().chars().take(200).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_server_urls() {
        assert!(validate_server_url("https://keyko.example.ts.net").is_ok());
        assert!(validate_server_url("http://127.0.0.1:8787").is_ok());
        assert!(validate_server_url("http://127.0.0.2:8787").is_ok());
        assert!(validate_server_url("http://localhost:8787").is_ok());
        assert!(validate_server_url("http://[::1]:8787").is_ok());
        assert!(validate_https_url("http://dokploy.example.ts.net:3000", "Dokploy").is_err());

        for bad in [
            "http://keyko.example.ts.net",
            "http://example.com:8787",
            "ftp://keyko.example.ts.net",
            "keyko.example.ts.net",
        ] {
            assert!(validate_server_url(bad).is_err(), "{bad}");
        }
    }
}
