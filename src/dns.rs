//! DNS resolution with SRV record support.
//!
//! Used by the discovery engine to locate domain controllers via the standard
//! AD SRV records:
//!
//! - `_ldap._tcp.<domain>` - LDAP servers
//! - `_kerberos._tcp.<domain>` - KDCs
//! - `_kpasswd._tcp.<domain>` - password change servers
//! - `_gc._tcp.<domain>` - global catalogs
//! - `_ldap._tcp.dc._msdcs.<domain>` - the DC-locator record
//!
//! The resolver honours `--nameserver` when provided, otherwise it uses the
//! system resolver configuration.
//!
//! hickory-resolver 0.24 exposes an async API; we drive it from the synchronous
//! CLI through a dedicated tokio runtime stored inside the resolver struct.

use crate::error::{InadError, Result};
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::error::{ResolveError, ResolveErrorKind};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// A resolved SRV record: priority, weight, port, target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SrvRecord {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

/// A resolved A/AAAA record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRecord {
    pub hostname: String,
    pub addresses: Vec<String>,
}

/// SRV record kinds relevant to Active Directory.
#[derive(Debug, Clone, Copy)]
pub enum AdSrvKind {
    Ldap,
    /// Domain controllers that host the domain NC (the MS-DC-locator record).
    LdapDc,
    Kerberos,
    Kpasswd,
    Gc,
}

impl AdSrvKind {
    /// Build the SRV query name for this kind under `domain`.
    pub fn query_name(&self, domain: &str) -> String {
        match self {
            AdSrvKind::Ldap => format!("_ldap._tcp.{}", domain),
            AdSrvKind::Kerberos => format!("_kerberos._tcp.{}", domain),
            AdSrvKind::Kpasswd => format!("_kpasswd._tcp.{}", domain),
            AdSrvKind::Gc => format!("_gc._tcp.{}", domain),
            AdSrvKind::LdapDc => format!("_ldap._tcp.dc._msdcs.{}", domain),
        }
    }
}

/// DNS resolver wrapper with an embedded tokio runtime.
pub struct DnsResolver {
    resolver: Arc<TokioAsyncResolver>,
    runtime: Arc<tokio::runtime::Runtime>,
}

impl DnsResolver {
    /// Build a resolver using the system config.
    pub fn system() -> Result<Self> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| InadError::Dns(format!("init tokio runtime: {}", e)))?,
        );
        let resolver = Arc::new(
            TokioAsyncResolver::tokio_from_system_conf()
                .map_err(|e| InadError::Dns(format!("init resolver: {}", e)))?,
        );
        Ok(Self { resolver, runtime })
    }

    /// Build a resolver that uses the given nameserver (IP[:port]).
    pub fn with_nameserver(addr: &str) -> Result<Self> {
        let socket = parse_socket_addr(addr)
            .map_err(|e| InadError::Dns(format!("bad nameserver '{}': {}", addr, e)))?;
        let mut config = ResolverConfig::new();
        config.add_name_server(NameServerConfig {
            socket_addr: socket,
            protocol: hickory_resolver::config::Protocol::Udp,
            tls_dns_name: None,
            trust_negative_responses: false,
            bind_addr: None,
        });
        config.add_name_server(NameServerConfig {
            socket_addr: socket,
            protocol: hickory_resolver::config::Protocol::Tcp,
            tls_dns_name: None,
            trust_negative_responses: false,
            bind_addr: None,
        });
        let mut opts = ResolverOpts::default();
        opts.timeout = std::time::Duration::from_secs(5);
        opts.attempts = 2;
        let resolver = Arc::new(TokioAsyncResolver::tokio(config, opts));
        let runtime = Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| InadError::Dns(format!("init tokio runtime: {}", e)))?,
        );
        Ok(Self { resolver, runtime })
    }

    /// Build the resolver, optionally with a custom nameserver.
    pub fn new(nameserver: Option<&str>) -> Result<Self> {
        match nameserver {
            Some(ns) => Self::with_nameserver(ns),
            None => Self::system(),
        }
    }

    /// Resolve SRV records for the given name. A negative answer from the
    /// DNS server (NXDOMAIN / no record of this type) is an error that says so.
    pub fn lookup_srv(&self, name: &str) -> std::result::Result<Vec<SrvRecord>, DnsError> {
        let rdata = self
            .runtime
            .block_on(async { self.resolver.lookup(name, RecordType::SRV).await })
            .map_err(|e| lookup_error(name, &e))?;
        let mut records = Vec::new();
        for record in rdata.records() {
            if let Some(data) = record.data() {
                if let Some(srv) = data.as_srv() {
                    records.push(SrvRecord {
                        priority: srv.priority(),
                        weight: srv.weight(),
                        port: srv.port(),
                        target: srv.target().to_utf8(),
                    });
                }
            }
        }
        // RFC 2782: sort by priority asc.
        records.sort_by_key(|r| r.priority);
        Ok(records)
    }

    /// Resolve A/AAAA records for a hostname.
    pub fn lookup_addresses(&self, hostname: &str) -> Result<Vec<IpAddr>> {
        let lookup = self
            .runtime
            .block_on(async { self.resolver.lookup_ip(hostname).await })
            .map_err(|e| lookup_error(hostname, &e))?;
        Ok(lookup.iter().collect())
    }

    /// Resolve A/AAAA records for a hostname as strings.
    pub fn lookup_host(&self, hostname: &str) -> Result<HostRecord> {
        let addresses = self
            .lookup_addresses(hostname)?
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>();
        Ok(HostRecord {
            hostname: hostname.to_string(),
            addresses,
        })
    }

    /// Resolve AD SRV records for a given kind and domain.
    pub fn lookup_ad_srv(
        &self,
        kind: AdSrvKind,
        domain: &str,
    ) -> std::result::Result<Vec<SrvRecord>, DnsError> {
        let qname = kind.query_name(domain);
        self.lookup_srv(&qname)
    }
}

/// A failed lookup. The two cases are reported differently: a negative
/// answer means the name service works and the name does not exist, a failed
/// query means inAD never got an answer from a DNS server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    #[error("{query}: the DNS server answered {code}: {detail}")]
    Negative {
        query: String,
        code: &'static str,
        detail: &'static str,
    },
    #[error("{query}: no answer from the DNS server ({reason})")]
    Failed { query: String, reason: String },
}

impl From<DnsError> for InadError {
    fn from(e: DnsError) -> Self {
        InadError::Dns(e.to_string())
    }
}

fn code_name(code: ResponseCode) -> &'static str {
    match code {
        ResponseCode::NXDomain => "NXDOMAIN",
        ResponseCode::NoError => "NOERROR",
        ResponseCode::ServFail => "SERVFAIL",
        ResponseCode::Refused => "REFUSED",
        ResponseCode::NotImp => "NOTIMP",
        _ => "an error code",
    }
}

/// Translate a resolver failure for `query` into a [`DnsError`].
pub fn lookup_error(query: &str, err: &ResolveError) -> DnsError {
    match err.kind() {
        ResolveErrorKind::NoRecordsFound {
            response_code: ResponseCode::NXDomain,
            ..
        } => DnsError::Negative {
            query: query.to_string(),
            code: "NXDOMAIN",
            detail: "the name does not exist",
        },
        ResolveErrorKind::NoRecordsFound { response_code, .. } => DnsError::Negative {
            query: query.to_string(),
            code: code_name(*response_code),
            detail: "the name exists but has no record of the requested type",
        },
        other => DnsError::Failed {
            query: query.to_string(),
            reason: other.to_string(),
        },
    }
}

/// Parse `1.2.3.4` or `1.2.3.4:53` into a `SocketAddr`.
fn parse_socket_addr(s: &str) -> std::result::Result<SocketAddr, String> {
    if s.contains(':') {
        s.parse::<SocketAddr>().map_err(|e| e.to_string())
    } else {
        let ip: std::net::IpAddr = s
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;
        Ok(SocketAddr::new(ip, 53))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv_query_names() {
        assert_eq!(
            AdSrvKind::Ldap.query_name("example.corp"),
            "_ldap._tcp.example.corp"
        );
        assert_eq!(
            AdSrvKind::Kerberos.query_name("example.corp"),
            "_kerberos._tcp.example.corp"
        );
        assert_eq!(
            AdSrvKind::Gc.query_name("example.corp"),
            "_gc._tcp.example.corp"
        );
        assert_eq!(
            AdSrvKind::LdapDc.query_name("example.corp"),
            "_ldap._tcp.dc._msdcs.example.corp"
        );
    }

    #[test]
    fn parse_socket_addr_bare_ip_uses_port_53() {
        let sa = parse_socket_addr("8.8.8.8").unwrap();
        assert_eq!(sa.port(), 53);
    }

    #[test]
    fn parse_socket_addr_with_port() {
        let sa = parse_socket_addr("8.8.8.8:5353").unwrap();
        assert_eq!(sa.port(), 5353);
    }

    #[test]
    fn parse_socket_addr_invalid_rejected() {
        assert!(parse_socket_addr("not.an.ip").is_err());
    }

    fn resolver_failure(kind: ResolveErrorKind) -> ResolveError {
        ResolveError::from(kind)
    }

    #[test]
    fn negative_answer_and_failed_query_are_told_apart() {
        let nxdomain = lookup_error(
            "_ldap._tcp.example.corp",
            &resolver_failure(ResolveErrorKind::NoRecordsFound {
                query: Box::new(hickory_resolver::proto::op::Query::new()),
                soa: None,
                negative_ttl: None,
                response_code: ResponseCode::NXDomain,
                trusted: true,
            }),
        );
        assert!(matches!(
            nxdomain,
            DnsError::Negative {
                code: "NXDOMAIN",
                ..
            }
        ));
        assert_eq!(
            nxdomain.to_string(),
            "_ldap._tcp.example.corp: the DNS server answered NXDOMAIN: the name does not exist"
        );

        let nodata = lookup_error(
            "_gc._tcp.example.corp",
            &resolver_failure(ResolveErrorKind::NoRecordsFound {
                query: Box::new(hickory_resolver::proto::op::Query::new()),
                soa: None,
                negative_ttl: None,
                response_code: ResponseCode::NoError,
                trusted: true,
            }),
        );
        assert!(nodata
            .to_string()
            .contains("NOERROR: the name exists but has no record"));

        let timeout = lookup_error(
            "_kerberos._tcp.example.corp",
            &resolver_failure(ResolveErrorKind::Msg("request timed out".to_string())),
        );
        assert_eq!(
            timeout,
            DnsError::Failed {
                query: "_kerberos._tcp.example.corp".to_string(),
                reason: "request timed out".to_string(),
            }
        );
        assert_eq!(
            InadError::from(timeout.clone()).to_string(),
            format!("dns error: {timeout}")
        );
    }

    #[test]
    fn resolver_system_construction_does_not_panic() {
        // Just verify we can construct a system resolver without erroring.
        let r = DnsResolver::system();
        assert!(r.is_ok());
    }
}
