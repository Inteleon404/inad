//! Domain and infrastructure discovery over DNS.
//!
//! Given a target domain, the discovery engine looks up the Active Directory
//! service records and records the outcome of every query:
//!
//! - `_ldap._tcp.<domain>` - LDAP servers
//! - `_kerberos._tcp.<domain>` - KDCs
//! - `_gc._tcp.<domain>` - global catalogs
//! - `_kpasswd._tcp.<domain>` - password change servers
//! - `_ldap._tcp.dc._msdcs.<domain>` - the DC-locator record every DC registers
//! - the A/AAAA records of each discovered host
//!
//! A query that the DNS server answers negatively (NXDOMAIN, no record of that
//! type) and a query no server answers are recorded as different outcomes, so
//! the report can say which of the two happened. Nothing is guessed: a host
//! that did not resolve has no address in the result.

use crate::dns::{AdSrvKind, DnsError, DnsResolver, HostRecord, SrvRecord};
use crate::error::{InadError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// What one DNS query returned.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LookupOutcome {
    /// The query name, e.g. `_ldap._tcp.example.corp`.
    pub query: String,
    /// Records returned.
    pub records: usize,
    /// Why nothing was returned: a negative answer or a failed query.
    pub problem: Option<String>,
    /// True when the DNS server answered, even negatively.
    pub answered: bool,
}

/// The outcome of a discovery run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryResult {
    #[serde(default)]
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub finished_at: DateTime<Utc>,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub forest: Option<String>,
    /// The domain controller named on the command line, if any.
    #[serde(default)]
    pub configured_dc: Option<String>,
    /// `host:port` of the LDAP servers, best SRV priority first.
    #[serde(default)]
    pub ldap_dcs: Vec<String>,
    /// `host:port` of the Kerberos KDCs.
    #[serde(default)]
    pub kdcs: Vec<String>,
    /// `host:port` of the global catalogs.
    #[serde(default)]
    pub global_catalogs: Vec<String>,
    /// `host:port` of the kpasswd servers.
    #[serde(default)]
    pub kpasswd_servers: Vec<String>,
    /// `host:port` from `_ldap._tcp.dc._msdcs.<domain>`.
    #[serde(default)]
    pub msdcs_ldap_dcs: Vec<String>,
    /// A/AAAA records of the discovered hosts that resolved.
    #[serde(default)]
    pub host_records: Vec<HostRecord>,
    /// The raw SRV records.
    #[serde(default)]
    pub srv_records: SrvRecordSet,
    /// Every query with its outcome.
    #[serde(default)]
    pub lookups: Vec<LookupOutcome>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// SRV records per service, as returned by DNS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SrvRecordSet {
    pub ldap: Vec<SrvRecord>,
    pub kerberos: Vec<SrvRecord>,
    pub gc: Vec<SrvRecord>,
    pub kpasswd: Vec<SrvRecord>,
}

impl DiscoveryResult {
    /// Number of service records found.
    pub fn record_count(&self) -> usize {
        self.ldap_dcs.len()
            + self.kdcs.len()
            + self.global_catalogs.len()
            + self.kpasswd_servers.len()
            + self.msdcs_ldap_dcs.len()
    }

    /// Why nothing was found, when no service record exists: the negative
    /// answers and failed queries, one line each.
    pub fn dns_problem(&self) -> Option<String> {
        if self.record_count() > 0 {
            return None;
        }
        let problems: Vec<String> = self
            .lookups
            .iter()
            .filter_map(|l| l.problem.as_ref().map(|p| format!("{} ({})", l.query, p)))
            .collect();
        (!problems.is_empty()).then(|| problems.join("; "))
    }
}

/// `host:port` for each record, with the trailing dot removed.
fn endpoints(records: &[SrvRecord]) -> Vec<String> {
    records
        .iter()
        .map(|r| format!("{}:{}", r.target.trim_end_matches('.'), r.port))
        .collect()
}

/// Run discovery. `nameserver` overrides the system resolver if provided.
///
/// The result is an error only when no DNS server answered any query; a domain
/// that resolves but has no service records is returned with empty lists and
/// the negative answers recorded in `lookups`.
pub fn discover(
    domain: &str,
    forest: Option<&str>,
    configured_dc: Option<&str>,
    nameserver: Option<&str>,
) -> Result<DiscoveryResult> {
    let started_at = Utc::now();
    let resolver = DnsResolver::new(nameserver)?;

    let mut warnings = Vec::new();
    let mut lookups = Vec::new();
    let mut host_records: Vec<HostRecord> = Vec::new();
    let mut answered = 0usize;

    let mut srv = |kind: AdSrvKind| -> Vec<SrvRecord> {
        let query = kind.query_name(domain);
        match resolver.lookup_ad_srv(kind, domain) {
            Ok(records) => {
                answered += 1;
                lookups.push(LookupOutcome {
                    query,
                    records: records.len(),
                    problem: None,
                    answered: true,
                });
                records
            }
            Err(e) => {
                let negative = matches!(e, DnsError::Negative { .. });
                if negative {
                    answered += 1;
                }
                warnings.push(format!("SRV lookup failed: {e}"));
                lookups.push(LookupOutcome {
                    query,
                    records: 0,
                    problem: Some(e.to_string()),
                    answered: negative,
                });
                Vec::new()
            }
        }
    };
    let ldap = srv(AdSrvKind::Ldap);
    let kerberos = srv(AdSrvKind::Kerberos);
    let gc = srv(AdSrvKind::Gc);
    let kpasswd = srv(AdSrvKind::Kpasswd);
    let msdcs = srv(AdSrvKind::LdapDc);

    // Resolve each discovered host once so the report carries addresses.
    let mut seen = HashSet::new();
    let hosts = ldap
        .iter()
        .chain(kerberos.iter())
        .chain(gc.iter())
        .chain(kpasswd.iter())
        .map(|r| r.target.trim_end_matches('.').to_string())
        .filter(|host| !host.is_empty() && seen.insert(host.clone()))
        .collect::<Vec<_>>();
    for host in hosts {
        match resolver.lookup_host(&host) {
            Ok(record) => {
                answered += 1;
                lookups.push(LookupOutcome {
                    query: format!("A/AAAA {host}"),
                    records: record.addresses.len(),
                    problem: None,
                    answered: true,
                });
                host_records.push(record);
            }
            Err(e) => {
                let negative = e.to_string().contains("the DNS server answered");
                if negative {
                    answered += 1;
                }
                warnings.push(format!("A/AAAA lookup for '{host}': {e}"));
                lookups.push(LookupOutcome {
                    query: format!("A/AAAA {host}"),
                    records: 0,
                    problem: Some(e.to_string()),
                    answered: negative,
                });
            }
        }
    }

    if answered == 0 && !lookups.is_empty() {
        let reasons = lookups
            .iter()
            .filter_map(|l| l.problem.clone())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(InadError::Dns(format!(
            "no DNS server answered the queries for '{domain}': {reasons}"
        )));
    }

    if ldap.is_empty() && msdcs.is_empty() && configured_dc.is_some() {
        warnings.push(format!(
            "no LDAP service record found for '{domain}'; only the configured domain controller '{}' will be used",
            configured_dc.unwrap_or_default()
        ));
    }

    Ok(DiscoveryResult {
        started_at,
        finished_at: Utc::now(),
        domain: domain.to_string(),
        forest: forest.map(String::from),
        configured_dc: configured_dc.map(String::from),
        ldap_dcs: endpoints(&ldap),
        kdcs: endpoints(&kerberos),
        global_catalogs: endpoints(&gc),
        kpasswd_servers: endpoints(&kpasswd),
        msdcs_ldap_dcs: endpoints(&msdcs),
        host_records,
        srv_records: SrvRecordSet {
            ldap,
            kerberos,
            gc,
            kpasswd,
        },
        lookups,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_result_serializes_to_json() {
        let r = DiscoveryResult {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            domain: "EXAMPLE.CORP".to_string(),
            forest: Some("example.forest".to_string()),
            configured_dc: Some("dc01.example.corp".to_string()),
            ldap_dcs: vec!["dc01.example.corp:389".to_string()],
            kdcs: vec!["dc01.example.corp:88".to_string()],
            global_catalogs: vec![],
            kpasswd_servers: vec![],
            msdcs_ldap_dcs: vec!["dc01.example.corp:389".to_string()],
            host_records: vec![HostRecord {
                hostname: "dc01.example.corp".to_string(),
                addresses: vec!["10.0.0.1".to_string()],
            }],
            srv_records: SrvRecordSet::default(),
            lookups: vec![LookupOutcome {
                query: "_ldap._tcp.EXAMPLE.CORP".to_string(),
                records: 1,
                problem: None,
                answered: true,
            }],
            warnings: vec![],
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("EXAMPLE.CORP"));
        assert!(json.contains("_ldap._tcp.EXAMPLE.CORP"));
        assert!(json.contains("dc01.example.corp:389"));
        assert!(json.contains("msdcs_ldap_dcs"));
        assert!(json.contains("host_records"));
        assert!(json.contains("10.0.0.1"));
    }

    #[test]
    fn discovery_result_with_empty_fields_serializes() {
        let r = DiscoveryResult {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            domain: "EMPTY.CORP".to_string(),
            forest: None,
            configured_dc: None,
            ldap_dcs: vec![],
            kdcs: vec![],
            global_catalogs: vec![],
            kpasswd_servers: vec![],
            msdcs_ldap_dcs: vec![],
            host_records: vec![],
            srv_records: SrvRecordSet::default(),
            lookups: Vec::new(),
            warnings: vec!["no records".to_string()],
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("EMPTY.CORP"));
        assert!(json.contains("no records"));
    }

    #[test]
    fn record_count_and_dns_problem() {
        let mut r = DiscoveryResult {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            domain: "LAB.CORP".to_string(),
            forest: None,
            configured_dc: None,
            ldap_dcs: vec![],
            kdcs: vec![],
            global_catalogs: vec![],
            kpasswd_servers: vec![],
            msdcs_ldap_dcs: vec![],
            host_records: vec![],
            srv_records: SrvRecordSet::default(),
            lookups: vec![LookupOutcome {
                query: "_ldap._tcp.LAB.CORP".to_string(),
                records: 0,
                problem: Some("_ldap._tcp.LAB.CORP: the DNS server answered NXDOMAIN: the name does not exist".to_string()),
                answered: true,
            }],
            warnings: vec![],
        };
        assert_eq!(r.record_count(), 0);
        let problem = r.dns_problem().expect("a problem is reported");
        assert!(problem.contains("NXDOMAIN"), "{problem}");

        r.kdcs.push("dc01.lab.corp:88".to_string());
        assert_eq!(r.record_count(), 1);
        assert!(r.dns_problem().is_none());
    }

    #[test]
    fn an_old_archive_without_lookups_still_loads() {
        let json = r#"{"started_at":"2026-12-18T00:00:00Z","finished_at":"2026-12-18T00:00:01Z",
            "domain":"LAB.CORP","ldap_dcs":[],"kdcs":[],"global_catalogs":[],"kpasswd_servers":[],
            "msdcs_ldap_dcs":[],"host_records":[],"warnings":[]}"#;
        let r: DiscoveryResult = serde_json::from_str(json).unwrap();
        assert!(r.lookups.is_empty());
        assert_eq!(r.domain, "LAB.CORP");
    }
}
