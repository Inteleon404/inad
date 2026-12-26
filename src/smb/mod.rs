//! SMB and RPC: TCP reachability only.
//!
//! inAD checks whether the SMB (445) and RPC endpoint-mapper (135) ports of
//! the in-scope hosts accept connections. These are real network checks with
//! real results, resolved through the same resolver as LDAP (so `--nameserver`
//! applies) and classified as open, closed (connection refused) or filtered
//! (no answer).
//!
//! NOT implemented in this version (declared, not simulated): SMB2/3 session
//! establishment, share enumeration, share permission analysis, logged-on
//! session enumeration and SMB signing assessment. No placeholder data is
//! emitted for them.

use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// What a probe found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProbeState {
    /// The port accepted the connection.
    Open,
    /// The host actively refused the connection.
    Closed,
    /// No answer within the timeout: filtered, blocked, or the host is down.
    Filtered,
    /// The host name did not resolve to an address.
    Unresolved,
}

/// Result of one TCP probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProbe {
    pub host: String,
    pub port: u16,
    pub state: ProbeState,
    /// Elapsed time until the connection was established, when it was.
    pub latency_ms: Option<u64>,
    /// The address that answered (or was tried last).
    pub address: Option<String>,
    pub error: Option<String>,
}

impl HostProbe {
    pub fn is_open(&self) -> bool {
        self.state == ProbeState::Open
    }
}

/// Probe one port on the first address that answers.
pub fn probe_addresses(
    host: &str,
    addresses: &[IpAddr],
    port: u16,
    timeout: Duration,
) -> HostProbe {
    if addresses.is_empty() {
        return HostProbe {
            host: host.to_string(),
            port,
            state: ProbeState::Unresolved,
            latency_ms: None,
            address: None,
            error: Some("the host name did not resolve to an address".to_string()),
        };
    }
    let started = Instant::now();
    let mut probe = HostProbe {
        host: host.to_string(),
        port,
        state: ProbeState::Filtered,
        latency_ms: None,
        address: addresses.first().map(|a| a.to_string()),
        error: None,
    };
    for address in addresses {
        probe.address = Some(address.to_string());
        match crate::ldap::connect_tcp(std::slice::from_ref(address), port, timeout, 0) {
            Ok(stream) => {
                probe.state = ProbeState::Open;
                probe.latency_ms = Some(started.elapsed().as_millis() as u64);
                probe.error = None;
                let _ = stream.set_nodelay(true);
                return probe;
            }
            Err(e) => {
                let text = e.to_string();
                if text.contains("refused") {
                    probe.state = ProbeState::Closed;
                    // Another address of the same name may still listen.
                    probe.error = Some(text);
                    continue;
                }
                probe.state = ProbeState::Filtered;
                probe.error = Some(text);
            }
        }
    }
    probe
}

/// Probe the SMB and RPC endpoint-mapper ports of a host.
pub fn probe_smb_rpc(host: &str, addresses: &[IpAddr], timeout: Duration) -> Vec<HostProbe> {
    vec![
        probe_addresses(host, addresses, 445, timeout),
        probe_addresses(host, addresses, 135, timeout),
    ]
}

/// The module report.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SmbReport {
    pub hosts_checked: usize,
    pub probes: Vec<HostProbe>,
    /// Honest scope declaration.
    pub note: String,
}

/// Probe hosts for SMB (445) and RPC (135) reachability. Only in-scope hosts
/// are passed in by the caller; host names are resolved with `nameserver`
/// (or the system resolver).
pub fn check_hosts(
    hosts: &[String],
    timeout: Duration,
    nameserver: Option<&str>,
) -> Result<SmbReport> {
    let mut probes = Vec::new();
    for host in hosts {
        let addresses: Vec<IpAddr> = if host.parse::<IpAddr>().is_ok() {
            vec![host.parse().expect("checked above")]
        } else {
            crate::ldap::resolve_addresses(host, nameserver, timeout)?
        };
        probes.extend(probe_smb_rpc(host, &addresses, timeout));
    }
    Ok(SmbReport {
        hosts_checked: hosts.len(),
        probes,
        note:
            "TCP reachability of ports 445 (SMB) and 135 (RPC endpoint mapper) only. SMB sessions, \
               shares, logged-on sessions and signing status are not collected."
                .to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local() -> Vec<IpAddr> {
        vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]
    }

    #[test]
    fn refused_port_is_closed() {
        // Bind, read the port, release it: nothing listens there afterwards.
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let p = probe_addresses("127.0.0.1", &local(), port, Duration::from_millis(500));
        assert_eq!(p.state, ProbeState::Closed);
        assert!(!p.is_open());
        assert!(p.error.is_some());
    }

    #[test]
    fn listener_is_open_with_latency() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let p = probe_addresses("127.0.0.1", &local(), port, Duration::from_secs(1));
        assert_eq!(p.state, ProbeState::Open);
        assert!(p.latency_ms.is_some());
        assert_eq!(p.address.as_deref(), Some("127.0.0.1"));
        assert!(p.error.is_none());
    }

    #[test]
    fn unresolvable_host_is_reported_not_guessed() {
        let p = probe_addresses("nohost.invalid", &[], 445, Duration::from_millis(100));
        assert_eq!(p.state, ProbeState::Unresolved);
        assert!(p.error.as_deref().unwrap().contains("did not resolve"));
    }

    #[test]
    fn check_hosts_probes_both_ports() {
        let report =
            check_hosts(&["127.0.0.1".to_string()], Duration::from_millis(300), None).unwrap();
        assert_eq!(report.hosts_checked, 1);
        assert_eq!(report.probes.len(), 2);
        assert_eq!(report.probes[0].port, 445);
        assert_eq!(report.probes[1].port, 135);
        assert!(report.note.contains("not collected"));
    }

    #[test]
    fn unresolvable_host_fails_the_module() {
        let err = check_hosts(
            &["nohost.invalid".to_string()],
            Duration::from_millis(200),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("nohost.invalid"), "{}", err);
    }
}
