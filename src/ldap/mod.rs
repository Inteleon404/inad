//! LDAP/LDAPS engine.
//!
//! The single transport layer every collector speaks through. A connection is
//! established in distinct stages so that a failure can be reported precisely:
//!
//! 1. **Name resolution** - inAD's own resolver (`--nameserver`, otherwise the
//!    system configuration), then the system name service as a fallback.
//! 2. **TCP** - connect to each resolved address with a timeout, so a filtered
//!    port is reported as a timeout and not as a generic LDAP error.
//! 3. **TLS** - StartTLS or LDAPS, certificate verification on by default,
//!    optional extra CA certificates (`--tls-ca`).
//! 4. **Bind** - simple bind; the server's diagnostic data code is translated.
//! 5. **rootDSE** - naming contexts and functional level.
//!
//! Searches use the Paged Results control and the server's final result code is
//! always checked: a refused or truncated search is an error, never an empty list.
//!
//! Read-only guarantee: this module exposes no modify, add, delete, or
//! password-change operation. Scope enforcement happens before connect.

pub mod tls;

use crate::credential::Credential;
use ldap3::adapters::PagedResults;
use ldap3::{LdapConn, LdapConnSettings, LdapResult, Scope, StdStream};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;
use tls::TlsPolicy;

/// Page size used unless `--page-size` says otherwise. 1000 is the default
/// `MaxPageSize` of an Active Directory domain controller.
pub const DEFAULT_PAGE_SIZE: i32 = 1000;
/// Smallest page size the fallback logic will try.
const MIN_PAGE_SIZE: i32 = 100;
/// Guard against a server that keeps returning the same paging cookie.
const MAX_ENTRIES: usize = 10_000_000;

// ━━ Errors ━━

/// A failure in one of the connection or query stages.
#[derive(Debug, Clone, thiserror::Error)]
pub enum LdapError {
    #[error("DNS resolution failed for '{host}': {reason}")]
    Dns { host: String, reason: String },
    #[error("TCP connection failed ({attempts} attempt(s)): {reasons}")]
    Tcp { attempts: u32, reasons: String },
    #[error("TLS configuration error: {0}")]
    TlsSetup(String),
    #[error("{transport} negotiation with '{host}' failed: {reason}")]
    Tls {
        transport: &'static str,
        host: String,
        reason: String,
    },
    #[error("LDAP bind as '{bind_dn}' failed: {reason}")]
    Bind { bind_dn: String, reason: String },
    #[error("LDAP {operation} failed{detail}: {reason}")]
    Operation {
        operation: &'static str,
        code: u32,
        reason: String,
        detail: String,
    },
    #[error("LDAP {operation} timed out after {seconds}s")]
    Timeout {
        operation: &'static str,
        seconds: u64,
    },
    #[error("invalid LDAP filter '{filter}'")]
    Filter { filter: String },
    #[error("LDAP protocol error during {operation}: {reason}")]
    Protocol {
        operation: &'static str,
        reason: String,
    },
}

impl LdapError {
    /// The stage the failure belongs to; used by the doctor command and the
    /// session report.
    pub fn stage(&self) -> &'static str {
        match self {
            LdapError::Dns { .. } => "dns-resolution",
            LdapError::Tcp { .. } => "tcp-connect",
            LdapError::TlsSetup(_) | LdapError::Tls { .. } => "tls",
            LdapError::Bind { .. } => "authentication",
            LdapError::Operation { code, .. } if *code == 50 => "permissions",
            LdapError::Operation { .. } => "query",
            LdapError::Timeout { .. } => "timeout",
            LdapError::Filter { .. } | LdapError::Protocol { .. } => "protocol",
        }
    }

    /// Advice for the operator, derived from the failure type.
    pub fn hint(&self) -> String {
        match self {
            LdapError::Dns { host, .. } => format!(
                "check the name with `nslookup {host}`; add it to /etc/hosts, point --nameserver at a \
                 DNS server that knows the domain, or pass the address with --dc-ip"
            ),
            LdapError::Tcp { reasons, .. } if reasons.contains(NO_SESSION) => {
                "check the address, and that a VPN or firewall lets LDAP through (`nc -zv <dc> \
                 636`); `inad doctor --dc <host>` shows every port; --port forces one"
                    .to_string()
            }
            LdapError::Tcp { .. } => "verify the port is reachable (a VPN or firewall may filter LDAP: \
                 try `nc -zv <dc> <port>`); --port selects another port, 3268 is the Global Catalog"
                .to_string(),
            LdapError::TlsSetup(_) => {
                "check the --tls-ca path and file format (PEM or DER)".to_string()
            }
            LdapError::Tls { transport, .. } if *transport == "StartTLS" => format!(
                "the server does not offer StartTLS on this port; use --use-ldaps (port 636), or \
                 --use-ldap to accept a plaintext connection. {HINT_DC_HOSTNAME}"
            ),
            LdapError::Tls { transport, .. } if *transport == "TLS policy" => format!(
                "use --use-ldaps, or --use-ldap to accept a plaintext connection. {HINT_DC_HOSTNAME}"
            ),
            LdapError::Tls { .. } => format!(
                "check that the DC hostname matches the certificate, pass the issuing CA with \
                 --tls-ca, or (insecure, not recommended) use --tls-no-verify. {HINT_DC_HOSTNAME}"
            ),
            LdapError::Bind { reason, .. } => bind_hint(reason),
            LdapError::Operation { code, .. } if *code == 50 => {
                "the account can read the directory but not this data; a standard domain user \
                 normally can"
                    .to_string()
            }
            LdapError::Operation { .. } | LdapError::Timeout { .. } => {
                "retry, raise --timeout, or run `inad doctor` against the target".to_string()
            }
            LdapError::Filter { .. } | LdapError::Protocol { .. } => {
                "this is most likely an inAD defect; please report it with the full error".to_string()
            }
        }
    }
}

const HINT_DC_HOSTNAME: &str =
    "When using --dc-ip, also pass --dc <hostname> so the certificate name can be verified.";

/// Start of the reason of the error [`connect_auto`] builds when no candidate
/// yielded a session.
const NO_SESSION: &str = "no LDAP port accepted a connection";

/// Advice for a refused bind, from what the server said. A policy on the
/// domain controller (LDAP signing, channel binding) is named as such.
fn bind_hint(reason: &str) -> String {
    let said = reason.to_ascii_lowercase();
    if said.contains("stronger authentication")
        || said.contains("integrity checking")
        || said.contains("signing")
    {
        "the domain controller requires LDAP signing or a stronger authentication method, \
         which a plaintext simple bind cannot provide: drop --use-ldap so that LDAPS (636) \
         or StartTLS (389) is used"
    } else if said.contains("8009030c") || said.contains("channel binding") {
        "check the password first. If it is right, the domain controller has refused the \
         simple bind itself (LDAP channel binding or another hardened logon policy): \
         `inad doctor` names the policy; a Kerberos bind is planned for v0.2.0"
    } else if said.contains("encrypted connection") {
        "the domain controller refuses to bind on a plaintext session: drop --use-ldap so \
         that LDAPS or StartTLS is used"
    } else {
        "check the username format (user@DOMAIN works for simple bind), the password, and \
         whether the account is locked, disabled or expired"
    }
    .to_string()
}

// ━━ Target ━━

/// How the LDAP session is protected on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Cleartext LDAP. Only used when explicitly allowed, or when no secret is sent.
    Plain,
    /// StartTLS extended operation on the plaintext port.
    StartTls,
    /// TLS from the first byte (port 636).
    Ldaps,
}

impl Transport {
    pub fn default_port(self) -> u16 {
        match self {
            Transport::Plain | Transport::StartTls => 389,
            Transport::Ldaps => 636,
        }
    }

    fn scheme(self) -> &'static str {
        match self {
            Transport::Plain | Transport::StartTls => "ldap",
            Transport::Ldaps => "ldaps",
        }
    }

    /// For messages: `plaintext LDAP`, `LDAP with StartTLS`, `LDAPS`.
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Plain => "plaintext LDAP",
            Transport::StartTls => "LDAP with StartTLS",
            Transport::Ldaps => "LDAPS",
        }
    }

    /// For stored metadata: `plain`, `starttls` or `ldaps`.
    pub fn key(self) -> &'static str {
        match self {
            Transport::Plain => "plain",
            Transport::StartTls => "starttls",
            Transport::Ldaps => "ldaps",
        }
    }
}

/// Connection parameters resolved from the CLI/config.
#[derive(Debug, Clone)]
pub struct LdapTarget {
    /// Name used in the LDAP URL and for certificate validation. Prefer the DC
    /// hostname; an IP literal is used when no hostname is known.
    pub host: String,
    pub port: u16,
    /// Addresses to connect to (IPv4 first), filled by [`LdapTarget::resolve`].
    pub addresses: Vec<IpAddr>,
    pub transport: Transport,
    pub tls: TlsPolicy,
    pub connect_timeout: Duration,
    /// Per-operation timeout; applies to every search page.
    pub op_timeout: Duration,
    pub page_size: i32,
    /// Additional connection attempts after the first one.
    pub retries: u32,
}

impl Default for LdapTarget {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 389,
            addresses: Vec::new(),
            transport: Transport::StartTls,
            tls: TlsPolicy::default(),
            connect_timeout: Duration::from_secs(10),
            op_timeout: Duration::from_secs(30),
            page_size: DEFAULT_PAGE_SIZE,
            retries: 2,
        }
    }
}

impl LdapTarget {
    /// Build a target for `host`. The port defaults to the transport's
    /// well-known port unless overridden.
    pub fn new(host: &str, transport: Transport, port: Option<u16>) -> Self {
        Self {
            host: host.to_string(),
            port: port.unwrap_or_else(|| transport.default_port()),
            transport,
            ..Default::default()
        }
    }

    /// LDAP URL for this target. The host name is what the TLS layer verifies.
    pub fn url(&self) -> String {
        format!(
            "{}://{}:{}",
            self.transport.scheme(),
            url_host(&self.host),
            self.port
        )
    }

    /// Resolve [`LdapTarget::host`] unless an address list is already set.
    pub fn resolve(&mut self, nameserver: Option<&str>) -> Result<(), LdapError> {
        if self.addresses.is_empty() {
            self.addresses = resolve_addresses(&self.host, nameserver, self.connect_timeout)?;
        }
        Ok(())
    }
}

fn url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        // Bare IPv6 literal.
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Resolve a host name to addresses, IPv4 first.
///
/// An IP literal is returned as is; otherwise inAD's resolver is used (it
/// honours `nameserver`, otherwise the system resolver configuration and the
/// hosts file), then the system name service. Every failure reason is kept for
/// the error.
pub fn resolve_addresses(
    host: &str,
    nameserver: Option<&str>,
    timeout: Duration,
) -> Result<Vec<IpAddr>, LdapError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let mut reasons: Vec<String> = Vec::new();
    match crate::dns::DnsResolver::new(nameserver).and_then(|r| r.lookup_addresses(host)) {
        Ok(list) if !list.is_empty() => return Ok(prefer_ipv4(list)),
        Ok(_) => reasons.push("the DNS query returned no address records".to_string()),
        Err(e) => reasons.push(format!("DNS query failed: {e}")),
    }
    if nameserver.is_none() {
        if let Some(result) = system_lookup(host, timeout) {
            match result {
                Ok(list) if !list.is_empty() => return Ok(prefer_ipv4(list)),
                Ok(_) => reasons.push("the system resolver returned no addresses".to_string()),
                Err(e) => reasons.push(format!("system resolver failed: {e}")),
            }
        }
    }
    Err(LdapError::Dns {
        host: host.to_string(),
        reason: reasons.join("; "),
    })
}

/// `getaddrinfo` has no timeout of its own; run it on a thread and stop waiting
/// after `timeout`. Returns `None` when it did not finish in time.
fn system_lookup(host: &str, timeout: Duration) -> Option<std::io::Result<Vec<IpAddr>>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let host = host.to_string();
    std::thread::spawn(move || {
        use std::net::ToSocketAddrs;
        let result = (host.as_str(), 0u16)
            .to_socket_addrs()
            .map(|iter| iter.map(|a| a.ip()).collect::<Vec<_>>());
        let _ = tx.send(result);
    });
    rx.recv_timeout(timeout).ok()
}

fn prefer_ipv4(list: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut v4: Vec<IpAddr> = Vec::new();
    let mut rest: Vec<IpAddr> = Vec::new();
    for ip in list {
        if ip.is_unspecified() {
            continue;
        }
        let bucket = if ip.is_ipv4() { &mut v4 } else { &mut rest };
        if !bucket.contains(&ip) {
            bucket.push(ip);
        }
    }
    v4.extend(rest);
    v4
}

// ━━ TCP ━━

/// Open a TCP connection to the first address that accepts one.
pub fn connect_tcp(
    addresses: &[IpAddr],
    port: u16,
    timeout: Duration,
    retries: u32,
) -> Result<TcpStream, LdapError> {
    let mut reasons: Vec<String> = Vec::new();
    let mut attempts = 0u32;
    for attempt in 0..=retries {
        for ip in addresses {
            attempts += 1;
            let addr = SocketAddr::new(*ip, port);
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) => {
                    let line = format!("{addr}: {}", tcp_error_reason(&e, timeout));
                    if !reasons.contains(&line) {
                        reasons.push(line);
                    }
                }
            }
        }
        if attempt < retries {
            // Interruptible: Ctrl+C ends the waiting at once.
            if !pause(Duration::from_millis(500 * (u64::from(attempt) + 1))) {
                break;
            }
        }
    }
    if reasons.is_empty() {
        reasons.push("no addresses to connect to".to_string());
    }
    Err(LdapError::Tcp {
        attempts,
        reasons: reasons.join("; "),
    })
}

/// Sleep for `duration` in short steps; `false` when the run was interrupted.
fn pause(duration: Duration) -> bool {
    let deadline = std::time::Instant::now() + duration;
    while std::time::Instant::now() < deadline {
        if crate::interrupted() {
            return false;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        std::thread::sleep(Duration::from_millis(100).min(left));
    }
    !crate::interrupted()
}

/// Wait `duration` between modules, unless the run is interrupted.
pub fn module_pause(duration: Duration) -> bool {
    if duration.is_zero() {
        true
    } else {
        pause(duration)
    }
}

fn tcp_error_reason(e: &std::io::Error, timeout: Duration) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::TimedOut => format!(
            "timed out after {}s (no reply on this port; a firewall or VPN may be dropping the packets)",
            timeout.as_secs()
        ),
        ErrorKind::ConnectionRefused => {
            "connection refused (the host replied, but nothing is listening on this port)".to_string()
        }
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => format!("host unreachable ({e})"),
        // ENETUNREACH / EHOSTUNREACH, whose ErrorKind variants are not stable yet.
        _ if matches!(e.raw_os_error(), Some(101) | Some(113)) => format!("host unreachable ({e})"),
        ErrorKind::ConnectionReset => "connection reset by the host".to_string(),
        _ => e.to_string(),
    }
}

// ━━ Connection ━━

/// What a connection attempt is allowed to do.
#[derive(Debug, Clone)]
pub struct ConnectPlan {
    pub target: LdapTarget,
    /// The operator explicitly accepted a plaintext connection (`--use-ldap`).
    pub allow_plain: bool,
}

/// Outcome of each connection stage. Filled even when a later stage fails, so
/// `inad doctor` can show exactly how far the connection got.
#[derive(Debug, Clone, Default)]
pub struct ConnectTrace {
    pub resolved: Vec<String>,
    pub tcp: Option<Result<(), String>>,
    pub tls: Option<Result<String, String>>,
    pub bind: Option<Result<String, String>>,
    pub rootdse: Option<Result<String, String>>,
    pub starttls_fell_back_to_plain: bool,
}

// ━━ Transport detection ━━

/// One transport on one port: a candidate for the LDAP session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub transport: Transport,
    pub port: u16,
}

impl Endpoint {
    /// How it is named to the operator: `LDAPS (636)`.
    pub fn label(self) -> String {
        match (self.transport, self.port) {
            (Transport::Ldaps, 636) => "LDAPS (636)".to_string(),
            (Transport::Ldaps, 3269) => "global catalog over TLS (3269)".to_string(),
            (Transport::StartTls, 389) => "LDAP with StartTLS (389)".to_string(),
            (Transport::Plain, 3268) => "plaintext global catalog (3268)".to_string(),
            // Anything else, such as the port an SRV record published.
            (transport, port) => format!("{} ({port})", transport.as_str()),
        }
    }
}

/// The candidates of a collection that forced no transport, in the order
/// they are tried: the encrypted ones first, the plaintext global catalog
/// last. `inad doctor` walks the same list.
pub const AUTO_ENDPOINTS: [Endpoint; 4] = [
    Endpoint {
        transport: Transport::Ldaps,
        port: 636,
    },
    Endpoint {
        transport: Transport::Ldaps,
        port: 3269,
    },
    Endpoint {
        transport: Transport::StartTls,
        port: 389,
    },
    Endpoint {
        transport: Transport::Plain,
        port: 3268,
    },
];

/// [`AUTO_ENDPOINTS`] with the port an SRV record published for the plain
/// LDAP service, when a controller came from DNS.
pub fn auto_candidates(starttls_port: Option<u16>) -> Vec<Endpoint> {
    AUTO_ENDPOINTS
        .iter()
        .map(|endpoint| Endpoint {
            port: if endpoint.transport == Transport::StartTls {
                starttls_port.unwrap_or(endpoint.port)
            } else {
                endpoint.port
            },
            ..*endpoint
        })
        .collect()
}

/// A candidate that did not yield a session, and why.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub endpoint: Endpoint,
    pub error: LdapError,
}

impl Attempt {
    /// `LDAPS (636): 10.0.0.5:636: timed out after 10s`: what the error
    /// says, without the part the label already names.
    fn describe(&self) -> String {
        match &self.error {
            LdapError::Tcp { reasons, .. } => reasons.clone(),
            LdapError::Tls { reason, .. } => reason.clone(),
            other => other.to_string(),
        }
    }
}

/// What the detection did: kept for the session notes and, when nothing
/// bound, for the error.
#[derive(Debug, Clone, Default)]
pub struct AutoTrace {
    /// Every candidate that did not yield a session, in the order tried.
    pub attempts: Vec<Attempt>,
    /// The plaintext global catalog was left out: a password would have been
    /// sent unencrypted.
    pub plain_skipped: bool,
    /// The endpoint that bound.
    pub chosen: Option<Endpoint>,
    /// The candidate that got furthest, when none bound.
    pub reached: Option<Endpoint>,
    /// The connection trace of the chosen or furthest candidate.
    pub trace: ConnectTrace,
}

/// The candidates and what each said, on one line; `skip` leaves one out.
fn describe(attempts: &[Attempt], skip: Option<usize>, plain_skipped: bool) -> String {
    let mut lines: Vec<String> = attempts
        .iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != skip)
        .map(|(_, attempt)| format!("{}: {}", attempt.endpoint.label(), attempt.describe()))
        .collect();
    if plain_skipped {
        lines.push(
            "the plaintext global catalog (3268) was not tried: a password is never sent \
             unencrypted (--use-ldap allows it)"
                .to_string(),
        );
    }
    lines.join("; ")
}

impl AutoTrace {
    /// Every candidate and what it said.
    pub fn describe(&self) -> String {
        describe(&self.attempts, None, self.plain_skipped)
    }
}

/// How far a failure got: the name, the socket, the TLS handshake, then the
/// LDAP exchange itself.
fn stage_rank(stage: &str) -> u8 {
    match stage {
        "dns-resolution" => 0,
        "tcp-connect" => 1,
        "tls" => 2,
        _ => 3,
    }
}

/// Open a TCP connection to every port at once and report, for each, the
/// peer that answered or why none did. A filtered port costs one timeout in
/// total, not one per port. Doctor's connectivity checks and the transport
/// detection both go through here.
pub fn probe_ports(
    addresses: &[IpAddr],
    ports: &[u16],
    timeout: Duration,
) -> Vec<(u16, Result<SocketAddr, LdapError>)> {
    let handles: Vec<_> = ports
        .iter()
        .map(|&port| {
            let addresses = addresses.to_vec();
            (
                port,
                std::thread::spawn(move || {
                    let stream = connect_tcp(&addresses, port, timeout, 0)?;
                    stream.peer_addr().map_err(|e| LdapError::Tcp {
                        attempts: 1,
                        reasons: format!("connected, but the peer address is unknown: {e}"),
                    })
                }),
            )
        })
        .collect();
    handles
        .into_iter()
        .map(|(port, handle)| {
            let result = handle.join().unwrap_or_else(|_| {
                Err(LdapError::Tcp {
                    attempts: 1,
                    reasons: "the probe thread panicked".to_string(),
                })
            });
            (port, result)
        })
        .collect()
}

/// Detect the transport: try `candidates` in order and use the first one
/// that binds.
///
/// - The ports are probed all at once ([`probe_ports`]); a closed port is
///   never connected for real.
/// - A server that answered the bind has seen the password. That ends the
///   detection: no other port is tried, so a wrong password is sent once.
/// - The plaintext global catalog is left out whenever a password would be
///   sent. `--use-ldaps`, `--use-ldap` and `--port` force a transport and
///   skip the detection altogether.
///
/// `base` carries the host, the addresses when they are known, the TLS
/// policy and the timeouts; its transport and port are ignored.
pub fn connect_auto(
    base: &LdapTarget,
    domain: &str,
    cred: &Credential,
    nameserver: Option<&str>,
    candidates: &[Endpoint],
) -> (Result<LdapEngine, LdapError>, AutoTrace) {
    let mut trace = AutoTrace::default();
    let mut base = base.clone();
    if let Err(error) = base.resolve(nameserver) {
        return (Err(error), trace);
    }
    let send_secret = cred.password.is_set();
    let candidates: Vec<Endpoint> = candidates
        .iter()
        .copied()
        .filter(|endpoint| {
            if endpoint.transport == Transport::Plain && send_secret {
                trace.plain_skipped = true;
                false
            } else {
                true
            }
        })
        .collect();
    let ports: Vec<u16> = candidates
        .iter()
        .map(|endpoint| endpoint.port)
        .collect::<BTreeSet<u16>>()
        .into_iter()
        .collect();
    let probed: HashMap<u16, Result<SocketAddr, LdapError>> =
        probe_ports(&base.addresses, &ports, base.connect_timeout)
            .into_iter()
            .collect();
    let mut furthest = 0u8;
    for endpoint in candidates {
        if let Some(Err(error)) = probed.get(&endpoint.port) {
            tracing::debug!(endpoint = %endpoint.label(), error = %error, "LDAP port did not answer");
            if stage_rank(error.stage()) > furthest {
                furthest = stage_rank(error.stage());
                trace.reached = Some(endpoint);
            }
            trace.attempts.push(Attempt {
                endpoint,
                error: error.clone(),
            });
            continue;
        }
        let mut target = base.clone();
        target.transport = endpoint.transport;
        target.port = endpoint.port;
        let plan = ConnectPlan {
            target,
            allow_plain: false,
        };
        let (result, connect_trace) = LdapEngine::connect_traced(&plan, domain, cred, nameserver);
        match result {
            Ok(engine) => {
                tracing::info!(endpoint = %endpoint.label(), "LDAP transport detected");
                trace.chosen = Some(endpoint);
                trace.reached = Some(endpoint);
                trace.trace = connect_trace;
                return (Ok(engine), trace);
            }
            Err(error) => {
                let rank = stage_rank(error.stage());
                tracing::debug!(endpoint = %endpoint.label(), stage = error.stage(), error = %error, "LDAP candidate failed");
                trace.attempts.push(Attempt {
                    endpoint,
                    error: error.clone(),
                });
                // The first among those that get equally far is the one reported.
                if rank > furthest {
                    furthest = rank;
                    trace.reached = Some(endpoint);
                    trace.trace = connect_trace;
                }
                if rank > stage_rank("tls") {
                    // The bind was attempted, or the server answered the
                    // session in some other way: nothing else is tried.
                    return (Err(error), trace);
                }
            }
        }
    }
    (Err(no_session(&base, &trace)), trace)
}

/// The error for a detection that found no session: what the candidate that
/// got furthest said, and what the others said.
fn no_session(base: &LdapTarget, trace: &AutoTrace) -> LdapError {
    // The first among those that got equally far.
    let furthest =
        trace
            .attempts
            .iter()
            .enumerate()
            .fold(None::<(usize, u8)>, |best, (index, attempt)| {
                let rank = stage_rank(attempt.error.stage());
                match best {
                    Some((_, so_far)) if so_far >= rank => best,
                    _ => Some((index, rank)),
                }
            });
    let others = |skip: usize| -> Option<String> {
        let said = describe(&trace.attempts, Some(skip), trace.plain_skipped);
        (!said.is_empty()).then_some(said)
    };
    match furthest {
        // A TLS policy problem (the certificate, the CA) is the same on
        // every port: report it once, with the others for completeness.
        Some((index, rank)) if rank == stage_rank("tls") => match &trace.attempts[index].error {
            LdapError::TlsSetup(_) => trace.attempts[index].error.clone(),
            LdapError::Tls {
                transport,
                host,
                reason,
            } => LdapError::Tls {
                transport,
                host: host.clone(),
                reason: match others(index) {
                    Some(others) => format!("{reason}. Also tried: {others}"),
                    None => reason.clone(),
                },
            },
            _ => unreachable!("ranked as a TLS failure"),
        },
        _ => LdapError::Tcp {
            attempts: trace.attempts.len() as u32,
            reasons: format!(
                "{}: {NO_SESSION}. Tried in order: {}",
                base.host,
                trace.describe()
            ),
        },
    }
}

/// An established LDAP session.
/// A duplicate of the session socket's descriptor while an LDAP session is
/// open, or -1. The interrupt handler shuts this socket down, so that the
/// operation in progress returns at once instead of at the end of the
/// operation timeout.
pub static ABORT_FD: AtomicI32 = AtomicI32::new(-1);

/// Registers the session socket for an abort on interrupt for as long as it
/// lives. The descriptor itself is never used; keeping it open makes sure
/// its number stays valid, and dropping it unregisters it.
struct AbortOnInterrupt {
    _fd: OwnedFd,
}

impl AbortOnInterrupt {
    fn register(stream: &TcpStream) -> Option<Self> {
        // SAFETY: `dup` hands out a new descriptor for the open socket, or -1.
        let fd = unsafe { libc::dup(stream.as_raw_fd()) };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a fresh descriptor that only this guard owns.
        let guard = Self {
            _fd: unsafe { OwnedFd::from_raw_fd(fd) },
        };
        ABORT_FD.store(fd, Ordering::SeqCst);
        Some(guard)
    }
}

impl Drop for AbortOnInterrupt {
    fn drop(&mut self) {
        // The descriptor is about to be closed: its number must not be used again.
        ABORT_FD.store(-1, Ordering::SeqCst);
    }
}

pub struct LdapEngine {
    conn: LdapConn,
    /// Ends the operation in progress when the user interrupts.
    _abort: Option<AbortOnInterrupt>,
    pub root_dse: RootDse,
    /// Default naming context, e.g. `DC=example,DC=corp`.
    pub base_dn: String,
    /// Configuration naming context.
    pub config_dn: String,
    /// Schema naming context.
    pub schema_dn: String,
    pub url: String,
    pub host: String,
    /// Bind identity, empty for an anonymous session.
    pub bind_dn: String,
    pub anonymous: bool,
    pub transport: Transport,
    page_size: i32,
    op_timeout: Duration,
    /// Number of search result references the server returned and inAD skipped.
    pub referrals_seen: usize,
}

impl std::fmt::Debug for LdapEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapEngine")
            .field("url", &self.url)
            .field("bind_dn", &self.bind_dn)
            .field("base_dn", &self.base_dn)
            .finish()
    }
}

impl LdapEngine {
    /// Same as [`LdapEngine::connect`], but returns the trace of every stage
    /// together with the error when the connection fails.
    pub fn connect_traced(
        plan: &ConnectPlan,
        domain: &str,
        cred: &Credential,
        nameserver: Option<&str>,
    ) -> (Result<Self, LdapError>, ConnectTrace) {
        let mut trace = ConnectTrace::default();
        let mut target = plan.target.clone();
        if let Err(e) = target.resolve(nameserver) {
            return (Err(e), trace);
        }
        trace.resolved = target.addresses.iter().map(|a| a.to_string()).collect();

        let send_secret = cred.password.is_set();
        // A plaintext session may carry the password only when the operator
        // explicitly accepted that.
        if target.transport == Transport::Plain && send_secret && !plan.allow_plain {
            return (
                Err(LdapError::Tls {
                    transport: "TLS policy",
                    host: target.host.clone(),
                    reason: "refusing to send the password over a plaintext LDAP connection"
                        .to_string(),
                }),
                trace,
            );
        }

        match Self::establish(&target, domain, cred, &mut trace) {
            Ok(engine) => (Ok(engine), trace),
            Err(
                err @ LdapError::Tls {
                    transport: "StartTLS",
                    ..
                },
            ) => {
                // The server does not offer StartTLS on this port. Continue in
                // plaintext only when nothing secret is sent or the operator
                // accepted it with --use-ldap.
                if plan.allow_plain || !send_secret {
                    tracing::warn!(
                        error = %err,
                        "StartTLS is unavailable; continuing with a plaintext LDAP connection"
                    );
                    target.transport = Transport::Plain;
                    target.port = if target.port == 636 { 389 } else { target.port };
                    trace.starttls_fell_back_to_plain = true;
                    let result = Self::establish(&target, domain, cred, &mut trace);
                    (result, trace)
                } else {
                    (Err(err), trace)
                }
            }
            Err(err) => (Err(err), trace),
        }
    }

    /// Record a step's outcome in the connection trace and pass the value on.
    fn traced<T, E: std::fmt::Display>(
        step: Result<T, E>,
        record: impl FnOnce(&Result<T, E>),
    ) -> Result<T, E> {
        record(&step);
        step
    }

    fn establish(
        target: &LdapTarget,
        domain: &str,
        cred: &Credential,
        trace: &mut ConnectTrace,
    ) -> Result<Self, LdapError> {
        let stream = Self::traced(
            connect_tcp(
                &target.addresses,
                target.port,
                target.connect_timeout,
                target.retries,
            ),
            |step| trace.tcp = Some(step.as_ref().map(|_| ()).map_err(ToString::to_string)),
        )?;
        let abort = AbortOnInterrupt::register(&stream);
        let mut conn = Self::traced(open_ldap(target, stream), |step| {
            trace.tls = Some(
                step.as_ref()
                    .map(|_| target.transport.as_str().to_string())
                    .map_err(ToString::to_string),
            )
        })?;
        let (bind_dn, anonymous) = Self::traced(bind(&mut conn, target, domain, cred), |step| {
            trace.bind = Some(match step {
                Ok((dn, anonymous)) => Ok(if *anonymous {
                    "anonymous".to_string()
                } else {
                    dn.clone()
                }),
                Err(e) => Err(e.to_string()),
            })
        })?;
        let root_dse = Self::traced(read_rootdse(&mut conn, target.op_timeout), |step| {
            trace.rootdse = Some(match step {
                Ok(rd) => Ok(rd.base_dn(domain)),
                Err(e) => Err(e.to_string()),
            })
        })?;
        Ok(Self {
            url: target.url(),
            host: target.host.clone(),
            _abort: abort,
            bind_dn,
            anonymous,
            transport: target.transport,
            page_size: target.page_size.clamp(MIN_PAGE_SIZE, i32::MAX),
            op_timeout: target.op_timeout,
            conn,
            base_dn: root_dse.base_dn(domain),
            config_dn: root_dse.config_dn(domain),
            schema_dn: root_dse.schema_dn(domain),
            root_dse,
            referrals_seen: 0,
        })
    }

    /// Search a subtree with paging. `attrs` is the exact attribute list.
    pub fn search(
        &mut self,
        base: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<LdapEntry>, LdapError> {
        self.paged_search(base, Scope::Subtree, filter, attrs)
    }

    /// Search a single object (scope base).
    pub fn search_base(
        &mut self,
        base: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<LdapEntry>, LdapError> {
        self.paged_search(base, Scope::Base, filter, attrs)
    }

    fn paged_search(
        &mut self,
        base: &str,
        scope: Scope,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<LdapEntry>, LdapError> {
        let attr_vec: Vec<String> = attrs.iter().map(|s| s.to_string()).collect();
        let mut page_size = self.page_size;
        loop {
            match self.run_paged_search(base, scope, filter, &attr_vec, page_size) {
                Err(LdapError::Operation { code: 53, .. }) if page_size > MIN_PAGE_SIZE => {
                    // Some servers reject a page size above their own limit.
                    let next = (page_size / 2).max(MIN_PAGE_SIZE);
                    tracing::warn!(
                        page_size,
                        retry = next,
                        "server unwilling to page at this size; retrying with a smaller page"
                    );
                    page_size = next;
                }
                other => return other,
            }
        }
    }

    fn run_paged_search(
        &mut self,
        base: &str,
        scope: Scope,
        filter: &str,
        attrs: &[String],
        page_size: i32,
    ) -> Result<Vec<LdapEntry>, LdapError> {
        let ctx = ErrorContext {
            transport: self.transport,
            host: self.host.clone(),
            op_timeout: self.op_timeout,
        };
        self.conn.with_timeout(self.op_timeout);
        let mut stream = self
            .conn
            .streaming_search_with(
                PagedResults::new(page_size),
                base,
                scope,
                filter,
                attrs.to_vec(),
            )
            .map_err(|e| map_search_error(&ctx, base, filter, e, 0))?;
        let mut entries = Vec::new();
        let mut referrals = 0usize;
        loop {
            match stream.next() {
                Ok(Some(result_entry)) => {
                    // Application tag 4 is a SearchResultEntry; tag 19 is a
                    // SearchResultReference, which is counted but not chased.
                    if is_search_entry(&result_entry) {
                        let before = entries.len();
                        let decoded = entry_from_result(&result_entry).map_err(|reason| LdapError::Protocol {
                            operation: "search",
                            reason: format!("{reason} (base '{base}', filter '{filter}', {before} entries before it)"),
                        });
                        match decoded {
                            Ok(entry) => entries.push(entry),
                            Err(e) => {
                                self.referrals_seen += referrals;
                                return Err(e);
                            }
                        }
                    } else {
                        referrals += 1;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    self.referrals_seen += referrals;
                    return Err(map_search_error(&ctx, base, filter, e, entries.len()));
                }
            }
            if entries.len() > MAX_ENTRIES {
                return Err(LdapError::Protocol {
                    operation: "search",
                    reason: format!(
                        "more than {MAX_ENTRIES} entries for one filter; the paging cookie is probably repeating"
                    ),
                });
            }
        }
        self.referrals_seen += referrals;
        // The stream ends with the server's result; a non-zero code means the
        // search was refused or cut short and must not pass as a complete result.
        let res = stream.result();
        if res.rc != 0 {
            return Err(operation_error("search", &res, base, filter, entries.len()));
        }
        Ok(entries)
    }
}

/// Details needed to translate a transport error while a search is running.
struct ErrorContext {
    transport: Transport,
    host: String,
    op_timeout: Duration,
}

fn map_search_error(
    ctx: &ErrorContext,
    base: &str,
    filter: &str,
    e: ldap3::LdapError,
    partial: usize,
) -> LdapError {
    use ldap3::LdapError as E;
    match e {
        E::LdapResult { result } => operation_error("search", &result, base, filter, partial),
        E::Timeout { .. } => LdapError::Timeout {
            operation: "search",
            seconds: ctx.op_timeout.as_secs(),
        },
        E::FilterParsing => LdapError::Filter {
            filter: filter.to_string(),
        },
        E::EndOfStream => LdapError::Protocol {
            operation: "search",
            reason: "the connection was closed by the server".to_string(),
        },
        E::Io { source } => LdapError::Protocol {
            operation: "search",
            reason: format!("connection error: {source}"),
        },
        E::Rustls { source } => LdapError::Tls {
            transport: ctx.transport.as_str(),
            host: ctx.host.clone(),
            reason: tls_reason(&source, &ctx.host),
        },
        other => LdapError::Protocol {
            operation: "search",
            reason: other.to_string(),
        },
    }
}

/// True when a result message is a SearchResultEntry (application tag 4) and
/// not a SearchResultReference.
fn is_search_entry(re: &ldap3::ResultEntry) -> bool {
    re.0.class == ldap3::asn1::TagClass::Application && re.0.id == 4
}

/// Open the LDAP session on an already connected TCP stream.
fn open_ldap(target: &LdapTarget, stream: TcpStream) -> Result<LdapConn, LdapError> {
    let mut settings = LdapConnSettings::new()
        .set_std_stream(StdStream::Tcp(stream))
        .set_conn_timeout(target.connect_timeout);
    if target.transport != Transport::Plain {
        let config = target
            .tls
            .client_config()
            .map_err(|e| LdapError::TlsSetup(e.to_string()))?;
        settings = settings.set_config(config);
        if target.transport == Transport::StartTls {
            settings = settings.set_starttls(true);
        }
    }
    let url = target.url();
    LdapConn::with_settings(settings, &url).map_err(|e| {
        use ldap3::LdapError as E;
        match e {
            E::Rustls { source } => LdapError::Tls {
                transport: target.transport.as_str(),
                host: target.host.clone(),
                reason: tls_reason(&source, &target.host),
            },
            E::Timeout { .. } => LdapError::Timeout {
                operation: "connect",
                seconds: target.connect_timeout.as_secs(),
            },
            E::LdapResult { result } if target.transport == Transport::StartTls => LdapError::Tls {
                transport: "StartTLS",
                host: target.host.clone(),
                reason: format!(
                    "the server refused the StartTLS operation (result code {}{})",
                    result.rc,
                    if result.text.trim().is_empty() {
                        String::new()
                    } else {
                        format!(": {}", result.text.trim())
                    }
                ),
            },
            E::Io { source } => LdapError::Protocol {
                operation: "connect",
                reason: format!("connection error: {source}"),
            },
            other => LdapError::Protocol {
                operation: "connect",
                reason: other.to_string(),
            },
        }
    })
}

fn tls_reason(err: &rustls::Error, host: &str) -> String {
    use rustls::CertificateError;
    match err {
        rustls::Error::InvalidCertificate(CertificateError::NotValidForName) => {
            format!("the certificate is not valid for '{host}' (name mismatch)")
        }
        rustls::Error::InvalidCertificate(CertificateError::Expired) => {
            "the server certificate has expired".to_string()
        }
        rustls::Error::InvalidCertificate(CertificateError::NotValidYet) => {
            "the server certificate is not valid yet".to_string()
        }
        rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            "the certificate is signed by an unknown authority".to_string()
        }
        rustls::Error::InvalidCertificate(reason) => format!("certificate rejected: {reason}"),
        rustls::Error::AlertReceived(alert) => format!("the server sent a TLS alert: {alert:?}"),
        other => other.to_string(),
    }
}

/// Perform the simple bind, or leave the session anonymous with `--no-pass`.
fn bind(
    conn: &mut LdapConn,
    target: &LdapTarget,
    domain: &str,
    cred: &Credential,
) -> Result<(String, bool), LdapError> {
    if cred.no_pass {
        tracing::warn!(
            "binding anonymously (--no-pass); most domains only expose rootDSE without credentials"
        );
        return Ok((String::new(), true));
    }
    let Some(user) = cred
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    else {
        return Err(LdapError::Bind {
            bind_dn: String::new(),
            reason: "no username given (use --username, or --no-pass for an anonymous bind)"
                .to_string(),
        });
    };
    if !cred.password.is_set() {
        return Err(LdapError::Bind {
            bind_dn: user.to_string(),
            reason: "no password available (use --password-prompt, --password-env, \
                     --credential-file or --password, or --no-pass for an anonymous bind)"
                .to_string(),
        });
    }
    let bind_dn = bind_identity(user, domain);
    let password = cred.password.reveal().unwrap_or("").to_string();
    conn.with_timeout(target.op_timeout);
    let result = conn
        .simple_bind(&bind_dn, &password)
        .map_err(|e| map_bind_error(e, target))?;
    if result.rc != 0 {
        return Err(LdapError::Bind {
            bind_dn,
            reason: bind_failure_reason(&result),
        });
    }
    Ok((bind_dn, false))
}

fn map_bind_error(e: ldap3::LdapError, target: &LdapTarget) -> LdapError {
    use ldap3::LdapError as E;
    match e {
        E::Timeout { .. } => LdapError::Timeout {
            operation: "bind",
            seconds: target.op_timeout.as_secs(),
        },
        E::Io { source } => LdapError::Protocol {
            operation: "bind",
            reason: format!("connection error: {source}"),
        },
        E::EndOfStream => LdapError::Protocol {
            operation: "bind",
            reason: "the connection was closed by the server".to_string(),
        },
        E::LdapResult { result } => LdapError::Bind {
            bind_dn: String::new(),
            reason: bind_failure_reason(&result),
        },
        other => LdapError::Protocol {
            operation: "bind",
            reason: other.to_string(),
        },
    }
}

/// Translate a failed bind into the reason the server gave.
pub fn bind_failure_reason(res: &LdapResult) -> String {
    let text = res.text.trim();
    let data = diagnostic_data_code(text);
    let suffix = if text.is_empty() {
        String::new()
    } else {
        format!(" [{text}]")
    };
    let reason = match (res.rc, data.as_deref()) {
        (49, Some("52e")) => "invalid credentials (the account exists but the password is wrong)",
        (49, Some("525")) => "user does not exist (check the username and domain suffix)",
        (49, Some("530")) => "not permitted to log on at this time (logon hours restriction)",
        (49, Some("531")) => "not permitted to log on at this workstation",
        (49, Some("532")) => "the password has expired",
        (49, Some("533")) => "the account is disabled",
        (49, Some("701")) => "the account has expired",
        (49, Some("773")) => "the password must be changed before logging on",
        (49, Some("775")) => "the account is locked out",
        (49, Some("80090308")) => {
            "the domain controller could not validate the authentication (Kerberos/DC \
             validation failed; often a client that cannot reach a KDC, or clock skew)"
        }
        (49, Some("8009030c")) => "the server refused the authentication method (logon failure)",
        (49, Some(_)) => {
            "invalid credentials (wrong user name or password, or the account \
                           cannot authenticate over simple bind)"
        }
        (49, None) => "invalid credentials (wrong user name or password)",
        (7, _) => "authentication method not supported",
        (8, _) => "the server requires a stronger authentication method",
        (13, _) => "the server requires an encrypted connection (use --use-ldaps)",
        (14, _) => "the server requires SASL authentication for this account",
        _ => return format!("result code {}{}", res.rc, suffix),
    };
    // The numeric code stays in the message: it is what the server said.
    format!("{reason}{suffix} (LDAP result {})", res.rc)
}

/// Extract the hexadecimal `data` code from an Active Directory diagnostic
/// message such as `... AcceptSecurityContext error, data 52e, v2580`.
pub fn diagnostic_data_code(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find("data ") {
        let after = &rest[pos + 5..];
        let code: String = after
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if code.len() >= 2 {
            return Some(code);
        }
        rest = after;
    }
    None
}

fn operation_error(
    operation: &'static str,
    res: &LdapResult,
    base: &str,
    filter: &str,
    partial: usize,
) -> LdapError {
    let text = res.text.trim();
    let suffix = if text.is_empty() {
        String::new()
    } else {
        format!(" [{text}]")
    };
    let refs = if res.refs.is_empty() {
        String::new()
    } else {
        format!(" -> {}", res.refs.join(", "))
    };
    let reason = match res.rc {
        10 => format!("the server returned a referral instead of data{refs}{suffix}"),
        32 => format!("no such object (check the base DN){suffix}"),
        50 => format!("insufficient access rights for this account{suffix}"),
        53 => format!("the server is unwilling to perform the request{suffix}"),
        1 => format!("operations error{suffix}"),
        3 => format!("time limit exceeded{suffix}"),
        4 => format!("size limit exceeded{suffix}"),
        16 => format!("an attribute was not recognised by the server{suffix}"),
        51 => format!("the server is busy{suffix}"),
        52 => format!("the server is unavailable{suffix}"),
        other => format!("result code {other}{suffix}"),
    };
    let filter_part = if filter.is_empty() {
        String::new()
    } else {
        format!(", filter '{filter}'")
    };
    let detail = if partial > 0 {
        format!(" (base '{base}'{filter_part}, {partial} entries received before the error)")
    } else {
        format!(" (base '{base}'{filter_part})")
    };
    LdapError::Operation {
        operation,
        code: res.rc,
        reason,
        detail,
    }
}

/// rootDSE: read the operational attributes of the server.
fn read_rootdse(conn: &mut LdapConn, op_timeout: Duration) -> Result<RootDse, LdapError> {
    conn.with_timeout(op_timeout);
    let result = conn.search("", Scope::Base, "(objectClass=*)", vec!["*", "+"]);
    let (entries, res) = match result {
        Ok(sr) => match sr.non_error() {
            Ok(pair) => pair,
            Err(e) => return Err(map_rootdse_error(e, op_timeout)),
        },
        Err(e) => return Err(map_rootdse_error(e, op_timeout)),
    };
    if res.rc != 0 {
        return Err(operation_error(
            "rootDSE query",
            &res,
            "",
            "(objectClass=*)",
            entries.len(),
        ));
    }
    let entry = entries
        .into_iter()
        .find(is_search_entry)
        .ok_or_else(|| LdapError::Protocol {
            operation: "rootDSE query",
            reason: "the server returned no rootDSE entry".to_string(),
        })
        .and_then(|result| {
            entry_from_result(&result).map_err(|reason| LdapError::Protocol {
                operation: "rootDSE query",
                reason,
            })
        })?;
    Ok(RootDse::from_entry(&entry))
}

fn map_rootdse_error(e: ldap3::LdapError, op_timeout: Duration) -> LdapError {
    use ldap3::LdapError as E;
    match e {
        E::LdapResult { result } => {
            operation_error("rootDSE query", &result, "", "(objectClass=*)", 0)
        }
        E::Timeout { .. } => LdapError::Timeout {
            operation: "rootDSE query",
            seconds: op_timeout.as_secs(),
        },
        E::Io { source } => LdapError::Protocol {
            operation: "rootDSE query",
            reason: format!("connection error: {source}"),
        },
        other => LdapError::Protocol {
            operation: "rootDSE query",
            reason: other.to_string(),
        },
    }
}

/// Determine the bind identity from the user name.
///
/// Simple bind against Active Directory accepts a UPN. A bare user name gets
/// the domain appended; `DOMAIN\user` is rewritten to the UPN form when the
/// domain part matches the target domain's first label.
pub fn bind_identity(user: &str, domain: &str) -> String {
    let user = user.trim();
    if let Some((account_domain, name)) = user.split_once('\\') {
        let first_label = domain.split('.').next().unwrap_or("");
        if account_domain.eq_ignore_ascii_case(first_label) {
            return format!("{name}@{domain}");
        }
        return user.to_string();
    }
    if user.contains('@') || user.to_ascii_lowercase().starts_with("cn=") || domain.is_empty() {
        user.to_string()
    } else {
        format!("{user}@{domain}")
    }
}

// ━━ Data types ━━

/// A structured LDAP search result entry.
///
/// String values are kept in `attrs`; binary values are hex-encoded in
/// `bin_attrs` so the entry can be written to the raw evidence tier as JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapEntry {
    pub dn: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub attrs: HashMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub bin_attrs: HashMap<String, Vec<String>>,
}

impl LdapEntry {
    /// All values of an attribute, case-insensitive.
    pub fn strs_ci(&self, attr: &str) -> Vec<String> {
        lookup_ci(&self.attrs, attr).cloned().unwrap_or_default()
    }

    /// First value of an attribute, case-insensitive.
    pub fn str_ci(&self, attr: &str) -> Option<String> {
        self.strs_ci(attr).into_iter().next()
    }

    /// First value of a binary attribute, decoded from its stored bytes. Values
    /// the server sent as text (some SIDs are valid UTF-8) are used as bytes.
    pub fn bin(&self, attr: &str) -> Option<Vec<u8>> {
        if let Some(values) = lookup_ci(&self.bin_attrs, attr) {
            return values.first().and_then(|h| hex_decode(h));
        }
        self.strs_ci(attr)
            .into_iter()
            .next()
            .map(|s| s.into_bytes())
    }

    /// All values of a binary attribute.
    pub fn bins(&self, attr: &str) -> Vec<Vec<u8>> {
        if let Some(values) = lookup_ci(&self.bin_attrs, attr) {
            return values.iter().filter_map(|h| hex_decode(h)).collect();
        }
        self.strs_ci(attr)
            .into_iter()
            .map(|s| s.into_bytes())
            .collect()
    }

    /// Integer value of an attribute (e.g. userAccountControl, trustDirection).
    pub fn int_ci(&self, attr: &str) -> Option<i64> {
        self.str_ci(attr).and_then(|v| v.trim().parse::<i64>().ok())
    }

    /// Values of `objectClass`, lower-cased.
    pub fn object_classes(&self) -> Vec<String> {
        self.strs_ci("objectClass")
            .into_iter()
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }

    /// True when `objectClass` contains `class_` (case-insensitive).
    pub fn is_class(&self, class_: &str) -> bool {
        self.strs_ci("objectClass")
            .iter()
            .any(|c| c.eq_ignore_ascii_case(class_))
    }
}

/// Decode a `SearchResultEntry` from the wire.
///
/// ldap3's own decoder stops with a panic when a value is not an octet
/// string or a DN is not UTF-8; a reply that unusual must end the query
/// with a protocol error instead of the program. Values of numeric or
/// boolean type are rendered as text, as Active Directory sends them.
fn entry_from_result(result: &ldap3::ResultEntry) -> std::result::Result<LdapEntry, String> {
    use ldap3::asn1::{TagClass, PL};
    let malformed = |what: &str| format!("malformed search result entry: {what}");
    let PL::C(parts) = &result.0.payload else {
        return Err(malformed("not a sequence"));
    };
    let [dn, attributes] = parts.as_slice() else {
        return Err(malformed("expected a DN and an attribute list"));
    };
    let PL::P(dn) = &dn.payload else {
        return Err(malformed("the DN is not an octet string"));
    };
    let mut entry = LdapEntry {
        dn: String::from_utf8_lossy(dn).into_owned(),
        attrs: HashMap::new(),
        bin_attrs: HashMap::new(),
    };
    let PL::C(list) = &attributes.payload else {
        return Err(malformed("the attribute list is not a sequence"));
    };
    for attribute in list {
        let PL::C(parts) = &attribute.payload else {
            return Err(malformed("an attribute is not a sequence"));
        };
        let [kind, values] = parts.as_slice() else {
            return Err(malformed("an attribute is not a name and a value set"));
        };
        let PL::P(name) = &kind.payload else {
            return Err(malformed("an attribute name is not an octet string"));
        };
        let PL::C(values) = &values.payload else {
            return Err(malformed("an attribute's values are not a set"));
        };
        let mut decoded = Vec::with_capacity(values.len());
        for value in values {
            let bytes = match (&value.class, &value.payload) {
                (TagClass::Universal, PL::P(bytes)) if value.id == 2 => {
                    // INTEGER: print the signed value.
                    let mut number: i64 = if bytes.first().is_some_and(|b| *b & 0x80 != 0) {
                        -1
                    } else {
                        0
                    };
                    for b in bytes.iter() {
                        number = (number << 8) | i64::from(*b);
                    }
                    number.to_string().into_bytes()
                }
                (TagClass::Universal, PL::P(bytes)) if value.id == 1 => {
                    // BOOLEAN
                    u8::from(bytes.first().is_some_and(|b| *b != 0))
                        .to_string()
                        .into_bytes()
                }
                (_, PL::P(bytes)) => bytes.clone(),
                (_, PL::C(_)) => return Err(malformed("an attribute value is not primitive")),
            };
            decoded.push(bytes);
        }
        let name = String::from_utf8_lossy(name).into_owned();
        // One value that is not text makes the whole attribute binary.
        if decoded.iter().all(|b| std::str::from_utf8(b).is_ok()) {
            entry.attrs.insert(
                name,
                decoded
                    .iter()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect(),
            );
        } else {
            entry
                .bin_attrs
                .insert(name, decoded.iter().map(|b| hex_encode(b)).collect());
        }
    }
    Ok(entry)
}

fn lookup_ci<'a, V>(map: &'a HashMap<String, V>, attr: &str) -> Option<&'a V> {
    if let Some(v) = map.get(attr) {
        return Some(v);
    }
    let lower = attr.to_ascii_lowercase();
    map.iter()
        .find(|(k, _)| k.to_ascii_lowercase() == lower)
        .map(|(_, v)| v)
}

/// rootDSE information needed by every collector.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RootDse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_naming_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration_naming_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_naming_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_domain_naming_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_functionality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forest_functionality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_controller_functionality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_host_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub naming_contexts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_sasl_mechanisms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_capabilities: Vec<String>,
    /// Raw rootDSE attributes (audit trail).
    #[serde(flatten, default, skip_serializing_if = "HashMap::is_empty")]
    pub raw: HashMap<String, Vec<String>>,
}

impl RootDse {
    /// Parse from a raw rootDSE entry.
    pub fn from_entry(entry: &LdapEntry) -> Self {
        let g = |name: &str| entry.str_ci(name);
        let gv = |name: &str| entry.strs_ci(name);
        Self {
            default_naming_context: g("defaultNamingContext"),
            configuration_naming_context: g("configurationNamingContext"),
            schema_naming_context: g("schemaNamingContext"),
            root_domain_naming_context: g("rootDomainNamingContext"),
            domain_functionality: g("domainFunctionality"),
            forest_functionality: g("forestFunctionality"),
            domain_controller_functionality: g("domainControllerFunctionality"),
            dns_host_name: g("dnsHostName"),
            server_name: g("serverName"),
            naming_contexts: gv("namingContexts"),
            supported_sasl_mechanisms: gv("supportedSASLMechanisms"),
            supported_capabilities: gv("supportedCapabilities"),
            raw: entry.attrs.clone(),
        }
    }

    /// The base DN for domain searches; derived from the domain name when the
    /// server did not report one.
    pub fn base_dn(&self, domain: &str) -> String {
        if let Some(nc) = &self.default_naming_context {
            return nc.clone();
        }
        dn_from_domain(domain)
    }

    /// The configuration NC, derived from the base DN if missing.
    pub fn config_dn(&self, domain: &str) -> String {
        self.configuration_naming_context
            .clone()
            .unwrap_or_else(|| format!("CN=Configuration,{}", self.base_dn(domain)))
    }

    /// The schema NC, derived from the configuration NC if missing.
    pub fn schema_dn(&self, domain: &str) -> String {
        self.schema_naming_context
            .clone()
            .unwrap_or_else(|| format!("CN=Schema,{}", self.config_dn(domain)))
    }

    /// Functional level as BloodHound labels it (`2012 R2`, `2016`, ...).
    pub fn functional_level_name(&self) -> Option<String> {
        let level = self
            .domain_functionality
            .as_deref()
            .and_then(|v| v.trim().parse::<u32>().ok())?;
        Some(
            match level {
                0 => "2000",
                1 => "2003 Interim",
                2 => "2003",
                3 => "2008",
                4 => "2008 R2",
                5 => "2012",
                6 => "2012 R2",
                7 => "2016",
                _ => return Some(format!("{level}")),
            }
            .to_string(),
        )
    }
}

/// Derive `DC=example,DC=corp` from `example.corp`.
pub fn dn_from_domain(domain: &str) -> String {
    domain
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| format!("DC={}", p.trim()))
        .collect::<Vec<_>>()
        .join(",")
}

/// Hex-encode a binary value.
pub fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Hex-decode a string.
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod mock;

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(attrs: &[(&str, Vec<&str>)]) -> LdapEntry {
        let mut m = HashMap::new();
        for (k, v) in attrs {
            m.insert(
                k.to_string(),
                v.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            );
        }
        LdapEntry {
            dn: "CN=test".to_string(),
            attrs: m,
            bin_attrs: HashMap::new(),
        }
    }

    fn ldap_result(rc: u32, text: &str) -> LdapResult {
        LdapResult {
            rc,
            matched: String::new(),
            text: text.to_string(),
            refs: vec![],
            ctrls: vec![],
        }
    }

    #[test]
    fn rootdse_parses_naming_contexts() {
        let e = entry(&[
            ("defaultNamingContext", vec!["DC=example,DC=corp"]),
            (
                "configurationNamingContext",
                vec!["CN=Configuration,DC=example,DC=corp"],
            ),
            ("domainFunctionality", vec!["7"]),
        ]);
        let rd = RootDse::from_entry(&e);
        assert_eq!(
            rd.default_naming_context.as_deref(),
            Some("DC=example,DC=corp")
        );
        assert_eq!(rd.base_dn("example.corp"), "DC=example,DC=corp");
        assert_eq!(rd.functional_level_name().as_deref(), Some("2016"));
    }

    #[test]
    fn base_dn_derives_from_domain_when_missing() {
        let rd = RootDse::default();
        assert_eq!(rd.base_dn("millennium.corp"), "DC=millennium,DC=corp");
        assert_eq!(rd.base_dn("a.b.c"), "DC=a,DC=b,DC=c");
        assert_eq!(rd.config_dn("a.b"), "CN=Configuration,DC=a,DC=b");
        assert_eq!(rd.schema_dn("a.b"), "CN=Schema,CN=Configuration,DC=a,DC=b");
    }

    #[test]
    fn functional_level_names() {
        for (raw, name) in [
            ("0", "2000"),
            ("2", "2003"),
            ("6", "2012 R2"),
            ("7", "2016"),
            ("10", "10"),
        ] {
            let rd = RootDse {
                domain_functionality: Some(raw.to_string()),
                ..Default::default()
            };
            assert_eq!(rd.functional_level_name().as_deref(), Some(name));
        }
        assert_eq!(RootDse::default().functional_level_name(), None);
    }

    #[test]
    fn attr_lookup_is_case_insensitive() {
        let e = entry(&[("sAMAccountName", vec!["john"])]);
        assert_eq!(e.str_ci("samaccountname").as_deref(), Some("john"));
        assert_eq!(e.str_ci("SAMACCOUNTNAME").as_deref(), Some("john"));
        assert!(e.str_ci("missing").is_none());
        assert!(!e.strs_ci("samaccountname").is_empty());
        assert!(e.strs_ci("missing").is_empty());
    }

    #[test]
    fn binary_attribute_falls_back_to_text_values() {
        // A SID whose bytes are valid UTF-8 arrives in `attrs`, not `bin_attrs`.
        let sid = [
            0x01u8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x10, 0x00, 0x00, 0x00,
        ];
        let mut e = entry(&[]);
        e.attrs.insert(
            "objectSid".to_string(),
            vec![String::from_utf8(sid.to_vec()).unwrap()],
        );
        assert_eq!(e.bin("objectSID"), Some(sid.to_vec()));
        assert_eq!(e.bins("objectsid").len(), 1);
    }

    #[test]
    fn object_class_helpers() {
        let e = entry(&[("objectClass", vec!["top", "person", "user"])]);
        assert!(e.is_class("User"));
        assert!(!e.is_class("computer"));
        assert_eq!(e.object_classes(), vec!["top", "person", "user"]);
    }

    #[test]
    fn int_ci_parses_numbers() {
        let e = entry(&[("userAccountControl", vec!["66048"])]);
        assert_eq!(e.int_ci("useraccountcontrol"), Some(66048));
        assert_eq!(e.int_ci("absent"), None);
    }

    #[test]
    fn hex_roundtrip() {
        let bytes = [0x01u8, 0x00, 0x04, 0x00, 0x00, 0x00, 0xAB, 0xFF];
        let enc = hex_encode(&bytes);
        assert_eq!(enc, "010004000000ABFF");
        assert_eq!(hex_decode(&enc), Some(bytes.to_vec()));
        assert_eq!(hex_decode("ABC"), None);
    }

    #[test]
    fn bind_identity_builds_upn_from_bare_username() {
        assert_eq!(
            bind_identity("john", "MILLENNIUM.CORP"),
            "john@MILLENNIUM.CORP"
        );
        assert_eq!(bind_identity("john@corp.example", "X"), "john@corp.example");
        assert_eq!(
            bind_identity("CN=admin,DC=x", "corp.example"),
            "CN=admin,DC=x"
        );
        assert_eq!(bind_identity("john", ""), "john");
    }

    #[test]
    fn bind_identity_rewrites_matching_domain_user_form() {
        assert_eq!(
            bind_identity("MILLENNIUM\\john", "millennium.corp"),
            "john@millennium.corp"
        );
        // A different NetBIOS domain is left untouched.
        assert_eq!(
            bind_identity("OTHER\\john", "millennium.corp"),
            "OTHER\\john"
        );
    }

    #[test]
    fn diagnostic_data_code_is_extracted() {
        assert_eq!(
            diagnostic_data_code(
                "80090308: LdapErr: DSID-0C09030B, comment: AcceptSecurityContext error, data 52e, v2580"
            )
            .as_deref(),
            Some("52e")
        );
        assert_eq!(diagnostic_data_code("no code here"), None);
    }

    #[test]
    fn auto_candidates_are_the_encrypted_ports_first() {
        assert_eq!(auto_candidates(None), AUTO_ENDPOINTS.to_vec());
        let labels: Vec<String> = AUTO_ENDPOINTS.iter().map(|e| e.label()).collect();
        assert_eq!(
            labels,
            [
                "LDAPS (636)",
                "global catalog over TLS (3269)",
                "LDAP with StartTLS (389)",
                "plaintext global catalog (3268)",
            ]
        );
        // A controller found through an SRV record on another port: the
        // StartTLS candidate follows it, the rest keep their well-known ports.
        let with_srv = auto_candidates(Some(10389));
        assert_eq!(
            with_srv[2],
            Endpoint {
                transport: Transport::StartTls,
                port: 10389
            }
        );
        assert_eq!(with_srv[2].label(), "LDAP with StartTLS (10389)");
        assert_eq!(with_srv[3], AUTO_ENDPOINTS[3]);
    }

    #[test]
    fn bind_hints_name_the_policy() {
        let hint = |reason: &str| {
            LdapError::Bind {
                bind_dn: "u@x".into(),
                reason: reason.into(),
            }
            .hint()
        };
        assert!(
            hint("the server requires a stronger authentication method (LDAP result 8)")
                .contains("drop --use-ldap")
        );
        assert!(hint("x [data 8009030c, v2580] (LDAP result 49)").contains("channel binding"));
        assert!(
            hint("the server requires an encrypted connection (LDAP result 13)")
                .contains("drop --use-ldap")
        );
        // The wording a domain controller uses for "signing required" (result 53).
        assert!(hint(
            "result code 53 [00002028: LdapErr: The server requires binds to turn on \
                      integrity checking if SSL\\TLS aren't already on] (LDAP result 53)"
        )
        .contains("drop --use-ldap"));
        assert!(
            hint("invalid credentials (wrong user name or password) (LDAP result 49)")
                .contains("user@DOMAIN")
        );
    }

    #[test]
    fn bind_failure_reasons() {
        assert!(bind_failure_reason(&ldap_result(49, "data 52e, v1")).contains("password is wrong"));
        assert!(bind_failure_reason(&ldap_result(49, "data 775, v1")).contains("locked out"));
        assert!(bind_failure_reason(&ldap_result(49, "data 533")).contains("disabled"));
        assert!(bind_failure_reason(&ldap_result(49, "data 525")).contains("does not exist"));
        assert!(bind_failure_reason(&ldap_result(49, "data 80090308")).contains("Kerberos"));
        assert!(bind_failure_reason(&ldap_result(49, "")).contains("invalid credentials"));
        assert!(bind_failure_reason(&ldap_result(13, "")).contains("encrypted connection"));
        assert!(bind_failure_reason(&ldap_result(2, "protocol error")).contains("result code 2"));
    }

    #[test]
    fn operation_errors_name_the_stage() {
        let denied = operation_error("search", &ldap_result(50, ""), "DC=x", "(objectClass=*)", 0);
        assert_eq!(denied.stage(), "permissions");
        assert!(denied.to_string().contains("insufficient access rights"));
        let referral = operation_error("search", &ldap_result(10, ""), "DC=x", "", 0);
        assert_eq!(referral.stage(), "query");
        assert!(referral.to_string().contains("referral"));
        assert!(
            operation_error("search", &ldap_result(32, ""), "DC=x", "", 0)
                .to_string()
                .contains("no such object")
        );
        let partial = operation_error("search", &ldap_result(53, ""), "DC=x", "(a=b)", 1000);
        let text = partial.to_string();
        assert!(text.contains("1000 entries received"), "{text}");
        assert!(text.contains("filter '(a=b)'"), "{text}");
    }

    #[test]
    fn every_error_has_a_hint_and_a_stage() {
        let errors = [
            LdapError::Dns {
                host: "dc".into(),
                reason: "nxdomain".into(),
            },
            LdapError::Tcp {
                attempts: 1,
                reasons: "timed out".into(),
            },
            LdapError::TlsSetup("x".into()),
            LdapError::Tls {
                transport: "StartTLS",
                host: "dc".into(),
                reason: "refused".into(),
            },
            LdapError::Tls {
                transport: "TLS policy",
                host: "dc".into(),
                reason: "refused".into(),
            },
            LdapError::Tls {
                transport: "LDAPS",
                host: "dc".into(),
                reason: "expired".into(),
            },
            LdapError::Bind {
                bind_dn: "u@d".into(),
                reason: "invalid".into(),
            },
            operation_error("search", &ldap_result(50, ""), "", "", 0),
            operation_error("search", &ldap_result(1, ""), "", "", 0),
            LdapError::Timeout {
                operation: "search",
                seconds: 5,
            },
            LdapError::Filter { filter: "(".into() },
            LdapError::Protocol {
                operation: "search",
                reason: "closed".into(),
            },
        ];
        for e in errors {
            assert!(!e.hint().is_empty(), "{e}");
            assert!(!e.stage().is_empty(), "{e}");
        }
    }

    #[test]
    fn target_url_and_defaults() {
        let mut t = LdapTarget::new("dc01.lab.corp", Transport::StartTls, None);
        assert_eq!(t.url(), "ldap://dc01.lab.corp:389");
        assert_eq!(t.page_size, DEFAULT_PAGE_SIZE);
        assert!(t.tls.verify, "verification is on by default");
        t.transport = Transport::Ldaps;
        t.port = 636;
        assert_eq!(t.url(), "ldaps://dc01.lab.corp:636");
        let v6 = LdapTarget::new("fe80::1", Transport::Ldaps, Some(636));
        assert_eq!(v6.url(), "ldaps://[fe80::1]:636");
        assert_eq!(Transport::Ldaps.default_port(), 636);
        assert_eq!(Transport::StartTls.default_port(), 389);
    }

    #[test]
    fn resolve_returns_literal_addresses() {
        let ips = resolve_addresses("192.0.2.10", None, Duration::from_secs(1)).unwrap();
        assert_eq!(ips, vec!["192.0.2.10".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn resolve_reports_unresolvable_names() {
        let err = resolve_addresses("no-such-host.inad.invalid.", None, Duration::from_secs(2))
            .unwrap_err();
        assert!(matches!(err, LdapError::Dns { .. }));
        assert!(err.to_string().contains("no-such-host.inad.invalid."));
        assert_eq!(err.stage(), "dns-resolution");
    }

    #[test]
    fn transport_keys_are_stable() {
        // The keys are stored in metadata/target.json and compared by the
        // report, so they must not drift from the messages.
        assert_eq!(Transport::Plain.key(), "plain");
        assert_eq!(Transport::StartTls.key(), "starttls");
        assert_eq!(Transport::Ldaps.key(), "ldaps");
        assert_eq!(Transport::Ldaps.as_str(), "LDAPS");
    }

    #[test]
    fn tcp_timeout_is_a_tcp_error() {
        // 192.0.2.0/24 (TEST-NET-1) never answers.
        let err = connect_tcp(
            &["192.0.2.1".parse().unwrap()],
            389,
            Duration::from_millis(300),
            0,
        )
        .unwrap_err();
        assert!(matches!(err, LdapError::Tcp { .. }));
        assert_eq!(err.stage(), "tcp-connect");
        assert!(err.to_string().contains("192.0.2.1:389"));
    }

    #[test]
    fn tcp_refused_is_reported_as_refused() {
        // Bind a listener, note the port, drop it: connections are refused.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let err = connect_tcp(
            &["127.0.0.1".parse().unwrap()],
            port,
            Duration::from_secs(1),
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("connection refused"), "{err}");
    }

    #[test]
    fn prefer_ipv4_orders_and_dedups() {
        let ips: Vec<IpAddr> = ["2001:db8::1", "192.0.2.9", "192.0.2.9", "0.0.0.0"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(
            prefer_ipv4(ips),
            vec![
                "192.0.2.9".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn plaintext_with_password_is_refused_unless_allowed() {
        let cred = Credential {
            username: Some("u@x.y".to_string()),
            password: crate::credential::Secret::new("pw"),
            no_pass: false,
            ccache: None,
            keytab: None,
        };
        let mut target = LdapTarget::new("127.0.0.1", Transport::Plain, Some(389));
        target.addresses = vec!["127.0.0.1".parse().unwrap()];
        target.connect_timeout = Duration::from_millis(200);
        let (result, trace) = LdapEngine::connect_traced(
            &ConnectPlan {
                target: target.clone(),
                allow_plain: false,
            },
            "x.y",
            &cred,
            None,
        );
        let err = result.unwrap_err();
        assert!(matches!(
            err,
            LdapError::Tls {
                transport: "TLS policy",
                ..
            }
        ));
        // The refusal happens before any network access.
        assert!(trace.tcp.is_none());
    }
}
