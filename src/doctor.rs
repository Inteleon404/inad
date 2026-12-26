//! `inad doctor`: environment and connectivity diagnostics.
//!
//! Every check performs a real probe and reports what it observed: which
//! resolver is in use, whether the domain's SRV records resolve, which ports
//! of the domain controller accept connections, whether the TLS certificate
//! verifies, what the rootDSE says, and whether a bind with the configured
//! credentials succeeds. A check that cannot run says why (`skipped`).
//! Nothing here guesses or prints canned output, and no password is ever
//! shown.

use crate::archive::{self, Workspace};
use crate::cli::{Cli, DoctorArgs};
use crate::config::ProfileManager;
use crate::credential::{self, Credential, CredentialRequest, CredentialSource};
use crate::dns::{AdSrvKind, DnsError, DnsResolver};
use crate::ldap::tls::TlsPolicy;
use crate::ldap::{self, ConnectPlan, LdapEngine, LdapTarget, Transport};
use serde::Serialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Outcome of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Skip,
}

/// One diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub group: &'static str,
    pub name: String,
    pub status: Status,
    pub summary: String,
    /// What was observed, one line per fact.
    pub detail: Vec<String>,
    pub hint: Option<String>,
}

impl Check {
    fn new(
        group: &'static str,
        name: impl Into<String>,
        status: Status,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            group,
            name: name.into(),
            status,
            summary: summary.into(),
            detail: Vec::new(),
            hint: None,
        }
    }

    fn with(mut self, detail: Vec<String>) -> Self {
        self.detail = detail;
        self
    }

    fn hint(mut self, hint: &str) -> Self {
        self.hint = Some(hint.to_string());
        self
    }
}

/// The doctor report.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub domain: Option<String>,
    pub dc: Option<String>,
    pub nameserver: Option<String>,
    pub checks: Vec<Check>,
}

impl DoctorReport {
    /// Number of failed checks.
    pub fn failures(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == Status::Fail)
            .count()
    }

    /// Number of warnings.
    pub fn warnings(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == Status::Warn)
            .count()
    }

    /// 0 when nothing failed, 1 otherwise.
    pub fn exit_code(&self) -> i32 {
        i32::from(self.failures() > 0)
    }

    /// Human-readable rendering.
    pub fn render_text(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(out, "inAD doctor (inAD {})", self.version);
        let _ = writeln!(
            out,
            "domain      : {}",
            self.domain.as_deref().unwrap_or("-")
        );
        let _ = writeln!(out, "dc          : {}", self.dc.as_deref().unwrap_or("-"));
        let _ = writeln!(
            out,
            "nameserver  : {}",
            self.nameserver.as_deref().unwrap_or("system")
        );
        let _ = writeln!(out);
        let mut group = "";
        for check in &self.checks {
            if check.group != group {
                group = check.group;
                let _ = writeln!(out, "[{}]", group);
            }
            let mark = match check.status {
                Status::Ok => "ok  ",
                Status::Warn => "warn",
                Status::Fail => "FAIL",
                Status::Skip => "skip",
            };
            let _ = writeln!(out, "  {} {:<34} {}", mark, check.name, check.summary);
            for line in &check.detail {
                // A local check's summary is the first line of its detail.
                if line != &check.summary {
                    let _ = writeln!(out, "         {}", line);
                }
            }
            if let Some(hint) = &check.hint {
                let _ = writeln!(out, "         hint: {}", hint);
            }
        }
        let _ = writeln!(
            out,
            "\n{} check(s): {} ok, {} warning(s), {} failed, {} skipped",
            self.checks.len(),
            self.checks
                .iter()
                .filter(|c| c.status == Status::Ok)
                .count(),
            self.warnings(),
            self.failures(),
            self.checks
                .iter()
                .filter(|c| c.status == Status::Skip)
                .count()
        );
        out
    }
}

/// Ports probed on the domain controller and what each is for.
const DC_PORTS: &[(u16, &str)] = &[
    (88, "Kerberos KDC"),
    (389, "LDAP / StartTLS"),
    (636, "LDAPS"),
    (3268, "Global catalog"),
    (3269, "Global catalog over TLS"),
    (445, "SMB"),
    (135, "RPC endpoint mapper"),
    (53, "DNS"),
];

fn local_check(
    group: &'static str,
    name: &str,
    run: impl FnOnce() -> Result<Vec<String>, String>,
) -> Check {
    match run() {
        Ok(detail) => Check::new(
            group,
            name,
            Status::Ok,
            detail.first().cloned().unwrap_or_default(),
        )
        .with(detail),
        Err(e) => Check::new(group, name, Status::Fail, e),
    }
}

fn is_writable_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
    let probe = dir.join(format!(".inad-doctor-{}", uuid::Uuid::new_v4()));
    std::fs::write(&probe, b"probe")
        .map_err(|e| format!("{} is not writable: {}", dir.display(), e))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

fn srv_check(
    resolver: &DnsResolver,
    kind: AdSrvKind,
    query: &str,
    domain: &str,
    required: bool,
) -> Check {
    let mut check = Check::new("dns", name_of(kind), Status::Ok, String::new());
    match resolver.lookup_ad_srv(kind, domain) {
        Ok(records) if !records.is_empty() => {
            check.summary = format!("{} record(s)", records.len());
            check.detail = vec![format!("query: {}", query)];
            for r in records.iter().take(8) {
                check.detail.push(format!(
                    "priority {} weight {} -> {}:{}",
                    r.priority,
                    r.weight,
                    r.target.trim_end_matches('.'),
                    r.port
                ));
            }
            if records.len() > 8 {
                check
                    .detail
                    .push(format!("... and {} more", records.len() - 8));
            }
        }
        Ok(_) => {
            check.status = if required { Status::Fail } else { Status::Warn };
            check.summary = "no records".to_string();
            check.detail = vec![format!("query: {}", query)];
            check.hint = Some(
                "the domain must publish its SRV records on the DNS server inAD queries"
                    .to_string(),
            );
        }
        Err(e @ DnsError::Negative { .. }) => {
            check.status = if required { Status::Fail } else { Status::Warn };
            check.summary = if matches!(
                e,
                DnsError::Negative {
                    code: "NXDOMAIN",
                    ..
                }
            ) {
                "NXDOMAIN: the name does not exist on this resolver".to_string()
            } else {
                "no record of this type".to_string()
            };
            check.detail = vec![format!("query: {}", query), e.to_string()];
            check.hint = Some(
                "the DNS server inAD asks does not know this name: connect to the lab VPN, fix \
                 --domain, or pass --nameserver <the domain's DNS server>"
                    .to_string(),
            );
        }
        Err(e) => {
            check.status = if required { Status::Fail } else { Status::Warn };
            check.summary = "no answer from the DNS server".to_string();
            check.detail = vec![format!("query: {}", query), e.to_string()];
            check.hint = Some(
                "check that a DNS server is reachable (UDP/TCP 53) from this machine; try \
                 --nameserver <the domain's DNS server>"
                    .to_string(),
            );
        }
    }
    check
}

fn name_of(kind: AdSrvKind) -> &'static str {
    match kind {
        AdSrvKind::Ldap => "SRV _ldap._tcp.<domain>",
        AdSrvKind::LdapDc => "SRV _ldap._tcp.dc._msdcs.<domain>",
        AdSrvKind::Kerberos => "SRV _kerberos._tcp.<domain>",
        AdSrvKind::Gc => "SRV _gc._tcp.<domain>",
        _ => "SRV",
    }
}

fn tcp_check(
    host: &str,
    addresses: &[IpAddr],
    port: u16,
    service: &str,
    timeout: Duration,
) -> Check {
    let started = Instant::now();
    let mut check = Check::new(
        "connectivity",
        format!("{} (TCP {})", service, port),
        Status::Ok,
        String::new(),
    );
    // The same probe the transport detection of a collection uses.
    let probed = ldap::probe_ports(addresses, &[port], timeout)
        .pop()
        .map(|(_, result)| result)
        .unwrap_or_else(|| {
            Err(ldap::LdapError::Tcp {
                attempts: 1,
                reasons: "the probe returned no result".to_string(),
            })
        });
    match probed {
        Ok(peer) => {
            check.summary = format!("open ({} ms)", started.elapsed().as_millis());
            check.detail = vec![format!("{}:{} on {}", host, port, peer.ip())];
            if matches!(port, 88 | 445 | 135 | 53) {
                check
                    .detail
                    .push("TCP reachability only; no protocol exchange is attempted".to_string());
            }
        }
        Err(e) => {
            let text = e.to_string();
            let filtered = text.contains("timed out") || text.to_lowercase().contains("timeout");
            check.status = if filtered { Status::Fail } else { Status::Warn };
            check.summary = if filtered {
                "no response (filtered or blocked)".to_string()
            } else {
                "not listening".to_string()
            };
            check.detail = vec![
                format!(
                    "{}:{} on {}",
                    host,
                    port,
                    addresses
                        .first()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| host.to_string())
                ),
                text,
            ];
            check.hint = Some(if filtered {
                format!(
                    "a firewall or VPN may block TCP {}; open it or use another port (--port)",
                    port
                )
            } else {
                format!("the service is not listening on TCP {}", port)
            });
        }
    }
    check
}

/// Where inAD keeps its profiles and its session database.
#[derive(Debug, Clone)]
pub(crate) struct LocalPaths {
    /// The profile directory.
    pub(crate) config_root: PathBuf,
    /// The session database.
    pub(crate) db_path: PathBuf,
}

impl LocalPaths {
    /// This user's locations: `$INAD_CONFIG_DIR`, else `~/.inad`.
    pub(crate) fn detect() -> Self {
        Self {
            config_root: ProfileManager::default_root(),
            db_path: crate::storage::SessionStore::default_path(),
        }
    }
}

/// Run the diagnostics against this user's profiles and sessions.
pub fn run(args: &DoctorArgs, cli: &Cli) -> DoctorReport {
    run_at(args, cli, &LocalPaths::detect())
}

/// Run the diagnostics with the profiles and the session database at `paths`.
pub(crate) fn run_at(args: &DoctorArgs, cli: &Cli, paths: &LocalPaths) -> DoctorReport {
    let _ = archive::sweep_stale_workspaces();
    let mut report = DoctorReport {
        tool: "inAD".to_string(),
        version: crate::INAD_VERSION.to_string(),
        generated_at: chrono::Utc::now().to_rfc3339(),
        domain: args.domain.clone().or_else(|| cli.domain.clone()),
        dc: args.dc.clone().or_else(|| cli.dc.clone()),
        nameserver: cli.nameserver.clone(),
        checks: Vec::new(),
    };

    // ━━ Local environment ━━
    let config_root = paths.config_root.clone();
    report
        .checks
        .push(local_check("local", "config directory", || {
            is_writable_dir(&config_root)?;
            Ok(vec![format!("{}", config_root.display())])
        }));
    let db = paths.db_path.clone();
    report
        .checks
        .push(local_check("local", "session database", || {
            crate::storage::SessionStore::open(&db)
                .map(|_| vec![db.display().to_string()])
                .map_err(|e| e.to_string())
        }));
    report
        .checks
        .push(local_check("local", "temporary workspace", || {
            let ws = Workspace::new().map_err(|e| e.to_string())?;
            ws.write(".probe", b"ok").map_err(|e| e.to_string())?;
            let path = ws.path().display().to_string();
            drop(ws);
            if PathBuf::from(&path).exists() {
                return Err(format!("{} was not removed", path));
            }
            Ok(vec![format!("{} (private, removed after use)", path)])
        }));
    let output_dir = cli
        .output
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    report
        .checks
        .push(local_check("local", "output directory", || {
            is_writable_dir(&output_dir)?;
            Ok(vec![
                format!("{}", output_dir.display()),
                "session archives are written here".to_string(),
            ])
        }));

    let timeout = Duration::from_secs(cli.timeout.max(1));
    let verify = !cli.tls_no_verify;
    let tls = TlsPolicy {
        verify,
        ca_paths: cli.tls_ca.clone().into_iter().collect(),
    };
    report.checks.push(local_check("local", "TLS configuration", || {
        tls.client_config().map_err(|e| e.to_string())?;
        let mut detail = Vec::new();
        if verify {
            detail.push("server certificates are verified against the system roots".to_string());
        } else {
            detail.push("certificate verification is DISABLED (--tls-no-verify); a man-in-the-middle could capture the bind".to_string());
        }
        if let Some(ca) = &cli.tls_ca {
            detail.push(format!("additional CA: {}", ca.display()));
        }
        Ok(detail)
    }));
    if !verify {
        if let Some(last) = report.checks.last_mut() {
            last.status = Status::Warn;
            last.hint = Some("remove --tls-no-verify unless this is an isolated lab".to_string());
        }
    }

    // ━━ Authentication configuration ━━
    report.checks.push(auth_method_check(cli));
    let mut cred: Option<Credential> = None;
    report.checks.push(credential_check(cli, &mut cred));

    if args.offline {
        report.checks.push(Check::new(
            "dns",
            "network probes",
            Status::Skip,
            "skipped: --offline",
        ));
        report
    } else {
        network_checks(&mut report, args, cli, &tls, &cred, timeout);
        report
    }
}

fn auth_method_check(cli: &Cli) -> Check {
    let mut check = Check::new(
        "authentication",
        "bind method",
        Status::Ok,
        "simple bind over LDAP".to_string(),
    );
    if cli.use_kerberos || cli.ccache.is_some() || cli.keytab.is_some() {
        check.status = Status::Fail;
        check.summary = "Kerberos bind is not implemented in this version".to_string();
        check.detail.push("inAD cannot use a ticket cache or keytab yet; --use-kerberos, --ccache and --keytab are rejected".to_string());
        check.hint =
            Some("use a username and password, or --no-pass for an anonymous bind".to_string());
    } else if cli.use_ntlm {
        check.status = Status::Fail;
        check.summary = "NTLM authentication is not implemented in this version".to_string();
        check.hint =
            Some("use a username and password, or --no-pass for an anonymous bind".to_string());
    }
    check
}

/// Inspect where the password would come from without ever prompting.
fn credential_check(cli: &Cli, cred: &mut Option<Credential>) -> Check {
    let request = CredentialRequest {
        username: cli.username.clone(),
        password_inline: cli.password.clone(),
        password_prompt: cli.password_prompt,
        password_env: cli.password_env.clone(),
        credential_file: cli.credential_file.clone(),
        no_pass: cli.no_pass,
        ccache: cli.ccache.clone(),
        keytab: cli.keytab.clone(),
    };
    let mut check = Check::new("authentication", "credentials", Status::Ok, String::new());
    let username = cli
        .username
        .as_deref()
        .map(|u| format!("user '{}'", u))
        .unwrap_or_else(|| "no username given".to_string());
    if cli.no_pass {
        check.summary = "anonymous bind (--no-pass)".to_string();
        check.detail.push(
            "anonymous sessions can read the rootDSE but usually not domain data".to_string(),
        );
        check
            .detail
            .push("most collectors need an authenticated account".to_string());
        check.status = Status::Warn;
        *cred = Some(Credential {
            username: cli.username.clone(),
            no_pass: true,
            ..Default::default()
        });
    } else if cli.password_prompt {
        check.summary = "password will be prompted for (not exercised by doctor)".to_string();
        check.detail.push(username);
    } else {
        match credential::resolve(&request) {
            Ok((c, source)) => {
                if c.is_usable() {
                    let source = match source {
                        CredentialSource::Env => "environment variable",
                        CredentialSource::File => "credential file",
                        CredentialSource::Inline => "the command line",
                        _ => "the command line",
                    };
                    check.summary = format!("password from {}", source);
                    check.detail.push(username);
                    if source == "the command line" {
                        check.status = Status::Warn;
                        check.hint = Some(
                            "the password is visible in the process list and shell history; prefer --password-prompt or --password-env"
                                .to_string(),
                        );
                    }
                    // The password itself is held in `Secret` and never displayed.
                    *cred = Some(c);
                } else {
                    check.status = if cli.username.is_some() {
                        Status::Fail
                    } else {
                        Status::Warn
                    };
                    check.summary = if cli.username.is_some() {
                        "a username was given but no password source".to_string()
                    } else {
                        "no credentials: the bind will be anonymous".to_string()
                    };
                    check.detail.push(username);
                    check.hint = Some("add --password-prompt, --password-env VAR or --credential-file FILE, or pass --no-pass to bind anonymously".to_string());
                    *cred = Some(Credential {
                        no_pass: true,
                        ..Default::default()
                    });
                }
            }
            Err(e) => {
                check.status = Status::Fail;
                check.summary = e.to_string();
            }
        }
    }
    check
}

#[allow(clippy::too_many_arguments)]
fn network_checks(
    report: &mut DoctorReport,
    args: &DoctorArgs,
    cli: &Cli,
    tls: &TlsPolicy,
    cred: &Option<Credential>,
    timeout: Duration,
) {
    // ━━ DNS ━━
    let resolver = match DnsResolver::new(cli.nameserver.as_deref()) {
        Ok(r) => Some(r),
        Err(e) => {
            report
                .checks
                .push(Check::new("dns", "resolver", Status::Fail, e.to_string()));
            None
        }
    };
    if resolver.is_some() {
        let mut check = Check::new("dns", "resolver", Status::Ok, String::new());
        match cli.nameserver.as_deref() {
            Some(ns) => {
                check.summary = format!("using --nameserver {}", ns);
                check
                    .detail
                    .push(format!("queries go to {} (UDP and TCP, port 53)", ns));
            }
            None => {
                check.summary = "using the system resolver".to_string();
                match hickory_resolver::system_conf::read_system_conf() {
                    Ok((config, _)) => {
                        let servers: Vec<String> = config
                            .name_servers()
                            .iter()
                            .map(|ns| ns.socket_addr.to_string())
                            .collect();
                        if servers.is_empty() {
                            check.detail.push(
                                "no nameserver found in the system resolver configuration"
                                    .to_string(),
                            );
                        } else {
                            check
                                .detail
                                .push(format!("nameservers: {}", servers.join(", ")));
                        }
                        let search: Vec<String> =
                            config.search().iter().map(|s| s.to_string()).collect();
                        if !search.is_empty() {
                            check
                                .detail
                                .push(format!("search domains: {}", search.join(", ")));
                        }
                        if !servers.iter().any(|s| {
                            s.starts_with("10.")
                                || s.starts_with("192.168.")
                                || s.starts_with("172.")
                        }) {
                            check.detail.push("none of the nameservers is a private-lab address; the lab domain may not resolve".to_string());
                        }
                    }
                    Err(e) => check.detail.push(format!(
                        "system resolver configuration could not be read: {}",
                        e
                    )),
                }
                if args.domain.is_none() && cli.domain.is_none() {
                    check
                        .detail
                        .push("no --domain: SRV and DC probes are skipped".to_string());
                }
            }
        }
        report.checks.push(check);
    }

    let domain = report.domain.clone();
    let mut dc_host: Option<String> = args.dc.clone().or_else(|| cli.dc.clone());
    let dc_ip = cli.dc_ip.clone();
    if let (Some(resolver), Some(domain)) = (&resolver, &domain) {
        if domain.split('.').count() < 2 || domain.contains(' ') || domain.starts_with('.') {
            report.checks.push(
                Check::new(
                    "dns",
                    "domain name",
                    Status::Fail,
                    format!("'{}' is not a DNS domain name", domain),
                )
                .hint("pass the fully qualified domain name, for example --domain LAB.CORP"),
            );
        }
        report.checks.push(srv_check(
            resolver,
            AdSrvKind::Ldap,
            &AdSrvKind::Ldap.query_name(domain),
            domain,
            true,
        ));
        report.checks.push(srv_check(
            resolver,
            AdSrvKind::LdapDc,
            &AdSrvKind::LdapDc.query_name(domain),
            domain,
            false,
        ));
        report.checks.push(srv_check(
            resolver,
            AdSrvKind::Kerberos,
            &AdSrvKind::Kerberos.query_name(domain),
            domain,
            false,
        ));
        report.checks.push(srv_check(
            resolver,
            AdSrvKind::Gc,
            &AdSrvKind::Gc.query_name(domain),
            domain,
            false,
        ));
        if dc_host.is_none() {
            if let Ok(records) = resolver.lookup_ad_srv(AdSrvKind::Ldap, domain) {
                if let Some(first) = records.first() {
                    dc_host = Some(first.target.trim_end_matches('.').to_string());
                }
            }
        }
    } else if resolver.is_some() {
        report.checks.push(Check::new(
            "dns",
            "domain discovery",
            Status::Skip,
            "skipped: no --domain",
        ));
    }
    report.dc = dc_host.clone();

    // ━━ DC host name ━━
    let Some(dc) = dc_host
        .as_deref()
        .map(str::to_string)
        .or_else(|| dc_ip.clone())
    else {
        report.checks.push(Check::new(
            "connectivity",
            "domain controller",
            Status::Skip,
            "skipped: no --dc, --dc-ip or SRV record",
        ));
        return;
    };
    let mut addresses: Vec<IpAddr> = Vec::new();
    let mut resolve_check = Check::new("dns", "DC host name", Status::Ok, String::new());
    match ldap::resolve_addresses(&dc, cli.nameserver.as_deref(), timeout) {
        Ok(found) if !found.is_empty() => {
            addresses = found.clone();
            resolve_check.summary = format!(
                "{} resolves to {}",
                dc,
                found
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let literal = dc.parse::<IpAddr>().is_ok();
            if literal {
                resolve_check.detail.push("an IP literal was given: pass --dc <hostname> as well so the TLS certificate name can be checked".to_string());
            }
        }
        Ok(_) => {
            resolve_check.status = Status::Fail;
            resolve_check.summary = format!("'{}' has no address records", dc);
            resolve_check.hint = Some("add the host to /etc/hosts, point --nameserver at a DNS server that knows it, or pass --dc-ip".to_string());
        }
        Err(e) => {
            resolve_check.status = Status::Fail;
            resolve_check.summary = format!("'{}' does not resolve", dc);
            resolve_check.detail.push(e.to_string());
            resolve_check.hint = Some("add the host to /etc/hosts, point --nameserver at a DNS server that knows it, or pass --dc-ip".to_string());
        }
    }
    report.checks.push(resolve_check);
    if addresses.is_empty() {
        // The name has no address on this machine, but one was given: a
        // collection connects to it, so the ports are probed there too.
        match dc_ip.as_deref().and_then(|ip| ip.parse::<IpAddr>().ok()) {
            Some(ip) => {
                addresses.push(ip);
                if let Some(check) = report.checks.last_mut() {
                    check.detail.push(format!(
                        "continuing with the address given as --dc-ip ({ip}); the host name is still what the TLS certificate is checked against"
                    ));
                }
            }
            None => return,
        }
    }
    // Exactly as a collection connects: the address given with --dc-ip, or
    // else whatever the name resolves to.
    let target_addresses: Vec<IpAddr> = dc_ip
        .as_deref()
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .map(|ip| vec![ip])
        .unwrap_or_else(|| addresses.clone());

    // ━━ TCP ports, probed in parallel so filtered ports do not add up ━━
    let mut handles = Vec::new();
    for (port, service) in DC_PORTS {
        let host = dc.to_string();
        let addrs = addresses.clone();
        handles.push((
            *port,
            std::thread::spawn(move || tcp_check(&host, &addrs, *port, service, timeout)),
        ));
    }
    let mut port_results = Vec::new();
    for (port, handle) in handles {
        port_results.push((
            port,
            handle.join().unwrap_or_else(|_| {
                Check::new(
                    "connectivity",
                    format!("TCP {}", port),
                    Status::Fail,
                    "probe thread panicked",
                )
            }),
        ));
    }
    let open_ports: Vec<u16> = port_results
        .iter()
        .filter(|(_, c)| c.status == Status::Ok)
        .map(|(port, _)| *port)
        .collect();
    let open = |port: u16| open_ports.contains(&port);
    for (_, check) in port_results {
        report.checks.push(check);
    }

    // ━━ LDAP: the candidates a collection tries, in its order ━━
    let domain_for_bind = domain.clone().unwrap_or_default();
    let hostname_for_tls = if dc.parse::<IpAddr>().is_ok() {
        dc_ip.as_deref().unwrap_or(&dc).to_string()
    } else {
        dc.clone()
    };
    let has_secret = cred.as_ref().is_some_and(|c| c.password.is_set());
    let mut connected: Option<LdapEngine> = None;
    let mut session_attempted = false;
    let mut ldap_checks: Vec<(ldap::Endpoint, Check)> = Vec::new();
    for endpoint in ldap::AUTO_ENDPOINTS {
        if connected.is_some() {
            break;
        }
        let label = endpoint.label();
        // Exactly as a collection decides: a password goes over a plaintext
        // connection only when --use-ldap was given.
        let permitted = endpoint.transport != Transport::Plain || !has_secret || cli.use_ldap;
        let check = if !open(endpoint.port) {
            Check::new(
                "ldap",
                label,
                Status::Skip,
                format!("skipped: port {} is not reachable", endpoint.port),
            )
        } else if !permitted {
            Check::new(
                "ldap",
                label,
                Status::Skip,
                "skipped: a password is never sent over a plaintext connection \
                 (--use-ldap allows it)",
            )
        } else {
            session_attempted = true;
            // As a collection would: with --use-ldap, a refused StartTLS
            // operation is followed by a plaintext session on the same port.
            let allow_plain =
                cli.use_ldap || (endpoint.transport == Transport::Plain && !has_secret);
            ldap_attempt(
                &mut connected,
                endpoint.transport,
                endpoint.port,
                &label,
                allow_plain,
                &target_addresses,
                &hostname_for_tls,
                &domain_for_bind,
                cred,
                tls,
                cli.nameserver.as_deref(),
                timeout,
            )
        };
        ldap_checks.push((endpoint, check));
    }
    if !session_attempted {
        report.checks.push(Check::new(
            "ldap",
            "LDAP session",
            Status::Skip,
            "skipped: no LDAP port is reachable",
        ));
    }
    for (endpoint, mut check) in ldap_checks {
        let plaintext = check.status == Status::Ok
            && connected
                .as_ref()
                .is_some_and(|e| e.transport == Transport::Plain);
        match (endpoint.transport, plaintext) {
            (Transport::StartTls, true) => {
                check.status = Status::Warn;
                check.summary = format!("{}; plaintext, as --use-ldap allows", check.summary);
                check.hint = Some(
                    "prefer LDAPS (636), or allow the StartTLS extended operation on 389"
                        .to_string(),
                );
            }
            (Transport::Plain, _) if check.status == Status::Ok => {
                check.status = Status::Warn;
                check.detail.push(
                    "no encrypted LDAP port is reachable: this connection is plaintext".to_string(),
                );
                check.hint = Some(
                    "open TCP 636 (LDAPS) or allow the StartTLS extended operation on 389"
                        .to_string(),
                );
            }
            _ => {}
        }
        report.checks.push(check);
    }
    if let Some(engine) = connected {
        let root_dse = engine.root_dse.clone();
        drop(engine);
        if !domain_for_bind.is_empty() {
            let expected = ldap::dn_from_domain(&domain_for_bind);
            let mut check = Check::new(
                "ldap",
                "domain match",
                Status::Ok,
                "the directory serves the requested domain".to_string(),
            );
            match &root_dse.default_naming_context {
                Some(nc) if nc.eq_ignore_ascii_case(&expected) => {
                    check.detail.push(format!("{} = {}", nc, expected))
                }
                Some(nc) => {
                    check.status = Status::Fail;
                    check.summary = format!("the directory serves {}, not {}", nc, domain_for_bind);
                    check.hint = Some(
                        "--domain must match the domain the domain controller belongs to"
                            .to_string(),
                    );
                }
                None => {
                    check.status = Status::Warn;
                    check.summary =
                        "the rootDSE does not report a default naming context".to_string();
                }
            }
            report.checks.push(check);
        }
    }

    // ━━ Scope ━━
    let scope = crate::scope::Scope::from_cli(
        cli.scope.as_deref(),
        cli.allowlist.as_deref(),
        cli.exclude.as_deref(),
        cli.no_auto_scope,
        true,
    );
    let mut scope_check = Check::new("scope", "scope", Status::Ok, String::new());
    match scope {
        Ok(scope) => {
            scope_check.summary = if scope.allowlist_len() == 0 && scope.exclude_len() == 0 {
                "no allowlist or exclusions".to_string()
            } else {
                format!(
                    "{} allowlisted, {} excluded",
                    scope.allowlist_len(),
                    scope.exclude_len()
                )
            };
            if !scope.permits(&dc) {
                scope_check.status = Status::Fail;
                scope_check.detail.push(format!("'{}' is out of scope", dc));
                scope_check.hint = Some(
                    "add the domain controller to --allowlist or remove it from --exclude"
                        .to_string(),
                );
            }
            if let Some(ip) = &dc_ip {
                if !scope.permits(ip) {
                    scope_check.status = Status::Fail;
                    scope_check.detail.push(format!("'{}' is out of scope", ip));
                }
            }
            if scope.no_auto_scope && cli.dc.is_none() && args.dc.is_none() && cli.dc_ip.is_none() {
                scope_check.status = Status::Warn;
                scope_check.detail.push("--no-auto-scope is set without --dc/--dc-ip: the DC found through SRV records is used only because doctor probes it; collection refuses this".to_string());
            }
        }
        Err(e) => {
            scope_check.status = Status::Fail;
            scope_check.summary = e.to_string();
        }
    }
    report.checks.push(scope_check);
}

/// Try one LDAP transport end to end and describe every stage.
#[allow(clippy::too_many_arguments)]
fn ldap_attempt(
    connected: &mut Option<LdapEngine>,
    transport: Transport,
    port: u16,
    label: &str,
    allow_plain: bool,
    addresses: &[IpAddr],
    hostname: &str,
    domain: &str,
    cred: &Option<Credential>,
    tls: &TlsPolicy,
    nameserver: Option<&str>,
    timeout: Duration,
) -> Check {
    let started = Instant::now();
    let mut target = LdapTarget::new(hostname, transport, Some(port));
    if !addresses.is_empty() {
        target.addresses = addresses.to_vec();
    }
    // Doctor connects exactly the way a collection would.
    target.tls = tls.clone();
    target.connect_timeout = timeout;
    target.op_timeout = Duration::from_secs(timeout.as_secs().max(30));
    let plan = ConnectPlan {
        target,
        allow_plain,
    };
    // Without credentials the rootDSE is read anonymously.
    let credential = cred.clone().unwrap_or_else(|| Credential {
        no_pass: true,
        ..Default::default()
    });
    let (result, trace) = LdapEngine::connect_traced(&plan, domain, &credential, nameserver);
    let mut check = Check::new("ldap", label, Status::Ok, String::new());
    check
        .detail
        .push(format!("resolved to {}", trace.resolved.join(", ")));
    match &trace.tcp {
        Some(Ok(())) => check.detail.push("tcp: connected".to_string()),
        Some(Err(e)) => check.detail.push(format!("tcp: {}", e)),
        None => {}
    }
    if let Some(t) = &trace.tls {
        check.detail.push(format!(
            "tls: {}",
            t.clone().unwrap_or_else(|e| format!("FAILED: {}", e))
        ));
    }
    if trace.starttls_fell_back_to_plain {
        check
            .detail
            .push("the server refused StartTLS; the connection is plaintext".to_string());
    }
    match result {
        Ok(engine) => {
            check.summary = format!("connected in {} ms", started.elapsed().as_millis());
            check.detail.push(format!("url: {}", engine.url));
            if let Some(b) = &trace.bind {
                check.detail.push(format!(
                    "bind: {}",
                    b.clone().unwrap_or_else(|e| format!("FAILED: {}", e))
                ));
            }
            let dse = &engine.root_dse;
            check.detail.push(format!(
                "rootDSE: {}",
                dse.server_name.clone().unwrap_or_default()
            ));
            check.detail.push(format!(
                "default naming context: {}",
                dse.default_naming_context.clone().unwrap_or_default()
            ));
            check.detail.push(format!(
                "domain functionality: {}",
                dse.functional_level_name()
                    .unwrap_or_else(|| "not reported".to_string())
            ));
            let mechs = dse.supported_sasl_mechanisms.join(", ");
            check.detail.push(format!(
                "SASL mechanisms: {}",
                if mechs.is_empty() {
                    "not reported".to_string()
                } else {
                    mechs.clone()
                }
            ));
            if mechs.contains("GSSAPI") {
                check.detail
                    .push("Kerberos (GSSAPI) is offered by the server; inAD does not implement a Kerberos bind yet".to_string());
            }
            *connected = Some(engine);
        }
        Err(e) => {
            check.status = Status::Fail;
            check.summary = format!("failed at {}", e.stage());
            check.detail.push(e.to_string());
            check.hint = Some(e.hint());
        }
    }
    check
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn args(argv: &[&str]) -> (DoctorArgs, Cli) {
        let cli = Cli::try_parse_from(argv).unwrap();
        match cli.command.clone() {
            Some(crate::cli::SubCommand::Doctor(a)) => (a, cli),
            _ => panic!("expected doctor"),
        }
    }

    /// Parse `argv` and run the diagnostics with a profile directory, a
    /// session database and (unless `argv` names one) an output directory of
    /// their own, so a test never touches this user's files.
    fn run_isolated(argv: &[&str]) -> (tempfile::TempDir, DoctorReport) {
        let dir = tempfile::tempdir().unwrap();
        let mut argv: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
        if !argv
            .iter()
            .any(|a| a == "--output" || a.starts_with("--output="))
        {
            argv.push("--output".to_string());
            argv.push(dir.path().join("out").to_string_lossy().into_owned());
        }
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let (a, cli) = args(&refs);
        let paths = LocalPaths {
            config_root: dir.path().join("profiles"),
            db_path: dir.path().join("inad.db"),
        };
        let report = run_at(&a, &cli, &paths);
        (dir, report)
    }

    #[test]
    fn offline_doctor_runs_local_checks_only() {
        // An output directory that cannot be created by anyone: a path below
        // a file.
        let blocker = tempfile::tempdir().unwrap();
        let file = blocker.path().join("file");
        std::fs::write(&file, b"not a directory").unwrap();
        let blocked = file.join("x").join("y");
        let blocked = blocked.to_str().unwrap();
        let (_dir, report) = run_isolated(&["inad", "doctor", "--offline", "--output", blocked]);
        // The only non-local entry is the notice that the network probes were skipped.
        assert!(report
            .checks
            .iter()
            .all(|c| matches!(c.group, "local" | "authentication" | "dns")));
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "network probes" && c.status == Status::Skip));
        // A directory under a path that cannot be created is reported, not hidden.
        let out = report
            .checks
            .iter()
            .find(|c| c.name == "output directory")
            .unwrap();
        assert_eq!(out.status, Status::Fail);
        assert_eq!(report.exit_code(), 1);
        let text = report.render_text();
        assert!(text.contains("[local]"));
        assert!(text.contains("FAIL output directory"));
    }

    #[test]
    fn offline_doctor_in_a_writable_directory_succeeds() {
        let (dir, report) = run_isolated(&["inad", "doctor", "--offline"]);
        for c in &report.checks {
            assert_ne!(c.status, Status::Fail, "{}: {}", c.name, c.summary);
        }
        assert_eq!(report.exit_code(), 0);
        // The report is about the locations it was given, not this user's.
        let root = dir.path().to_string_lossy().into_owned();
        for name in ["config directory", "session database", "output directory"] {
            let c = report.checks.iter().find(|c| c.name == name).unwrap();
            assert!(c.summary.starts_with(&root), "{name}: {}", c.summary);
        }
        // A check's summary is the first line of its detail; it is printed once.
        let text = report.render_text();
        for c in &report.checks {
            let repeated = format!("         {}", c.summary);
            assert!(
                !c.detail.contains(&c.summary) || !text.lines().any(|l| l == repeated),
                "{}: {text}",
                c.name
            );
        }
        assert!(report.checks.iter().any(|c| c.name == "credentials"));
    }

    #[test]
    fn kerberos_and_ntlm_are_reported_as_not_implemented() {
        let (_dir, report) = run_isolated(&[
            "inad",
            "doctor",
            "--offline",
            "--use-kerberos",
            "--ccache",
            "/tmp/cc",
        ]);
        let bind = report
            .checks
            .iter()
            .find(|c| c.name == "bind method")
            .unwrap();
        assert_eq!(bind.status, Status::Fail);
        assert!(bind.summary.contains("not implemented"));
        assert_eq!(report.exit_code(), 1);
    }

    #[test]
    fn inline_password_is_flagged_without_being_shown() {
        let (_dir, report) = run_isolated(&[
            "inad",
            "doctor",
            "--offline",
            "--username",
            "u",
            "--password",
            "S3cret!pw",
        ]);
        let c = report
            .checks
            .iter()
            .find(|c| c.name == "credentials")
            .unwrap();
        assert_eq!(c.status, Status::Warn);
        let text = serde_json::to_string(&report).unwrap();
        assert!(
            !text.contains("S3cret"),
            "the password never appears in the report"
        );
    }

    #[test]
    fn tls_no_verify_is_a_warning_and_bad_ca_a_failure() {
        let (_dir, report) = run_isolated(&["inad", "doctor", "--offline", "--tls-no-verify"]);
        let c = report
            .checks
            .iter()
            .find(|c| c.name == "TLS configuration")
            .unwrap();
        assert_eq!(c.status, Status::Warn);
        let (_dir, report) = run_isolated(&[
            "inad",
            "doctor",
            "--offline",
            "--tls-ca",
            "/nonexistent/ca.pem",
        ]);
        let c = report
            .checks
            .iter()
            .find(|c| c.name == "TLS configuration")
            .unwrap();
        assert_eq!(c.status, Status::Fail);
    }

    #[test]
    fn no_password_source_with_username_fails() {
        let (_dir, report) = run_isolated(&["inad", "doctor", "--offline", "--username", "u"]);
        let c = report
            .checks
            .iter()
            .find(|c| c.name == "credentials")
            .unwrap();
        assert_eq!(c.status, Status::Fail);
        assert!(c.summary.contains("no password source"));
    }

    #[test]
    fn tcp_check_reports_a_listener() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let check = tcp_check(
            "127.0.0.1",
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            "test",
            Duration::from_secs(2),
        );
        assert_eq!(check.status, Status::Ok);
        assert!(check.summary.starts_with("open"));
        drop(listener);
        let check = tcp_check(
            "127.0.0.1",
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port,
            "test",
            Duration::from_secs(2),
        );
        assert_eq!(check.status, Status::Warn);
        assert_eq!(check.summary, "not listening");
    }

    #[test]
    fn status_serializes_lowercase() {
        assert_eq!(serde_json::to_string(&Status::Fail).unwrap(), "\"fail\"");
    }
}
