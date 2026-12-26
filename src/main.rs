//! inAD - Active Directory Intelligence Framework.
//!
//! One CLI. One target configuration. Every supported AD assessment module.
//! One collection, one ZIP: the BloodHound CE ingest package by default, the
//! full session archive with `--full-session`.
//!
//! Implementation status (0.1.1):
//! - LDAP/LDAPS/StartTLS engine over `ldap3` with DNS resolution, paging,
//!   timeouts, retries and stage-specific errors. The transport is detected
//!   unless it is forced: LDAPS 636, global catalog over TLS 3269, StartTLS
//!   389, global catalog 3268.
//! - Collectors: users, groups, computers, OUs, GPOs, containers, domain,
//!   trusts, SPNs, CAs, certificate templates, foreign principals, schema.
//! - Access-control analysis, Kerberos and ADCS assessments, misconfiguration
//!   rules, attack paths, JSON/Markdown/HTML/text reports, CSV exports.
//! - BloodHound CE ingest (`bloodhound`): JSON format version 6, packaged as
//!   a ZIP that CE's File Ingest takes as it is.
//! - Full sessions as ZIP archives with a SHA-256 manifest and verification.
//! - SMB/RPC: TCP reachability only. Kerberos and NTLM binds: not implemented
//!   (requested ones are rejected with an explanation, never simulated).
//!
//! This file is the orchestration layer: it decides what runs, records the
//! outcome of every module, and turns the result into one verified package.

mod acl;
mod adcs;
mod analysis;
mod archive;
mod bloodhound;
mod cli;
mod commands;
mod config;
mod credential;
mod discovery;
mod dns;
mod doctor;
mod error;
mod export;
mod graph;
mod kerberos;
mod ldap;
mod logging;
mod objects;
mod output;
mod report;
mod rules;
mod scope;
mod session;
mod smb;
mod storage;

use analysis::Analysis;
use clap::Parser;
use cli::{Cli, CollectionPlan, OutputFormat, SubCommand};
use config::{Config, ProfileManager};
use credential::{Credential, CredentialRequest, CredentialSource};
use error::{InadError, Result};
use ldap::tls::TlsPolicy;
use ldap::{ConnectPlan, LdapEngine, LdapTarget, Transport};
use objects::model::AdSnapshot;
use output::{
    AuthInfo, CollectionStatus, FailureInfo, ModuleStatus, ScopeInfo, SessionInfo, TargetInfo,
};
use serde::Serialize;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const INAD_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const INAD_NAME: &str = "inAD";
pub const INAD_TAGLINE: &str = "Beyond the Directory. Into the Infrastructure.";

/// Exit codes. `0`: every requested module succeeded. `2`: the archive was
/// written but at least one module failed or is not implemented. `1`: nothing
/// was collected, the archive could not be written, or the invocation was
/// invalid. `130`: the run was interrupted (SIGINT/SIGTERM); the archive
/// holds what was collected and lists the modules without a result.
pub const EXIT_OK: u8 = 0;
pub const EXIT_PARTIAL: u8 = 2;
pub const EXIT_FAILED: u8 = 1;
pub const EXIT_INTERRUPTED: u8 = 130;

/// Smallest and largest LDAP page size accepted (`--page-size`).
const PAGE_SIZE_RANGE: (usize, usize) = (100, 1000);
/// LDAP operations never time out faster than this, whatever `--timeout` says.
const MIN_OPERATION_TIMEOUT_SECS: u64 = 30;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_interrupt(_signal: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
    // An LDAP operation waiting on the directory would only return at the
    // end of the operation timeout. Shutting the session socket down makes
    // it return at once; `shutdown` is a system call, which is all a signal
    // handler may use. The collection loop then notices the interrupt
    // between steps, writes the archive and exits.
    let fd = ldap::ABORT_FD.load(Ordering::SeqCst);
    if fd >= 0 {
        // SAFETY: the descriptor is that of the open session socket.
        unsafe {
            libc::shutdown(fd, libc::SHUT_RDWR);
        }
    }
}

fn install_interrupt_handler() {
    // SAFETY: `signal` replaces the disposition for SIGINT/SIGTERM; the
    // handler only stores to an atomic.
    unsafe {
        libc::signal(libc::SIGINT, signal_handler());
        libc::signal(libc::SIGTERM, signal_handler());
    }
}

/// The handler in the form `signal` takes: an address, not a number.
#[allow(clippy::fn_to_numeric_cast)]
fn signal_handler() -> libc::sighandler_t {
    on_interrupt as *const () as libc::sighandler_t
}

fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

fn main() -> ExitCode {
    install_interrupt_handler();
    let cli = Cli::parse();
    let log = logging::init(cli.verbose, cli.debug, cli.quiet);
    match run(cli, &log) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("inAD error: {e}");
            if let InadError::Ldap(inner) = &e {
                eprintln!("inAD hint : {}", inner.hint());
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn run(cli: Cli, log: &logging::LogCapture) -> Result<u8> {
    match &cli.command {
        Some(sub) => dispatch_subcommand(sub, &cli, log),
        None => {
            // What was asked for, not the default plan: `inad` on its own
            // has nothing to do, `inad --domain X` is the default collection.
            let asked = CollectionPlan::from_cli(&cli);
            if asked.requests_anything() || cli.names_a_target() {
                run_assessment(&cli, log, RunMode::Assessment)
            } else {
                // Nothing named: show how to use the tool instead of
                // writing an empty package.
                use clap::CommandFactory;
                let _ = Cli::command().print_long_help();
                Ok(EXIT_OK)
            }
        }
    }
}

fn dispatch_subcommand(sub: &SubCommand, cli: &Cli, log: &logging::LogCapture) -> Result<u8> {
    match sub {
        SubCommand::Profile(action) => commands::profile(action, cli),
        SubCommand::Session(action) => commands::session(action, cli),
        SubCommand::Bloodhound(args) => commands::bloodhound(args, cli, log),
        SubCommand::Doctor(args) => commands::doctor(args, cli),
        SubCommand::Analyze(args) => commands::analyze(args),
        SubCommand::Export(args) => commands::export(args),
        SubCommand::Report(args) => commands::report(args),
    }
}

// ━━ Shared helpers ━━

fn json_error(e: serde_json::Error) -> InadError {
    InadError::Export(format!("json: {e}"))
}

/// Print a value as pretty JSON on stdout.
fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(json_error)?
    );
    Ok(())
}

/// Resolve the merged configuration from defaults, an optional profile, and
/// CLI overrides.
fn resolve_config(cli: &Cli) -> Result<Config> {
    let mut cfg = Config::default();
    if let Some(name) = &cli.profile {
        let mgr = ProfileManager::new(ProfileManager::default_root());
        let profile_cfg = mgr.show(name)?;
        cfg.merge(&profile_cfg);
    }
    let overrides = Config {
        domain: cli.domain.clone(),
        dc: cli.dc.clone(),
        dc_ip: cli.dc_ip.clone(),
        forest: cli.forest.clone(),
        username: cli.username.clone(),
        auth: cli.auth.clone(),
        use_kerberos: cli.use_kerberos,
        use_ldap: cli.use_ldap,
        use_ldaps: cli.use_ldaps,
        use_ntlm: cli.use_ntlm,
        ccache: cli.ccache.clone(),
        keytab: cli.keytab.clone(),
        no_pass: cli.no_pass,
        tls_verify: cli.tls_verify,
        tls_no_verify: cli.tls_no_verify,
        tls_ca: cli.tls_ca.clone(),
        nameserver: cli.nameserver.clone(),
        port: cli.port,
        threads: cli.threads,
        timeout: cli.timeout,
        retries: cli.retries,
        page_size: cli.page_size,
        delay: cli.delay,
        output: cli.output.clone(),
        format: cli
            .format
            .map(|f| f.to_string())
            .unwrap_or_else(config::default_format),
        read_only: true, // read-only is the only mode
        verbose: cli.verbose,
        debug: cli.debug,
        quiet: cli.quiet,
        meta: std::collections::BTreeMap::new(),
    };
    cfg.merge(&overrides);
    Ok(cfg)
}

fn resolve_scope(cli: &Cli, read_only: bool) -> Result<scope::Scope> {
    scope::Scope::from_cli(
        cli.scope.as_deref(),
        cli.allowlist.as_deref(),
        cli.exclude.as_deref(),
        cli.no_auto_scope,
        read_only,
    )
}

fn scope_info(scope: &scope::Scope) -> ScopeInfo {
    ScopeInfo {
        allowlist: scope
            .allowlist_sorted()
            .into_iter()
            .map(String::from)
            .collect(),
        exclude: scope
            .exclude_sorted()
            .into_iter()
            .map(String::from)
            .collect(),
        no_auto_scope: scope.no_auto_scope,
        read_only: scope.read_only,
    }
}

fn credential_request(cli: &Cli) -> CredentialRequest {
    CredentialRequest {
        username: cli.username.clone(),
        password_inline: cli.password.clone(),
        password_prompt: cli.password_prompt,
        password_env: cli.password_env.clone(),
        credential_file: cli.credential_file.clone(),
        no_pass: cli.no_pass,
        ccache: cli.ccache.clone(),
        keytab: cli.keytab.clone(),
    }
}

/// Resolve the credentials of an LDAP run. Called before any session is
/// created, so the password prompt appears at once and a missing password is
/// an input error rather than a failed collection.
fn resolve_credentials(cli: &Cli) -> Result<(Credential, CredentialSource)> {
    let (cred, source) = credential::resolve(&credential_request(cli))?;
    if !cred.is_usable() {
        return Err(InadError::InvalidInput(
            "no credentials given: use --username with --password-prompt (recommended), \
             --password-env VAR, --credential-file FILE or --password, or --no-pass for an \
             anonymous bind"
                .to_string(),
        ));
    }
    Ok((cred, source))
}

/// Where the ZIP of a run is written: `--output`, else the current directory.
pub(crate) fn output_directory(cli: &Cli) -> Result<PathBuf> {
    Ok(cli
        .output
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))))
}

/// The session database, when one can be opened.
fn open_store() -> Result<storage::SessionStore> {
    storage::SessionStore::open(&storage::SessionStore::default_path())
}

/// Validate the archive name given with `--zip-name`: a plain file name
/// ending in `.zip`, so it cannot escape the output directory.
fn validate_archive_name(name: &str) -> Result<()> {
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.starts_with('.') {
        return Err(InadError::InvalidInput(
            "--zip-name must be a plain file name such as session.zip".to_string(),
        ));
    }
    if !name.to_ascii_lowercase().ends_with(".zip") {
        return Err(InadError::InvalidInput(
            "--zip-name must end in .zip".to_string(),
        ));
    }
    Ok(())
}

/// Reject what this version cannot do before anything is collected.
///
/// The settings are read from the merged configuration, so a profile is held
/// to the same rules as the command line: nothing unsupported is ignored.
fn validate_request(cli: &Cli, cfg: &Config, plan: &CollectionPlan) -> Result<()> {
    let kerberos = || {
        InadError::InvalidInput(format!(
            "Kerberos authentication (--use-kerberos, --ccache, --keytab, or use_kerberos / ccache / \
             keytab in a profile) is not implemented in inAD {INAD_VERSION}. Use a username with a \
             password, or --no-pass for an anonymous bind."
        ))
    };
    let ntlm = || {
        InadError::InvalidInput(format!(
            "NTLM authentication (--use-ntlm, or use_ntlm in a profile) is not implemented in inAD \
             {INAD_VERSION}. Use a username with a password, or --no-pass for an anonymous bind."
        ))
    };
    if cfg.use_kerberos || cfg.ccache.is_some() || cfg.keytab.is_some() {
        return Err(kerberos());
    }
    if cfg.use_ntlm {
        return Err(ntlm());
    }
    match cfg
        .auth
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("" | "ldap" | "simple" | "simple-bind") => {}
        Some("kerberos") => return Err(kerberos()),
        Some("ntlm") => return Err(ntlm()),
        Some(other) => {
            return Err(InadError::InvalidInput(format!(
                "--auth {other}: unknown authentication method. The one inAD {INAD_VERSION} \
                 implements is a simple bind over LDAP (--auth ldap); Kerberos and NTLM are not \
                 implemented"
            )));
        }
    }
    if cfg.use_ldap && cfg.use_ldaps {
        return Err(InadError::InvalidInput(
            "--use-ldap and --use-ldaps are mutually exclusive".to_string(),
        ));
    }
    if cli.tls_verify && cli.tls_no_verify {
        return Err(InadError::InvalidInput(
            "--tls-verify and --tls-no-verify are mutually exclusive".to_string(),
        ));
    }
    if let Some(name) = &cli.zip_name {
        validate_archive_name(name)?;
    }
    if !plan.not_implemented.is_empty() && !cli.quiet {
        eprintln!(
            "inAD warning: {} requested but not implemented in {}; it will be reported as such",
            plan.not_implemented.join(", "),
            INAD_VERSION
        );
    }
    if cli.tls_no_verify && !cli.quiet {
        eprintln!("inAD warning: TLS certificate verification is disabled (--tls-no-verify)");
    }
    Ok(())
}

/// The command line with every password replaced, for the session log.
/// `--password X`, `--password=X` and `-pX` never appear with their value.
fn sanitize_args<I, S>(args: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = Vec::new();
    let mut redact_next = false;
    for arg in args {
        let arg = arg.as_ref();
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        if lower == "--password" {
            out.push(arg.to_string());
            redact_next = true;
        } else if lower.starts_with("--password=") {
            out.push(format!(
                "{}=[REDACTED]",
                arg.split('=').next().unwrap_or("")
            ));
        } else {
            out.push(arg.to_string());
        }
    }
    out.join(" ")
}

fn sanitized_command() -> String {
    sanitize_args(std::env::args_os().map(|a| a.to_string_lossy().to_string()))
}

// ━━ Module bookkeeping ━━

/// Describe a failure for the collection status.
fn failure_of(e: &InadError) -> FailureInfo {
    match e {
        InadError::Ldap(inner) => FailureInfo {
            stage: inner.stage().to_string(),
            message: inner.to_string(),
            hint: inner.hint(),
        },
        InadError::Dns(message) => FailureInfo {
            stage: "dns".to_string(),
            message: message.clone(),
            hint: "check the domain name and that this machine uses a DNS server which serves the \
                   domain (--nameserver); pass --dc / --dc-ip to bypass discovery"
                .to_string(),
        },
        InadError::ScopeViolation(_) => FailureInfo {
            stage: "scope".to_string(),
            message: e.to_string(),
            hint: "adjust --allowlist/--exclude/--scope or name an in-scope domain controller"
                .to_string(),
        },
        InadError::Io(_) => FailureInfo {
            stage: "io".to_string(),
            message: e.to_string(),
            hint: "check free disk space and directory permissions".to_string(),
        },
        InadError::Export(_) => FailureInfo {
            stage: "export".to_string(),
            message: e.to_string(),
            hint: "check free disk space and directory permissions".to_string(),
        },
        InadError::Credential(_) => FailureInfo {
            stage: "authentication".to_string(),
            message: e.to_string(),
            hint: "check the credential source; the password is never written anywhere".to_string(),
        },
        other => FailureInfo {
            stage: "internal".to_string(),
            message: other.to_string(),
            hint: "this is most likely an inAD defect; please report it with the full error"
                .to_string(),
        },
    }
}

fn failure(stage: &str, message: impl Into<String>, hint: impl Into<String>) -> FailureInfo {
    FailureInfo {
        stage: stage.to_string(),
        message: message.into(),
        hint: hint.into(),
    }
}

/// A DNS failure, with a hint that matches the situation: with a controller
/// given explicitly the collection does not depend on DNS, only the DNS
/// assessment does.
fn dns_failure(message: impl Into<String>, explicit_dc: bool) -> FailureInfo {
    let hint = if explicit_dc {
        "the collection uses the controller given with --dc / --dc-ip; to assess the domain's DNS \
         records as well, run on a host that resolves the domain or pass --nameserver <address>"
    } else {
        "verify the domain name and that this machine uses a DNS server which serves the domain \
         (--nameserver); pass --dc / --dc-ip to bypass discovery"
    };
    failure("dns", message, hint)
}

/// Record a module that succeeded.
fn module_ok(status: &mut CollectionStatus, name: &str, started: Instant, objects: Option<usize>) {
    let duration_ms = started.elapsed().as_millis() as u64;
    tracing::info!(module = name, ms = duration_ms, objects = ?objects, "module succeeded");
    status.set(ModuleStatus {
        module: name.to_string(),
        status: "succeeded".into(),
        objects,
        duration_ms,
        error: None,
    });
}

/// Record a module that failed.
fn module_failed(status: &mut CollectionStatus, name: &str, started: Instant, error: FailureInfo) {
    let duration_ms = started.elapsed().as_millis() as u64;
    tracing::warn!(module = name, stage = %error.stage, ms = duration_ms, error = %error.message, "module failed");
    status.set(ModuleStatus {
        module: name.to_string(),
        status: "failed".into(),
        objects: None,
        duration_ms,
        error: Some(error),
    });
}

/// Run one module and record its outcome. `None` when it failed.
fn run_module<T>(
    status: &mut CollectionStatus,
    name: &str,
    f: impl FnOnce() -> Result<T>,
) -> Option<T> {
    let started = Instant::now();
    match f() {
        Ok(value) => {
            module_ok(status, name, started, None);
            Some(value)
        }
        Err(e) => {
            module_failed(status, name, started, module_failure(&e));
            None
        }
    }
}

/// The failure of a module that returned an error. An operation ended by
/// the interrupt is reported as such, not as a directory error.
fn module_failure(e: &InadError) -> FailureInfo {
    if interrupted() {
        failure(
            "interrupted",
            format!("interrupted while the module was running: {e}"),
            "re-open the session (`--session <id> --<module>`) or run it again",
        )
    } else {
        failure_of(e)
    }
}

/// Record a module that was requested but does not exist in this version.
fn module_not_implemented(status: &mut CollectionStatus, name: &str) {
    status.set(ModuleStatus {
        module: name.to_string(),
        status: "not-implemented".into(),
        objects: None,
        duration_ms: 0,
        error: Some(failure(
            "not-implemented",
            format!("the '{name}' module is not implemented in inAD {INAD_VERSION}"),
            "see the limitations section of the README",
        )),
    });
}

/// Record a requested module that never ran because the session was
/// interrupted before its turn.
fn not_run(status: &mut CollectionStatus, name: &str) {
    status.set(ModuleStatus {
        module: name.to_string(),
        status: "failed".into(),
        objects: None,
        duration_ms: 0,
        error: Some(failure(
            "interrupted",
            "interrupted before this module ran".to_string(),
            "re-open the session (`--session <id> --<module>`) or run it again",
        )),
    });
}

/// Record an object count for a module that just succeeded.
fn set_objects(status: &mut CollectionStatus, name: &str, objects: usize) {
    if let Some(m) = status.modules.iter_mut().find(|m| m.module == name) {
        if m.status == "succeeded" {
            m.objects = Some(objects);
        }
    }
}

/// Apply `--delay` between modules.
/// The configured pause before a module; Ctrl+C ends it early.
fn module_delay(cfg: &Config) {
    if let Some(ms) = cfg.delay {
        ldap::module_pause(Duration::from_millis(ms));
    }
}

/// The BloodHound files a collection supports, from the outcome of its
/// modules: nothing is built from a module that failed.
pub(crate) fn bloodhound_kinds(succeeded: &impl Fn(&str) -> bool) -> Vec<bloodhound::Kind> {
    use bloodhound::Kind;
    let mut kinds = Vec::new();
    let mut add = |ok: bool, kind: Kind| {
        if ok {
            kinds.push(kind);
        }
    };
    add(succeeded("ldap"), Kind::Domain);
    add(succeeded("users"), Kind::Users);
    add(succeeded("groups"), Kind::Groups);
    add(succeeded("computers"), Kind::Computers);
    add(succeeded("ous"), Kind::Ous);
    add(succeeded("containers"), Kind::Containers);
    add(succeeded("gpo"), Kind::Gpos);
    add(succeeded("adcs"), Kind::Cas);
    add(succeeded("adcs"), Kind::Templates);
    kinds
}

/// Whether a module needs an LDAP session.
fn module_needs_ldap(name: &str) -> bool {
    matches!(
        name,
        "ldap"
            | "kerberos"
            | "adcs"
            | "trusts"
            | "acl"
            | "gpo"
            | "users"
            | "groups"
            | "computers"
            | "spns"
            | "ous"
            | "containers"
            | "analyze"
            | "attack-paths"
    )
}

/// The exit code for a session. An interrupted run always answers 130;
/// the archive's collection status says which modules have no result.
fn exit_code_for(status: &str, was_interrupted: bool) -> u8 {
    if was_interrupted {
        return EXIT_INTERRUPTED;
    }
    match status {
        "completed" => EXIT_OK,
        "partial" => EXIT_PARTIAL,
        _ => EXIT_FAILED,
    }
}

/// How a run was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunMode {
    /// `inad …`: the output follows the flags.
    Assessment,
    /// `inad bloodhound …`: always the ingest-ready ZIP.
    Bloodhound,
}

/// What a run writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    /// One ZIP holding only the BloodHound CE files.
    Ingest,
    /// The complete session archive.
    FullSession,
}

/// The output of a new collection: the ingest ZIP, unless something only
/// the session archive holds is asked for. `inad bloodhound` always writes
/// the ingest ZIP.
fn output_mode(cli: &Cli, plan: &CollectionPlan, mode: RunMode) -> OutputMode {
    if mode == RunMode::Bloodhound || !cli.asks_for_full_session(plan) {
        OutputMode::Ingest
    } else {
        OutputMode::FullSession
    }
}

// ━━ Target selection ━━

/// The domain controller an LDAP session is opened against.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DcChoice {
    /// Host name (or address literal) used for the connection and the TLS check.
    host: String,
    /// The address to connect to when it is known (`--dc-ip`).
    ip: Option<IpAddr>,
    /// Port published by the SRV record when the DC came from DNS.
    port: Option<u16>,
    /// Where the choice came from.
    source: &'static str,
}

/// `host:port` into its parts; an endpoint without a port is port 389.
fn split_endpoint(endpoint: &str) -> (String, u16) {
    match endpoint.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => (
            host.trim_end_matches('.').to_string(),
            port.parse().unwrap_or(389),
        ),
        _ => (endpoint.trim_end_matches('.').to_string(), 389),
    }
}

/// Choose the domain controller: `--dc`, then `--dc-ip`, then the first DC
/// published in DNS - unless discovery may not add hosts (`--no-auto-scope`).
fn select_dc(
    cfg: &Config,
    discovery: Option<&discovery::DiscoveryResult>,
    no_auto_scope: bool,
) -> Option<DcChoice> {
    let configured = cfg.dc.as_deref().map(str::trim).filter(|d| !d.is_empty());
    let address = cfg
        .dc_ip
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty());
    if let Some(dc) = configured {
        return Some(DcChoice {
            host: dc.to_string(),
            ip: address.and_then(|a| a.parse().ok()),
            port: None,
            source: "--dc",
        });
    }
    if let Some(ip) = address {
        return Some(DcChoice {
            host: ip.to_string(),
            ip: ip.parse().ok(),
            port: None,
            source: "--dc-ip",
        });
    }
    if no_auto_scope {
        return None;
    }
    let found = discovery.and_then(|d| {
        d.msdcs_ldap_dcs
            .iter()
            .chain(d.ldap_dcs.iter())
            .find(|e| !e.trim_end_matches(':').is_empty())
    })?;
    let (host, port) = split_endpoint(found);
    Some(DcChoice {
        host,
        ip: None,
        port: Some(port),
        source: "DNS SRV record",
    })
}

// ━━ Session state ━━

/// Limitations that hold for every collection in this version.
fn static_limitations() -> Vec<String> {
    vec![
        "SMB and RPC: TCP reachability of ports 445 and 135 only. SMB sessions, shares, \
         logged-on sessions and signing status are not collected."
            .to_string(),
        "Kerberos and NTLM binds are not implemented; LDAP sessions use a simple bind over \
         StartTLS or LDAPS, or an anonymous bind (--no-pass)."
            .to_string(),
        "Local group membership, remote sessions, registry data and GPO files (SYSVOL) are not \
         collected, so attack paths that depend on them are not found."
            .to_string(),
        "Access control is read from directory security descriptors only; permissions on file \
         shares and in local SAM databases are not visible."
            .to_string(),
        "Attack paths are derived from directory data, are capped at 6 steps and 100 paths per \
         report, and are possibilities rather than proof of compromise."
            .to_string(),
        "LAPS adoption is visible only where the reading account may see the LAPS password \
         attributes."
            .to_string(),
    ]
}

/// Everything a running session accumulates before it is packaged.
struct SessionRun<'a> {
    ws: archive::Workspace,
    output_dir: PathBuf,
    /// What the run writes; decided before anything is collected.
    output: OutputMode,
    session: SessionInfo,
    target: TargetInfo,
    modules: CollectionStatus,
    snapshot: AdSnapshot,
    discovery: Option<discovery::DiscoveryResult>,
    analysis: Option<Analysis>,
    acl_summary: Option<acl::AnalysisSummary>,
    rootdse: Option<ldap::RootDse>,
    referrals_seen: usize,
    bloodhound_files: Vec<String>,
    /// The BloodHound export of this run, validated: stored in the session
    /// archive, or packaged as the ingest ZIP.
    bloodhound_export: Option<bloodhound::BloodhoundExport>,
    /// The ingest package once it is written.
    ingest: Option<IngestOutcome>,
    data_files: Vec<String>,
    export_files: Vec<String>,
    limitations: Vec<String>,
    /// Known secrets, kept only to redact them from the session log.
    secrets: Vec<String>,
    log: &'a logging::LogCapture,
}

/// The ingest package a run wrote.
struct IngestOutcome {
    delivered: bloodhound::Delivered,
    /// The files it holds, with their object counts.
    files: Vec<(String, usize)>,
    /// What the transform could not represent; the session archive keeps
    /// these as notes, the terminal gets them here.
    warnings: Vec<String>,
}

impl<'a> SessionRun<'a> {
    // Everything the run needs up front; see the struct for the meaning.
    #[allow(clippy::too_many_arguments)]
    fn new(
        ws: archive::Workspace,
        output_dir: PathBuf,
        output: OutputMode,
        session_id: &str,
        domain: &str,
        requested: Vec<String>,
        scope: &scope::Scope,
        cfg: &Config,
        log: &'a logging::LogCapture,
    ) -> Result<Self> {
        let now = chrono::Utc::now().to_rfc3339();
        // Directory names are case-insensitive: the session, the target and
        // the collected data all use the same spelling.
        let domain = domain.trim().to_ascii_uppercase();
        Ok(Self {
            session: SessionInfo {
                session_id: session_id.to_string(),
                status: "running".into(),
                started_at: now.clone(),
                finished_at: None,
                inad_version: INAD_VERSION.to_string(),
                read_only: true,
                domain: domain.clone(),
                modules: requested,
                exit_code: None,
                notes: vec![format!("command: {}", sanitized_command())],
            },
            target: TargetInfo {
                domain: domain.clone(),
                forest: cfg.forest.clone(),
                dc: cfg.dc.clone(),
                dc_ip: cfg.dc_ip.clone(),
                nameserver: cfg.nameserver.clone(),
                scope: scope_info(scope),
                ..Default::default()
            },
            modules: CollectionStatus {
                session_id: session_id.to_string(),
                status: "running".into(),
                started_at: now.clone(),
                finished_at: None,
                modules: Vec::new(),
                summary: Default::default(),
            },
            snapshot: AdSnapshot {
                domain,
                forest: cfg.forest.clone(),
                collected_at: now,
                ..Default::default()
            },
            ws,
            output_dir,
            output,
            discovery: None,
            analysis: None,
            acl_summary: None,
            rootdse: None,
            referrals_seen: 0,
            bloodhound_files: Vec::new(),
            bloodhound_export: None,
            ingest: None,
            data_files: Vec::new(),
            export_files: Vec::new(),
            limitations: static_limitations(),
            secrets: Vec::new(),
            log,
        })
    }

    fn id(&self) -> &str {
        &self.session.session_id
    }

    fn note(&mut self, text: impl Into<String>) {
        self.session.notes.push(text.into());
    }

    fn module_succeeded(&self, name: &str) -> bool {
        self.modules
            .modules
            .iter()
            .any(|m| m.module == name && m.status == "succeeded")
    }

    /// Write a value as `data/<name>` and remember the file.
    fn write_data_file<T: Serialize>(&mut self, name: &str, value: &T) -> Result<()> {
        let path = format!("data/{name}");
        self.ws.write_json(&path, value)?;
        self.data_files.push(path);
        Ok(())
    }

    /// The data kinds whose module succeeded; nothing else is written.
    fn collected_kinds(&self) -> Vec<&'static str> {
        let mut kinds = Vec::new();
        let mut add = |ok: bool, kind: &'static str| {
            if ok {
                kinds.push(kind);
            }
        };
        add(self.module_succeeded("ldap"), "domains");
        add(self.module_succeeded("users"), "users");
        add(self.module_succeeded("groups"), "groups");
        add(self.module_succeeded("computers"), "computers");
        add(self.module_succeeded("ous"), "ous");
        add(self.module_succeeded("gpo"), "gpos");
        add(self.module_succeeded("containers"), "containers");
        add(self.module_succeeded("trusts"), "trusts");
        add(self.module_succeeded("adcs"), "cas");
        add(self.module_succeeded("adcs"), "templates");
        add(
            self.module_succeeded("foreign-principals"),
            "foreign_principals",
        );
        add(self.module_succeeded("spns"), "spns");
        add(self.module_succeeded("schema"), "schema");
        kinds
    }

    /// The BloodHound files that can be built from what was collected.
    fn bloodhound_kinds(&self) -> Vec<bloodhound::Kind> {
        bloodhound_kinds(&|name| self.module_succeeded(name))
    }

    /// Collected data, CSV exports and the session log.
    fn write_data_outputs(&mut self, csv: bool, findings: &[rules::Finding]) -> Result<()> {
        let kinds = self.collected_kinds();
        let written = session::write_data(&self.ws, &self.snapshot, &kinds)?;
        self.data_files.extend(written);
        if let Some(rootdse) = self.rootdse.clone() {
            self.write_data_file("rootdse.json", &rootdse)?;
        }
        if csv && !self.snapshot.is_empty() {
            self.export_files = export::write_csv_exports(&self.ws, &self.snapshot, findings)?;
        }
        Ok(())
    }

    /// The session log: a header, the command line with the password removed,
    /// and every event, with any known secret redacted.
    fn write_log(&self) -> Result<()> {
        use std::fmt::Write;
        let mut text = String::new();
        let _ = writeln!(
            text,
            "inAD {} session {} ({})",
            INAD_VERSION, self.session.session_id, self.session.status
        );
        let _ = writeln!(
            text,
            "started {}  finished {}",
            self.session.started_at,
            self.session.finished_at.as_deref().unwrap_or("-")
        );
        for note in &self.session.notes {
            let _ = writeln!(text, "note: {note}");
        }
        let _ = writeln!(text);
        let secrets: Vec<&str> = self.secrets.iter().map(String::as_str).collect();
        for line in self.log.lines() {
            let _ = writeln!(text, "{}", logging::redact(&line, &secrets));
        }
        self.ws.write(
            "logs/collection.log",
            logging::redact(&text, &secrets).as_bytes(),
        )
    }

    /// Limitations that depend on how this session went.
    fn collect_dynamic_limitations(&mut self) {
        if !self.snapshot.schema.loaded {
            self.limitations.push(
                "The directory schema was not loaded; access-control entries are interpreted with \
                 well-known rights and attribute GUIDs only."
                    .to_string(),
            );
        }
        if let Some(summary) = &self.acl_summary {
            if summary.denied > 0 {
                self.limitations.push(format!(
                    "{} deny ACE(s) were read but not evaluated; a deny ACE can neutralise an access-control relationship that is reported.",
                    summary.denied
                ));
            }
            if !summary.unparsable.is_empty() {
                self.limitations.push(format!(
                    "{} security descriptor(s) could not be parsed; their access-control relationships are missing.",
                    summary.unparsable.len()
                ));
            }
        }
        if self.referrals_seen > 0 {
            self.limitations.push(format!(
                "{} LDAP search reference(s) returned by the server were not followed.",
                self.referrals_seen
            ));
        }
        if let Some(analysis) = &self.analysis {
            if !analysis.adcs.not_assessed.is_empty() {
                self.limitations.push(format!(
                    "AD CS, not assessed: {}.",
                    analysis.adcs.not_assessed.join("; ")
                ));
            }
        }
        if self.target.transport == "plain" {
            self.limitations.push(
                "The LDAP session was not encrypted (--use-ldap, or the server offers no StartTLS)."
                    .to_string(),
            );
        }
        if self.target.tls_verified == Some(false) {
            self.limitations.push(
                "TLS certificate verification was disabled (--tls-no-verify): the server was not \
                 authenticated."
                    .to_string(),
            );
        }
        for (module, what) in [
            ("users", "user accounts"),
            ("groups", "groups"),
            ("computers", "computers"),
            ("trusts", "trusts"),
        ] {
            if !self.module_succeeded(module) {
                self.limitations.push(format!(
                    "{what} were not collected; findings and paths that need them are missing."
                ));
            }
        }
    }

    /// Metadata, reports and log. The status must be final before this runs.
    fn write_reports(&mut self, txt: bool) -> Result<()> {
        self.ws.write_json("metadata/session.json", &self.session)?;
        self.ws.write_json("metadata/target.json", &self.target)?;
        self.ws
            .write_json("metadata/collection-status.json", &self.modules)?;
        let findings: Vec<rules::Finding> = self
            .analysis
            .as_ref()
            .map(|a| a.findings.clone())
            .unwrap_or_default();
        let attack_paths = self
            .analysis
            .as_ref()
            .map(|a| a.attack_paths.clone())
            .unwrap_or_default();
        let snapshot = (!self.snapshot.is_empty()).then_some(&self.snapshot);
        let mut report = report::Report::build(
            INAD_VERSION,
            &self.session,
            &self.target,
            &self.modules,
            snapshot,
            &findings,
            &attack_paths,
            self.limitations.clone(),
            self.bloodhound_files.clone(),
        );
        report.refresh();
        self.ws.write("reports/report.json", &report.to_json()?)?;
        self.ws
            .write("reports/report.md", report.to_markdown().as_bytes())?;
        self.ws
            .write("reports/report.html", report.to_html().as_bytes())?;
        if txt {
            self.ws
                .write("reports/report.txt", report.to_text().as_bytes())?;
        }
        self.write_log()
    }

    /// Whether anything collectable ended up in the output: a data file or
    /// a BloodHound file of the archive, or the export of an ingest ZIP.
    fn has_data(&self) -> bool {
        !(self.data_files.is_empty()
            && self.bloodhound_files.is_empty()
            && self.bloodhound_export.is_none())
    }
}

/// Finalise a session: compute its status and exit code, write what the run
/// was asked for - the session archive, or the ingest ZIP - and record it.
fn finish(
    mut run: SessionRun,
    store: Option<&storage::SessionStore>,
    cli: &Cli,
    was_interrupted: bool,
) -> Result<u8> {
    let csv = cli.export || cli.format == Some(OutputFormat::Csv);
    let txt = cli.format == Some(OutputFormat::Txt);
    let findings: Vec<rules::Finding> = run
        .analysis
        .as_ref()
        .map(|a| a.findings.clone())
        .unwrap_or_default();
    // The collected data and the reports live in the session archive; the
    // ingest ZIP holds the BloodHound files and nothing else.
    if run.output == OutputMode::FullSession {
        run.write_data_outputs(csv, &findings)?;
    }
    run.collect_dynamic_limitations();

    run.modules.refresh();
    let now = chrono::Utc::now().to_rfc3339();
    run.modules.finished_at = Some(now.clone());
    run.session.finished_at = Some(now);
    run.session.status = run.modules.status.clone();
    let package = match run.output {
        OutputMode::FullSession => "the archive",
        OutputMode::Ingest => "the ingest ZIP",
    };
    if was_interrupted {
        run.note(format!(
            "interrupted (SIGINT/SIGTERM): modules without a result are recorded as failed; \
             {package} holds what was collected before the interrupt"
        ));
    }
    if run.session.status != "failed" && !run.has_data() {
        run.note(
            "no data file was produced although a module reported success; the session is \
             recorded as failed",
        );
        run.session.status = "failed".into();
        run.modules.status = "failed".into();
    }
    let exit_code = exit_code_for(&run.session.status, was_interrupted);
    run.session.exit_code = Some(i32::from(exit_code));
    let session_id = run.id().to_string();
    let status = match run.session.status.as_str() {
        "completed" => storage::SessionStatus::Completed,
        "partial" => storage::SessionStatus::Partial,
        _ => storage::SessionStatus::Failed,
    };

    match run.output {
        OutputMode::FullSession => {
            run.write_reports(txt)?;
            let name = cli
                .zip_name
                .clone()
                .unwrap_or_else(|| archive::archive_name(&run.session.domain, run.id()));
            let out = run.output_dir.join(name);
            let outcome = archive::finalize(&run.ws, &out, &session_id, INAD_VERSION)?;
            if let Some(store) = store {
                store.set_archive(&session_id, &outcome.path)?;
                store.finish(&session_id, status, Some(&run.session.notes.join("; ")))?;
            }
            if !cli.quiet {
                print_summary(&run, &outcome);
            }
        }
        OutputMode::Ingest => {
            write_ingest(&mut run, cli)?;
            if let Some(store) = store {
                store.finish(&session_id, status, Some(&run.session.notes.join("; ")))?;
            }
            if cli.quiet {
                // No summary: what could not be represented is still said.
                for warning in run.ingest.iter().flat_map(|ingest| &ingest.warnings) {
                    eprintln!("inAD warning: bloodhound: {warning}");
                }
            } else {
                print_ingest_summary(&run, run.ingest.as_ref());
            }
        }
    }
    Ok(exit_code)
}

/// The ingest ZIP of a run: the BloodHound files exactly as they were
/// validated, named by convention or with `--zip-name`. Nothing is written
/// when the run failed before there was something to deliver.
fn write_ingest(run: &mut SessionRun, cli: &Cli) -> Result<()> {
    let Some(export) = run.bloodhound_export.take() else {
        return Ok(());
    };
    if run.session.status == "failed" {
        run.note("no ingest ZIP was written: the session failed");
        return Ok(());
    }
    let name = cli
        .zip_name
        .clone()
        .unwrap_or_else(|| bloodhound::ingest_name(&run.session.domain, run.id()));
    let path = run.output_dir.join(name);
    let sink = bloodhound::ZipSink::new(&path);
    let delivered = bloodhound::ingest(&export, &sink)?;
    let files = export
        .files
        .iter()
        .map(|file| (file.name.clone(), file.objects))
        .collect();
    let warnings = export.warnings.clone();
    tracing::info!(path = %delivered.location, files = delivered.files, "ingest ZIP written");
    run.note(format!("ingest zip: {}", delivered.location));
    run.ingest = Some(IngestOutcome {
        delivered,
        files,
        warnings,
    });
    Ok(())
}

/// The modules and their outcome, as both summaries list them.
fn print_modules(run: &SessionRun) {
    let exit = run.session.exit_code.unwrap_or(i32::from(EXIT_FAILED));
    println!(
        "session {}  status: {}  exit code: {}",
        run.id(),
        run.session.status,
        exit
    );
    for m in &run.modules.modules {
        let objects = m
            .objects
            .map(|n| format!(" ({n} objects)"))
            .unwrap_or_default();
        println!("  {:<12} {}", m.status, m.module.clone() + &objects);
    }
}

/// Every failed module with its hint, on stderr. Whether one was printed.
fn print_failures(run: &SessionRun) -> bool {
    let mut printed_hint = false;
    for m in run.modules.modules.iter().filter(|m| m.status == "failed") {
        if let Some(error) = &m.error {
            eprintln!("  failed: {} [{}] {}", m.module, error.stage, error.message);
            if !error.hint.is_empty() {
                eprintln!("          hint: {}", error.hint);
            }
            printed_hint = true;
        }
    }
    printed_hint
}

/// Print what a run wrote to the session archive, including every failure
/// with its hint.
fn print_summary(run: &SessionRun, outcome: &archive::ArchiveOutcome) {
    print_modules(run);
    println!(
        "archive: {} ({} files, {} bytes)",
        outcome.path.display(),
        outcome.files,
        outcome.bytes
    );
    println!("sha256:  {}", outcome.sha256);
    if print_failures(run) && run.session.status != "failed" {
        eprintln!("archive written with the modules that succeeded");
    }
    if run.analysis.is_none() && run.session.status != "failed" {
        eprintln!(
            "reports hold the inventories only: --analyze, --attack-paths, --kerberos and --adcs \
             add findings to the session archive"
        );
    }
}

/// Print what a run wrote to the ingest ZIP, including every failure with
/// its hint.
fn print_ingest_summary(run: &SessionRun, ingest: Option<&IngestOutcome>) {
    print_modules(run);
    match ingest {
        Some(ingest) => {
            let delivered = &ingest.delivered;
            println!("BloodHound CE: {}", delivered.location);
            println!(
                "             {} files, {} bytes",
                delivered.files, delivered.bytes
            );
            println!("sha256:       {}", delivered.sha256);
            for (name, objects) in &ingest.files {
                println!("  {name} ({objects} objects)");
            }
            println!("next: in BloodHound CE open Administration > File Ingest and upload the ZIP");
            for warning in &ingest.warnings {
                eprintln!("warning: bloodhound: {warning}");
            }
        }
        None => eprintln!("no ingest ZIP was written"),
    }
    if print_failures(run) && run.session.status != "failed" {
        eprintln!(
            "the ingest ZIP holds what the modules that succeeded collected; --full-session \
             writes the session archive with the report of every module"
        );
    }
}

// ━━ Collection ━━

/// Run one module unless the session was interrupted.
macro_rules! module {
    ($run:expr, $cfg:expr, $name:literal, $body:expr) => {
        if interrupted() {
            None
        } else {
            module_delay($cfg);
            if interrupted() {
                None
            } else {
                run_module(&mut $run.modules, $name, || $body)
            }
        }
    };
}

/// The Kerberos, ADCS, rule and attack-path analysis over what was collected.
fn run_analysis(run: &mut SessionRun, plan: &CollectionPlan, force: bool) -> Result<()> {
    let kdcs = run
        .discovery
        .as_ref()
        .map(|d| d.kdcs.clone())
        .unwrap_or_default();
    let started = Instant::now();
    let analysis = analysis::analyze(&run.snapshot, kdcs);
    if plan.kerberos || force {
        let count = analysis.kerberos.asrep_roastable.len()
            + analysis.kerberos.kerberoastable.len()
            + analysis.kerberos.unconstrained_delegation.len()
            + analysis.kerberos.constrained_delegation.len()
            + analysis.kerberos.rbcd_configured.len();
        module_ok(&mut run.modules, "kerberos", started, Some(count));
        run.write_data_file("kerberos.json", &analysis.kerberos)?;
    }
    if plan.assess_adcs || force {
        module_ok(
            &mut run.modules,
            "adcs",
            started,
            Some(analysis.adcs.findings.len()),
        );
        run.write_data_file("adcs.json", &analysis.adcs)?;
    }
    if plan.analyze || force {
        module_ok(
            &mut run.modules,
            "analyze",
            started,
            Some(analysis.findings.len()),
        );
        run.write_data_file("findings.json", &analysis.findings)?;
    }
    if plan.attack_paths || force {
        module_ok(
            &mut run.modules,
            "attack-paths",
            started,
            Some(analysis.attack_paths.len()),
        );
        run.write_data_file("relationships.json", &analysis.graph.edges)?;
        run.write_data_file("attack_paths.json", &analysis.attack_paths)?;
    }
    tracing::info!(
        relationships = analysis.graph.edge_count(),
        nodes = analysis.graph.node_count(),
        paths = analysis.attack_paths.len(),
        findings = analysis.findings.len(),
        "analysis finished"
    );
    run.analysis = Some(analysis);
    Ok(())
}

/// Build the BloodHound CE files for everything that was collected, and
/// refuse them when they do not pass validation. A session archive stores
/// them under `bloodhound/`; an ingest run keeps them for its ZIP.
fn run_bloodhound(run: &mut SessionRun) -> Result<()> {
    let kinds = run.bloodhound_kinds();
    if kinds.is_empty() {
        return Ok(());
    }
    let started = Instant::now();
    let bh = match bloodhound::build(&run.snapshot, &kinds) {
        Ok(bh) => bh,
        Err(problems) => {
            module_failed(
                &mut run.modules,
                "bloodhound",
                started,
                failure(
                    "export",
                    format!("the BloodHound export did not pass validation: {problems}"),
                    "this is an inAD defect; please report it",
                ),
            );
            return Ok(());
        }
    };
    for warning in &bh.warnings {
        run.note(format!("bloodhound: {warning}"));
    }
    if run.output == OutputMode::FullSession {
        for file in &bh.files {
            let name = format!("bloodhound/{}", file.name);
            run.ws.write(&name, &file.bytes)?;
            run.bloodhound_files.push(name);
        }
    }
    let files = bh.files.len();
    run.bloodhound_export = Some(bh);
    module_ok(&mut run.modules, "bloodhound", started, Some(files));
    Ok(())
}

/// TCP reachability of SMB and RPC on the in-scope domain controllers.
fn run_smb(run: &mut SessionRun, cfg: &Config, scope: &scope::Scope) -> Result<()> {
    let started = Instant::now();
    let mut hosts: Vec<String> = Vec::new();
    if let Some(dc) = cfg.dc.as_deref().filter(|d| !d.trim().is_empty()) {
        hosts.push(dc.trim().to_string());
    }
    if !scope.no_auto_scope {
        if let Some(d) = &run.discovery {
            for endpoint in d.msdcs_ldap_dcs.iter().chain(&d.ldap_dcs) {
                let (host, _) = split_endpoint(endpoint);
                if !hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                    hosts.push(host);
                }
            }
        }
    }
    let hosts: Vec<String> = hosts.into_iter().filter(|h| scope.permits(h)).collect();
    if hosts.is_empty() {
        module_failed(
            &mut run.modules,
            "smb",
            started,
            failure(
                "scope",
                "no in-scope host to probe",
                "pass --dc / --dc-ip, or allow discovered hosts (drop --no-auto-scope)",
            ),
        );
        return Ok(());
    }
    let timeout = Duration::from_secs(cfg.timeout.max(1));
    match smb::check_hosts(&hosts, timeout, cfg.nameserver.as_deref()) {
        Ok(report) => {
            let open = report.probes.iter().filter(|p| p.is_open()).count();
            tracing::info!(
                hosts = report.hosts_checked,
                probes = report.probes.len(),
                open,
                "SMB/RPC reachability checked"
            );
            run.write_data_file("smb.json", &report)?;
            module_ok(&mut run.modules, "smb", started, Some(report.hosts_checked));
        }
        Err(e) => module_failed(&mut run.modules, "smb", started, module_failure(&e)),
    }
    Ok(())
}

/// Everything that needs an LDAP session.
fn collect_ldap(
    run: &mut SessionRun,
    cfg: &Config,
    plan: &CollectionPlan,
    scope: &scope::Scope,
    cred: &Credential,
    cred_source: CredentialSource,
    prerequisites: bool,
) -> Result<()> {
    let domain = cfg.domain.clone().unwrap_or_default().trim().to_string();
    if domain.is_empty() {
        return Err(InadError::MissingValue(
            "--domain is required for every LDAP-based module".to_string(),
        ));
    }
    let ldap_modules: Vec<&'static str> = plan
        .enabled_modules()
        .into_iter()
        .filter(|m| module_needs_ldap(m))
        .collect();
    // Nothing can run: every LDAP module gets the same precise reason.
    let abort = |run: &mut SessionRun, error: FailureInfo, note: String| {
        tracing::error!(stage = %error.stage, error = %error.message, "LDAP collection cannot start");
        run.note(note);
        for name in &ldap_modules {
            module_failed(&mut run.modules, name, Instant::now(), error.clone());
        }
    };

    let choice = match select_dc(cfg, run.discovery.as_ref(), scope.no_auto_scope) {
        Some(choice) => choice,
        None => {
            let dns = run
                .discovery
                .as_ref()
                .and_then(discovery::DiscoveryResult::dns_problem)
                .unwrap_or_else(|| {
                    "no domain controller was given and --no-auto-scope forbids using the \
                     ones published in DNS"
                        .to_string()
                });
            abort(
                run,
                failure(
                    "dc-discovery",
                    format!("no domain controller for '{domain}': {dns}"),
                    "pass --dc <hostname> or --dc-ip <address>, point --nameserver at a DNS \
                     server that serves the domain, or drop --no-auto-scope",
                ),
                format!("no domain controller could be determined for '{domain}'"),
            );
            return Ok(());
        }
    };
    let ip_text = choice.ip.map(|ip| ip.to_string());
    for target in [Some(choice.host.as_str()), ip_text.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Err(e) = scope.check(target) {
            abort(
                run,
                failure_of(&e),
                format!("{e}; LDAP modules were not run"),
            );
            return Ok(());
        }
    }

    // The transport is detected unless it was forced: LDAPS 636, global
    // catalog over TLS 3269, StartTLS 389, then the plaintext global catalog
    // when no password is sent.
    let forced = cfg.use_ldaps || cfg.use_ldap || cfg.port.is_some();
    let mut target = LdapTarget::new(&choice.host, ldap_transport(cfg), ldap_port(cfg, &choice));
    if let Some(ip) = choice.ip {
        target.addresses = vec![ip];
    }
    target.tls = TlsPolicy {
        verify: cfg.tls_verification_enabled(),
        ca_paths: cfg.tls_ca.iter().cloned().collect(),
    };
    target.connect_timeout = Duration::from_secs(cfg.timeout.max(1));
    target.op_timeout = Duration::from_secs(cfg.timeout.max(MIN_OPERATION_TIMEOUT_SECS));
    target.page_size = cfg.page_size.clamp(PAGE_SIZE_RANGE.0, PAGE_SIZE_RANGE.1) as i32;
    target.retries = cfg.retries;

    run.target.dc = Some(choice.host.clone());
    run.target.dc_ip = choice.ip.map(|ip| ip.to_string());
    run.target.authentication = AuthInfo {
        method: if cred.no_pass {
            "anonymous"
        } else {
            "simple-bind"
        }
        .to_string(),
        username: cred.username.clone(),
        credential_source: cred_source.to_string(),
        anonymous: cred.no_pass,
    };
    if let Some(password) = cred.password.reveal().filter(|p| !p.is_empty()) {
        run.secrets.push(password.to_string());
    }
    let nameserver = cfg.nameserver.as_deref();
    let (result, trace) = if forced {
        let plan = ConnectPlan {
            target: target.clone(),
            allow_plain: cfg.use_ldap,
        };
        run.target.port = target.port;
        run.target.transport = target.transport.key().to_string();
        run.target.ldap_url = Some(target.url());
        tracing::info!(url = %target.url(), dc_source = choice.source, "opening LDAP session");
        LdapEngine::connect_traced(&plan, &domain, cred, nameserver)
    } else {
        tracing::info!(host = %choice.host, dc_source = choice.source, "detecting the LDAP transport");
        let candidates = ldap::auto_candidates(choice.port);
        let (result, detection) =
            ldap::connect_auto(&target, &domain, cred, nameserver, &candidates);
        if let Some(endpoint) = detection.reached {
            let used = LdapTarget::new(&choice.host, endpoint.transport, Some(endpoint.port));
            run.target.port = used.port;
            run.target.transport = used.transport.key().to_string();
            run.target.ldap_url = Some(used.url());
        }
        if detection.chosen.is_some() || !detection.attempts.is_empty() {
            let mut said = Vec::new();
            if let Some(chosen) = detection.chosen {
                said.push(format!("using {}", chosen.label()));
            }
            let tried = detection.describe();
            if !tried.is_empty() {
                said.push(tried);
            }
            run.note(format!("LDAP transport detection: {}", said.join("; ")));
        }
        (result, detection.trace)
    };
    run.target.resolved_addresses = trace.resolved.clone();
    if trace.starttls_fell_back_to_plain {
        run.note(
            "the server does not offer StartTLS on this port; the session continued without \
             encryption because nothing secret is sent or --use-ldap was given",
        );
        run.target.transport = Transport::Plain.key().to_string();
        run.target.tls_verified = None;
    }
    run.target.tls_verified = (run.target.transport != "plain").then_some(target.tls.verify);
    let mut engine = match result {
        Ok(engine) => engine,
        Err(e) => {
            let error = module_failure(&InadError::Ldap(e));
            abort(
                run,
                error,
                format!(
                    "LDAP connection to {} failed",
                    run.target.ldap_url.clone().unwrap_or_default()
                ),
            );
            return Ok(());
        }
    };

    // The server tells which domain it serves and what the forest is.
    run.target.base_dn = engine.base_dn.clone();
    run.rootdse = Some(engine.root_dse.clone());
    run.snapshot.base_dn = engine.base_dn.clone();
    let forest = engine
        .root_dse
        .root_domain_naming_context
        .as_deref()
        .map(objects::domain_name_from_dn)
        .filter(|f| !f.is_empty())
        .or_else(|| cfg.forest.clone());
    run.target.forest = forest.clone();
    run.snapshot.forest = forest;
    run.target.domain_functional_level = engine.root_dse.functional_level_name();
    run.target.forest_functional_level = objects::functional_level_name(
        engine
            .root_dse
            .forest_functionality
            .as_deref()
            .and_then(|v| v.parse::<i64>().ok()),
    );
    if choice.host.parse::<IpAddr>().is_ok() {
        if let Some(name) = engine.root_dse.dns_host_name.clone() {
            run.target.dc = Some(name);
        }
    }
    let served = objects::domain_name_from_dn(&engine.base_dn);
    if !served.is_empty() && !served.eq_ignore_ascii_case(&domain) {
        run.note(format!(
            "the domain controller serves '{served}', not the requested domain '{domain}'; the \
             collected data belongs to {served}"
        ));
        run.target.domain = served.clone();
        run.snapshot.domain = served;
    }
    tracing::info!(
        base_dn = %engine.base_dn,
        bind = %if engine.anonymous { "anonymous".to_string() } else { engine.bind_dn.clone() },
        transport = engine.transport.as_str(),
        "LDAP session established"
    );

    let collect_domain = plan.ldap || prerequisites;
    // SPNs are read from user and computer accounts.
    let collect_users = plan.users || prerequisites || plan.spns;
    let collect_groups = plan.groups || prerequisites;
    let collect_computers = plan.computers || prerequisites || plan.spns;
    let collect_trusts = plan.trusts || prerequisites;
    let collect_schema = collect_users
        || collect_groups
        || collect_computers
        || collect_trusts
        || plan.ous
        || plan.gpo
        || plan.containers
        || plan.adcs
        || plan.acl;
    // The AD CS assessment is asked for with `--adcs`; the authorities and
    // templates are collected whenever `adcs` is set, as the ingest files
    // need them.

    let mut collector = objects::Collector::new(&mut engine);
    let outcome: Result<()> = (|| {
        if collect_domain {
            if let Some(mut domain) = module!(run, cfg, "ldap", collector.domain()) {
                // Best effort: the NetBIOS name is decoration, not data the
                // analysis depends on.
                domain.netbios_name = match collector.netbios_name() {
                    Ok(name) => name,
                    Err(e) => {
                        tracing::debug!(error = %e, "NetBIOS name of the domain not readable");
                        None
                    }
                };
                set_objects(&mut run.modules, "ldap", 1);
                run.snapshot.domains.push(domain);
            }
        }
        if collect_schema {
            if let Some(schema) = module!(run, cfg, "schema", collector.schema()) {
                set_objects(&mut run.modules, "schema", schema.attribute_by_name.len());
                run.snapshot.schema = schema;
            }
        }
        if collect_users {
            if let Some(users) = module!(run, cfg, "users", collector.users()) {
                set_objects(&mut run.modules, "users", users.len());
                run.snapshot.users = users;
            }
        }
        if collect_groups {
            if let Some(groups) = module!(run, cfg, "groups", collector.groups()) {
                set_objects(&mut run.modules, "groups", groups.len());
                run.snapshot.groups = groups;
            }
            if run.module_succeeded("groups") {
                if let Some(fsp) = module!(
                    run,
                    cfg,
                    "foreign-principals",
                    collector.foreign_principals()
                ) {
                    set_objects(&mut run.modules, "foreign-principals", fsp.len());
                    run.snapshot.foreign_principals = fsp;
                }
            }
        }
        if collect_computers {
            if let Some(computers) = module!(run, cfg, "computers", collector.computers()) {
                set_objects(&mut run.modules, "computers", computers.len());
                run.snapshot.computers = computers;
            }
            // Which computers use LAPS rides with the computers, in every
            // run: `has_laps` is a field of a computer and, through it, a
            // LAPS reader becomes an access-control relationship. Without
            // this pass every computer would read as "no LAPS".
            if run.module_succeeded("computers") {
                if let Some(laps) = module!(run, cfg, "laps", collector.laps_enabled_computers()) {
                    let marked = objects::apply_laps(&mut run.snapshot, &laps);
                    set_objects(&mut run.modules, "laps", marked);
                }
            }
        }
        if plan.trusts || prerequisites {
            if let Some(trusts) = module!(run, cfg, "trusts", collector.trusts()) {
                set_objects(&mut run.modules, "trusts", trusts.len());
                run.snapshot.trusts = trusts;
            }
        }
        if plan.ous {
            if let Some(ous) = module!(run, cfg, "ous", collector.ous()) {
                set_objects(&mut run.modules, "ous", ous.len());
                run.snapshot.ous = ous;
            }
        }
        if plan.gpo {
            if let Some(gpos) = module!(run, cfg, "gpo", collector.gpos()) {
                set_objects(&mut run.modules, "gpo", gpos.len());
                run.snapshot.gpos = gpos;
            }
        }
        if plan.containers {
            if let Some(containers) = module!(run, cfg, "containers", collector.containers()) {
                set_objects(&mut run.modules, "containers", containers.len());
                run.snapshot.containers = containers;
            }
        }
        if plan.adcs && !interrupted() {
            module_delay(cfg);
            let started = Instant::now();
            let outcome = collector
                .cas()
                .and_then(|cas| Ok((cas, collector.templates()?)));
            match outcome {
                Ok((cas, templates)) => {
                    run.snapshot.cas = cas;
                    run.snapshot.templates = templates;
                    objects::apply_enabled_templates(
                        &mut run.snapshot.cas,
                        &mut run.snapshot.templates,
                    );
                    let templates = run.snapshot.templates.len();
                    module_ok(&mut run.modules, "adcs", started, Some(templates));
                }
                Err(e) => module_failed(&mut run.modules, "adcs", started, module_failure(&e)),
            }
        }
        objects::finalize(&mut run.snapshot);
        if plan.spns {
            let collected = run.module_succeeded("users") || run.module_succeeded("computers");
            let cause = run
                .modules
                .modules
                .iter()
                .find(|m| (m.module == "users" || m.module == "computers") && m.status == "failed")
                .and_then(|m| m.error.clone());
            if collected {
                let count = run.snapshot.spn_index.len();
                module_ok(&mut run.modules, "spns", Instant::now(), Some(count));
            } else {
                let error = cause.unwrap_or_else(|| {
                    failure(
                        "query",
                        "the SPN index needs user or computer accounts; neither was collected",
                        "re-run with --users --computers",
                    )
                });
                module_failed(&mut run.modules, "spns", Instant::now(), error);
            }
        }
        if !run.snapshot.is_empty() {
            let started = Instant::now();
            let summary = acl::analyze(&mut run.snapshot);
            module_ok(
                &mut run.modules,
                "acl",
                started,
                Some(summary.relationships),
            );
            run.write_data_file("acl_summary.json", &summary)?;
            run.acl_summary = Some(summary);
        }
        run.referrals_seen = collector.engine().referrals_seen;
        if run.referrals_seen > 0 {
            run.note(format!(
                "{} LDAP search reference(s) were returned by the server and not followed",
                run.referrals_seen
            ));
        }
        if !run.snapshot.is_empty()
            && (plan.kerberos || plan.assess_adcs || plan.analyze || plan.attack_paths)
        {
            run_analysis(run, plan, false)?;
        }
        Ok(())
    })();
    outcome?;
    drop(collector);
    run_bloodhound(run)
}

/// The transport for the LDAP session.
fn ldap_transport(cfg: &Config) -> Transport {
    if cfg.use_ldaps {
        Transport::Ldaps
    } else if cfg.use_ldap {
        Transport::Plain
    } else {
        Transport::StartTls
    }
}

/// The LDAP port: `--port`, else the transport's default, or the port the
/// SRV record published for a DC that came from DNS.
fn ldap_port(cfg: &Config, choice: &DcChoice) -> Option<u16> {
    if let Some(port) = cfg.port {
        return Some(port);
    }
    match (cfg.dc.is_some() || cfg.dc_ip.is_some(), cfg.use_ldaps) {
        // A configured DC uses the transport's well-known port.
        (true, _) => None,
        // A DC from DNS: LDAPS is never published, StartTLS uses the SRV port.
        (false, true) => Some(636),
        (false, false) => choice.port,
    }
}

/// Everything the plan asks for, in dependency order.
fn collect(
    run: &mut SessionRun,
    cli: &Cli,
    cfg: &Config,
    plan: &CollectionPlan,
    scope: &scope::Scope,
    credentials: Option<&(Credential, CredentialSource)>,
) -> Result<()> {
    for name in &plan.not_implemented {
        module_not_implemented(&mut run.modules, name);
    }
    if !plan.not_implemented.is_empty() {
        tracing::warn!(modules = ?plan.not_implemented, "requested module(s) are not implemented and were not run");
        run.limitations.push(format!(
            "Requested but not implemented in inAD {INAD_VERSION}: {}.",
            plan.not_implemented.join(", ")
        ));
    }

    let prerequisites =
        plan.acl || plan.analyze || plan.attack_paths || plan.kerberos || cli.bloodhound;
    let domain = cfg.domain.clone().unwrap_or_default();

    // A controller named on the command line answers the question the
    // discovery module asks; the DNS assessment is a module of its own.
    let explicit_dc = cfg.dc.is_some() || cfg.dc_ip.is_some();
    if plan.discovery || plan.dns {
        let started = Instant::now();
        module_delay(cfg);
        match discovery::discover(
            &domain,
            cfg.forest.as_deref(),
            cfg.dc.as_deref(),
            cfg.nameserver.as_deref(),
        ) {
            Ok(found) => {
                for warning in &found.warnings {
                    run.note(format!("discovery: {warning}"));
                }
                let records = found.record_count();
                run.write_data_file("discovery.json", &found)?;
                run.discovery = Some(found);
                match run.discovery.as_ref().and_then(|d| d.dns_problem()) {
                    Some(problem) => {
                        let error = dns_failure(
                            format!("no Active Directory service records found for '{domain}': {problem}"),
                            explicit_dc,
                        );
                        if plan.discovery {
                            if explicit_dc {
                                module_ok(&mut run.modules, "discovery", started, Some(0));
                            } else {
                                module_failed(
                                    &mut run.modules,
                                    "discovery",
                                    started,
                                    error.clone(),
                                );
                            }
                        }
                        if plan.dns {
                            module_failed(&mut run.modules, "dns", started, error);
                        }
                    }
                    None => {
                        if plan.discovery {
                            module_ok(&mut run.modules, "discovery", started, Some(records));
                        }
                        if plan.dns {
                            let answered = run
                                .discovery
                                .as_ref()
                                .map(|d| d.lookups.iter().filter(|l| l.answered).count())
                                .unwrap_or(0);
                            module_ok(&mut run.modules, "dns", started, Some(answered));
                        }
                    }
                }
            }
            Err(e) => {
                // The module did not run to a result. A controller given
                // explicitly keeps the collection going, but it does not turn
                // a DNS that could not be queried into a discovery.
                let error = dns_failure(e.to_string(), explicit_dc);
                if plan.discovery {
                    module_failed(&mut run.modules, "discovery", started, error.clone());
                }
                if plan.dns {
                    module_failed(&mut run.modules, "dns", started, error);
                }
            }
        }
    }

    if plan.needs_ldap() {
        if let Some((cred, source)) = credentials {
            collect_ldap(run, cfg, plan, scope, cred, *source, prerequisites)?;
        }
    }

    if plan.smb {
        module_delay(cfg);
        run_smb(run, cfg, scope)?;
    }

    Ok(())
}

/// Run an assessment: collect, then write the ingest ZIP or the session
/// archive.
pub(crate) fn run_assessment(cli: &Cli, log: &logging::LogCapture, mode: RunMode) -> Result<u8> {
    let swept = archive::sweep_stale_workspaces();
    if swept > 0 {
        tracing::debug!(count = swept, "removed stale temporary workspaces");
    }
    let cfg = resolve_config(cli)?;
    // A new collection with no module flag is the BloodHound collection. A
    // re-opened session keeps the modules it is given and always writes the
    // session archive: that is what `--session` is for.
    let reopening = cli.session.is_some();
    let plan = if reopening {
        CollectionPlan::from_cli(cli)
    } else {
        CollectionPlan::for_run(cli)
    };
    let output = if mode == RunMode::Bloodhound {
        OutputMode::Ingest
    } else if reopening {
        OutputMode::FullSession
    } else {
        output_mode(cli, &plan, mode)
    };
    let scope = resolve_scope(cli, true)?;
    let output_dir = output_directory(cli)?;
    validate_request(cli, &cfg, &plan)?;
    // A domain controller named on the command line must be in scope before
    // anything is contacted.
    for explicit in [cfg.dc.as_deref(), cfg.dc_ip.as_deref()]
        .into_iter()
        .flatten()
    {
        scope.check(explicit)?;
    }
    if !output_dir.is_dir() {
        return Err(InadError::InvalidInput(format!(
            "--output {} is not a directory",
            output_dir.display()
        )));
    }
    // A re-opened session carries its own target; a new one must name a domain.
    if !reopening {
        let needs_domain = plan.discovery || plan.dns || plan.needs_ldap();
        if needs_domain
            && cfg
                .domain
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(InadError::MissingValue(
                "--domain is required (or --dc / --dc-ip with --smb)".to_string(),
            ));
        }
        if !needs_domain && cfg.dc.is_none() && cfg.dc_ip.is_none() {
            return Err(InadError::MissingValue(
                "--smb needs a --domain, a --dc or a --dc-ip".to_string(),
            ));
        }
    }

    if cli.dry_run {
        let package = match output {
            OutputMode::Ingest => {
                "BloodHound CE ingest ZIP (inAD-BloodHound-<domain>-<id>.zip); --full-session \
                 writes the session archive instead"
            }
            OutputMode::FullSession => "full session archive (INAD-Session-<domain>-<id>.zip)",
        };
        let preview = scope::DryRunPreview::build(
            &cfg,
            &plan,
            &scope,
            &output_dir,
            cfg.format.as_str(),
            package,
        );
        if cli.format == Some(OutputFormat::Json) {
            print_json(&preview)?;
        } else {
            println!("{}", preview.render_text());
        }
        return Ok(EXIT_OK);
    }

    if let Some(source) = &cli.session {
        return reopen_session(cli, log, &cfg, &plan, &scope, source, output_dir);
    }

    // Credentials are resolved before any session is created.
    let credentials = if plan.needs_ldap() {
        Some(resolve_credentials(cli)?)
    } else {
        None
    };

    let domain = cfg
        .domain
        .clone()
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_default();
    let mut requested: Vec<String> = plan
        .enabled_modules()
        .iter()
        .map(|s| s.to_string())
        .collect();
    requested.extend(plan.not_implemented.iter().map(|s| s.to_string()));
    let store = match open_store() {
        Ok(store) => Some(store),
        Err(e) => {
            tracing::warn!(error = %e, "the session database is unavailable; the session is not recorded");
            None
        }
    };
    let session_id = match &store {
        Some(store) => {
            store.create(&domain, &requested, true, &output_dir.display().to_string())?
        }
        None => uuid::Uuid::new_v4().to_string(),
    };
    let ws = archive::Workspace::new()?;
    let mut run = SessionRun::new(
        ws,
        output_dir,
        output,
        &session_id,
        &domain,
        requested,
        &scope,
        &cfg,
        log,
    )?;
    if let Err(e) = collect(&mut run, cli, &cfg, &plan, &scope, credentials.as_ref()) {
        // Writing into the workspace failed. Every module without an outcome
        // gets that reason; the package is still attempted so the operator
        // receives whatever exists.
        tracing::error!(error = %e, "collection stopped early");
        run.note(format!("collection stopped early: {e}"));
        for name in plan.enabled_modules() {
            if !run.modules.modules.iter().any(|m| m.module == *name) {
                module_failed(&mut run.modules, name, Instant::now(), module_failure(&e));
            }
        }
    }
    // A requested module without a recorded outcome never ran.
    for name in plan.enabled_modules() {
        if !run.modules.modules.iter().any(|m| m.module == *name) {
            not_run(&mut run.modules, name);
        }
    }
    match finish(run, store.as_ref(), cli, interrupted()) {
        Ok(code) => Ok(code),
        Err(e) => {
            record_unarchived(&store, &session_id, &e);
            Err(e)
        }
    }
}

/// Mark a session in the database as failed when its package could not be
/// written.
fn record_unarchived(store: &Option<storage::SessionStore>, session_id: &str, error: &InadError) {
    if let Some(store) = store {
        let _ = store.finish(
            session_id,
            storage::SessionStatus::Failed,
            Some(&format!("no archive was written: {error}")),
        );
    }
}

/// `--session <id|zip>`: rebuild the analysis over an existing session and
/// write a new archive from it.
fn reopen_session(
    cli: &Cli,
    log: &logging::LogCapture,
    cfg: &Config,
    plan: &CollectionPlan,
    scope: &scope::Scope,
    source: &str,
    output_dir: PathBuf,
) -> Result<u8> {
    let path = session::resolve(source)?;
    let loaded = session::load(&path)?;
    if !loaded.intact() {
        return Err(InadError::Export(format!(
            "{} failed verification and will not be re-opened: {}",
            path.display(),
            loaded
                .verification
                .problems
                .iter()
                .chain(&loaded.verification.missing)
                .chain(&loaded.verification.missing_from_archive)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    let store = match open_store() {
        Ok(store) => Some(store),
        Err(e) => {
            tracing::warn!(error = %e, "the session database is unavailable; the session is not recorded");
            None
        }
    };
    let mut requested: Vec<String> = plan
        .enabled_modules()
        .iter()
        .map(|s| s.to_string())
        .collect();
    if requested.is_empty() {
        requested = vec!["analysis".to_string()];
    }
    let session_id = match &store {
        Some(store) => store.create(
            &loaded.session.domain,
            &requested,
            true,
            &output_dir.display().to_string(),
        )?,
        None => uuid::Uuid::new_v4().to_string(),
    };
    let ws = archive::Workspace::new()?;
    let mut run = SessionRun::new(
        ws,
        output_dir,
        OutputMode::FullSession,
        &session_id,
        &loaded.session.domain,
        requested,
        scope,
        cfg,
        log,
    )?;
    run.session.notes = vec![
        format!("re-opened from {}", path.display()),
        format!("source session {}", loaded.session.session_id),
        format!("command: {}", sanitized_command()),
    ];
    run.target = loaded.target.clone();
    run.target.scope = scope_info(scope);
    run.snapshot = loaded.snapshot.clone();
    run.discovery = archive::read_entry(&path, "data/discovery.json")
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    // The stored outcome of every module stays visible; the analysis modules
    // are re-run below and get a fresh result.
    for status in &loaded.collection.modules {
        run.modules.set(status.clone());
    }
    let collected = (|| -> Result<()> {
        run_analysis(&mut run, plan, true)?;
        run_bloodhound(&mut run)?;
        for file in &loaded.files {
            if file.starts_with("data/") && !run.data_files.contains(file) {
                let bytes = archive::read_entry(&path, file)?;
                run.ws.write(file, &bytes)?;
                run.data_files.push(file.clone());
            }
        }
        Ok(())
    })();
    if let Err(e) = collected {
        record_unarchived(&store, &session_id, &e);
        return Err(e);
    }
    finish(run, store.as_ref(), cli, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap::LdapError;

    fn found(dcs: &[&str]) -> discovery::DiscoveryResult {
        discovery::DiscoveryResult {
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
            domain: "x.corp".to_string(),
            forest: None,
            configured_dc: None,
            ldap_dcs: dcs.iter().map(|d| format!("{d}:389")).collect(),
            kdcs: vec![],
            global_catalogs: vec![],
            kpasswd_servers: vec![],
            msdcs_ldap_dcs: vec![],
            host_records: vec![],
            srv_records: discovery::SrvRecordSet::default(),
            lookups: vec![],
            warnings: vec![],
        }
    }

    #[test]
    fn sanitize_args_removes_passwords() {
        let line = sanitize_args([
            "inad",
            "--domain",
            "X.CORP",
            "--password",
            "hunter2",
            "--password=hunter3",
            "--username",
            "operator",
        ]);
        assert!(!line.contains("hunter2"));
        assert!(!line.contains("hunter3"));
        assert!(line.contains("--password [REDACTED]"));
        assert!(line.contains("--password=[REDACTED]"));
        assert!(line.contains("operator"));
        // A password given last is redacted as well.
        let line = sanitize_args(["inad", "--password", "last"]);
        assert_eq!(line, "inad --password [REDACTED]");
    }

    #[test]
    fn archive_name_must_stay_inside_the_output_directory() {
        assert!(validate_archive_name("session.zip").is_ok());
        for bad in [
            "../session.zip",
            "dir/session.zip",
            "C:\\x.zip",
            ".hidden.zip",
            "session.txt",
        ] {
            assert!(validate_archive_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn failure_stage_names_the_ldap_step() {
        let cases = [
            (
                LdapError::Dns {
                    host: "dc01.x.corp".into(),
                    reason: "NXDOMAIN".into(),
                },
                "dns-resolution",
            ),
            (
                LdapError::Tcp {
                    attempts: 3,
                    reasons: "timed out".into(),
                },
                "tcp-connect",
            ),
            (
                LdapError::Tls {
                    transport: "StartTLS",
                    host: "dc01".into(),
                    reason: "x".into(),
                },
                "tls",
            ),
            (LdapError::TlsSetup("bad CA".into()), "tls"),
            (
                LdapError::Bind {
                    bind_dn: "u@x".into(),
                    reason: "invalid credentials (49)".into(),
                },
                "authentication",
            ),
            (
                LdapError::Operation {
                    operation: "search",
                    code: 50,
                    reason: "insufficient access".into(),
                    detail: String::new(),
                },
                "permissions",
            ),
            (
                LdapError::Operation {
                    operation: "search",
                    code: 32,
                    reason: "no such object".into(),
                    detail: String::new(),
                },
                "query",
            ),
            (
                LdapError::Timeout {
                    operation: "search",
                    seconds: 30,
                },
                "timeout",
            ),
        ];
        for (error, stage) in cases {
            let info = failure_of(&InadError::Ldap(error));
            assert_eq!(info.stage, stage);
            assert!(!info.hint.is_empty(), "{stage}");
        }
        assert_eq!(failure_of(&InadError::Dns("x".into())).stage, "dns");
        assert_eq!(
            failure_of(&InadError::ScopeViolation("x".into())).stage,
            "scope"
        );
        assert_eq!(failure_of(&InadError::Export("x".into())).stage, "export");
        assert_eq!(failure_of(&InadError::Config("x".into())).stage, "internal");
        assert_eq!(
            failure_of(&InadError::Credential("x".into())).stage,
            "authentication"
        );
        assert_eq!(
            failure_of(&InadError::Io(std::io::Error::other("x"))).stage,
            "io"
        );
    }

    #[test]
    fn run_module_records_success_and_failure() {
        let mut status = CollectionStatus::default();
        let value = run_module(&mut status, "users", || Ok::<_, InadError>(vec![1, 2]));
        assert_eq!(value, Some(vec![1, 2]));
        set_objects(&mut status, "users", 2);
        let gone = run_module(&mut status, "groups", || {
            Err::<Vec<u8>, _>(InadError::Dns("no answer".into()))
        });
        assert!(gone.is_none());
        assert_eq!(status.modules.len(), 2);
        assert_eq!(status.modules[0].status, "succeeded");
        assert_eq!(status.modules[0].objects, Some(2));
        assert_eq!(status.modules[1].status, "failed");
        assert_eq!(
            status.modules[1].error.as_ref().map(|e| e.stage.as_str()),
            Some("dns")
        );
        assert!(!status.modules[1].error.as_ref().unwrap().hint.is_empty());
        // A second outcome for the same module replaces the first.
        run_module(&mut status, "users", || Ok::<_, InadError>(0));
        assert_eq!(status.modules.len(), 2);
        assert_eq!(status.modules[0].objects, None);
    }

    #[test]
    fn unsupported_authentication_is_refused_wherever_it_is_set() {
        let cli = Cli::try_parse_from(["inad", "--domain", "X", "--users"]).unwrap();
        let plan = CollectionPlan::from_cli(&cli);
        let check = |cfg: Config| validate_request(&cli, &cfg, &plan).map_err(|e| e.to_string());
        let with_auth = |auth: &str, use_ldaps: bool| Config {
            auth: Some(auth.to_string()),
            use_ldaps,
            ..Default::default()
        };
        assert!(check(Config::default()).is_ok());
        // A profile is held to the same rules as the command line.
        let refused = |cfg: Config| check(cfg).expect_err("must be refused");
        assert!(refused(Config {
            use_kerberos: true,
            ..Default::default()
        })
        .contains("Kerberos"));
        assert!(refused(with_auth("Kerberos", false)).contains("not implemented"));
        assert!(refused(Config {
            use_ntlm: true,
            ..Default::default()
        })
        .contains("NTLM"));
        assert!(refused(with_auth("ntlm", false)).contains("NTLM"));
        // The implemented method, by any of its names.
        for name in ["ldap", "simple", "simple-bind", ""] {
            assert!(check(with_auth(name, true)).is_ok(), "{name}");
        }
        assert!(refused(with_auth("certificate", false)).contains("--auth certificate"));
    }

    #[test]
    fn exit_codes_follow_status_and_interrupt() {
        assert_eq!(exit_code_for("completed", false), EXIT_OK);
        assert_eq!(exit_code_for("partial", false), EXIT_PARTIAL);
        assert_eq!(exit_code_for("failed", false), EXIT_FAILED);
        assert_eq!(exit_code_for("completed", true), EXIT_INTERRUPTED);
        assert_eq!(exit_code_for("partial", true), EXIT_INTERRUPTED);
        assert_eq!(exit_code_for("failed", true), EXIT_INTERRUPTED);
    }

    #[test]
    fn dc_choice_prefers_explicit_configuration() {
        let mut cfg = Config {
            dc: Some("dc01.x.corp".into()),
            dc_ip: Some("10.0.0.5".into()),
            ..Default::default()
        };
        let found = found(&["dc02.x.corp", "dc03.x.corp"]);
        let choice = select_dc(&cfg, Some(&found), true).unwrap();
        assert_eq!(choice.host, "dc01.x.corp");
        assert_eq!(choice.ip, Some("10.0.0.5".parse().unwrap()));
        assert_eq!(choice.source, "--dc");

        cfg.dc = None;
        let choice = select_dc(&cfg, Some(&found), true).unwrap();
        assert_eq!(choice.host, "10.0.0.5");
        assert_eq!(choice.source, "--dc-ip");

        // Nothing configured and discovery may not add hosts.
        cfg.dc_ip = None;
        assert!(select_dc(&cfg, Some(&found), true).is_none());

        let choice = select_dc(&cfg, Some(&found), false).unwrap();
        assert_eq!(choice.host, "dc02.x.corp");
        assert_eq!(choice.port, Some(389));
        assert_eq!(choice.source, "DNS SRV record");
        assert!(select_dc(&cfg, None, false).is_none());
    }

    #[test]
    fn split_endpoint_handles_ports_and_bare_hosts() {
        assert_eq!(
            split_endpoint("dc01.x.corp:389"),
            ("dc01.x.corp".to_string(), 389)
        );
        assert_eq!(
            split_endpoint("dc01.x.corp.:3268"),
            ("dc01.x.corp".to_string(), 3268)
        );
        assert_eq!(
            split_endpoint("dc01.x.corp"),
            ("dc01.x.corp".to_string(), 389)
        );
        assert_eq!(
            split_endpoint("2001:db8::1"),
            ("2001:db8::1".to_string(), 389)
        );
    }

    #[test]
    fn ldap_port_rules() {
        let mut cfg = Config::default();
        let from_dns = DcChoice {
            host: "dc01.x.corp".into(),
            ip: None,
            port: Some(389),
            source: "DNS SRV record",
        };
        assert_eq!(ldap_port(&cfg, &from_dns), Some(389));
        cfg.use_ldaps = true;
        assert_eq!(ldap_port(&cfg, &from_dns), Some(636));
        cfg.use_ldaps = false;
        cfg.dc = Some("dc01.x.corp".into());
        // A configured DC uses the transport's well-known port.
        assert_eq!(ldap_port(&cfg, &from_dns), None);
        cfg.port = Some(3268);
        assert_eq!(ldap_port(&cfg, &from_dns), Some(3268));
        assert_eq!(ldap_transport(&Config::default()), Transport::StartTls);
    }

    #[test]
    fn modules_that_never_ran_or_do_not_exist_are_never_success() {
        let mut status = CollectionStatus::default();
        not_run(&mut status, "users");
        module_not_implemented(&mut status, "rpc");
        status.refresh();
        assert_eq!(status.status, "failed");
        assert_eq!(
            status.modules[0].error.as_ref().unwrap().stage,
            "interrupted"
        );
        assert_eq!(status.modules[1].status, "not-implemented");
        assert_eq!(status.summary.get("not-implemented_modules"), Some(&1));
    }

    #[test]
    fn requested_and_implied_modules_are_classified() {
        assert!(module_needs_ldap("users"));
        assert!(module_needs_ldap("attack-paths"));
        assert!(!module_needs_ldap("dns"));
        assert!(!module_needs_ldap("smb"));
        assert!(!module_needs_ldap("discovery"));
    }
}
