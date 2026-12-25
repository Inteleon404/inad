//! CLI argument definitions for inAD.
//!
//! This module defines the complete command-line surface described in the
//! inAD specification: global target/auth/collection/performance/output/safety
//! arguments, plus the `profile`, `session`, `doctor`, `analyze`, `export`, and
//! `report` subcommands.
//!
//! Design notes:
//! - Read-only mode is the default; `--read-only` is accepted for explicitness
//!   but the engine starts in read-only unless a future write-capable flag is set.
//! - Password sources are mutually advisory: the credential manager picks the
//!   most secure available source (prompt > env > file > inline).
//! - Only collection flags present on the command line enable modules; `--all`
//!   expands to every supported collector.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

/// inAD - Active Directory Intelligence Framework.
///
/// One CLI. One target configuration. Every supported AD assessment module.
#[derive(Debug, Parser)]
#[command(
    name = "inad",
    bin_name = "inad",
    version,
    about = "inAD - Active Directory Intelligence Framework",
    long_about = "inAD - Active Directory Intelligence Framework\n\n\
                  Beyond the Directory. Into the Infrastructure.\n\n\
                  One CLI. One target configuration. Every supported AD assessment module."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<SubCommand>,

    // ===== Target Arguments =====
    /// Target AD domain (e.g. MILLENNIUM.CORP)
    #[arg(long, global = true, help_heading = "Target")]
    pub domain: Option<String>,

    /// Domain Controller hostname (also the name checked against the TLS certificate)
    #[arg(long, global = true, help_heading = "Target")]
    pub dc: Option<String>,

    /// Domain Controller IP address
    #[arg(long, global = true, help_heading = "Target")]
    pub dc_ip: Option<String>,

    /// Target forest
    #[arg(long, global = true, help_heading = "Target")]
    pub forest: Option<String>,

    /// Authentication username (e.g. operator@MILLENNIUM.CORP)
    #[arg(long, global = true, help_heading = "Target")]
    pub username: Option<String>,

    /// Authentication password (use sparingly; prefer --password-prompt)
    #[arg(long, global = true, help_heading = "Target")]
    pub password: Option<String>,

    /// Prompt for password interactively (recommended)
    #[arg(long, global = true, help_heading = "Target")]
    pub password_prompt: bool,

    /// Read password from the named environment variable
    #[arg(long, global = true, help_heading = "Target", value_name = "VAR")]
    pub password_env: Option<String>,

    /// Path to a protected credential file
    #[arg(long, global = true, help_heading = "Target")]
    pub credential_file: Option<PathBuf>,

    /// DNS server address (overrides system resolver)
    #[arg(long, global = true, help_heading = "Target")]
    pub nameserver: Option<String>,

    /// Override service port where supported
    #[arg(long, global = true, help_heading = "Target")]
    pub port: Option<u16>,

    // ===== Authentication Arguments =====
    /// Authentication method
    #[arg(long, global = true, help_heading = "Authentication")]
    pub auth: Option<String>,

    /// Kerberos authentication (not implemented; rejected with an explanation)
    #[arg(long, global = true, help_heading = "Authentication")]
    pub use_kerberos: bool,

    /// Accept a plaintext LDAP connection (StartTLS is tried first; a password is never sent in plaintext unless this is set)
    #[arg(long, global = true, help_heading = "Authentication")]
    pub use_ldap: bool,

    /// Use LDAPS on port 636
    #[arg(long, global = true, help_heading = "Authentication")]
    pub use_ldaps: bool,

    /// NTLM authentication (not implemented; rejected with an explanation)
    #[arg(long, global = true, help_heading = "Authentication")]
    pub use_ntlm: bool,

    /// Kerberos credential cache path
    #[arg(long, global = true, help_heading = "Authentication")]
    pub ccache: Option<PathBuf>,

    /// Kerberos keytab path
    #[arg(long, global = true, help_heading = "Authentication")]
    pub keytab: Option<PathBuf>,

    /// Bind anonymously instead of using credentials
    #[arg(long, global = true, help_heading = "Authentication")]
    pub no_pass: bool,

    /// Verify the TLS certificate (the default; kept for compatibility)
    #[arg(long, global = true, help_heading = "Authentication")]
    pub tls_verify: bool,

    /// Disable TLS certificate verification (insecure)
    #[arg(long, global = true, help_heading = "Authentication")]
    pub tls_no_verify: bool,

    /// Custom CA certificate path
    #[arg(long, global = true, help_heading = "Authentication")]
    pub tls_ca: Option<PathBuf>,

    // ===== Collection Arguments =====
    /// Run every implemented assessment module (never rpc or shares)
    #[arg(long, global = true, help_heading = "Collection")]
    pub all: bool,

    /// Domain and infrastructure discovery
    #[arg(long, global = true, help_heading = "Collection")]
    pub discovery: bool,

    /// DNS assessment
    #[arg(long, global = true, help_heading = "Collection")]
    pub dns: bool,

    /// LDAP enumeration
    #[arg(long, global = true, help_heading = "Collection")]
    pub ldap: bool,

    /// Kerberos configuration analysis
    #[arg(long, global = true, help_heading = "Collection")]
    pub kerberos: bool,

    /// AD CS assessment
    #[arg(long, global = true, help_heading = "Collection")]
    pub adcs: bool,

    /// SMB/RPC port reachability on in-scope hosts (TCP connect only)
    #[arg(long, global = true, help_heading = "Collection")]
    pub smb: bool,

    /// RPC enumeration (not implemented; reported as such)
    #[arg(long, global = true, help_heading = "Collection")]
    pub rpc: bool,

    /// Trust analysis
    #[arg(long, global = true, help_heading = "Collection")]
    pub trusts: bool,

    /// ACL and permission analysis
    #[arg(long, global = true, help_heading = "Collection")]
    pub acl: bool,

    /// Group Policy analysis
    #[arg(long, global = true, help_heading = "Collection")]
    pub gpo: bool,

    /// User inventory
    #[arg(long, global = true, help_heading = "Collection")]
    pub users: bool,

    /// Group inventory
    #[arg(long, global = true, help_heading = "Collection")]
    pub groups: bool,

    /// Computer inventory
    #[arg(long, global = true, help_heading = "Collection")]
    pub computers: bool,

    /// SPN inventory
    #[arg(long, global = true, help_heading = "Collection")]
    pub spns: bool,

    /// Share inventory (not implemented; reported as such)
    #[arg(long, global = true, help_heading = "Collection")]
    pub shares: bool,

    /// Organizational Unit inventory
    #[arg(long, global = true, help_heading = "Collection")]
    pub ous: bool,

    /// Container inventory
    #[arg(long, global = true, help_heading = "Collection")]
    pub containers: bool,

    /// Analyze collected data
    #[arg(long, global = true, help_heading = "Collection")]
    pub analyze: bool,

    /// Build potential attack paths
    #[arg(long, global = true, help_heading = "Collection")]
    pub attack_paths: bool,

    // ===== Performance Arguments =====
    /// Accepted for compatibility; collection uses a single LDAP session
    #[arg(long, global = true, help_heading = "Performance", default_value = "8")]
    pub threads: usize,

    /// Connect and query timeout in seconds
    #[arg(
        long,
        global = true,
        help_heading = "Performance",
        default_value = "10"
    )]
    pub timeout: u64,

    /// Additional connection attempts per TCP connect
    #[arg(long, global = true, help_heading = "Performance", default_value = "2")]
    pub retries: u32,

    /// LDAP paging size (100-1000)
    #[arg(
        long,
        global = true,
        help_heading = "Performance",
        default_value = "1000"
    )]
    pub page_size: usize,

    /// Delay in milliseconds before each module
    #[arg(long, global = true, help_heading = "Performance")]
    pub delay: Option<u64>,

    /// Accepted for compatibility; collection is sequential
    #[arg(long, global = true, help_heading = "Performance")]
    pub no_parallel: bool,

    /// Verbose output
    #[arg(long, short = 'v', global = true, help_heading = "Performance")]
    pub verbose: bool,

    /// Debug logging
    #[arg(long, global = true, help_heading = "Performance")]
    pub debug: bool,

    /// Minimal terminal output
    #[arg(long, short = 'q', global = true, help_heading = "Performance")]
    pub quiet: bool,

    // ===== Output Arguments =====
    /// Directory the session ZIP is written to (default: current directory)
    #[arg(long, global = true, help_heading = "Output")]
    pub output: Option<PathBuf>,

    /// Extra report format inside the ZIP: txt, csv or zip (report.json/.md/.html are always written).
    /// `json` adds nothing to the ZIP but makes session, doctor and --dry-run print JSON instead of text
    #[arg(long, global = true, help_heading = "Output")]
    pub format: Option<OutputFormat>,

    /// Also export the collected data as CSV files
    #[arg(long, global = true, help_heading = "Output")]
    pub export: bool,

    /// Accepted for compatibility; reports are always generated
    #[arg(long, global = true, help_heading = "Output")]
    pub report: bool,

    /// Disable terminal colors
    #[arg(long, global = true, help_heading = "Output")]
    pub no_color: bool,

    /// Accepted for compatibility; the session is always saved as a ZIP
    #[arg(long, global = true, help_heading = "Output")]
    pub save_session: bool,

    /// Re-open an existing session (session id or ZIP path) instead of collecting
    #[arg(long, global = true, help_heading = "Output")]
    pub session: Option<String>,

    /// Export BloodHound CE compatible data into the archive
    #[arg(long, global = true, help_heading = "Output")]
    pub bloodhound: bool,

    /// Accepted for compatibility: output is always one ZIP archive
    #[arg(long, global = true, help_heading = "Output")]
    pub zip: bool,

    /// Archive file name (default INAD-Session-DOMAIN-id.zip)
    #[arg(long, global = true, help_heading = "Output")]
    pub zip_name: Option<String>,

    /// Accepted for compatibility: the collected data is always included
    #[arg(long, global = true, help_heading = "Output")]
    pub zip_include_raw: bool,

    // ===== Safety Arguments =====
    /// Scope configuration file
    #[arg(long, global = true, help_heading = "Safety")]
    pub scope: Option<PathBuf>,

    /// Explicit target allowlist
    #[arg(long, global = true, help_heading = "Safety", num_args = 1..)]
    pub allowlist: Option<Vec<String>>,

    /// Exclude specified targets
    #[arg(long, global = true, help_heading = "Safety", num_args = 1..)]
    pub exclude: Option<Vec<String>>,

    /// Preview planned operations without executing them
    #[arg(long, global = true, help_heading = "Safety")]
    pub dry_run: bool,

    /// Read-only assessment mode (default)
    #[arg(long, global = true, help_heading = "Safety")]
    pub read_only: bool,

    /// Never use discovered hosts: only --dc / --dc-ip are contacted
    #[arg(long, global = true, help_heading = "Safety")]
    pub no_auto_scope: bool,

    // ===== Profile selection =====
    /// Use a saved target profile
    #[arg(long, global = true, help_heading = "Profiles")]
    pub profile: Option<String>,
}

/// Output formats supported by the export and report engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Json,
    Csv,
    Txt,
    Html,
    Markdown,
    Zip,
}

impl std::fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            OutputFormat::Json => "json",
            OutputFormat::Csv => "csv",
            OutputFormat::Txt => "txt",
            OutputFormat::Html => "html",
            OutputFormat::Markdown => "markdown",
            OutputFormat::Zip => "zip",
        };
        f.write_str(s)
    }
}

/// Top-level subcommands beyond the default assessment invocation.
#[derive(Debug, Clone, Subcommand)]
pub enum SubCommand {
    /// Manage saved target profiles
    #[command(subcommand)]
    Profile(ProfileAction),

    /// Manage saved assessment sessions (ZIP archives)
    #[command(subcommand)]
    Session(SessionAction),

    /// Run environment and connectivity diagnostics
    Doctor(DoctorArgs),

    /// Re-run the analysis over a saved session
    Analyze(AnalyzeArgs),

    /// Export a saved session's data (writes a new ZIP, or prints to stdout)
    Export(ExportArgs),

    /// Regenerate the report of a saved session (writes a new ZIP, or prints to stdout)
    Report(ReportArgs),
}

/// `inad profile` sub-actions.
#[derive(Debug, Clone, Subcommand)]
pub enum ProfileAction {
    /// Create a new profile from the current target configuration
    Create {
        /// Profile name
        name: String,
        /// Optional description
        #[arg(long)]
        description: Option<String>,
    },
    /// List all saved profiles
    List,
    /// Show details of a named profile
    Show { name: String },
    /// Delete a named profile
    Delete { name: String },
}

/// `inad session` sub-actions.
#[derive(Debug, Clone, Subcommand)]
pub enum SessionAction {
    /// List all saved sessions
    List,
    /// Show details of a session
    Show { session_id: String },
    /// Compare two sessions
    Compare {
        session_a: String,
        session_b: String,
    },
    /// Verify a session archive (integrity, required files, JSON)
    Validate { target: String },
    /// Extract a session archive into a directory
    Export {
        target: String,
        /// Directory to extract into (must not contain the files already)
        #[arg(long)]
        to: Option<PathBuf>,
    },
}

/// `inad doctor` arguments.
#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Target domain
    #[arg(long)]
    pub domain: Option<String>,
    /// Domain controller hostname
    #[arg(long)]
    pub dc: Option<String>,
    /// Domain controller IP address
    #[arg(long)]
    pub dc_ip: Option<String>,
    /// Skip network probes
    #[arg(long)]
    pub offline: bool,
}

/// `inad analyze` arguments.
#[derive(Debug, Clone, Args)]
pub struct AnalyzeArgs {
    /// Session to analyze: a ZIP path or a session id
    #[arg(long)]
    pub input: String,
    /// Build attack-path analysis
    #[arg(long)]
    pub attack_paths: bool,
    /// Run misconfiguration rules
    #[arg(long)]
    pub misconfigurations: bool,
}

/// `inad export` arguments.
#[derive(Debug, Clone, Args)]
pub struct ExportArgs {
    /// Session ZIP path
    #[arg(long)]
    pub input: Option<PathBuf>,
    /// Alternatively: a session ID to resolve from the session database
    #[arg(long)]
    pub session: Option<String>,
    /// Export format (csv writes inventory tables, json dumps the data, txt prints inventories)
    #[arg(long, value_enum, default_value = "json")]
    pub format: OutputFormat,
    /// Export BloodHound CE compatible data
    #[arg(long)]
    pub bloodhound: bool,
    /// Name of the ZIP to write (default inAD-Export-DOMAIN-id.zip)
    #[arg(long)]
    pub to: Option<PathBuf>,
    /// Print to stdout instead of writing a ZIP
    #[arg(long)]
    pub stdout: bool,
}

/// `inad report` arguments.
#[derive(Debug, Clone, Args)]
pub struct ReportArgs {
    /// Session ZIP path
    #[arg(long)]
    pub input: Option<PathBuf>,
    /// Alternatively: a session ID to resolve from the session database
    #[arg(long)]
    pub session: Option<String>,
    /// Report format
    #[arg(long, value_enum, default_value = "html")]
    pub format: OutputFormat,
    /// Name of the ZIP to write (default inAD-Report-DOMAIN-id.zip)
    #[arg(long)]
    pub to: Option<PathBuf>,
    /// Print the report to stdout instead of writing a ZIP
    #[arg(long)]
    pub stdout: bool,
}

/// Resolved collection plan derived from CLI flags.
///
/// `--all` expands to every supported module; otherwise only the modules whose
/// flags were explicitly set are included.
#[derive(Debug, Clone, Default)]
pub struct CollectionPlan {
    /// Modules that were requested but are not implemented in this version.
    pub not_implemented: Vec<&'static str>,
    pub discovery: bool,
    pub dns: bool,
    pub ldap: bool,
    pub kerberos: bool,
    pub adcs: bool,
    pub smb: bool,
    pub rpc: bool,
    pub trusts: bool,
    pub acl: bool,
    pub gpo: bool,
    pub users: bool,
    pub groups: bool,
    pub computers: bool,
    pub spns: bool,
    pub shares: bool,
    pub ous: bool,
    pub containers: bool,
    pub analyze: bool,
    pub attack_paths: bool,
}

impl CollectionPlan {
    /// Build a plan from CLI flags. If `all` is true, every supported module is
    /// enabled. Otherwise only explicitly requested modules are included.
    pub fn from_cli(cli: &Cli) -> Self {
        // Requested but not implemented: reported, never run, never faked.
        let mut not_implemented = Vec::new();
        if cli.rpc {
            not_implemented.push("rpc");
        }
        if cli.shares {
            not_implemented.push("shares");
        }
        if cli.all {
            return Self {
                not_implemented,
                discovery: true,
                dns: true,
                ldap: true,
                kerberos: true,
                adcs: true,
                smb: true,
                // Never a module that is not implemented (rpc, shares).
                rpc: false,
                trusts: true,
                acl: true,
                gpo: true,
                users: true,
                groups: true,
                computers: true,
                spns: true,
                shares: false,
                ous: true,
                containers: true,
                analyze: true,
                attack_paths: true,
            };
        }
        Self {
            not_implemented,
            discovery: cli.discovery,
            dns: cli.dns,
            ldap: cli.ldap,
            kerberos: cli.kerberos,
            adcs: cli.adcs,
            smb: cli.smb,
            // Not implemented: recorded in `not_implemented`, never enabled.
            rpc: false,
            trusts: cli.trusts,
            acl: cli.acl,
            gpo: cli.gpo,
            users: cli.users,
            groups: cli.groups,
            computers: cli.computers,
            spns: cli.spns,
            shares: false,
            ous: cli.ous,
            containers: cli.containers,
            analyze: cli.analyze,
            attack_paths: cli.attack_paths,
        }
    }

    /// Returns true if at least one module is enabled.
    pub fn is_empty(&self) -> bool {
        !(self.discovery
            || self.dns
            || self.ldap
            || self.kerberos
            || self.adcs
            || self.smb
            || self.rpc
            || self.trusts
            || self.acl
            || self.gpo
            || self.users
            || self.groups
            || self.computers
            || self.spns
            || self.shares
            || self.ous
            || self.containers
            || self.analyze
            || self.attack_paths)
    }

    /// Returns the list of enabled module names in canonical order.
    pub fn enabled_modules(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        macro_rules! push_if {
            ($cond:expr, $name:expr) => {
                if $cond {
                    out.push($name);
                }
            };
        }
        push_if!(self.discovery, "discovery");
        push_if!(self.dns, "dns");
        push_if!(self.ldap, "ldap");
        push_if!(self.kerberos, "kerberos");
        push_if!(self.adcs, "adcs");
        push_if!(self.smb, "smb");
        push_if!(self.rpc, "rpc");
        push_if!(self.trusts, "trusts");
        push_if!(self.acl, "acl");
        push_if!(self.gpo, "gpo");
        push_if!(self.users, "users");
        push_if!(self.groups, "groups");
        push_if!(self.computers, "computers");
        push_if!(self.spns, "spns");
        push_if!(self.shares, "shares");
        push_if!(self.ous, "ous");
        push_if!(self.containers, "containers");
        push_if!(self.analyze, "analyze");
        push_if!(self.attack_paths, "attack-paths");
        out
    }

    /// True when something was requested that can actually run.
    pub fn requests_anything(&self) -> bool {
        !self.is_empty() || !self.not_implemented.is_empty()
    }

    /// True if any module requires an LDAP connection.
    pub fn needs_ldap(&self) -> bool {
        self.ldap
            || self.users
            || self.groups
            || self.computers
            || self.ous
            || self.containers
            || self.gpo
            || self.trusts
            || self.spns
            || self.kerberos
            || self.adcs
            || self.acl
            || self.analyze
            || self.attack_paths
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parse_help_does_not_panic() {
        // --help triggers clap's special exit; we only verify the parser is wired.
        let result = Cli::try_parse_from(["inad", "--version"]);
        assert!(result.is_err()); // clap exits with --version
    }

    #[test]
    fn parse_all_flag_expands_plan() {
        let cli = Cli::try_parse_from(["inad", "--domain", "EXAMPLE.CORP", "--all"]).unwrap();
        let plan = CollectionPlan::from_cli(&cli);
        assert!(plan.discovery && plan.dns && plan.ldap && plan.kerberos);
        assert!(plan.adcs && plan.smb && plan.trusts);
        // `--all` never enables a module that is not implemented.
        assert!(!plan.rpc && !plan.shares);
        assert!(plan.acl && plan.gpo && plan.users && plan.groups);
        assert!(plan.computers && plan.spns && plan.analyze);
        assert!(
            plan.not_implemented.is_empty(),
            "`--all` alone requests nothing unimplemented"
        );
        assert!(!plan.is_empty());
    }

    #[test]
    fn parse_individual_modules() {
        let cli = Cli::try_parse_from([
            "inad",
            "--domain",
            "EXAMPLE.CORP",
            "--ldap",
            "--smb",
            "--acl",
        ])
        .unwrap();
        let plan = CollectionPlan::from_cli(&cli);
        assert!(plan.ldap && plan.smb && plan.acl);
        assert!(!plan.dns && !plan.kerberos && !plan.adcs);
    }

    #[test]
    fn empty_plan_detected() {
        let cli = Cli::try_parse_from(["inad", "--domain", "EXAMPLE.CORP"]).unwrap();
        let plan = CollectionPlan::from_cli(&cli);
        assert!(plan.is_empty());
    }

    #[test]
    fn enabled_modules_preserve_order() {
        let cli = Cli::try_parse_from([
            "inad",
            "--domain",
            "EXAMPLE.CORP",
            "--smb",
            "--dns",
            "--ldap",
        ])
        .unwrap();
        let plan = CollectionPlan::from_cli(&cli);
        let names = plan.enabled_modules();
        // Canonical order is dns < ldap < smb regardless of CLI order.
        assert_eq!(names, vec!["dns", "ldap", "smb"]);
    }

    #[test]
    fn parse_profile_subcommand() {
        let cli = Cli::try_parse_from(["inad", "profile", "create", "lab"]).unwrap();
        match cli.command {
            Some(SubCommand::Profile(ProfileAction::Create { name, .. })) => {
                assert_eq!(name, "lab");
            }
            _ => panic!("expected profile create"),
        }
    }

    #[test]
    fn parse_session_compare() {
        let cli = Cli::try_parse_from(["inad", "session", "compare", "a", "b"]).unwrap();
        match cli.command {
            Some(SubCommand::Session(SessionAction::Compare {
                session_a,
                session_b,
            })) => {
                assert_eq!(session_a, "a");
                assert_eq!(session_b, "b");
            }
            _ => panic!("expected session compare"),
        }
    }

    #[test]
    fn format_is_optional() {
        // Without it: text on the terminal, the standard reports in the ZIP.
        let cli = Cli::try_parse_from(["inad", "--domain", "X"]).unwrap();
        assert_eq!(cli.format, None);
        for (word, value) in [
            ("json", OutputFormat::Json),
            ("txt", OutputFormat::Txt),
            ("csv", OutputFormat::Csv),
            ("html", OutputFormat::Html),
            ("markdown", OutputFormat::Markdown),
            ("zip", OutputFormat::Zip),
        ] {
            let cli = Cli::try_parse_from(["inad", "--domain", "X", "--format", word]).unwrap();
            assert_eq!(cli.format, Some(value), "{word}");
        }
        assert!(Cli::try_parse_from(["inad", "--domain", "X", "--format", "xml"]).is_err());
    }

    #[test]
    fn threads_default_is_eight() {
        let cli = Cli::try_parse_from(["inad", "--domain", "X"]).unwrap();
        assert_eq!(cli.threads, 8);
    }

    #[test]
    fn not_implemented_modules_are_reported_not_run() {
        let cli =
            Cli::try_parse_from(["inad", "--domain", "X", "--rpc", "--shares", "--dns"]).unwrap();
        let plan = CollectionPlan::from_cli(&cli);
        assert_eq!(plan.not_implemented, vec!["rpc", "shares"]);
        assert!(!plan.rpc && !plan.shares);
        assert_eq!(plan.enabled_modules(), vec!["dns"]);
        assert!(plan.requests_anything());
    }

    #[test]
    fn tls_no_verify_flag_parses() {
        let cli =
            Cli::try_parse_from(["inad", "--tls-no-verify", "--tls-ca", "/tmp/ca.pem"]).unwrap();
        assert!(cli.tls_no_verify);
        assert_eq!(cli.tls_ca.unwrap().to_str().unwrap(), "/tmp/ca.pem");
    }

    #[test]
    fn session_validate_and_export_parse() {
        let cli = Cli::try_parse_from(["inad", "session", "validate", "abc"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(SubCommand::Session(SessionAction::Validate { .. }))
        ));
        let cli =
            Cli::try_parse_from(["inad", "session", "export", "abc", "--to", "/tmp/out"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(SubCommand::Session(SessionAction::Export { .. }))
        ));
    }

    #[test]
    fn doctor_accepts_dc_ip() {
        let cli = Cli::try_parse_from([
            "inad", "doctor", "--domain", "X.CORP", "--dc-ip", "10.0.0.1",
        ])
        .unwrap();
        match cli.command {
            Some(SubCommand::Doctor(a)) => {
                assert_eq!(a.dc_ip.as_deref(), Some("10.0.0.1"));
                assert_eq!(a.domain.as_deref(), Some("X.CORP"));
            }
            _ => panic!("expected doctor"),
        }
    }
}
