//! CLI argument definitions for inAD.
//!
//! The command line is organised like the framework: every flag sits in one
//! of eight sections, so `--help` reads as a whole and nothing is loose.
//!
//! | Section | Holds |
//! |---|---|
//! | Target | The domain, the controller, the name server, the profile |
//! | Authentication | Who binds, and how the password is given |
//! | Transport | Forcing LDAPS, plaintext or a port; certificate verification |
//! | Collection | The modules |
//! | BloodHound | The BloodHound output |
//! | Output | What is written where, and how much is printed |
//! | Performance | Timeouts, retries, paging |
//! | Safety | Scope and the dry run |
//!
//! Design notes:
//! - Fewer flags, more intelligence: a plain collection writes the
//!   BloodHound CE ingest ZIP; the transport is detected unless it is forced;
//!   the full session archive is opt-in with `--full-session`.
//! - Read-only mode is the only mode.
//! - Password sources are mutually advisory: the credential manager picks the
//!   most secure available source (prompt > env > file > inline).
//! - Flags that are accepted only for compatibility, and options of features
//!   this version does not have, are hidden: the command line keeps working,
//!   the help never promises what does not exist.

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
                  One CLI. One target configuration.\n\
                  A plain collection writes a ZIP that BloodHound CE ingests as it is;\n\
                  --full-session writes the complete session archive instead."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<SubCommand>,

    // ===== Target =====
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

    /// DNS server address (overrides system resolver)
    #[arg(long, global = true, help_heading = "Target")]
    pub nameserver: Option<String>,

    /// Use a saved target profile
    #[arg(long, global = true, help_heading = "Target")]
    pub profile: Option<String>,

    // ===== Authentication =====
    /// Authentication username (e.g. operator@MILLENNIUM.CORP)
    #[arg(long, short = 'u', global = true, help_heading = "Authentication")]
    pub username: Option<String>,

    /// Authentication password (use sparingly; prefer --password-prompt)
    #[arg(long, global = true, help_heading = "Authentication")]
    pub password: Option<String>,

    /// Prompt for password interactively (recommended)
    #[arg(long, global = true, help_heading = "Authentication")]
    pub password_prompt: bool,

    /// Read password from the named environment variable
    #[arg(
        long,
        global = true,
        help_heading = "Authentication",
        value_name = "VAR"
    )]
    pub password_env: Option<String>,

    /// Path to a protected credential file
    #[arg(long, global = true, help_heading = "Authentication")]
    pub credential_file: Option<PathBuf>,

    /// Bind anonymously instead of using credentials
    #[arg(long, global = true, help_heading = "Authentication")]
    pub no_pass: bool,

    /// Authentication method (the one implemented is a simple bind)
    #[arg(long, global = true, help_heading = "Authentication")]
    pub auth: Option<String>,

    /// Kerberos authentication (not implemented; rejected with an explanation)
    #[arg(long, global = true, hide = true)]
    pub use_kerberos: bool,

    /// NTLM authentication (not implemented; rejected with an explanation)
    #[arg(long, global = true, hide = true)]
    pub use_ntlm: bool,

    /// Kerberos credential cache path (not implemented; rejected with an explanation)
    #[arg(long, global = true, hide = true)]
    pub ccache: Option<PathBuf>,

    /// Kerberos keytab path (not implemented; rejected with an explanation)
    #[arg(long, global = true, hide = true)]
    pub keytab: Option<PathBuf>,

    // ===== Transport =====
    /// Use LDAPS on port 636
    #[arg(long, global = true, help_heading = "Transport")]
    pub use_ldaps: bool,

    /// Accept a plaintext LDAP connection (a password is never sent in plaintext unless this is set)
    #[arg(long, global = true, help_heading = "Transport")]
    pub use_ldap: bool,

    /// Use this port; without it the transport is detected: LDAPS 636, global catalog over TLS 3269, StartTLS 389, global catalog 3268
    #[arg(long, global = true, help_heading = "Transport")]
    pub port: Option<u16>,

    /// Custom CA certificate path
    #[arg(long, global = true, help_heading = "Transport")]
    pub tls_ca: Option<PathBuf>,

    /// Disable TLS certificate verification (insecure)
    #[arg(long, global = true, help_heading = "Transport")]
    pub tls_no_verify: bool,

    /// Verify the TLS certificate (the default; kept for compatibility)
    #[arg(long, global = true, hide = true)]
    pub tls_verify: bool,

    // ===== Collection =====
    /// Run every implemented assessment module (never rpc or shares); implies --full-session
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

    /// RPC enumeration (not implemented; reported as such)
    #[arg(long, global = true, hide = true)]
    pub rpc: bool,

    /// Share inventory (not implemented; reported as such)
    #[arg(long, global = true, hide = true)]
    pub shares: bool,

    // ===== BloodHound =====
    /// BloodHound CE output (the default): collect what its files need and write a ZIP that CE ingests as it is
    #[arg(long, global = true, help_heading = "BloodHound")]
    pub bloodhound: bool,

    // ===== Output =====
    /// Directory the ZIP is written to (default: current directory)
    #[arg(long, global = true, help_heading = "Output")]
    pub output: Option<PathBuf>,

    /// Write the full session ZIP (collected data, reports, logs, manifest) instead of the ingest-ready BloodHound ZIP. Implied by --all, --export, --format csv|txt, --kerberos, --adcs, --acl, --spns, --analyze, --attack-paths, --discovery, --dns and --smb
    #[arg(long, global = true, help_heading = "Output")]
    pub full_session: bool,

    /// Extra report inside the session ZIP (--full-session): txt or csv; report.json/.md/.html are always written.
    /// `json` adds nothing to the ZIP but makes session, doctor and --dry-run print JSON instead of text
    #[arg(long, global = true, help_heading = "Output")]
    pub format: Option<OutputFormat>,

    /// Also write the collected data as CSV files (implies --full-session)
    #[arg(long, global = true, help_heading = "Output")]
    pub export: bool,

    /// Name of the ZIP (default inAD-BloodHound-DOMAIN-id.zip, or INAD-Session-DOMAIN-id.zip with --full-session)
    #[arg(long, global = true, help_heading = "Output")]
    pub zip_name: Option<String>,

    /// Disable terminal colors
    #[arg(long, global = true, help_heading = "Output")]
    pub no_color: bool,

    /// Re-open an existing session (session id or ZIP path) instead of collecting
    #[arg(long, global = true, help_heading = "Output")]
    pub session: Option<String>,

    /// Verbose output
    #[arg(long, short = 'v', global = true, help_heading = "Output")]
    pub verbose: bool,

    /// Debug logging
    #[arg(long, global = true, help_heading = "Output")]
    pub debug: bool,

    /// Minimal terminal output
    #[arg(long, short = 'q', global = true, help_heading = "Output")]
    pub quiet: bool,

    /// Accepted for compatibility; reports are always generated
    #[arg(long, global = true, hide = true)]
    pub report: bool,

    /// Accepted for compatibility; a full session is always saved as a ZIP
    #[arg(long, global = true, hide = true)]
    pub save_session: bool,

    /// Accepted for compatibility; output is always one ZIP archive
    #[arg(long, global = true, hide = true)]
    pub zip: bool,

    /// Accepted for compatibility; the collected data is always included
    #[arg(long, global = true, hide = true)]
    pub zip_include_raw: bool,

    // ===== Performance =====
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

    /// Accepted for compatibility; collection uses a single LDAP session
    #[arg(long, global = true, hide = true, default_value = "8")]
    pub threads: usize,

    /// Accepted for compatibility; collection is sequential
    #[arg(long, global = true, hide = true)]
    pub no_parallel: bool,

    // ===== Safety =====
    /// Scope configuration file
    #[arg(long, global = true, help_heading = "Safety")]
    pub scope: Option<PathBuf>,

    /// Explicit target allowlist
    #[arg(long, global = true, help_heading = "Safety", num_args = 1..)]
    pub allowlist: Option<Vec<String>>,

    /// Exclude specified targets
    #[arg(long, global = true, help_heading = "Safety", num_args = 1..)]
    pub exclude: Option<Vec<String>>,

    /// Never use discovered hosts: only --dc / --dc-ip are contacted
    #[arg(long, global = true, help_heading = "Safety")]
    pub no_auto_scope: bool,

    /// Preview planned operations without executing them
    #[arg(long, global = true, help_heading = "Safety")]
    pub dry_run: bool,

    /// Read-only assessment mode (the only mode)
    #[arg(long, global = true, hide = true)]
    pub read_only: bool,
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

    /// Collect for BloodHound CE, or rebuild its ingest ZIP from a saved session
    Bloodhound(BloodhoundArgs),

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

/// `inad bloodhound` arguments.
#[derive(Debug, Clone, Args)]
pub struct BloodhoundArgs {
    /// Build the ingest ZIP from an existing session (a ZIP path or a session id) instead of collecting; no domain controller is contacted
    #[arg(long, value_name = "ZIP|ID")]
    pub from_session: Option<String>,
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
    /// The AD CS assessment, as asked for with `--adcs`. The authorities and
    /// templates are collected whenever `adcs` is set; the assessment only
    /// when this is.
    pub assess_adcs: bool,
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
                assess_adcs: true,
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
            assess_adcs: cli.adcs,
        }
    }

    /// What a plain collection gathers: everything the nine BloodHound CE
    /// files need, and nothing that only the session archive holds.
    pub fn bloodhound() -> Self {
        Self {
            not_implemented: Vec::new(),
            discovery: false,
            dns: false,
            ldap: true,
            kerberos: false,
            // The authorities and templates, for the two certificate files.
            adcs: true,
            smb: false,
            rpc: false,
            trusts: true,
            acl: false,
            gpo: true,
            users: true,
            groups: true,
            computers: true,
            spns: false,
            shares: false,
            ous: true,
            containers: true,
            analyze: false,
            attack_paths: false,
            assess_adcs: false,
        }
    }

    /// The plan of a run: what the flags ask for, or the BloodHound
    /// collection when no module was requested.
    pub fn for_run(cli: &Cli) -> Self {
        let plan = Self::from_cli(cli);
        if !plan.is_empty() {
            return plan;
        }
        let mut default = Self::bloodhound();
        default.not_implemented = plan.not_implemented;
        default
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

impl Cli {
    /// The flags that ask for something only the session archive holds - an
    /// analysis, the DNS, discovery or SMB assessment, the AD CS assessment,
    /// CSV or text reports - in the order the help lists them.
    pub fn session_only_requests(&self, plan: &CollectionPlan) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if self.all {
            flags.push("--all");
        }
        if self.export {
            flags.push("--export");
        }
        match self.format {
            Some(OutputFormat::Csv) => flags.push("--format csv"),
            Some(OutputFormat::Txt) => flags.push("--format txt"),
            _ => {}
        }
        if self.full_session {
            flags.push("--full-session");
        }
        for (asked, flag) in [
            (plan.kerberos, "--kerberos"),
            (plan.assess_adcs, "--adcs"),
            // Their results (`acl_summary.json`, `spn_index.json`) exist
            // only in the session archive.
            (plan.acl, "--acl"),
            (plan.spns, "--spns"),
            (plan.analyze, "--analyze"),
            (plan.attack_paths, "--attack-paths"),
            (plan.discovery, "--discovery"),
            (plan.dns, "--dns"),
            (plan.smb, "--smb"),
        ] {
            if asked {
                flags.push(flag);
            }
        }
        flags
    }

    /// Whether the run asks for something only the full session archive
    /// holds ([`Cli::session_only_requests`]).
    pub fn asks_for_full_session(&self, plan: &CollectionPlan) -> bool {
        !self.session_only_requests(plan).is_empty()
    }

    /// Whether the command line names a target or credentials, so that
    /// `inad` without anything prints the help instead of collecting.
    pub fn names_a_target(&self) -> bool {
        self.domain.is_some()
            || self.dc.is_some()
            || self.dc_ip.is_some()
            || self.profile.is_some()
            || self.username.is_some()
            || !self.no_pass
                && (self.password.is_some()
                    || self.password_prompt
                    || self.password_env.is_some()
                    || self.credential_file.is_some())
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

    #[test]
    fn bloodhound_is_the_plan_of_a_plain_collection() {
        // No module flag: what the nine BloodHound files need, nothing else.
        let cli = Cli::try_parse_from(["inad", "--domain", "X.CORP"]).unwrap();
        let plan = CollectionPlan::for_run(&cli);
        assert_eq!(
            plan.enabled_modules(),
            [
                "ldap",
                "adcs",
                "trusts",
                "gpo",
                "users",
                "groups",
                "computers",
                "ous",
                "containers"
            ]
        );
        assert!(
            !plan.assess_adcs,
            "the AD CS assessment belongs to the session"
        );
        assert!(!plan.analyze && !plan.attack_paths && !plan.dns && !plan.smb);

        // A module flag keeps its meaning.
        let cli = Cli::try_parse_from(["inad", "--domain", "X.CORP", "--users"]).unwrap();
        assert_eq!(CollectionPlan::for_run(&cli).enabled_modules(), ["users"]);

        // What does not exist is still reported.
        let cli = Cli::try_parse_from(["inad", "--domain", "X.CORP", "--rpc"]).unwrap();
        let plan = CollectionPlan::for_run(&cli);
        assert_eq!(plan.not_implemented, ["rpc"]);
        assert!(plan.users);
    }

    #[test]
    fn full_session_is_implied_by_what_only_the_archive_holds() {
        let full = |args: &[&str]| {
            let cli = Cli::try_parse_from(args).unwrap();
            cli.asks_for_full_session(&CollectionPlan::for_run(&cli))
        };
        // A plain collection, and inventories only: the ingest ZIP.
        assert!(!full(&["inad", "--domain", "X"]));
        assert!(!full(&[
            "inad",
            "--domain",
            "X",
            "--users",
            "--gpo",
            "--ous",
            "--containers"
        ]));
        assert!(!full(&["inad", "--domain", "X", "--format", "json"]));
        // Said outright, or implied by what lives only in the session archive.
        // `--adcs` asks for the AD CS assessment; the authorities and
        // templates alone come with the plain collection.
        for args in [
            vec!["inad", "--full-session"],
            vec!["inad", "--domain", "X", "--adcs"],
            vec!["inad", "--export"],
            vec!["inad", "--format", "csv"],
            vec!["inad", "--format", "txt"],
            vec!["inad", "--all"],
            vec!["inad", "--analyze"],
            vec!["inad", "--attack-paths"],
            vec!["inad", "--kerberos"],
            vec!["inad", "--domain", "X", "--acl"],
            vec!["inad", "--domain", "X", "--spns"],
            vec!["inad", "--dns"],
            vec!["inad", "--discovery"],
            vec!["inad", "--smb"],
        ] {
            assert!(full(&args), "{args:?}");
        }
    }

    #[test]
    fn a_bare_inad_prints_the_help_instead_of_collecting() {
        let named = |args: &[&str]| Cli::try_parse_from(args).unwrap().names_a_target();
        assert!(!named(&["inad"]));
        assert!(!named(&["inad", "--quiet"]));
        assert!(!named(&["inad", "--output", "/tmp"]));
        assert!(named(&["inad", "--domain", "X"]));
        assert!(named(&["inad", "--dc-ip", "10.0.0.1"]));
        assert!(named(&["inad", "--profile", "lab"]));
        assert!(named(&["inad", "-u", "u@X", "--password-prompt"]));
        // A bind method alone names no target.
        assert!(!named(&["inad", "--no-pass"]));
    }

    #[test]
    fn bloodhound_subcommand_parses() {
        let cli = Cli::try_parse_from([
            "inad",
            "bloodhound",
            "--domain",
            "X.CORP",
            "--dc-ip",
            "10.0.0.1",
            "-u",
            "tester@X.CORP",
            "--password-prompt",
        ])
        .unwrap();
        match cli.command {
            Some(SubCommand::Bloodhound(args)) => assert!(args.from_session.is_none()),
            _ => panic!("expected bloodhound"),
        }
        assert_eq!(cli.domain.as_deref(), Some("X.CORP"));
        assert_eq!(cli.username.as_deref(), Some("tester@X.CORP"));
        assert!(cli.password_prompt);

        let cli = Cli::try_parse_from(["inad", "bloodhound", "--from-session", "abc.zip"]).unwrap();
        match cli.command {
            Some(SubCommand::Bloodhound(args)) => {
                assert_eq!(args.from_session.as_deref(), Some("abc.zip"))
            }
            _ => panic!("expected bloodhound"),
        }
        // The other flags of the run are global: they parse, and the command
        // decides what to do with them.
        let cli =
            Cli::try_parse_from(["inad", "bloodhound", "--domain", "X", "--full-session"]).unwrap();
        assert!(cli.full_session);
        assert_eq!(
            cli.session_only_requests(&CollectionPlan::for_run(&cli)),
            ["--full-session"],
            "the command refuses them with their names"
        );
    }

    #[test]
    fn full_session_flag_parses() {
        let cli = Cli::try_parse_from(["inad", "--domain", "X", "--full-session"]).unwrap();
        assert!(cli.full_session);
    }

    #[test]
    fn help_has_eight_sections_and_nothing_loose() {
        use clap::CommandFactory;
        let sections = [
            "Target",
            "Authentication",
            "Transport",
            "Collection",
            "BloodHound",
            "Output",
            "Performance",
            "Safety",
        ];
        let mut seen = Vec::new();
        for arg in Cli::command().get_arguments() {
            // clap's own flags carry no section.
            if matches!(arg.get_id().as_str(), "help" | "version") {
                continue;
            }
            let heading = arg.get_help_heading().map(str::to_string);
            if arg.is_hide_set() {
                assert!(
                    heading.is_none(),
                    "{} is hidden and sectioned",
                    arg.get_id()
                );
                continue;
            }
            let heading = heading.unwrap_or_else(|| {
                panic!(
                    "--{} sits loose: no help heading",
                    arg.get_long().unwrap_or("")
                )
            });
            assert!(sections.contains(&heading.as_str()), "{heading}");
            if seen.last().is_none_or(|last| last != &heading) {
                seen.push(heading);
            }
        }
        // Every section, in the order the help prints them.
        let mut sorted = sections;
        sorted.sort_unstable();
        let mut seen_sorted = seen.clone();
        seen_sorted.sort_unstable();
        assert_eq!(seen_sorted, sorted);
        // ... and that order is the one the struct declares.
        let help = Cli::command().render_long_help().to_string();
        let positions: Vec<usize> = sections
            .iter()
            .map(|section| {
                help.find(&format!("{section}:"))
                    .unwrap_or_else(|| panic!("{section} is not a heading of the help"))
            })
            .collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "{positions:?}"
        );
    }

    #[test]
    fn compatibility_and_unimplemented_flags_are_hidden_but_still_parse() {
        use clap::CommandFactory;
        // Still accepted, so nothing that used them breaks.
        let cli = Cli::try_parse_from([
            "inad",
            "--threads",
            "4",
            "--no-parallel",
            "--report",
            "--save-session",
            "--zip",
            "--zip-include-raw",
            "--read-only",
            "--tls-verify",
            "--rpc",
            "--shares",
        ])
        .unwrap();
        assert_eq!(cli.threads, 4);
        assert!(cli.read_only && cli.tls_verify && cli.rpc);

        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("BloodHound:"), "{help}");
        for hidden in [
            "--threads",
            "--no-parallel",
            "--report",
            "--save-session",
            "--zip",
            "--zip-include-raw",
            "--read-only",
            "--use-kerberos",
            "--use-ntlm",
            "--ccache",
            "--keytab",
            "--rpc",
            "--shares",
            "--tls-verify",
        ] {
            assert!(
                !help.contains(&format!("{hidden}\n")),
                "{hidden} is advertised"
            );
            assert!(
                !help.contains(&format!("{hidden} ")),
                "{hidden} is advertised"
            );
        }
        // What exists is advertised, under its own heading.
        assert!(help.contains("--full-session"));
        assert!(help.contains("--use-ldaps"));
        assert!(help.contains("--bloodhound"));
    }
}
