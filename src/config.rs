//! Configuration and profile management.
//!
//! Profiles are TOML files stored under the inAD config directory
//! (`~/.inad/profiles/<name>.toml` by default, overridable via `INAD_CONFIG_DIR`).
//! Each profile captures a reusable target configuration: domain, DC, username,
//! preferred auth method, output format, and so on. Credentials are NEVER stored
//! inside a profile file; only non-secret connection parameters are persisted.
//!
//! The [`Config`] struct is also the canonical representation of a "resolved"
//! inAD run: it merges the default config file, the active profile (if any),
//! and CLI overrides into a single value consumed by the execution engine.

use crate::error::{InadError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Canonical inAD run configuration. All non-secret parameters needed to drive
/// an assessment. Credentials live in [`crate::credential::CredentialSource`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Target AD domain (e.g. MILLENNIUM.CORP)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Domain Controller hostname
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc: Option<String>,
    /// Domain Controller IP address
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc_ip: Option<String>,
    /// Target forest
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forest: Option<String>,
    /// Authentication username
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Preferred authentication method
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// Use Kerberos
    #[serde(default)]
    pub use_kerberos: bool,
    /// Use LDAP
    #[serde(default)]
    pub use_ldap: bool,
    /// Use LDAPS
    #[serde(default)]
    pub use_ldaps: bool,
    /// Use NTLM
    #[serde(default)]
    pub use_ntlm: bool,
    /// Kerberos credential cache path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ccache: Option<PathBuf>,
    /// Kerberos keytab path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keytab: Option<PathBuf>,
    /// Bind anonymously
    #[serde(default)]
    pub no_pass: bool,
    /// Verify the TLS certificate (default true)
    #[serde(default = "default_true")]
    pub tls_verify: bool,
    /// Disable TLS certificate verification (default false)
    #[serde(default)]
    pub tls_no_verify: bool,
    /// Custom CA path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<PathBuf>,
    /// DNS server override
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<String>,
    /// Service port override
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Maximum concurrent tasks
    #[serde(default = "default_threads")]
    pub threads: usize,
    /// Network timeout in seconds
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    /// Maximum retry count
    #[serde(default = "default_retries")]
    pub retries: u32,
    /// LDAP paging size
    #[serde(default = "default_page_size")]
    pub page_size: usize,
    /// Optional request delay in milliseconds
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay: Option<u64>,
    /// Output directory
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<PathBuf>,
    /// Output format
    #[serde(default = "default_format")]
    pub format: String,
    /// Read-only mode (default true)
    #[serde(default = "default_true")]
    pub read_only: bool,
    /// Verbose
    #[serde(default)]
    pub verbose: bool,
    /// Debug logging
    #[serde(default)]
    pub debug: bool,
    /// Quiet mode
    #[serde(default)]
    pub quiet: bool,
    /// Free-form metadata (e.g. description, tags)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
}

fn default_threads() -> usize {
    8
}
fn default_timeout() -> u64 {
    10
}
fn default_retries() -> u32 {
    2
}
fn default_page_size() -> usize {
    1000
}
/// Report format when `--format` is not given.
pub(crate) fn default_format() -> String {
    "json".to_string()
}
fn default_true() -> bool {
    true
}

impl Default for Config {
    /// The canonical defaults: read-only mode, 8 threads, 10s timeout,
    /// 2 retries, 1000-page LDAP paging, JSON output.
    fn default() -> Self {
        Self {
            domain: None,
            dc: None,
            dc_ip: None,
            forest: None,
            username: None,
            auth: None,
            use_kerberos: false,
            use_ldap: false,
            use_ldaps: false,
            use_ntlm: false,
            ccache: None,
            keytab: None,
            no_pass: false,
            tls_verify: true,
            tls_no_verify: false,
            tls_ca: None,
            nameserver: None,
            port: None,
            threads: default_threads(),
            timeout: default_timeout(),
            retries: default_retries(),
            page_size: default_page_size(),
            delay: None,
            output: None,
            format: default_format(),
            read_only: true,
            verbose: false,
            debug: false,
            quiet: false,
            meta: BTreeMap::new(),
        }
    }
}

impl Config {
    /// Load a config from a TOML file.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|e| InadError::Config(format!("read {}: {}", path.display(), e)))?;
        Self::from_toml(&text)
    }

    /// Save a config to a TOML file (creating parent directories as needed).
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| InadError::Config(format!("create {}: {}", parent.display(), e)))?;
        }
        let text = self.to_toml()?;
        fs::write(path, text)
            .map_err(|e| InadError::Config(format!("write {}: {}", path.display(), e)))
    }

    /// Parse a config from a TOML string.
    pub fn from_toml(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| InadError::Config(format!("parse TOML: {}", e)))
    }

    /// Serialize this config to a TOML string.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self)
            .map_err(|e| InadError::Config(format!("serialize TOML: {}", e)))
    }

    /// Whether the TLS certificate is verified: on unless explicitly
    /// disabled.
    pub fn tls_verification_enabled(&self) -> bool {
        self.tls_verify && !self.tls_no_verify
    }

    /// Merge another config into `self`. Values present in `other` override
    /// those in `self`; booleans are OR-combined so that a CLI override or a
    /// profile can enable a flag without disabling one already set.
    pub fn merge(&mut self, other: &Config) {
        if other.domain.is_some() {
            self.domain = other.domain.clone();
        }
        if other.dc.is_some() {
            self.dc = other.dc.clone();
        }
        if other.dc_ip.is_some() {
            self.dc_ip = other.dc_ip.clone();
        }
        if other.forest.is_some() {
            self.forest = other.forest.clone();
        }
        if other.username.is_some() {
            self.username = other.username.clone();
        }
        if other.auth.is_some() {
            self.auth = other.auth.clone();
        }
        self.use_kerberos |= other.use_kerberos;
        self.use_ldap |= other.use_ldap;
        self.use_ldaps |= other.use_ldaps;
        self.use_ntlm |= other.use_ntlm;
        if other.ccache.is_some() {
            self.ccache = other.ccache.clone();
        }
        if other.keytab.is_some() {
            self.keytab = other.keytab.clone();
        }
        self.no_pass |= other.no_pass;
        self.tls_verify |= other.tls_verify;
        self.tls_no_verify |= other.tls_no_verify;
        if other.tls_ca.is_some() {
            self.tls_ca = other.tls_ca.clone();
        }
        if other.nameserver.is_some() {
            self.nameserver = other.nameserver.clone();
        }
        if other.port.is_some() {
            self.port = other.port;
        }
        if other.threads != default_threads() {
            self.threads = other.threads;
        }
        if other.timeout != default_timeout() {
            self.timeout = other.timeout;
        }
        if other.retries != default_retries() {
            self.retries = other.retries;
        }
        if other.page_size != default_page_size() {
            self.page_size = other.page_size;
        }
        if other.delay.is_some() {
            self.delay = other.delay;
        }
        if other.output.is_some() {
            self.output = other.output.clone();
        }
        if other.format != default_format() {
            self.format = other.format.clone();
        }
        // Read-only defaults to true; only flip to false if explicitly disabled.
        if !other.read_only {
            self.read_only = false;
        }
        self.verbose |= other.verbose;
        self.debug |= other.debug;
        self.quiet |= other.quiet;
        for (k, v) in &other.meta {
            self.meta.insert(k.clone(), v.clone());
        }
    }
}

/// Profile manager: create, list, show, delete profiles stored on disk.
pub struct ProfileManager {
    root: PathBuf,
}

impl ProfileManager {
    /// Create a manager rooted at the given directory.
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Default root: `$INAD_CONFIG_DIR/profiles` or `~/.inad/profiles`.
    pub fn default_root() -> PathBuf {
        if let Ok(dir) = std::env::var("INAD_CONFIG_DIR") {
            return PathBuf::from(dir).join("profiles");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".inad").join("profiles");
        }
        PathBuf::from(".inad").join("profiles")
    }

    /// Ensure the profile directory exists.
    pub fn ensure_dir(&self) -> Result<()> {
        fs::create_dir_all(&self.root)
            .map_err(|e| InadError::Config(format!("create {}: {}", self.root.display(), e)))
    }

    fn profile_path(&self, name: &str) -> PathBuf {
        self.root.join(format!("{}.toml", sanitize_name(name)))
    }

    /// Create a new profile from a config.
    pub fn create(&self, name: &str, config: &Config) -> Result<PathBuf> {
        self.ensure_dir()?;
        let path = self.profile_path(name);
        if path.exists() {
            return Err(InadError::Config(format!(
                "profile '{}' already exists at {}",
                name,
                path.display()
            )));
        }
        config.save(&path)?;
        Ok(path)
    }

    /// List all saved profiles.
    pub fn list(&self) -> Result<Vec<ProfileEntry>> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        let rd = fs::read_dir(&self.root)
            .map_err(|e| InadError::Config(format!("read {}: {}", self.root.display(), e)))?;
        for entry in rd {
            let entry = entry.map_err(InadError::Io)?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let summary = Config::load(&path).ok().map(|c| ProfileSummary {
                domain: c.domain.clone(),
                dc: c.dc.clone(),
                username: c.username.clone(),
            });
            entries.push(ProfileEntry {
                name,
                path,
                summary,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Load a named profile.
    pub fn show(&self, name: &str) -> Result<Config> {
        let path = self.profile_path(name);
        if !path.exists() {
            return Err(InadError::Config(format!(
                "profile '{}' not found at {}",
                name,
                path.display()
            )));
        }
        Config::load(&path)
    }

    /// Delete a named profile.
    pub fn delete(&self, name: &str) -> Result<()> {
        let path = self.profile_path(name);
        if !path.exists() {
            return Err(InadError::Config(format!(
                "profile '{}' not found at {}",
                name,
                path.display()
            )));
        }
        fs::remove_file(&path).map_err(InadError::Io)
    }
}

/// One row from `inad profile list`.
#[derive(Debug, Clone)]
pub struct ProfileEntry {
    pub name: String,
    pub path: PathBuf,
    pub summary: Option<ProfileSummary>,
}

/// A short summary of a profile for listing.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ProfileSummary {
    pub domain: Option<String>,
    pub dc: Option<String>,
    pub username: Option<String>,
}

/// Reject profile names that could escape the profiles directory.
fn sanitize_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .replace("..", "__")
        .trim_start_matches('.')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn config_roundtrip_toml() {
        let cfg = Config {
            domain: Some("EXAMPLE.CORP".to_string()),
            dc: Some("dc01.example.corp".to_string()),
            username: Some("operator".to_string()),
            threads: 16,
            read_only: true,
            ..Default::default()
        };
        let text = cfg.to_toml().unwrap();
        let parsed = Config::from_toml(&text).unwrap();
        assert_eq!(parsed.domain, cfg.domain);
        assert_eq!(parsed.dc, cfg.dc);
        assert_eq!(parsed.threads, 16);
        assert!(parsed.read_only);
    }

    #[test]
    fn merge_overrides_optionals() {
        let mut base = Config {
            domain: Some("BASE.CORP".to_string()),
            threads: 4,
            ..Default::default()
        };

        let override_cfg = Config {
            domain: Some("NEW.CORP".to_string()),
            dc: Some("dc01.new.corp".to_string()),
            ..Default::default()
        };

        base.merge(&override_cfg);
        assert_eq!(base.domain.as_deref(), Some("NEW.CORP"));
        assert_eq!(base.dc.as_deref(), Some("dc01.new.corp"));
        // Unchanged values survive.
        assert_eq!(base.threads, 4);
    }

    #[test]
    fn merge_or_combines_flags() {
        let mut base = Config {
            use_ldap: true,
            ..Default::default()
        };
        let other = Config {
            use_ldaps: true,
            ..Default::default()
        };
        base.merge(&other);
        assert!(base.use_ldap && base.use_ldaps);
    }

    #[test]
    fn profile_create_list_show_delete() {
        let tmp = tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path().to_path_buf());

        let cfg = Config {
            domain: Some("LAB.CORP".to_string()),
            dc: Some("dc01.lab.corp".to_string()),
            ..Default::default()
        };

        let path = mgr.create("lab", &cfg).unwrap();
        assert!(path.exists());

        let list = mgr.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "lab");

        let loaded = mgr.show("lab").unwrap();
        assert_eq!(loaded.domain.as_deref(), Some("LAB.CORP"));

        mgr.delete("lab").unwrap();
        assert!(mgr.list().unwrap().is_empty());
    }

    #[test]
    fn profile_create_rejects_duplicate() {
        let tmp = tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path().to_path_buf());
        let cfg = Config::default();
        mgr.create("lab", &cfg).unwrap();
        let err = mgr.create("lab", &cfg);
        assert!(err.is_err());
    }

    #[test]
    fn sanitize_rejects_path_traversal() {
        assert_eq!(sanitize_name("../etc/passwd"), "___etc_passwd");
        assert_eq!(sanitize_name("lab-01"), "lab-01");
    }

    #[test]
    fn default_config_is_read_only() {
        let cfg = Config::default();
        assert!(cfg.read_only);
    }

    #[test]
    fn tls_verification_is_on_by_default() {
        let cfg = Config::default();
        assert!(cfg.tls_verify && !cfg.tls_no_verify);
        assert!(cfg.tls_verification_enabled());
        // An old profile without the key still deserializes to "verify".
        let loaded = Config::from_toml("domain = \"X.CORP\"\n").unwrap();
        assert!(loaded.tls_verification_enabled());
        // Only an explicit opt-out turns it off.
        let mut cfg = Config::default();
        cfg.merge(&Config {
            tls_no_verify: true,
            ..Default::default()
        });
        assert!(!cfg.tls_verification_enabled());
    }
}
