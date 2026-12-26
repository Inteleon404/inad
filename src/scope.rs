//! Scope validation and dry-run preview.
//!
//! Scope is the gatekeeper that decides which hosts and operations an inAD run
//! is permitted to touch. The engine consults [`Scope`] before any network
//! operation: anything outside the allowlist (or explicitly excluded) is
//! rejected with a [`InadError::ScopeViolation`].
//!
//! Read-only mode is the default for the engine. Even in non-read-only mode the
//! scope rules still apply; read-only is an additional guard that prevents any
//! write-capable module from running.

use crate::cli::CollectionPlan;
use crate::error::{InadError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

/// A resolved scope that the engine consults at runtime.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// If non-empty, only these targets are permitted.
    allowlist: HashSet<String>,
    /// Targets explicitly excluded even if they would otherwise be in scope.
    exclude: HashSet<String>,
    /// If true, scope expansion is disabled (no auto-discovered hosts beyond
    /// the explicit allowlist).
    pub no_auto_scope: bool,
    /// If true, every collector runs in read-only mode.
    pub read_only: bool,
}

/// A scope configuration file (`--scope <file>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeFile {
    /// Explicit allowlist of hostnames / IPs / CIDR strings.
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Explicit exclusions.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Disable scope expansion.
    #[serde(default)]
    pub no_auto_scope: bool,
}

impl Scope {
    /// Build a scope from CLI inputs. The optional scope file is merged with
    /// any `--allowlist` / `--exclude` / `--no-auto-scope` / `--read-only`
    /// flags provided on the command line.
    pub fn from_cli(
        scope_file: Option<&Path>,
        cli_allowlist: Option<&[String]>,
        cli_exclude: Option<&[String]>,
        no_auto_scope: bool,
        read_only: bool,
    ) -> Result<Self> {
        let mut allowlist = HashSet::new();
        let mut exclude = HashSet::new();
        let mut file_no_auto_scope = false;

        if let Some(path) = scope_file {
            let text = std::fs::read_to_string(path).map_err(|e| {
                InadError::ScopeViolation(format!("read scope file {}: {}", path.display(), e))
            })?;
            let file: ScopeFile = if path.extension().and_then(|s| s.to_str()) == Some("json") {
                serde_json::from_str(&text)
                    .map_err(|e| InadError::ScopeViolation(format!("parse scope JSON: {}", e)))?
            } else {
                toml::from_str(&text)
                    .map_err(|e| InadError::ScopeViolation(format!("parse scope TOML: {}", e)))?
            };
            for a in file.allowlist {
                allowlist.insert(a.to_lowercase());
            }
            for e in file.exclude {
                exclude.insert(e.to_lowercase());
            }
            file_no_auto_scope = file.no_auto_scope;
        }

        if let Some(cli) = cli_allowlist {
            for a in cli {
                allowlist.insert(a.to_lowercase());
            }
        }
        if let Some(cli) = cli_exclude {
            for e in cli {
                exclude.insert(e.to_lowercase());
            }
        }

        Ok(Self {
            allowlist,
            exclude,
            no_auto_scope: no_auto_scope || file_no_auto_scope,
            read_only,
        })
    }

    /// Returns true if `target` is permitted by this scope.
    ///
    /// Rules (evaluated in order):
    /// 1. If `target` is in the exclude set, reject.
    /// 2. If the allowlist is empty, permit (no explicit allowlist means
    ///    "anything not excluded").
    /// 3. Otherwise permit only if `target` is in the allowlist.
    pub fn permits(&self, target: &str) -> bool {
        let key = target.to_lowercase();
        if self.exclude.contains(&key) {
            return false;
        }
        if self.allowlist.is_empty() {
            return true;
        }
        self.allowlist.contains(&key)
    }

    /// Assert that `target` is in scope, returning an error otherwise.
    pub fn check(&self, target: &str) -> Result<()> {
        if !self.permits(target) {
            return Err(InadError::ScopeViolation(format!(
                "target '{}' is out of scope",
                target
            )));
        }
        Ok(())
    }

    /// Number of allowlisted targets.
    pub fn allowlist_len(&self) -> usize {
        self.allowlist.len()
    }

    /// Number of excluded targets.
    pub fn exclude_len(&self) -> usize {
        self.exclude.len()
    }

    /// Iterate over allowlisted targets (sorted).
    pub fn allowlist_sorted(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.allowlist.iter().map(|s| s.as_str()).collect();
        v.sort();
        v
    }

    /// Iterate over excluded targets (sorted).
    pub fn exclude_sorted(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.exclude.iter().map(|s| s.as_str()).collect();
        v.sort();
        v
    }
}

/// A dry-run preview: a human-readable description of what the engine WOULD do,
/// without performing any network operation.
#[derive(Debug, Clone, Serialize)]
pub struct DryRunPreview {
    pub domain: Option<String>,
    pub dc: Option<String>,
    pub read_only: bool,
    pub no_auto_scope: bool,
    pub allowlist: Vec<String>,
    pub exclude: Vec<String>,
    /// Number of allowlisted targets (mirrors `allowlist.len()` but is also
    /// surfaced via `Scope::allowlist_len()` so the preview exercises that API).
    pub allowlist_count: usize,
    /// Number of excluded targets (surfaced via `Scope::exclude_len()`).
    pub exclude_count: usize,
    pub modules: Vec<String>,
    /// How the LDAP session is protected: the transport that was forced, or
    /// the candidates of the detection.
    pub transport: String,
    pub timeout: u64,
    pub output_format: String,
    pub output_dir: String,
    /// What the run writes: the ingest ZIP, or the session archive.
    pub output: String,
    pub warnings: Vec<String>,
}

impl DryRunPreview {
    /// Build a preview from resolved config, plan, scope and the package
    /// the run writes.
    pub fn build(
        config: &crate::config::Config,
        plan: &CollectionPlan,
        scope: &Scope,
        output_dir: &std::path::Path,
        format: &str,
        output: &str,
    ) -> Self {
        let mut warnings = Vec::new();
        // The transport, as `collect_ldap` decides it.
        let transport = if let Some(port) = config.port {
            format!("port {port} (forced with --port)")
        } else if config.use_ldaps {
            "LDAPS, port 636 (forced with --use-ldaps)".to_string()
        } else if config.use_ldap {
            "plaintext LDAP, port 389 (forced with --use-ldap; the password travels              unencrypted)"
                .to_string()
        } else {
            let candidates: Vec<String> = crate::ldap::AUTO_ENDPOINTS
                .iter()
                .map(|endpoint| endpoint.label())
                .collect();
            format!(
                "detected, in this order: {}; plaintext is used only when no password is sent",
                candidates.join(", ")
            )
        };

        if config.domain.is_none() {
            warnings.push("no --domain specified; several modules require a domain".to_string());
        }
        if plan.is_empty() {
            warnings.push(
                "no collection module selected; use --all or pick modules like --ldap --dns"
                    .to_string(),
            );
        }
        if scope.read_only {
            warnings
                .push("read-only mode is active; write-capable modules are disabled".to_string());
        }
        if scope.no_auto_scope && scope.allowlist_len() == 0 {
            warnings.push(
                "scope expansion disabled with empty allowlist; only explicitly named targets are touched"
                    .to_string(),
            );
        }

        Self {
            domain: config.domain.clone(),
            dc: config.dc.clone(),
            read_only: scope.read_only,
            no_auto_scope: scope.no_auto_scope,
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
            allowlist_count: scope.allowlist_len(),
            exclude_count: scope.exclude_len(),
            modules: plan
                .enabled_modules()
                .into_iter()
                .map(String::from)
                .collect(),
            transport,
            timeout: config.timeout,
            output_format: format.to_string(),
            output_dir: output_dir.display().to_string(),
            output: output.to_string(),
            warnings,
        }
    }

    /// Render the preview as a human-readable multi-line string.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str("inAD dry-run preview\n");
        out.push_str("=====================\n");
        out.push_str(&format!(
            "domain        : {}\n",
            self.domain.as_deref().unwrap_or("-")
        ));
        out.push_str(&format!(
            "dc            : {}\n",
            self.dc.as_deref().unwrap_or("-")
        ));
        out.push_str(&format!("read-only     : {}\n", self.read_only));
        out.push_str(&format!("no-auto-scope : {}\n", self.no_auto_scope));
        let allowlist_str = if self.allowlist.is_empty() {
            "(empty - all non-excluded)".to_string()
        } else {
            self.allowlist.join(", ")
        };
        let exclude_str = if self.exclude.is_empty() {
            "(none)".to_string()
        } else {
            self.exclude.join(", ")
        };
        let modules_str = if self.modules.is_empty() {
            "(none)".to_string()
        } else {
            self.modules.join(", ")
        };
        out.push_str(&format!(
            "allowlist     : {} ({} targets)\n",
            allowlist_str, self.allowlist_count
        ));
        out.push_str(&format!(
            "exclude       : {} ({} targets)\n",
            exclude_str, self.exclude_count
        ));
        out.push_str(&format!("modules       : {}\n", modules_str));
        out.push_str(&format!("transport     : {}\n", self.transport));
        out.push_str(&format!("timeout       : {}s\n", self.timeout));
        out.push_str(&format!("output format : {}\n", self.output_format));
        out.push_str(&format!("output        : {}\n", self.output));
        out.push_str(&format!("output dir    : {}\n", self.output_dir));
        if !self.warnings.is_empty() {
            out.push_str("\nwarnings:\n");
            for w in &self.warnings {
                out.push_str(&format!("  - {}\n", w));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn empty_allowlist_permits_non_excluded() {
        let scope = Scope::default();
        assert!(scope.permits("dc01.example.corp"));
        assert!(scope.permits("anything"));
    }

    #[test]
    fn exclude_blocks_target() {
        let mut scope = Scope::default();
        scope.exclude.insert("bad.host".to_string());
        assert!(!scope.permits("bad.host"));
        assert!(scope.permits("good.host"));
    }

    #[test]
    fn allowlist_restricts() {
        let mut scope = Scope::default();
        scope.allowlist.insert("dc01.example.corp".to_string());
        assert!(scope.permits("dc01.example.corp"));
        assert!(!scope.permits("dc02.example.corp"));
    }

    #[test]
    fn check_returns_scope_violation() {
        let mut scope = Scope::default();
        scope.exclude.insert("bad.host".to_string());
        let err = scope.check("bad.host").unwrap_err();
        assert!(matches!(err, InadError::ScopeViolation(_)));
    }

    #[test]
    fn from_cli_merges_file_and_flags() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("scope.toml");
        std::fs::write(
            &path,
            r#"
allowlist = ["dc01.example.corp"]
exclude = ["evil.example.corp"]
no_auto_scope = true
"#,
        )
        .unwrap();

        let extra_allow = vec!["dc02.example.corp".to_string()];
        let scope = Scope::from_cli(Some(&path), Some(&extra_allow), None, false, true).unwrap();

        assert!(scope.permits("dc01.example.corp"));
        assert!(scope.permits("dc02.example.corp"));
        assert!(!scope.permits("evil.example.corp"));
        assert!(!scope.permits("dc03.example.corp"));
        assert!(scope.no_auto_scope);
        assert!(scope.read_only);
    }

    #[test]
    fn permits_is_case_insensitive() {
        let mut scope = Scope::default();
        scope.allowlist.insert("dc01.example.corp".to_string());
        assert!(scope.permits("DC01.EXAMPLE.CORP"));
        assert!(scope.permits("Dc01.Example.Corp"));
    }

    #[test]
    fn dry_run_render_lists_modules() {
        let cfg = crate::config::Config {
            domain: Some("EXAMPLE.CORP".to_string()),
            threads: 16,
            ..Default::default()
        };
        let plan = CollectionPlan {
            dns: true,
            ldap: true,
            ..Default::default()
        };
        let scope = Scope {
            read_only: true,
            ..Default::default()
        };
        let preview = DryRunPreview::build(
            &cfg,
            &plan,
            &scope,
            std::path::Path::new("./results"),
            "json",
            "BloodHound CE ingest ZIP",
        );
        let text = preview.render_text();
        assert!(text.contains("EXAMPLE.CORP"));
        assert!(text.contains("dns"));
        assert!(text.contains("ldap"));
        assert!(text.contains("read-only"));
        assert!(text.contains("0 targets"));
    }

    #[test]
    fn dry_run_counts_reflect_scope() {
        let cfg = crate::config::Config::default();
        let plan = CollectionPlan {
            ldap: true,
            ..Default::default()
        };
        let mut scope = Scope::default();
        scope.allowlist.insert("dc01.example.corp".to_string());
        scope.allowlist.insert("dc02.example.corp".to_string());
        scope.exclude.insert("evil.example.corp".to_string());
        let preview = DryRunPreview::build(
            &cfg,
            &plan,
            &scope,
            std::path::Path::new("./results"),
            "json",
            "BloodHound CE ingest ZIP",
        );
        assert_eq!(preview.allowlist_count, 2);
        assert_eq!(preview.exclude_count, 1);
        let text = preview.render_text();
        assert!(text.contains("2 targets"));
        assert!(text.contains("1 targets"));
    }

    #[test]
    fn dry_run_warns_on_empty_plan() {
        let cfg = crate::config::Config::default();
        let plan = CollectionPlan::default();
        let scope = Scope::default();
        let preview = DryRunPreview::build(
            &cfg,
            &plan,
            &scope,
            std::path::Path::new("./results"),
            "json",
            "BloodHound CE ingest ZIP",
        );
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.contains("no collection module")));
    }

    #[test]
    fn dry_run_names_the_transport_and_the_package() {
        let plan = CollectionPlan::bloodhound();
        let scope = Scope::default();
        let build = |cfg: &crate::config::Config| {
            DryRunPreview::build(
                cfg,
                &plan,
                &scope,
                std::path::Path::new("./results"),
                "json",
                "ingest ZIP",
            )
        };
        let preview = build(&crate::config::Config::default());
        assert_eq!(
            preview.transport,
            "detected, in this order: LDAPS (636), global catalog over TLS (3269), LDAP with \
             StartTLS (389), plaintext global catalog (3268); plaintext is used only when no \
             password is sent"
        );
        assert_eq!(preview.output, "ingest ZIP");
        let text = preview.render_text();
        assert!(text.contains("transport     : detected, in this order: LDAPS (636)"));
        assert!(text.contains("output        : ingest ZIP"));
        // A sequential collection has no thread setting to advertise.
        assert!(!text.contains("threads"));

        let forced = build(&crate::config::Config {
            use_ldap: true,
            ..Default::default()
        });
        assert!(
            forced.transport.contains("forced with --use-ldap"),
            "{}",
            forced.transport
        );
        let forced = build(&crate::config::Config {
            port: Some(10389),
            ..Default::default()
        });
        assert_eq!(forced.transport, "port 10389 (forced with --port)");
    }
}
