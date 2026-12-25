//! Session metadata documents.
//!
//! Every archive describes itself with three small JSON files under
//! `metadata/`:
//!
//! - [`SessionInfo`] (`session.json`): identity, status and timing of the run
//! - [`TargetInfo`] (`target.json`): what was assessed and how it was reached
//!   and authenticated (never with a password)
//! - [`CollectionStatus`] (`collection-status.json`): the outcome of every
//!   module that was requested, with the failure stage and hint when one failed

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `metadata/session.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SessionInfo {
    pub session_id: String,
    /// `running`, `completed`, `partial` or `failed`.
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub inad_version: String,
    pub read_only: bool,
    pub domain: String,
    /// The modules the operator asked for.
    pub modules: Vec<String>,
    /// Process exit code the run corresponds to (0 success, 2 partial).
    pub exit_code: Option<i32>,
    pub notes: Vec<String>,
}

/// Scope and authentication facts kept with a session.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ScopeInfo {
    pub allowlist: Vec<String>,
    pub exclude: Vec<String>,
    pub no_auto_scope: bool,
    pub read_only: bool,
}

/// How the directory was authenticated to. No secret is ever recorded.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AuthInfo {
    /// `simple-bind` or `anonymous`.
    pub method: String,
    pub username: Option<String>,
    /// `prompt`, `env`, `file`, `inline` or `no-pass`.
    pub credential_source: String,
    pub anonymous: bool,
}

/// `metadata/target.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct TargetInfo {
    pub domain: String,
    pub base_dn: String,
    pub forest: Option<String>,
    pub dc: Option<String>,
    pub dc_ip: Option<String>,
    /// Addresses the DC name resolved to.
    pub resolved_addresses: Vec<String>,
    pub port: u16,
    /// `ldap`, `ldaps` or `starttls`.
    pub transport: String,
    /// The LDAP URL, without credentials.
    pub ldap_url: Option<String>,
    /// Whether the TLS certificate was verified (`None` for plaintext).
    pub tls_verified: Option<bool>,
    pub nameserver: Option<String>,
    pub scope: ScopeInfo,
    pub authentication: AuthInfo,
    pub domain_functional_level: Option<String>,
    pub forest_functional_level: Option<String>,
}

/// Why a module failed.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct FailureInfo {
    /// `dns-resolution`, `tcp-connect`, `tls`, `authentication`,
    /// `permissions`, `query`, `timeout`, `protocol`, `not-implemented`,
    /// `internal` or `scope`.
    pub stage: String,
    pub message: String,
    pub hint: String,
}

/// Outcome of one module.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ModuleStatus {
    pub module: String,
    /// `succeeded`, `failed`, `not-implemented` or `not-requested`.
    pub status: String,
    /// Objects the module collected, when it produces objects.
    pub objects: Option<usize>,
    pub duration_ms: u64,
    pub error: Option<FailureInfo>,
}

/// `metadata/collection-status.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CollectionStatus {
    pub session_id: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub modules: Vec<ModuleStatus>,
    pub summary: BTreeMap<String, usize>,
}

impl CollectionStatus {
    /// Overall status from the module outcomes: all requested modules
    /// succeeded (`completed`), none did (`failed`), otherwise `partial`.
    pub fn overall_status(&self) -> &'static str {
        let requested: Vec<&ModuleStatus> = self
            .modules
            .iter()
            .filter(|m| m.status != "not-requested")
            .collect();
        if requested.is_empty() {
            return "failed";
        }
        let succeeded = requested.iter().filter(|m| m.status == "succeeded").count();
        if succeeded == requested.len() {
            "completed"
        } else if succeeded == 0 {
            "failed"
        } else {
            "partial"
        }
    }

    /// Fill `summary` from the module outcomes.
    pub fn refresh(&mut self) {
        let mut summary = BTreeMap::new();
        for m in &self.modules {
            if m.status != "not-requested" {
                *summary.entry(format!("{}_modules", m.status)).or_insert(0) += 1;
            }
        }
        summary.insert(
            "requested_modules".to_string(),
            self.modules
                .iter()
                .filter(|m| m.status != "not-requested")
                .count(),
        );
        self.summary = summary;
        self.status = self.overall_status().to_string();
    }

    /// Record a module outcome.
    pub fn set(&mut self, status: ModuleStatus) {
        match self.modules.iter_mut().find(|m| m.module == status.module) {
            Some(existing) => *existing = status,
            None => self.modules.push(status),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(name: &str, status: &str) -> ModuleStatus {
        ModuleStatus {
            module: name.to_string(),
            status: status.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn overall_status_reflects_module_outcomes() {
        let mut c = CollectionStatus::default();
        assert_eq!(c.overall_status(), "failed");
        c.set(module("dns", "succeeded"));
        assert_eq!(c.overall_status(), "completed");
        c.set(module("ldap", "failed"));
        assert_eq!(c.overall_status(), "partial");
        c.set(module("smb", "not-implemented"));
        assert_eq!(c.overall_status(), "partial");
        c.set(module("dns", "failed"));
        assert_eq!(c.overall_status(), "failed");
    }

    #[test]
    fn not_requested_modules_do_not_affect_status() {
        let mut c = CollectionStatus::default();
        c.set(module("dns", "succeeded"));
        c.set(module("smb", "not-requested"));
        assert_eq!(c.overall_status(), "completed");
        c.refresh();
        assert_eq!(c.summary.get("requested_modules"), Some(&1));
        assert_eq!(c.summary.get("succeeded_modules"), Some(&1));
        assert!(!c.summary.contains_key("not-requested_modules"));
        assert_eq!(c.status, "completed");
    }

    #[test]
    fn failure_info_roundtrips() {
        let f = FailureInfo {
            stage: "tcp-connect".into(),
            message: "LDAP connect failed".into(),
            hint: "check the VPN".into(),
        };
        let text = serde_json::to_string(&f).unwrap();
        let back: FailureInfo = serde_json::from_str(&text).unwrap();
        assert_eq!(back, f);
    }
}
