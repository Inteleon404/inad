//! Assessment reports.
//!
//! One [`Report`] holds everything the three report formats are rendered
//! from: session identity, target, per-module collection status, findings with
//! their evidence and recommendations, attack paths, inventories and the
//! list of what was not collected or assessed. JSON carries everything; the
//! Markdown, HTML and text renderings show the same content with long tables
//! truncated (the JSON and `data/` files have the full lists).
//!
//! Every statement in a report comes from collected data: findings quote the
//! attribute values behind them, and a module that failed is reported as
//! failed with its error instead of being presented as an empty result.

use crate::graph::AttackPath;
use crate::objects::model::*;
use crate::output::{CollectionStatus, SessionInfo, TargetInfo};
use crate::rules::Finding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The stored transport key (`plain`, `starttls`, `ldaps`) as a reader
/// expects it.
fn transport_label(key: &str) -> &'static str {
    match key {
        "starttls" => "LDAP with StartTLS",
        "ldaps" => "LDAPS",
        _ => "plaintext LDAP",
    }
}

/// Rows shown per table in the Markdown, HTML and text renderings.
pub const TABLE_LIMIT: usize = 50;

/// One inventoried object.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct InventoryRow {
    pub name: String,
    pub object_identifier: String,
    pub details: BTreeMap<String, String>,
}

/// Headline numbers.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ReportSummary {
    pub status: String,
    pub partial: bool,
    pub object_counts: BTreeMap<String, usize>,
    pub total_objects: usize,
    pub finding_count: usize,
    pub findings_by_severity: BTreeMap<String, usize>,
    pub modules_requested: usize,
    pub modules_succeeded: usize,
    pub modules_failed: usize,
    pub modules_not_implemented: usize,
    pub attack_path_count: usize,
    pub bloodhound_files: Vec<String>,
}

/// Curated inventories for the report body.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Inventory {
    pub privileged_accounts: Vec<InventoryRow>,
    pub domain_controllers: Vec<InventoryRow>,
    pub kerberoastable_accounts: Vec<InventoryRow>,
    pub asrep_roastable_accounts: Vec<InventoryRow>,
    pub delegation: Vec<InventoryRow>,
    pub trusts: Vec<InventoryRow>,
    pub group_policy_objects: Vec<InventoryRow>,
    pub certificate_templates: Vec<InventoryRow>,
    pub certificate_authorities: Vec<InventoryRow>,
}

/// The complete report.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub session: SessionInfo,
    pub target: TargetInfo,
    pub collection: CollectionStatus,
    pub summary: ReportSummary,
    pub findings: Vec<Finding>,
    pub attack_paths: Vec<AttackPath>,
    pub inventory: Inventory,
    /// What was not collected, not assessed or could not be determined.
    pub limitations: Vec<String>,
}

fn row(name: impl Into<String>, id: impl Into<String>, details: &[(&str, String)]) -> InventoryRow {
    InventoryRow {
        name: name.into(),
        object_identifier: id.into(),
        details: details
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    }
}

fn opt_time(value: Option<i64>) -> String {
    value
        .map(unix_to_rfc3339)
        .unwrap_or_else(|| "never".to_string())
}

fn build_inventory(snapshot: &AdSnapshot) -> Inventory {
    let mut inv = Inventory::default();
    for u in &snapshot.users {
        if u.high_value {
            inv.privileged_accounts.push(row(
                &u.sam_account_name,
                &u.base.object_identifier,
                &[
                    ("enabled", u.enabled.to_string()),
                    ("adminCount", u.admin_count.to_string()),
                    (
                        "password never expires",
                        u.password_never_expires.to_string(),
                    ),
                    ("last logon", opt_time(u.last_logon_timestamp)),
                ],
            ));
        }
        if u.is_kerberoastable() {
            inv.kerberoastable_accounts.push(row(
                &u.sam_account_name,
                &u.base.object_identifier,
                &[("enabled", "true".to_string()), ("SPNs", u.spns.join(", "))],
            ));
        }
        if u.is_asreproastable() {
            inv.asrep_roastable_accounts.push(row(
                &u.sam_account_name,
                &u.base.object_identifier,
                &[
                    ("enabled", "true".to_string()),
                    ("pre-authentication required", "false".to_string()),
                ],
            ));
        }
        if u.unconstrained_delegation || !u.allowed_to_delegate_to.is_empty() {
            let kinds: Vec<&str> = [
                (u.unconstrained_delegation, "unconstrained"),
                (
                    !u.allowed_to_delegate_to.is_empty(),
                    if u.trusted_to_auth {
                        "constrained with protocol transition"
                    } else {
                        "constrained"
                    },
                ),
            ]
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, kind)| *kind)
            .collect();
            inv.delegation.push(row(
                &u.sam_account_name,
                &u.base.object_identifier,
                &[
                    ("kind", kinds.join(", ")),
                    ("targets", u.allowed_to_delegate_to.join(", ")),
                    ("enabled", u.enabled.to_string()),
                ],
            ));
        }
    }
    for c in &snapshot.computers {
        if c.is_dc {
            inv.domain_controllers.push(row(
                c.sam_account_name.trim_end_matches('$'),
                &c.base.object_identifier,
                &[
                    ("DNS host name", c.dns_host_name.clone().unwrap_or_default()),
                    ("read-only", c.is_read_only_dc.to_string()),
                    (
                        "operating system",
                        c.operating_system.clone().unwrap_or_default(),
                    ),
                    ("enabled", c.enabled.to_string()),
                ],
            ));
        }
        if c.unconstrained_delegation
            || !c.allowed_to_delegate_to.is_empty()
            || !c.allowed_to_act.is_empty()
        {
            let mut details = vec![
                ("enabled", c.enabled.to_string()),
                ("is DC", c.is_dc.to_string()),
            ];
            if c.unconstrained_delegation {
                details.push(("unconstrained", "true".to_string()));
            }
            if !c.allowed_to_delegate_to.is_empty() {
                details.push((
                    "constrained targets",
                    if c.trusted_to_auth {
                        "protocol transition: "
                    } else {
                        ""
                    }
                    .to_string()
                        + &c.allowed_to_delegate_to.join(", "),
                ));
            }
            if !c.allowed_to_act.is_empty() {
                details.push((
                    "allowed to act",
                    c.allowed_to_act
                        .iter()
                        .map(|r| snapshot.principal_display_name(&r.object_identifier))
                        .collect::<Vec<_>>()
                        .join(", "),
                ));
            }
            inv.delegation.push(row(
                &c.sam_account_name,
                &c.base.object_identifier,
                &details,
            ));
        }
    }
    for t in &snapshot.trusts {
        inv.trusts.push(row(
            &t.name,
            &t.base.object_identifier,
            &[
                ("type", t.type_name.clone()),
                ("direction", t.direction_name.clone()),
                ("SID filtering", t.sid_filtering_enabled.to_string()),
                ("transitive", t.is_transitive.to_string()),
                ("attributes", format!("0x{:X}", t.attributes)),
            ],
        ));
    }
    let linked: BTreeMap<&str, Vec<String>> = {
        let mut map: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for ou in &snapshot.ous {
            for link in &ou.linked_gpos {
                map.entry(link.guid.as_str()).or_default().push(format!(
                    "{}{}",
                    ou.base.name,
                    if link.enforced { " (enforced)" } else { "" }
                ));
            }
        }
        for d in &snapshot.domains {
            for link in &d.linked_gpos {
                map.entry(link.guid.as_str()).or_default().push(format!(
                    "domain root{}",
                    if link.enforced { " (enforced)" } else { "" }
                ));
            }
        }
        map
    };
    for g in &snapshot.gpos {
        inv.group_policy_objects.push(row(
            &g.display_name,
            &g.base.object_identifier,
            &[
                ("status", g.status.clone().unwrap_or_default()),
                (
                    "linked at",
                    linked
                        .get(g.base.object_identifier.as_str())
                        .cloned()
                        .unwrap_or_default()
                        .join(", "),
                ),
                ("path", g.gpc_file_sys_path.clone().unwrap_or_default()),
            ],
        ));
    }
    for t in &snapshot.templates {
        if t.enabled || !t.enrollment_rights.is_empty() {
            inv.certificate_templates.push(row(
                t.display_name.as_deref().unwrap_or(&t.base.name),
                &t.base.object_identifier,
                &[
                    ("issued by", t.issuing_cas.join(", ")),
                    (
                        "EKUs",
                        if t.eku_names.is_empty() {
                            "none (any purpose)".to_string()
                        } else {
                            t.eku_names.join(", ")
                        },
                    ),
                    (
                        "enrollee supplies subject",
                        t.enrollee_supplies_subject.to_string(),
                    ),
                    ("manager approval", t.requires_manager_approval.to_string()),
                    (
                        "can enroll",
                        t.enrollment_rights
                            .iter()
                            .map(|r| r.principal_name.clone())
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                ],
            ));
        }
    }
    for ca in &snapshot.cas {
        inv.certificate_authorities.push(row(
            &ca.ca_name,
            &ca.base.object_identifier,
            &[
                (
                    "DNS host name",
                    ca.dns_host_name.clone().unwrap_or_default(),
                ),
                ("templates", ca.certificate_templates.len().to_string()),
            ],
        ));
    }
    inv
}

impl Report {
    /// Assemble the report. `snapshot` is `None` when nothing was collected.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        version: &str,
        session: &SessionInfo,
        target: &TargetInfo,
        collection: &CollectionStatus,
        snapshot: Option<&AdSnapshot>,
        findings: &[Finding],
        attack_paths: &[AttackPath],
        limitations: Vec<String>,
        bloodhound_files: Vec<String>,
    ) -> Report {
        let mut findings_by_severity: BTreeMap<String, usize> = BTreeMap::new();
        for f in findings {
            *findings_by_severity.entry(f.severity.clone()).or_insert(0) += 1;
        }
        let summary = ReportSummary {
            status: session.status.clone(),
            partial: session.status == "partial",
            object_counts: snapshot
                .map(crate::objects::object_counts)
                .unwrap_or_default(),
            total_objects: snapshot.map(AdSnapshot::object_count).unwrap_or(0),
            finding_count: findings.len(),
            findings_by_severity,
            modules_requested: collection
                .modules
                .iter()
                .filter(|m| m.status != "not-requested")
                .count(),
            modules_succeeded: collection
                .modules
                .iter()
                .filter(|m| m.status == "succeeded")
                .count(),
            modules_failed: collection
                .modules
                .iter()
                .filter(|m| m.status == "failed")
                .count(),
            modules_not_implemented: collection
                .modules
                .iter()
                .filter(|m| m.status == "not-implemented")
                .count(),
            attack_path_count: attack_paths.len(),
            bloodhound_files,
        };
        Report {
            tool: "inAD".to_string(),
            version: version.to_string(),
            generated_at: chrono::Utc::now().to_rfc3339(),
            session: session.clone(),
            target: target.clone(),
            collection: collection.clone(),
            summary,
            findings: findings.to_vec(),
            attack_paths: attack_paths.to_vec(),
            inventory: snapshot.map(build_inventory).unwrap_or_default(),
            limitations,
        }
    }

    /// Rebuild the derived parts after the summary fields were edited.
    pub fn refresh(&mut self) {
        self.summary.status = self.session.status.clone();
        self.summary.partial = self.session.status == "partial";
    }

    /// The JSON report.
    pub fn to_json(&self) -> crate::error::Result<Vec<u8>> {
        serde_json::to_vec_pretty(self).map_err(|e| crate::error::InadError::Export(e.to_string()))
    }

    /// The Markdown report.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let s = &self.session;
        let _ = writeln!(out, "# inAD assessment report");
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Domain:** {}", md(&self.target.domain));
        let _ = writeln!(out, "- **Session:** {}", md(&s.session_id));
        let _ = writeln!(out, "- **Status:** {}", md(&s.status));
        if s.status != "completed" {
            let failed: Vec<String> = self
                .collection
                .modules
                .iter()
                .filter(|m| m.status != "succeeded" && m.status != "not-requested")
                .map(|m| m.module.clone())
                .collect();
            let _ = writeln!(
                out,
                "- **This report is incomplete.** Modules without results: {}.",
                md(&failed.join(", "))
            );
        }
        let _ = writeln!(out, "- **Started:** {}", md(&s.started_at));
        let _ = writeln!(
            out,
            "- **Finished:** {}",
            md(s.finished_at.as_deref().unwrap_or("-"))
        );
        let _ = writeln!(out, "- **Tool:** inAD {} (read-only)", md(&self.version));
        let _ = writeln!(out);

        let _ = writeln!(out, "## Summary");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Measure | Value |");
        let _ = writeln!(out, "|---|---|");
        let _ = writeln!(
            out,
            "| Objects collected | {} |",
            self.summary.total_objects
        );
        for (kind, count) in &self.summary.object_counts {
            let _ = writeln!(out, "| {} | {} |", md(kind), count);
        }
        let _ = writeln!(
            out,
            "| Modules requested / succeeded / failed / not implemented | {} / {} / {} / {} |",
            self.summary.modules_requested,
            self.summary.modules_succeeded,
            self.summary.modules_failed,
            self.summary.modules_not_implemented
        );
        let _ = writeln!(out, "| Findings | {} |", self.summary.finding_count);
        for (sev, count) in SEVERITIES.iter().filter_map(|sev| {
            self.summary
                .findings_by_severity
                .get(*sev)
                .map(|c| (*sev, c))
        }) {
            let _ = writeln!(out, "| Findings ({}) | {} |", sev, count);
        }
        let _ = writeln!(out, "| Attack paths | {} |", self.summary.attack_path_count);
        if !self.summary.bloodhound_files.is_empty() {
            let _ = writeln!(
                out,
                "| BloodHound files | {} |",
                self.summary.bloodhound_files.len()
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "## Target");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Setting | Value |");
        let _ = writeln!(out, "|---|---|");
        let _ = writeln!(out, "| Domain | {} |", md(&self.target.domain));
        if let Some(f) = &self.target.forest {
            let _ = writeln!(out, "| Forest | {} |", md(f));
        }
        let _ = writeln!(out, "| Base DN | {} |", md(&self.target.base_dn));
        let _ = writeln!(
            out,
            "| Domain controller | {} |",
            md(self.target.dc.as_deref().unwrap_or("-"))
        );
        let _ = writeln!(
            out,
            "| DC address | {} |",
            md(self.target.dc_ip.as_deref().unwrap_or("-"))
        );
        if !self.target.resolved_addresses.is_empty() {
            let _ = writeln!(
                out,
                "| Resolved to | {} |",
                md(&self.target.resolved_addresses.join(", "))
            );
        }
        let _ = writeln!(
            out,
            "| Transport | {} on port {} |",
            md(transport_label(&self.target.transport)),
            self.target.port
        );
        match self.target.tls_verified {
            Some(true) => {
                let _ = writeln!(out, "| TLS | certificate verified |");
            }
            Some(false) => {
                let _ = writeln!(out, "| TLS | **certificate verification disabled** |");
            }
            None => {
                let _ = writeln!(out, "| TLS | none (plaintext LDAP) |");
            }
        }
        let _ = writeln!(
            out,
            "| Authentication | {} |",
            md(&self.target.authentication.method)
        );
        let _ = writeln!(
            out,
            "| Account | {} |",
            md(self
                .target
                .authentication
                .username
                .as_deref()
                .unwrap_or("anonymous"))
        );
        let _ = writeln!(
            out,
            "| Credential source | {} |",
            md(&self.target.authentication.credential_source)
        );
        let _ = writeln!(
            out,
            "| Nameserver | {} |",
            md(self.target.nameserver.as_deref().unwrap_or("system"))
        );
        if !self.target.scope.allowlist.is_empty() {
            let _ = writeln!(
                out,
                "| Allowlist | {} |",
                md(&self.target.scope.allowlist.join(", "))
            );
        }
        if !self.target.scope.exclude.is_empty() {
            let _ = writeln!(
                out,
                "| Excluded | {} |",
                md(&self.target.scope.exclude.join(", "))
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "## Collection status");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Module | Status | Objects | Time | Detail |");
        let _ = writeln!(out, "|---|---|---|---|---|");
        for m in self
            .collection
            .modules
            .iter()
            .filter(|m| m.status != "not-requested")
        {
            let detail = match &m.error {
                Some(e) => format!("{}: {}", e.stage, e.message),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} ms | {} |",
                md(&m.module),
                md(&m.status),
                m.objects
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                m.duration_ms,
                md(&detail)
            );
        }
        let _ = writeln!(out);

        if !self.findings.is_empty() {
            let _ = writeln!(out, "## Findings");
            let _ = writeln!(out);
            for f in &self.findings {
                let _ = writeln!(out, "### {} - {}", md(&f.id), md(&f.title));
                let _ = writeln!(out);
                let _ = writeln!(
                    out,
                    "**Severity:** {} · **Confidence:** {} · **Affected objects:** {}",
                    f.severity, f.confidence, f.count
                );
                let _ = writeln!(out);
                let _ = writeln!(out, "{}", md(&f.description));
                let _ = writeln!(out);
                let _ = writeln!(out, "**Recommendation:** {}", md(&f.recommendation));
                let _ = writeln!(out);
                let _ = writeln!(out, "| Object | Identifier | Evidence |");
                let _ = writeln!(out, "|---|---|---|");
                for a in f.affected.iter().take(TABLE_LIMIT) {
                    let _ = writeln!(
                        out,
                        "| {} | {} | {} |",
                        md(&a.subject),
                        md(&a.object_identifier),
                        md(&a.evidence.join("<br>"))
                    );
                }
                out.push_str(&truncation_note(f.affected.len()));
                let _ = writeln!(out);
            }
        } else if self.summary.modules_succeeded > 0 {
            let _ = writeln!(out, "## Findings");
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "No misconfiguration matched the rules for the data that was collected."
            );
            let _ = writeln!(out);
        }

        if !self.attack_paths.is_empty() {
            let _ = writeln!(out, "## Attack paths");
            let _ = writeln!(out);
            let _ = writeln!(out, "Shortest relationship chains from a non-privileged account to a privileged target, as found in the collected data.");
            let _ = writeln!(out);
            for (index, p) in self.attack_paths.iter().take(TABLE_LIMIT).enumerate() {
                let mut line = format!("{}. **{}**", index + 1, md(&p.start_name));
                for step in &p.steps {
                    let _ = write!(line, " → {} →", md(&step.kind));
                }
                let _ = writeln!(line, " **{}**", md(&p.goal_name));
                // The line is built separately so that the names are escaped once.
                let _ = writeln!(out, "{line}");
            }
            out.push_str(&truncation_note(self.attack_paths.len()));
        }

        let inv = &self.inventory;
        let _ = writeln!(out, "## Inventories");
        let _ = writeln!(out);
        inventory_section(&mut out, "Privileged accounts", &inv.privileged_accounts);
        inventory_section(&mut out, "Domain controllers", &inv.domain_controllers);
        inventory_section(
            &mut out,
            "Kerberoastable accounts",
            &inv.kerberoastable_accounts,
        );
        inventory_section(
            &mut out,
            "Accounts without Kerberos pre-authentication",
            &inv.asrep_roastable_accounts,
        );
        inventory_section(&mut out, "Delegation", &inv.delegation);
        inventory_section(&mut out, "Trusts", &inv.trusts);
        inventory_section(&mut out, "Group policy objects", &inv.group_policy_objects);
        inventory_section(
            &mut out,
            "Certificate templates",
            &inv.certificate_templates,
        );
        inventory_section(
            &mut out,
            "Certificate authorities",
            &inv.certificate_authorities,
        );

        if !self.limitations.is_empty() {
            let _ = writeln!(out, "## Limitations");
            let _ = writeln!(out);
            for l in &self.limitations {
                let _ = writeln!(out, "- {}", l);
            }
            let _ = writeln!(out);
        }
        out
    }

    /// The HTML report: a single self-contained document without scripts.
    pub fn to_html(&self) -> String {
        let mut out = String::new();
        out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
        out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        out.push_str("<title>inAD assessment report</title>\n");
        out.push_str("<style>\n");
        out.push_str("body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem;color:#1a1a1a;line-height:1.45}\n");
        out.push_str("table{border-collapse:collapse;width:100%;margin:0.5rem 0 1.25rem}\nth,td{border:1px solid #ccc;padding:0.35rem 0.5rem;text-align:left;vertical-align:top;font-size:0.9rem}\nth{background:#f2f2f2}\n");
        out.push_str(
            "code{font-family:ui-monospace,monospace;font-size:0.85em;word-break:break-all}\n",
        );
        out.push_str(".critical{color:#fff;background:#8b0000;padding:0 0.3rem}.high{color:#fff;background:#c0392b;padding:0 0.3rem}\n");
        out.push_str(".medium{background:#f39c12;padding:0 0.3rem}.low{background:#f7df84;padding:0 0.3rem}.info{background:#dfe6e9;padding:0 0.3rem}\n");
        out.push_str(".failed{color:#8b0000;font-weight:600}.partial{color:#8a5a00;font-weight:600}.notice{background:#fff4e5;border:1px solid #e0a800;padding:0.6rem 0.8rem;margin:0.5rem 0 1rem}\n");
        out.push_str("h1{font-size:1.6rem}h2{font-size:1.25rem;border-bottom:1px solid #ddd;padding-bottom:0.2rem;margin-top:2rem}h3{font-size:1.05rem;margin-bottom:0.2rem}\n");
        out.push_str("</style>\n</head>\n<body>\n");
        let s = &self.session;
        let _ = writeln!(out, "<h1>inAD assessment report</h1>");
        if s.status != "completed" {
            let failed: Vec<String> = self
                .collection
                .modules
                .iter()
                .filter(|m| m.status != "succeeded" && m.status != "not-requested")
                .map(|m| html(&m.module))
                .collect();
            let _ = writeln!(
                out,
                "<p class=\"notice\">This report is incomplete. Modules without results: {}.</p>",
                failed.join(", ")
            );
        }
        out.push_str("<table><tbody>\n");
        let _ = writeln!(
            out,
            "<tr><th>Domain</th><td>{}</td></tr>",
            html(&self.target.domain)
        );
        let _ = writeln!(
            out,
            "<tr><th>Session</th><td><code>{}</code></td></tr>",
            html(&s.session_id)
        );
        let _ = writeln!(
            out,
            "<tr><th>Status</th><td class=\"{}\">{}</td></tr>",
            html(&s.status),
            html(&s.status)
        );
        let _ = writeln!(
            out,
            "<tr><th>Started</th><td>{}</td></tr>",
            html(&s.started_at)
        );
        let _ = writeln!(
            out,
            "<tr><th>Finished</th><td>{}</td></tr>",
            html(s.finished_at.as_deref().unwrap_or("-"))
        );
        let _ = writeln!(
            out,
            "<tr><th>Tool</th><td>inAD {} (read-only)</td></tr>",
            html(&self.version)
        );
        out.push_str("</tbody></table>\n");

        let _ = writeln!(out, "<h2>Summary</h2>");
        out.push_str("<table><thead><tr><th>Measure</th><th>Value</th></tr></thead><tbody>");
        let _ = writeln!(
            out,
            "<tr><td>Objects collected</td><td>{}</td></tr>",
            self.summary.total_objects
        );
        for (kind, count) in &self.summary.object_counts {
            let _ = writeln!(out, "<tr><td>{}</td><td>{}</td></tr>", html(kind), count);
        }
        let _ = writeln!(out, "<tr><td>Modules requested / succeeded / failed / not implemented</td><td>{} / {} / {} / {}</td></tr>", self.summary.modules_requested, self.summary.modules_succeeded, self.summary.modules_failed, self.summary.modules_not_implemented);
        let _ = writeln!(
            out,
            "<tr><td>Findings</td><td>{}</td></tr>",
            self.summary.finding_count
        );
        for (sev, count) in &self.summary.findings_by_severity {
            let _ = writeln!(
                out,
                "<tr><td>Findings ({})</td><td>{}</td></tr>",
                html(sev),
                count
            );
        }
        let _ = writeln!(
            out,
            "<tr><td>Attack paths</td><td>{}</td></tr>",
            self.summary.attack_path_count
        );
        out.push_str("</tbody></table>\n");

        let _ = writeln!(out, "<h2>Target</h2>");
        out.push_str("<table><tbody>");
        let _ = writeln!(
            out,
            "<tr><th>Domain</th><td>{}</td></tr>",
            html(&self.target.domain)
        );
        if let Some(f) = &self.target.forest {
            let _ = writeln!(out, "<tr><th>Forest</th><td>{}</td></tr>", html(f));
        }
        let _ = writeln!(
            out,
            "<tr><th>Base DN</th><td><code>{}</code></td></tr>",
            html(&self.target.base_dn)
        );
        let _ = writeln!(
            out,
            "<tr><th>Domain controller</th><td>{}</td></tr>",
            html(self.target.dc.as_deref().unwrap_or("-"))
        );
        let _ = writeln!(
            out,
            "<tr><th>DC address</th><td>{}</td></tr>",
            html(self.target.dc_ip.as_deref().unwrap_or("-"))
        );
        if !self.target.resolved_addresses.is_empty() {
            let _ = writeln!(
                out,
                "<tr><th>Resolved to</th><td>{}</td></tr>",
                html(&self.target.resolved_addresses.join(", "))
            );
        }
        let _ = writeln!(
            out,
            "<tr><th>Transport</th><td>{} on port {}</td></tr>",
            html(transport_label(&self.target.transport)),
            self.target.port
        );
        let tls = match self.target.tls_verified {
            Some(true) => "certificate verified",
            Some(false) => "<strong>certificate verification disabled</strong>",
            None => "none (plaintext LDAP)",
        };
        let _ = writeln!(out, "<tr><th>TLS</th><td>{}</td></tr>", tls);
        let _ = writeln!(
            out,
            "<tr><th>Authentication</th><td>{}</td></tr>",
            html(&self.target.authentication.method)
        );
        let _ = writeln!(
            out,
            "<tr><th>Account</th><td>{}</td></tr>",
            html(
                self.target
                    .authentication
                    .username
                    .as_deref()
                    .unwrap_or("anonymous")
            )
        );
        let _ = writeln!(
            out,
            "<tr><th>Credential source</th><td>{}</td></tr>",
            html(&self.target.authentication.credential_source)
        );
        let _ = writeln!(
            out,
            "<tr><th>Nameserver</th><td>{}</td></tr>",
            html(self.target.nameserver.as_deref().unwrap_or("system"))
        );
        if !self.target.scope.allowlist.is_empty() {
            let _ = writeln!(
                out,
                "<tr><th>Allowlist</th><td>{}</td></tr>",
                html(&self.target.scope.allowlist.join(", "))
            );
        }
        if !self.target.scope.exclude.is_empty() {
            let _ = writeln!(
                out,
                "<tr><th>Excluded</th><td>{}</td></tr>",
                html(&self.target.scope.exclude.join(", "))
            );
        }
        out.push_str("</tbody></table>\n");

        let _ = writeln!(out, "<h2>Collection status</h2>");
        out.push_str("<table><thead><tr><th>Module</th><th>Status</th><th>Objects</th><th>Time</th><th>Detail</th></tr></thead><tbody>");
        for m in self
            .collection
            .modules
            .iter()
            .filter(|m| m.status != "not-requested")
        {
            let detail = match &m.error {
                Some(e) => format!("{}: {}", e.stage, e.message),
                None => String::new(),
            };
            let _ =
                writeln!(
                out,
                "<tr><td>{}</td><td class=\"{}\">{}</td><td>{}</td><td>{} ms</td><td>{}</td></tr>",
                html(&m.module),
                html(&m.status),
                html(&m.status),
                m.objects.map(|n| n.to_string()).unwrap_or_else(|| "-".to_string()),
                m.duration_ms,
                html(&detail)
            );
        }
        out.push_str("</tbody></table>\n");

        if !self.findings.is_empty() {
            let _ = writeln!(out, "<h2>Findings</h2>");
            for f in &self.findings {
                let _ = writeln!(out, "<h3>{} - {}</h3>", html(&f.id), html(&f.title));
                let _ = writeln!(
                    out,
                    "<p><span class=\"{}\">{}</span> · confidence {} · {} affected object(s)</p>",
                    html(&f.severity),
                    html(&f.severity),
                    f.confidence,
                    f.count
                );
                let _ = writeln!(out, "<p>{}</p>", paragraphs(&f.description));
                let _ = writeln!(
                    out,
                    "<p><strong>Recommendation:</strong> {}</p>",
                    html(&f.recommendation)
                );
                out.push_str("<table><thead><tr><th>Object</th><th>Identifier</th><th>Evidence</th></tr></thead><tbody>");
                for a in f.affected.iter().take(TABLE_LIMIT) {
                    let _ = writeln!(
                        out,
                        "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                        html(&a.subject),
                        html(&a.object_identifier),
                        a.evidence
                            .iter()
                            .map(|e| html(e))
                            .collect::<Vec<_>>()
                            .join("<br>")
                    );
                }
                out.push_str("</tbody></table>\n");
                if f.affected.len() > TABLE_LIMIT {
                    let _ = writeln!(
                        out,
                        "<p>… and {} more, see the JSON report.</p>",
                        f.affected.len() - TABLE_LIMIT
                    );
                }
            }
        } else if self.summary.modules_succeeded > 0 {
            let _ = writeln!(out, "<h2>Findings</h2>");
            let _ = writeln!(
                out,
                "<p>No misconfiguration matched the rules for the data that was collected.</p>"
            );
        }

        if !self.attack_paths.is_empty() {
            let _ = writeln!(out, "<h2>Attack paths</h2>");
            let _ = writeln!(out, "<p>Shortest relationship chains from a non-privileged account to a privileged target, as found in the collected data.</p>");
            out.push_str("<ol>\n");
            for p in self.attack_paths.iter().take(TABLE_LIMIT) {
                let mut line = format!("<li><strong>{}</strong>", html(&p.start_name));
                for step in &p.steps {
                    let _ = write!(line, " → {} →", html(&step.kind));
                }
                let _ = writeln!(line, " <strong>{}</strong></li>", html(&p.goal_name));
                out.push_str(&line);
            }
            out.push_str("</ol>\n");
            if self.attack_paths.len() > TABLE_LIMIT {
                let _ = writeln!(
                    out,
                    "<p>… and {} more, see the JSON report.</p>",
                    self.attack_paths.len() - TABLE_LIMIT
                );
            }
        }

        let inv = &self.inventory;
        let _ = writeln!(out, "<h2>Inventories</h2>");
        for (title, rows) in [
            ("Privileged accounts", &inv.privileged_accounts),
            ("Domain controllers", &inv.domain_controllers),
            ("Kerberoastable accounts", &inv.kerberoastable_accounts),
            (
                "Accounts without Kerberos pre-authentication",
                &inv.asrep_roastable_accounts,
            ),
            ("Delegation", &inv.delegation),
            ("Trusts", &inv.trusts),
            ("Group policy objects", &inv.group_policy_objects),
            ("Certificate templates", &inv.certificate_templates),
            ("Certificate authorities", &inv.certificate_authorities),
        ] {
            if rows.is_empty() {
                continue;
            }
            let _ = writeln!(out, "<h3>{}</h3>", html(title));
            out.push_str("<table><thead><tr><th>Name</th><th>Identifier</th><th>Details</th></tr></thead><tbody>");
            for r in rows.iter().take(TABLE_LIMIT) {
                let details: Vec<String> = r
                    .details
                    .iter()
                    .map(|(k, v)| format!("{}: {}", html(k), html(v)))
                    .collect();
                let _ = writeln!(
                    out,
                    "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                    html(&r.name),
                    html(&r.object_identifier),
                    details.join("<br>")
                );
            }
            out.push_str("</tbody></table>\n");
            if rows.len() > TABLE_LIMIT {
                let _ = writeln!(
                    out,
                    "<p>… and {} more, see the JSON report.</p>",
                    rows.len() - TABLE_LIMIT
                );
            }
        }

        if !self.limitations.is_empty() {
            let _ = writeln!(out, "<h2>Limitations</h2>");
            out.push_str("<ul>");
            for l in &self.limitations {
                let _ = writeln!(out, "<li>{}</li>", html(l));
            }
            out.push_str("</ul>\n");
        }
        out.push_str("</body>\n</html>\n");
        out
    }

    /// The plain-text report.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let bar = "-".repeat(78);
        let _ = writeln!(out, "{}", bar);
        let _ = writeln!(out, "inAD assessment report");
        let _ = writeln!(out, "{}", bar);
        let _ = writeln!(out, "Domain      : {}", self.target.domain);
        let _ = writeln!(out, "Session     : {}", self.session.session_id);
        let _ = writeln!(out, "Status      : {}", self.session.status);
        if self.session.status != "completed" {
            let failed: Vec<String> = self
                .collection
                .modules
                .iter()
                .filter(|m| m.status != "succeeded" && m.status != "not-requested")
                .map(|m| m.module.clone())
                .collect();
            let _ = writeln!(
                out,
                "INCOMPLETE  : modules without results: {}",
                failed.join(", ")
            );
        }
        let _ = writeln!(out, "Started     : {}", self.session.started_at);
        let _ = writeln!(
            out,
            "Finished    : {}",
            self.session.finished_at.as_deref().unwrap_or("-")
        );
        let _ = writeln!(out, "Tool        : inAD {} (read-only)", self.version);
        let _ = writeln!(out, "{}", bar);
        let _ = writeln!(out, "SUMMARY");
        let _ = writeln!(
            out,
            "  Objects collected            : {}",
            self.summary.total_objects
        );
        for (kind, count) in &self.summary.object_counts {
            let _ = writeln!(out, "  {:<28}: {}", kind, count);
        }
        let _ = writeln!(
            out,
            "  Modules req./ok/failed/not impl: {}/{}/{}/{}",
            self.summary.modules_requested,
            self.summary.modules_succeeded,
            self.summary.modules_failed,
            self.summary.modules_not_implemented
        );
        let _ = writeln!(
            out,
            "  Findings                     : {}",
            self.summary.finding_count
        );
        for (sev, count) in &self.summary.findings_by_severity {
            let _ = writeln!(out, "  finding {:<20}: {}", sev, count);
        }
        let _ = writeln!(
            out,
            "  Attack paths                 : {}",
            self.summary.attack_path_count
        );
        let _ = writeln!(out, "{}", bar);
        let _ = writeln!(out, "COLLECTION STATUS");
        for m in self
            .collection
            .modules
            .iter()
            .filter(|m| m.status != "not-requested")
        {
            let objects = m
                .objects
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "  {:<22} {:<15} {:>7} object(s) {:>7} ms",
                m.module, m.status, objects, m.duration_ms
            );
            if let Some(e) = &m.error {
                let _ = writeln!(out, "      [{}] {}", e.stage, e.message);
                if !e.hint.is_empty() {
                    let _ = writeln!(out, "      hint: {}", e.hint);
                }
            }
        }
        let _ = writeln!(out, "{}", bar);
        if !self.findings.is_empty() {
            let _ = writeln!(out, "FINDINGS");
            for f in &self.findings {
                let _ = writeln!(
                    out,
                    "  [{}] {} ({}, confidence {}, {} object(s))",
                    f.severity.to_uppercase(),
                    f.id,
                    f.title,
                    f.confidence,
                    f.count
                );
                let _ = writeln!(out, "      {}", f.description);
                let _ = writeln!(out, "      Recommendation: {}", f.recommendation);
                for a in f.affected.iter().take(15) {
                    let _ = writeln!(out, "      - {} ({})", a.subject, a.object_identifier);
                    for e in &a.evidence {
                        let _ = writeln!(out, "          {}", e);
                    }
                }
                if f.count > 15 {
                    let _ = writeln!(out, "      ... and {} more", f.count - 15);
                }
            }
        } else if self.summary.modules_succeeded > 0 {
            let _ = writeln!(out, "FINDINGS");
            let _ = writeln!(
                out,
                "  No misconfiguration matched the rules for the data that was collected."
            );
        }
        if !self.attack_paths.is_empty() {
            let _ = writeln!(out, "{}", bar);
            let _ = writeln!(out, "ATTACK PATHS");
            for p in self.attack_paths.iter().take(TABLE_LIMIT) {
                let mut line = format!("  {}", p.start_name);
                for step in &p.steps {
                    let _ = write!(line, " -> {} ->", step.kind);
                }
                let _ = writeln!(line, " {}", p.goal_name);
                let _ = writeln!(out, "{line}");
            }
            if self.attack_paths.len() > TABLE_LIMIT {
                let _ = writeln!(
                    out,
                    "  ... and {} more, see the JSON report.",
                    self.attack_paths.len() - TABLE_LIMIT
                );
            }
        }
        let inv = &self.inventory;
        let _ = writeln!(out, "{}", bar);
        let _ = writeln!(out, "INVENTORIES");
        for (title, rows) in [
            ("Privileged accounts", &inv.privileged_accounts),
            ("Domain controllers", &inv.domain_controllers),
            ("Kerberoastable accounts", &inv.kerberoastable_accounts),
            (
                "Accounts without Kerberos pre-authentication",
                &inv.asrep_roastable_accounts,
            ),
            ("Delegation", &inv.delegation),
            ("Trusts", &inv.trusts),
            ("Group policy objects", &inv.group_policy_objects),
            ("Certificate templates", &inv.certificate_templates),
            ("Certificate authorities", &inv.certificate_authorities),
        ] {
            if rows.is_empty() {
                continue;
            }
            let _ = writeln!(out, "  {} ({})", title, rows.len());
            for r in rows.iter().take(TABLE_LIMIT) {
                let details: Vec<String> = r
                    .details
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k, v))
                    .collect();
                let _ = writeln!(
                    out,
                    "    {} [{}] {}",
                    r.name,
                    r.object_identifier,
                    details.join("; ")
                );
            }
            if rows.len() > TABLE_LIMIT {
                let _ = writeln!(out, "    ... and {} more", rows.len() - TABLE_LIMIT);
            }
        }
        if !self.limitations.is_empty() {
            let _ = writeln!(out, "{}", bar);
            let _ = writeln!(out, "LIMITATIONS");
            for l in &self.limitations {
                let _ = writeln!(out, "  - {}", l);
            }
        }
        let _ = writeln!(out, "{}", bar);
        out
    }
}

/// Severity order used in summaries.
pub const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];

fn truncation_note(shown: usize) -> String {
    if shown > TABLE_LIMIT {
        format!("… and {} more, see the JSON report.\n", shown - TABLE_LIMIT)
    } else {
        String::new()
    }
}

fn inventory_section(out: &mut String, title: &str, rows: &[InventoryRow]) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "### {}", md(title));
    let _ = writeln!(out);
    let _ = writeln!(out, "| Name | Identifier | Details |");
    let _ = writeln!(out, "|---|---|---|");
    for r in rows.iter().take(TABLE_LIMIT) {
        let details: Vec<String> = r
            .details
            .iter()
            .map(|(k, v)| format!("{}: {}", md(k), md(v)))
            .collect();
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            md(&r.name),
            md(&r.object_identifier),
            details.join("<br>")
        );
    }
    out.push_str(&truncation_note(rows.len()));
    let _ = writeln!(out);
}

/// Escape text for Markdown: table cells cannot contain `|` or line breaks,
/// and markup must not be able to smuggle HTML into a rendered report.
fn md(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '|' => out.push_str("\\|"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Escape text for HTML element content and attribute values.
pub fn html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Wrap a description into paragraphs; text is escaped, line breaks kept.
fn paragraphs(text: &str) -> String {
    text.split("\n\n")
        .map(html)
        .collect::<Vec<_>>()
        .join("</p><p>")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adcs::Confidence;
    use crate::rules::Affected;

    fn session(status: &str) -> SessionInfo {
        SessionInfo {
            session_id: "0123456789abcdef".into(),
            status: status.into(),
            started_at: "2026-12-18T00:00:00+00:00".into(),
            finished_at: Some("2026-12-18T00:01:00+00:00".into()),
            inad_version: "0.1.0".into(),
            read_only: true,
            domain: "LAB.CORP".into(),
            modules: vec!["dns".into(), "users".into(), "smb".into()],
            exit_code: Some(0),
            notes: vec![],
        }
    }

    fn target() -> TargetInfo {
        TargetInfo {
            domain: "LAB.CORP".into(),
            base_dn: "DC=lab,DC=corp".into(),
            dc: Some("DC01.LAB.CORP".into()),
            port: 636,
            transport: "ldaps".into(),
            tls_verified: Some(true),
            authentication: crate::output::AuthInfo {
                method: "simple-bind".into(),
                username: Some("operator@LAB.CORP".into()),
                credential_source: "prompt".into(),
                anonymous: false,
            },
            ..Default::default()
        }
    }

    fn collection() -> CollectionStatus {
        let mut c = CollectionStatus::default();
        c.set(crate::output::ModuleStatus {
            module: "dns".into(),
            status: "succeeded".into(),
            objects: Some(3),
            duration_ms: 12,
            ..Default::default()
        });
        c.set(crate::output::ModuleStatus {
            module: "users".into(),
            status: "succeeded".into(),
            objects: Some(120),
            duration_ms: 800,
            ..Default::default()
        });
        c.set(crate::output::ModuleStatus {
            module: "smb".into(),
            status: "failed".into(),
            duration_ms: 10000,
            error: Some(crate::output::FailureInfo {
                stage: "tcp-connect".into(),
                message: "TCP connection failed: timed out".into(),
                hint: "check the firewall".into(),
            }),
            ..Default::default()
        });
        c.refresh();
        c
    }

    fn snapshot() -> AdSnapshot {
        let mut s = AdSnapshot {
            domain: "LAB.CORP".into(),
            domain_sid: Some("S-1-5-21-1-2-3".into()),
            ..Default::default()
        };
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1105".into(),
                ..Default::default()
            },
            sam_account_name: "svc".into(),
            enabled: true,
            spns: vec!["MSSQLSvc/db01 <script>alert(1)</script>".into()],
            ..Default::default()
        });
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-500".into(),
                ..Default::default()
            },
            sam_account_name: "Administrator".into(),
            enabled: true,
            high_value: true,
            password_never_expires: true,
            ..Default::default()
        });
        s.computers.push(AdComputer {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1000".into(),
                ..Default::default()
            },
            sam_account_name: "DC01$".into(),
            is_dc: true,
            dns_host_name: Some("dc01.lab.corp".into()),
            operating_system: Some("Windows Server 2019 Datacenter".into()),
            ..Default::default()
        });
        s
    }

    fn report(status: &str) -> Report {
        let finding = Finding {
            id: "AUTH-02".into(),
            family: "AUTH".into(),
            title: "Service accounts are exposed to Kerberoasting | <b>injected</b>".into(),
            severity: "high".into(),
            confidence: Confidence::High,
            description: "Any authenticated user can request a ticket. <script>alert(1)</script>"
                .into(),
            recommendation: "Use gMSAs.".into(),
            affected: (0..60)
                .map(|i| Affected {
                    subject: format!("svc{}", i),
                    object_identifier: format!("S-1-5-21-1-2-3-{}", 2000 + i),
                    evidence: vec![format!("servicePrincipalName: HTTP/svc{}", i)],
                })
                .collect(),
            count: 60,
        };
        let snap = snapshot();
        let path = AttackPath {
            start: "S-1-5-21-1-2-3-1105".into(),
            start_name: "svc".into(),
            goal: "S-1-5-21-1-2-3-512".into(),
            goal_name: "Domain Admins".into(),
            length: 1,
            steps: vec![crate::graph::GraphEdge {
                source: "S-1-5-21-1-2-3-1105".into(),
                target: "S-1-5-21-1-2-3-512".into(),
                kind: "GenericWrite".into(),
                detail: "GenericWrite group Domain Admins".into(),
            }],
        };
        Report::build(
            "0.1.0",
            &session(status),
            &target(),
            &collection(),
            Some(&snap),
            &[finding],
            &[path],
            vec!["SMB sessions are not collected.".into()],
            vec!["bloodhound/users.json".into()],
        )
    }

    #[test]
    fn json_report_roundtrips() {
        let r = report("partial");
        let bytes = r.to_json().unwrap();
        let back: Report = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back.summary.finding_count, 1);
        assert_eq!(back.summary.findings_by_severity.get("high"), Some(&1));
        assert_eq!(back.summary.modules_requested, 3);
        assert_eq!(back.summary.modules_failed, 1);
        assert_eq!(back.summary.status, "partial");
        assert!(back.summary.partial);
        assert_eq!(back.inventory.kerberoastable_accounts.len(), 1);
        assert_eq!(back.inventory.privileged_accounts.len(), 1);
        assert_eq!(back.inventory.domain_controllers[0].name, "DC01");
        assert_eq!(back.summary.object_counts.get("users"), Some(&2));
    }

    #[test]
    fn markdown_is_well_formed_and_escapes() {
        let md_text = report("completed").to_markdown();
        assert!(md_text.starts_with("# inAD assessment report"));
        assert!(md_text.contains(
            "| smb | failed | - | 10000 ms | tcp-connect: TCP connection failed: timed out |"
        ));
        assert!(!md_text.contains("<script>"), "script tags are escaped");
        assert!(
            !md_text.contains("<b>injected"),
            "HTML in titles is escaped"
        );
        assert!(
            md_text.contains("&lt;script&gt;alert(1)&lt;/script&gt;")
                || md_text.contains("&lt;script&gt;")
        );
        assert!(md_text.contains("| svc0 | S-1-5-21-1-2-3-2000 |"));
        assert!(md_text.contains("… and 10 more"));
        assert!(md_text.contains("## Limitations"));
        assert!(md_text.contains("- SMB sessions are not collected."));
        // The path line must be in the document, not just built.
        assert!(md_text.contains("1. **svc** → GenericWrite → **Domain Admins**"));
        let html_text = report("completed").to_html();
        assert!(html_text.contains(
            "<li><strong>svc</strong> → GenericWrite → <strong>Domain Admins</strong></li>"
        ));
        let txt = report("completed").to_text();
        assert!(txt
            .lines()
            .any(|l| l.trim() == "svc -> GenericWrite -> Domain Admins"));
    }

    #[test]
    fn markdown_marks_incomplete_reports() {
        let md_text = report("partial").to_markdown();
        assert!(md_text.contains("This report is incomplete"));
        let complete = report("completed").to_markdown();
        assert!(!complete.contains("This report is incomplete"));
    }

    #[test]
    fn html_is_valid_and_escapes() {
        let html_text = report("partial").to_html();
        assert!(html_text.starts_with("<!DOCTYPE html>\n<html lang=\"en\">"));
        assert!(html_text.ends_with("</body>\n</html>\n"));
        assert!(!html_text.contains("<script>alert(1)</script>"));
        assert!(!html_text.contains("<b>injected</b>"));
        assert!(html_text.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html_text.contains("<script"), "the report has no scripts");
        assert!(html_text.contains("This report is incomplete"));
        assert!(html_text.contains("class=\"high\">high</span>"));
        // Structure: tables open and close in step.
        assert_eq!(
            html_text.matches("<table>").count(),
            html_text.matches("</table>").count()
        );
        assert_eq!(
            html_text.matches("<tbody>").count(),
            html_text.matches("</tbody>").count()
        );
        assert_eq!(
            html_text.matches("<tr>").count(),
            html_text.matches("</tr>").count()
        );
        assert_eq!(
            html_text.matches("<h3>").count(),
            html_text.matches("</h3>").count()
        );
        assert!(
            html_text.contains("<td>S-1-5-21-1-2-3-2000</td>")
                || html_text.contains("<code>S-1-5-21-1-2-3-2000</code>")
        );
    }

    #[test]
    fn text_report_lists_failures() {
        let text = report("partial").to_text();
        assert!(text.contains("INCOMPLETE"));
        assert!(text
            .lines()
            .any(|l| l.contains("smb") && l.contains("failed") && l.contains("10000")));
        assert!(text.contains("[tcp-connect] TCP connection failed: timed out"));
        assert!(text.contains("hint: check the firewall"));
        assert!(text.contains("[HIGH] AUTH-02"));
    }

    #[test]
    fn report_without_data_has_no_findings() {
        let r = Report::build(
            "0.1.0",
            &session("failed"),
            &target(),
            &CollectionStatus::default(),
            None,
            &[],
            &[],
            vec![],
            vec![],
        );
        assert_eq!(r.summary.total_objects, 0);
        assert!(r.inventory.privileged_accounts.is_empty());
        let md_text = r.to_markdown();
        assert!(!md_text.contains("## Findings"));
        assert!(md_text.contains("This report is incomplete"));
    }

    #[test]
    fn html_escapes_quotes_and_ampersands() {
        assert_eq!(
            html("a & \"b\" 'c' <d>"),
            "a &amp; &quot;b&quot; &#39;c&#39; &lt;d&gt;"
        );
    }

    #[test]
    fn target_metadata_never_has_a_password_field() {
        let auth = crate::output::AuthInfo {
            method: "simple-bind".into(),
            username: Some("operator".into()),
            credential_source: "env".into(),
            anonymous: false,
        };
        let json = serde_json::to_string(&auth).unwrap();
        assert_eq!(
            json,
            r#"{"method":"simple-bind","username":"operator","credential_source":"env","anonymous":false}"#
        );
        let t = TargetInfo {
            authentication: auth,
            ..target()
        };
        assert!(!serde_json::to_string(&t)
            .unwrap()
            .to_lowercase()
            .contains("password"));
    }
}
