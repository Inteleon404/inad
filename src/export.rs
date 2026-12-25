//! CSV exports of the collected data.
//!
//! The archive always carries the full data as JSON under `data/`. When an
//! operator asks for CSV (`--format csv` or `--export`) the same collections
//! are additionally written under `exports/`, one table per object type,
//! with a fixed column order so the files can be diffed between sessions.
//!
//! Cells are RFC 4180 quoted, and a cell that starts with `=`, `+`, `-` or
//! `@` is prefixed with a quote so spreadsheet programs do not evaluate it
//! as a formula.

use crate::archive::Workspace;
use crate::error::Result;
use crate::objects::model::*;
use crate::rules::Finding;
use std::fmt::Write as _;

/// One CSV table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CsvTable {
    /// File stem, e.g. `users` for `exports/users.csv`.
    pub name: &'static str,
    pub header: Vec<&'static str>,
    pub rows: Vec<Vec<String>>,
}

impl CsvTable {
    /// Render the table as RFC 4180 CSV with a header row.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            self.header
                .iter()
                .map(|h| csv_cell(h))
                .collect::<Vec<_>>()
                .join(",")
        );
        for row in &self.rows {
            let _ = writeln!(
                out,
                "{}",
                row.iter()
                    .map(|c| csv_cell(c))
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        out
    }
}

/// Quote a CSV field and neutralise spreadsheet formulas.
pub fn csv_cell(text: &str) -> String {
    let dangerous = text
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@'));
    let text = if dangerous {
        format!("'{}", text)
    } else {
        text.to_string()
    };
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

fn opt(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

fn time(value: Option<i64>) -> String {
    unix_to_rfc3339_opt(value).unwrap_or_default()
}

fn list(values: &[String]) -> String {
    values.join(" ")
}

fn principals(snapshot: &AdSnapshot, base: &AdBase) -> String {
    base.aces
        .iter()
        .map(|a| {
            format!(
                "{}:{}",
                a.right_name,
                snapshot.principal_display_name(&a.principal_sid)
            )
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Build every CSV table for a snapshot. Empty collections produce no table.
pub fn tables(snapshot: &AdSnapshot, findings: &[Finding]) -> Vec<CsvTable> {
    let mut out = Vec::new();

    let mut f = CsvTable {
        name: "findings",
        header: vec![
            "id",
            "family",
            "title",
            "severity",
            "confidence",
            "affected_count",
            "subject",
            "object_identifier",
            "evidence",
            "recommendation",
        ],
        rows: Vec::new(),
    };
    for finding in findings {
        if finding.affected.is_empty() {
            continue;
        }
        for a in &finding.affected {
            f.rows.push(vec![
                finding.id.clone(),
                finding.family.clone(),
                finding.title.to_string(),
                finding.severity.clone(),
                finding.confidence.to_string(),
                finding.count.to_string(),
                a.subject.clone(),
                a.object_identifier.clone(),
                a.evidence.join(" | "),
                finding.recommendation.clone(),
            ]);
        }
    }
    out.push(f);

    if !snapshot.users.is_empty() {
        let mut t = CsvTable {
            name: "users",
            header: vec![
                "sAMAccountName",
                "distinguishedName",
                "objectSid",
                "enabled",
                "adminCount",
                "highValue",
                "userAccountControl",
                "uacFlags",
                "passwordNeverExpires",
                "passwordNotRequired",
                "dontRequirePreauth",
                "unconstrainedDelegation",
                "trustedToAuth",
                "notDelegated",
                "allowedToDelegateTo",
                "spns",
                "primaryGroupSid",
                "sidHistory",
                "memberOf",
                "lastLogonTimestamp",
                "pwdLastSet",
                "whenCreated",
                "email",
                "title",
                "department",
                "description",
                "accessControl",
            ],
            rows: Vec::new(),
        };
        for u in &snapshot.users {
            t.rows.push(vec![
                u.sam_account_name.clone(),
                u.base.distinguished_name.clone(),
                u.base.object_identifier.clone(),
                u.enabled.to_string(),
                u.admin_count.to_string(),
                u.high_value.to_string(),
                u.user_account_control
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                uac_flag_names(u.user_account_control.unwrap_or(0)).join(" "),
                u.password_never_expires.to_string(),
                u.password_not_required.to_string(),
                u.dont_require_preauth.to_string(),
                u.unconstrained_delegation.to_string(),
                u.trusted_to_auth.to_string(),
                u.not_delegated.to_string(),
                list(&u.allowed_to_delegate_to),
                list(&u.spns),
                opt(&u.primary_group_sid),
                list(&u.sid_history),
                list(&u.member_of),
                time(u.last_logon_timestamp),
                time(u.pwd_last_set),
                time(u.base.when_created),
                opt(&u.email),
                opt(&u.title),
                opt(&u.department),
                opt(&u.base.description),
                principals(snapshot, &u.base),
            ]);
        }
        out.push(t);
    }

    if !snapshot.groups.is_empty() {
        let mut t = CsvTable {
            name: "groups",
            header: vec![
                "sAMAccountName",
                "distinguishedName",
                "objectSid",
                "scope",
                "adminCount",
                "highValue",
                "memberCount",
                "members",
                "sidHistory",
                "description",
                "whenCreated",
                "aclProtected",
                "accessControl",
            ],
            rows: Vec::new(),
        };
        for g in &snapshot.groups {
            let members: Vec<String> = snapshot
                .index
                .group_members
                .get(&g.base.object_identifier)
                .cloned()
                .unwrap_or_default();
            t.rows.push(vec![
                g.sam_account_name.clone(),
                g.base.distinguished_name.clone(),
                g.base.object_identifier.clone(),
                opt(&g.scope),
                g.admin_count.to_string(),
                g.high_value.to_string(),
                members.len().to_string(),
                members.join(" "),
                list(&g.sid_history),
                opt(&g.base.description),
                time(g.base.when_created),
                g.base.is_acl_protected.to_string(),
                principals(snapshot, &g.base),
            ]);
        }
        out.push(t);
    }

    if !snapshot.computers.is_empty() {
        let mut t = CsvTable {
            name: "computers",
            header: vec![
                "sAMAccountName",
                "dNSHostName",
                "distinguishedName",
                "objectSid",
                "enabled",
                "isDC",
                "isReadOnlyDC",
                "operatingSystem",
                "operatingSystemVersion",
                "unconstrainedDelegation",
                "trustedToAuth",
                "allowedToDelegateTo",
                "allowedToAct",
                "hasLAPS",
                "spns",
                "lastLogonTimestamp",
                "pwdLastSet",
                "whenCreated",
                "description",
                "accessControl",
            ],
            rows: Vec::new(),
        };
        for c in &snapshot.computers {
            t.rows.push(vec![
                c.sam_account_name.clone(),
                opt(&c.dns_host_name),
                c.base.distinguished_name.clone(),
                c.base.object_identifier.clone(),
                c.enabled.to_string(),
                c.is_dc.to_string(),
                c.is_read_only_dc.to_string(),
                opt(&c.operating_system),
                opt(&c.operating_system_version),
                c.unconstrained_delegation.to_string(),
                c.trusted_to_auth.to_string(),
                list(&c.allowed_to_delegate_to),
                c.allowed_to_act
                    .iter()
                    .map(|r| snapshot.principal_display_name(&r.object_identifier))
                    .collect::<Vec<_>>()
                    .join(" "),
                c.has_laps.to_string(),
                list(&c.spns),
                time(c.last_logon_timestamp),
                time(c.pwd_last_set),
                time(c.base.when_created),
                opt(&c.base.description),
                principals(snapshot, &c.base),
            ]);
        }
        out.push(t);
    }

    if !snapshot.ous.is_empty() {
        let mut t = CsvTable {
            name: "ous",
            header: vec![
                "name",
                "distinguishedName",
                "objectGuid",
                "linkedGpos",
                "blocksInheritance",
                "description",
                "whenCreated",
                "accessControl",
            ],
            rows: Vec::new(),
        };
        for o in &snapshot.ous {
            let links: Vec<String> = o
                .linked_gpos
                .iter()
                .map(|l| format!("{}{}", l.guid, if l.enforced { " (enforced)" } else { "" }))
                .collect();
            t.rows.push(vec![
                o.base.name.clone(),
                o.base.distinguished_name.clone(),
                o.base.object_identifier.clone(),
                links.join(" "),
                o.blocks_inheritance.to_string(),
                opt(&o.base.description),
                time(o.base.when_created),
                principals(snapshot, &o.base),
            ]);
        }
        out.push(t);
    }

    if !snapshot.gpos.is_empty() {
        let mut t = CsvTable {
            name: "gpos",
            header: vec![
                "displayName",
                "objectGuid",
                "gpcFileSysPath",
                "status",
                "linkedAt",
                "description",
                "accessControl",
            ],
            rows: Vec::new(),
        };
        for g in &snapshot.gpos {
            let mut linked_at = Vec::new();
            for ou in &snapshot.ous {
                if ou
                    .linked_gpos
                    .iter()
                    .any(|l| l.guid == g.base.object_identifier)
                {
                    linked_at.push(ou.base.name.clone());
                }
            }
            if snapshot.domains.iter().any(|d| {
                d.linked_gpos
                    .iter()
                    .any(|l| l.guid == g.base.object_identifier)
            }) {
                linked_at.push("(domain root)".to_string());
            }
            t.rows.push(vec![
                g.display_name.clone(),
                g.base.object_identifier.clone(),
                opt(&g.gpc_file_sys_path),
                opt(&g.status),
                linked_at.join(" "),
                opt(&g.base.description),
                principals(snapshot, &g.base),
            ]);
        }
        out.push(t);
    }

    if !snapshot.trusts.is_empty() {
        let mut t = CsvTable {
            name: "trusts",
            header: vec![
                "targetDomain",
                "targetDomainSid",
                "flatName",
                "type",
                "direction",
                "isTransitive",
                "sidFilteringEnabled",
                "trustAttributes",
                "intraForest",
            ],
            rows: Vec::new(),
        };
        for tr in &snapshot.trusts {
            t.rows.push(vec![
                tr.name.clone(),
                opt(&tr.target_domain_sid),
                opt(&tr.flat_name),
                tr.type_name.clone(),
                tr.direction_name.clone(),
                tr.is_transitive.to_string(),
                tr.sid_filtering_enabled.to_string(),
                format!("0x{:X}", tr.attributes),
                tr.intra_forest.to_string(),
            ]);
        }
        out.push(t);
    }

    if !snapshot.templates.is_empty() {
        let mut t = CsvTable {
            name: "certificate_templates",
            header: vec![
                "name",
                "objectGuid",
                "distinguishedName",
                "issuedBy",
                "schemaVersion",
                "enrolleeSuppliesSubject",
                "managerApproval",
                "noSecurityExtension",
                "ekus",
                "canEnroll",
                "issuancePolicyGroups",
                "accessControl",
            ],
            rows: Vec::new(),
        };
        for tp in &snapshot.templates {
            t.rows.push(vec![
                tp.display_name
                    .clone()
                    .unwrap_or_else(|| tp.base.name.clone()),
                tp.base.object_identifier.clone(),
                tp.base.distinguished_name.clone(),
                tp.issuing_cas.join(" "),
                tp.schema_version.map(|v| v.to_string()).unwrap_or_default(),
                tp.enrollee_supplies_subject.to_string(),
                tp.requires_manager_approval.to_string(),
                tp.no_security_extension.to_string(),
                tp.eku_names.join(" "),
                tp.enrollment_rights
                    .iter()
                    .map(|r| format!("{}:{}", r.principal_name, r.right))
                    .collect::<Vec<_>>()
                    .join(" "),
                tp.issuance_policy_groups.join(" "),
                principals(snapshot, &tp.base),
            ]);
        }
        out.push(t);
    }

    if !snapshot.cas.is_empty() {
        let mut t = CsvTable {
            name: "certificate_authorities",
            header: vec![
                "name",
                "objectGuid",
                "distinguishedName",
                "dNSHostName",
                "flags",
                "templates",
                "accessControl",
            ],
            rows: Vec::new(),
        };
        for ca in &snapshot.cas {
            t.rows.push(vec![
                ca.ca_name.clone(),
                ca.base.object_identifier.clone(),
                ca.base.distinguished_name.clone(),
                opt(&ca.dns_host_name),
                ca.flags.map(|v| v.to_string()).unwrap_or_default(),
                ca.certificate_templates.join(" "),
                principals(snapshot, &ca.base),
            ]);
        }
        out.push(t);
    }

    // One row per access-control relationship.
    let mut acl = CsvTable {
        name: "access_control",
        header: vec![
            "principalSid",
            "principal",
            "right",
            "inherited",
            "targetType",
            "targetName",
            "targetId",
        ],
        rows: Vec::new(),
    };
    macro_rules! aces {
        ($list:expr, $kind:expr) => {
            for o in &$list {
                for a in &o.base.aces {
                    acl.rows.push(vec![
                        a.principal_sid.clone(),
                        snapshot.principal_display_name(&a.principal_sid),
                        a.right_name.clone(),
                        a.is_inherited.to_string(),
                        $kind.to_string(),
                        o.base.name.clone(),
                        o.base.object_identifier.clone(),
                    ]);
                }
            }
        };
    }
    aces!(snapshot.users, "user");
    aces!(snapshot.groups, "group");
    aces!(snapshot.computers, "computer");
    aces!(snapshot.ous, "ou");
    aces!(snapshot.gpos, "gpo");
    aces!(snapshot.containers, "container");
    aces!(snapshot.domains, "domain");
    aces!(snapshot.templates, "certtemplate");
    aces!(snapshot.cas, "enterpriseca");
    if !acl.rows.is_empty() {
        out.push(acl);
    }

    out
}

/// Write the CSV tables into `exports/` of the workspace. Returns the files
/// written.
/// The inventory tables as aligned text (`inad export --format txt`).
pub fn render_text(snapshot: &AdSnapshot, findings: &[Finding]) -> String {
    /// Cells are clipped so that a table stays readable in a terminal.
    const MAX_CELL: usize = 48;
    let clip = |cell: &str| -> String {
        let flat: String = cell
            .chars()
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .collect();
        if flat.chars().count() > MAX_CELL {
            format!(
                "{}\u{2026}",
                flat.chars().take(MAX_CELL).collect::<String>()
            )
        } else {
            flat
        }
    };
    let mut out = String::new();
    for table in tables(snapshot, findings) {
        let _ = writeln!(out, "== {} ({} rows)", table.name, table.rows.len());
        if table.rows.is_empty() {
            let _ = writeln!(out, "(none)\n");
            continue;
        }
        let header: Vec<String> = table.header.iter().map(|h| h.to_string()).collect();
        let rows: Vec<Vec<String>> = table
            .rows
            .iter()
            .map(|row| row.iter().map(|cell| clip(cell)).collect())
            .collect();
        let mut widths: Vec<usize> = header.iter().map(String::len).collect();
        for row in &rows {
            for (index, cell) in row.iter().enumerate() {
                if let Some(width) = widths.get_mut(index) {
                    *width = (*width).max(cell.len());
                }
            }
        }
        let line = |cells: &[String]| -> String {
            cells
                .iter()
                .zip(&widths)
                .map(|(cell, width)| format!("{cell:width$}"))
                .collect::<Vec<_>>()
                .join("  ")
        };
        let _ = writeln!(out, "{}", line(&header));
        let _ = writeln!(out, "{}", "-".repeat(line(&header).len()));
        for row in &rows {
            let _ = writeln!(out, "{}", line(row));
        }
        let _ = writeln!(out);
    }
    out
}

pub fn write_csv_exports(
    workspace: &Workspace,
    snapshot: &AdSnapshot,
    findings: &[Finding],
) -> Result<Vec<String>> {
    let mut written = Vec::new();
    for table in tables(snapshot, findings) {
        let name = format!("exports/{}.csv", table.name);
        workspace.write(&name, table.render().as_bytes())?;
        written.push(name);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::finalize;

    #[test]
    fn render_text_lists_every_table() {
        // Empty inventories are not tables at all.
        let text = render_text(&AdSnapshot::default(), &[]);
        assert!(text.contains("== findings (0 rows)"));
        assert!(text.contains("(none)"));
        assert!(!text.contains("== users"));
        let mut snap = AdSnapshot::default();
        snap.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1105".into(),
                distinguished_name: "CN=svc,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            sam_account_name: "svc".into(),
            ..Default::default()
        });
        let text = render_text(&snap, &[]);
        assert!(text.contains("== users (1 rows)"));
        assert!(text.contains("svc"));
        assert!(text.lines().any(|l| l.starts_with('-')));
    }

    use crate::adcs::Confidence;
    use crate::rules::Affected;

    #[test]
    fn csv_cell_quotes_and_neutralises_formulas() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=CMD()"), "'=CMD()");
        assert_eq!(csv_cell("-5"), "'-5");
        assert_eq!(csv_cell("S-1-5-21-1"), "S-1-5-21-1");
        assert_eq!(csv_cell("line\nbreak"), "\"line\nbreak\"");
    }

    #[test]
    fn table_renders_header_and_rows() {
        let t = CsvTable {
            name: "t",
            header: vec!["a", "b"],
            rows: vec![vec!["1".into(), "x,y".into()]],
        };
        assert_eq!(t.render(), "a,b\n1,\"x,y\"\n");
    }

    fn snap() -> AdSnapshot {
        let mut s = AdSnapshot {
            domain: "LAB.CORP".into(),
            domain_sid: Some("S-1-5-21-1-2-3".into()),
            ..Default::default()
        };
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1105".into(),
                distinguished_name: "CN=svc,DC=lab,DC=corp".into(),
                aces: vec![Ace {
                    principal_sid: "S-1-5-21-1-2-3-512".into(),
                    principal_type: "Group".into(),
                    right_name: "GenericAll".into(),
                    is_inherited: false,
                }],
                ..Default::default()
            },
            sam_account_name: "=svc".into(),
            enabled: true,
            spns: vec!["HTTP/a, b".into()],
            ..Default::default()
        });
        s.groups.push(AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-512".into(),
                object_type: "Group".into(),
                distinguished_name: "CN=Domain Admins,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            sam_account_name: "Domain Admins".into(),
            scope: Some("Global".into()),
            ..Default::default()
        });
        finalize(&mut s);
        s
    }

    #[test]
    fn tables_cover_collected_objects_only() {
        let t = tables(&snap(), &[]);
        let names: Vec<&str> = t.iter().map(|x| x.name).collect();
        assert_eq!(names, vec!["findings", "users", "groups", "access_control"]);
        let users = t.iter().find(|x| x.name == "users").unwrap();
        assert_eq!(users.rows.len(), 1);
        let rendered = users.render();
        assert!(rendered.starts_with("sAMAccountName,distinguishedName,objectSid,"));
        assert!(
            rendered.contains("'=svc"),
            "formula-like names are neutralised"
        );
        assert!(rendered.contains("HTTP/a, b") || rendered.contains("\"HTTP/a, b\""));
        let acl = t.iter().find(|x| x.name == "access_control").unwrap();
        assert_eq!(acl.rows[0][2], "GenericAll");
        assert_eq!(acl.rows[0][4], "user");
    }

    #[test]
    fn findings_table_has_one_row_per_affected_object() {
        let finding = Finding {
            id: "AUTH-01".into(),
            family: "AUTH".into(),
            title: "AS-REP".into(),
            severity: "medium".into(),
            confidence: Confidence::High,
            description: String::new(),
            recommendation: "fix".into(),
            affected: vec![Affected {
                subject: "a".into(),
                object_identifier: "S-1-1".into(),
                evidence: vec!["e".into()],
            }],
            count: 1,
        };
        let t = tables(&AdSnapshot::default(), &[finding]);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].rows.len(), 1);
        assert_eq!(t[0].rows[0][3], "medium");
        assert_eq!(t[0].rows[0][4], "high");
    }

    #[test]
    fn exports_are_written_into_the_workspace() {
        let ws = Workspace::new().unwrap();
        let written = write_csv_exports(&ws, &snap(), &[]).unwrap();
        assert_eq!(written[0], "exports/findings.csv");
        assert!(ws.file("exports/users.csv").is_some_and(|p| p.is_file()));
        let text = String::from_utf8(ws.read("exports/groups.csv").unwrap()).unwrap();
        assert!(text.contains("Domain Admins"));
    }

    #[test]
    fn every_row_has_the_header_width() {
        for t in tables(&snap(), &[]) {
            for row in &t.rows {
                assert_eq!(row.len(), t.header.len(), "{}", t.name);
            }
        }
    }
}
