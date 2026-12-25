//! ADCS (Active Directory Certificate Services) analysis.
//!
//! Classifies the collected certificate templates and certificate authorities
//! by the ESC patterns that can be decided from LDAP-visible configuration:
//! template flags, EKUs, enrollment rights (resolved from the template's
//! security descriptor) and write access to the template or CA objects.
//!
//! This is configuration exposure analysis: it identifies templates whose
//! configuration would let an enrolled principal escalate privileges. It
//! never requests a certificate. Patterns that depend on CA registry or KDC
//! settings (ESC6, ESC8, ESC10, ESC11, ESC16) cannot be seen over LDAP and are
//! listed in [`AdcsAssessment::not_assessed`] instead of being guessed.

use crate::objects::model::*;
use crate::objects::{certificate_name_flag_names, enrollment_flag_names, private_key_flag_names};
use serde::{Deserialize, Serialize};

/// ADCS assessment result.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AdcsAssessment {
    pub ca_count: usize,
    pub template_count: usize,
    /// Templates at least one collected CA is configured to issue.
    pub enabled_template_count: usize,
    pub findings: Vec<TemplateFinding>,
    /// ESC classes that cannot be decided from LDAP data.
    pub not_assessed: Vec<String>,
}

/// How sure a finding is, given what was collected.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Every precondition was read directly and is met.
    High,
    /// An environmental precondition could not be checked.
    Medium,
    /// The configuration exists but is not currently exploitable (for
    /// example the template is not issued by a CA).
    #[default]
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One ESC finding on a template or CA object.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct TemplateFinding {
    /// `ESC1` ... `ESC15`.
    pub esc: String,
    pub template: String,
    pub object_identifier: String,
    pub distinguished_name: String,
    pub reason: String,
    /// Attribute values and rights the finding is based on.
    pub evidence: Vec<String>,
    /// Principals that hold the relevant right, as `name (SID, right)`.
    pub principals: Vec<String>,
    pub confidence: Confidence,
    pub remediation: String,
}

/// Relationship that lets a principal change an object.
const WRITE_RIGHTS: &[&str] = &[
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "Owns",
];

/// Groups that already administer the domain or the PKI; their control over
/// templates and CAs is expected and not reported as ESC4/ESC5.
fn is_privileged(sid: &str) -> bool {
    sid == "S-1-5-18"
        || sid == "S-1-5-32-544"
        || sid
            .rsplit('-')
            .next()
            .is_some_and(|rid| matches!(rid, "512" | "516" | "518" | "519" | "498"))
}

/// Principals whose membership every (or nearly every) account has, so that
/// enrollment is effectively open.
fn is_broad(sid: &str, domain_sid: Option<&str>) -> bool {
    matches!(sid, "S-1-1-0" | "S-1-5-11" | "S-1-5-7" | "S-1-5-32-545")
        || (domain_sid.is_some_and(|d| sid_in_domain(sid, d)) && sid.ends_with("-513"))
}

fn remediation(esc: &str) -> &'static str {
    match esc {
        "ESC1" => {
            "Remove the ENROLLEE_SUPPLIES_SUBJECT flag from the template, require manager approval \
                   or an authorized signature, or restrict enrollment to specific principals."
        }
        "ESC2" => {
            "Replace the Any Purpose EKU with the EKUs the template is meant for, or remove the \
                   template if it is unused, and restrict enrollment."
        }
        "ESC3" => {
            "Remove the Certificate Request Agent EKU unless the template is required; restrict \
                   enrollment and configure enrollment agent restrictions on the CA."
        }
        "ESC4" => "Remove write permissions on the template from non-administrative principals.",
        "ESC5" => "Remove write permissions on the CA object from non-administrative principals.",
        "ESC9" => {
            "Require the security extension in issued certificates and mark sensitive accounts \
                   \"Account is sensitive and cannot be delegated\"."
        }
        "ESC13" => {
            "Remove the group link from the issuance policy, or restrict enrollment to principals \
                    who are allowed to belong to the linked group."
        }
        "ESC15" => {
            "Install the CVE-2024-49019 fix and replace schema version 1 templates that allow an \
                    enrollee-supplied subject."
        }
        _ => "Review the template configuration.",
    }
}

/// Principals with a write relationship on `base`, excluding the
/// administrative principals whose control is expected.
fn writers(base: &AdBase, snapshot: &AdSnapshot) -> Vec<String> {
    base.aces
        .iter()
        .filter(|ace| {
            WRITE_RIGHTS.contains(&ace.right_name.as_str()) && !is_privileged(&ace.principal_sid)
        })
        .map(|ace| {
            format!(
                "{} ({}, {}{})",
                snapshot.principal_display_name(&ace.principal_sid),
                ace.principal_sid,
                ace.right_name,
                if ace.is_inherited { ", inherited" } else { "" }
            )
        })
        .collect()
}

fn finding(
    esc: &str,
    t: &AdTemplate,
    reason: String,
    evidence: Vec<String>,
    principals: Vec<String>,
    confidence: Confidence,
) -> TemplateFinding {
    TemplateFinding {
        esc: esc.to_string(),
        template: t
            .display_name
            .clone()
            .unwrap_or_else(|| t.base.name.clone()),
        object_identifier: t.base.object_identifier.clone(),
        distinguished_name: t.base.distinguished_name.clone(),
        reason,
        evidence,
        principals,
        confidence,
        remediation: remediation(esc).to_string(),
    }
}

fn enrollment_principals(t: &AdTemplate) -> Vec<String> {
    let mut principals: Vec<String> = t
        .enrollment_rights
        .iter()
        .map(|r| format!("{} ({}, {})", r.principal_name, r.principal_sid, r.right))
        .collect();
    principals.sort();
    principals.dedup();
    principals
}

fn template_evidence(t: &AdTemplate) -> Vec<String> {
    let mut ev = Vec::new();
    if let Some(v) = t.schema_version {
        ev.push(format!("msPKI-Template-Schema-Version: {}", v));
    }
    let flags = |attribute: &str, f: i64, names: Vec<String>| {
        if names.is_empty() {
            format!("{attribute}: 0x{:X}", f)
        } else {
            format!("{attribute}: 0x{:X} ({})", f, names.join(", "))
        }
    };
    if let Some(f) = t.certificate_name_flag {
        ev.push(flags(
            "msPKI-Certificate-Name-Flag",
            f,
            certificate_name_flag_names(f),
        ));
    }
    if let Some(f) = t.enrollment_flag {
        ev.push(flags("msPKI-Enrollment-Flag", f, enrollment_flag_names(f)));
    }
    if let Some(f) = t.private_key_flag {
        ev.push(flags(
            "msPKI-Private-Key-Flag",
            f,
            private_key_flag_names(f),
        ));
    }
    if let Some(n) = t.authorized_signatures_required {
        ev.push(format!("msPKI-RA-Signature: {}", n));
    }
    let ekus: Vec<String> = t
        .ekus
        .iter()
        .map(|oid| match eku_name(oid) {
            "" => oid.clone(),
            name => format!("{} ({})", name, oid),
        })
        .collect();
    ev.push(format!(
        "pKIExtendedKeyUsage: {}",
        if ekus.is_empty() {
            "(none)".to_string()
        } else {
            ekus.join(", ")
        }
    ));
    ev
}

/// Run the assessment.
pub fn assess(snapshot: &AdSnapshot) -> AdcsAssessment {
    let mut out = AdcsAssessment {
        ca_count: snapshot.cas.len(),
        template_count: snapshot.templates.len(),
        enabled_template_count: snapshot.templates.iter().filter(|t| t.enabled).count(),
        not_assessed: [
            "ESC5: only the enrollment-service (CA) objects are examined; other PKI objects are not collected",
            "ESC6, ESC8, ESC16: CA registry settings are not readable over LDAP",
            "ESC10, ESC11: KDC and certificate-mapping settings are not readable over LDAP",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
        findings: Vec::new(),
    };

    for t in &snapshot.templates {
        let enrolled = enrollment_principals(t);
        let broad = t
            .enrollment_rights
            .iter()
            .any(|r| is_broad(&r.principal_sid, snapshot.domain_sid.as_deref()));
        let name = t
            .display_name
            .clone()
            .unwrap_or_else(|| t.base.name.clone());
        let scope = if t.enabled {
            format!("Template \"{}\"", name)
        } else {
            format!("Template \"{}\" (not issued by a collected CA)", name)
        };
        // Exploitation requires an issued template and no approval step.
        let exploitable =
            t.enabled && !enrolled.is_empty() && !t.requires_approval_for_enrollment();
        let mut evidence = template_evidence(t);
        if !enrolled.is_empty() {
            evidence.push(format!("Enrollment rights: {}", enrolled.join("; ")));
        }

        if t.enrollee_supplies_subject
            && t.client_authentication()
            && !t.requires_key_archival()
            && !enrolled.is_empty()
        {
            let mut reason = String::from("The enrollee chooses the certificate subject and the certificate allows client authentication");
            if !t.requires_approval_for_enrollment() {
                reason.push_str("; no approval or signature is required");
            }
            if broad {
                reason.push_str("; enrollment is open to all authenticated users");
            }
            evidence.push(
                "msPKI-Certificate-Name-Flag has CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT".to_string(),
            );
            out.findings.push(finding(
                "ESC1",
                t,
                format!("{}: {}.", scope, reason),
                evidence.clone(),
                enrolled.clone(),
                if exploitable {
                    Confidence::High
                } else {
                    Confidence::Low
                },
            ));
        }

        if t.any_purpose() && !enrolled.is_empty() {
            evidence.push(
                "The EKU list allows any purpose, so the certificate authenticates for any service"
                    .to_string(),
            );
            out.findings.push(finding(
                "ESC2",
                t,
                format!("{}: the certificate is not restricted to a purpose.", scope),
                evidence.clone(),
                enrolled.clone(),
                if exploitable {
                    Confidence::High
                } else {
                    Confidence::Low
                },
            ));
        }

        if t.enrollment_agent() && !enrolled.is_empty() {
            evidence.push("pKIExtendedKeyUsage has the Certificate Request Agent EKU".to_string());
            out.findings.push(finding(
                "ESC3",
                t,
                format!(
                    "{}: the certificate can sign enrollment requests on behalf of other users.",
                    scope
                ),
                evidence.clone(),
                enrolled.clone(),
                if exploitable {
                    Confidence::High
                } else {
                    Confidence::Low
                },
            ));
        }

        if t.no_security_extension && t.client_authentication() && !enrolled.is_empty() {
            evidence.push("msPKI-Enrollment-Flag has CT_FLAG_NO_SECURITY_EXTENSION".to_string());
            out.findings.push(finding(
                "ESC9",
                t,
                format!(
                    "{}: issued certificates carry no security extension, which weakens the \
                     \"sensitive account\" protection. Exploitation also needs write access to a \
                     target account's restrictions.",
                    scope
                ),
                evidence.clone(),
                enrolled.clone(),
                if exploitable {
                    Confidence::Medium
                } else {
                    Confidence::Low
                },
            ));
        }

        if t.client_authentication() && !t.issuance_policy_groups.is_empty() && !enrolled.is_empty()
        {
            evidence.push(format!(
                "msDS-OIDToGroupLink links the issuance policy to group(s): {}",
                t.issuance_policy_groups.join(", ")
            ));
            out.findings.push(finding(
                "ESC13",
                t,
                format!(
                    "{}: the issuance policy is linked to the group(s) {}, so a certificate makes \
                     its holder a member for authorization purposes.",
                    scope,
                    t.issuance_policy_groups.join(", ")
                ),
                evidence.clone(),
                enrolled.clone(),
                if exploitable {
                    Confidence::Medium
                } else {
                    Confidence::Low
                },
            ));
        }

        if t.enrollee_supplies_subject && t.schema_version == Some(1) && !enrolled.is_empty() {
            evidence.push(
                "CVE-2024-49019 applies to schema version 1 templates on unpatched CAs".to_string(),
            );
            out.findings.push(finding(
                "ESC15",
                t,
                format!(
                    "{}: a schema version 1 template lets the enrollee supply the subject.",
                    scope
                ),
                evidence.clone(),
                enrolled.clone(),
                if exploitable {
                    Confidence::Medium
                } else {
                    Confidence::Low
                },
            ));
        }

        let writers = writers(&t.base, snapshot);
        if !writers.is_empty() {
            out.findings.push(TemplateFinding {
                esc: "ESC4".to_string(),
                template: name.clone(),
                object_identifier: t.base.object_identifier.clone(),
                distinguished_name: t.base.distinguished_name.clone(),
                reason: format!(
                    "Template \"{}\": {} non-administrative principal(s) can modify the template.",
                    name,
                    writers.len()
                ),
                evidence: vec![format!("Write relationships: {}", writers.join("; "))],
                principals: writers,
                confidence: Confidence::High,
                remediation: remediation("ESC4").to_string(),
            });
        }
    }

    for ca in &snapshot.cas {
        let writers = writers(&ca.base, snapshot);
        if !writers.is_empty() {
            out.findings.push(TemplateFinding {
                esc: "ESC5".to_string(),
                template: ca.ca_name.clone(),
                object_identifier: ca.base.object_identifier.clone(),
                distinguished_name: ca.base.distinguished_name.clone(),
                reason: format!(
                    "CA \"{}\": {} non-administrative principal(s) can modify the CA object.",
                    ca.ca_name,
                    writers.len()
                ),
                evidence: vec![format!("Write relationships: {}", writers.join("; "))],
                principals: writers,
                confidence: Confidence::High,
                remediation: remediation("ESC5").to_string(),
            });
        }
    }

    out.findings.sort_by(|a, b| {
        pattern_number(&a.esc)
            .cmp(&pattern_number(&b.esc))
            .then_with(|| a.template.cmp(&b.template))
    });
    out
}

/// Sort key of a pattern name: its number, so that ESC9 comes before ESC13.
fn pattern_number(esc: &str) -> u8 {
    esc.strip_prefix("ESC")
        .and_then(|n| n.parse().ok())
        .unwrap_or(u8::MAX)
}

impl AdTemplate {
    /// Manager approval or a required signature stops a pending request from
    /// being issued directly.
    pub fn requires_approval_for_enrollment(&self) -> bool {
        self.requires_manager_approval || self.requires_authorized_signature()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(name: &str, ekus: Vec<&str>) -> AdTemplate {
        AdTemplate {
            base: AdBase {
                object_identifier: format!("GUID-{}", name.to_ascii_uppercase()),
                object_type: "CertTemplate".into(),
                name: name.to_string(),
                ..Default::default()
            },
            schema_version: Some(2),
            enabled: true,
            ekus: ekus.iter().map(|e| e.to_string()).collect(),
            eku_names: ekus.iter().map(|e| eku_name(e).to_string()).collect(),
            enrollment_rights: vec![EnrollmentRight {
                principal_sid: "S-1-5-11".to_string(),
                principal_name: "Authenticated Users".to_string(),
                right: "Enroll".to_string(),
            }],
            ..Default::default()
        }
    }

    fn escs(a: &AdcsAssessment) -> Vec<String> {
        a.findings.iter().map(|f| f.esc.clone()).collect()
    }

    #[test]
    fn esc1_detected() {
        let mut t = template("Vuln", vec!["1.3.6.1.5.5.7.3.2"]);
        t.enrollee_supplies_subject = true;
        let s = AdSnapshot {
            templates: vec![t],
            ..Default::default()
        };
        let a = assess(&s);
        assert_eq!(escs(&a), vec!["ESC1".to_string()]);
        assert_eq!(a.findings[0].confidence, Confidence::High);
        assert!(a.findings[0]
            .reason
            .contains("open to all authenticated users"));
    }

    #[test]
    fn esc1_blocked_by_manager_approval() {
        let mut t = template("Vuln", vec!["1.3.6.1.5.5.7.3.2"]);
        t.enrollee_supplies_subject = true;
        t.requires_manager_approval = true;
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC1".to_string()]);
        assert_eq!(a.findings[0].confidence, Confidence::Low);
        assert!(
            !a.findings[0].reason.contains("no approval"),
            "approval is acknowledged"
        );
    }

    #[test]
    fn esc1_needs_client_authentication_eku() {
        let mut t = template("DocSign", vec!["1.3.6.1.4.1.311.10.3.12"]);
        t.enrollee_supplies_subject = true;
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        assert!(escs(&a).is_empty());
    }

    #[test]
    fn esc2_any_purpose() {
        let a = assess(&AdSnapshot {
            templates: vec![template("Any", vec!["2.5.29.37.0"])],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC2".to_string()]);
    }

    #[test]
    fn esc2_when_no_eku() {
        let a = assess(&AdSnapshot {
            templates: vec![template("NoEku", vec![])],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC2".to_string()]);
    }

    #[test]
    fn esc3_uses_the_request_agent_eku() {
        let a = assess(&AdSnapshot {
            templates: vec![template("Agent", vec!["1.3.6.1.4.1.311.20.2.1"])],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC3".to_string()]);
        // Document signing is not the request-agent EKU (the old rule said it was).
        let a = assess(&AdSnapshot {
            templates: vec![template("DocSign", vec!["1.3.6.1.4.1.311.10.3.12"])],
            ..Default::default()
        });
        assert!(escs(&a).is_empty());
    }

    #[test]
    fn esc9_needs_client_authentication() {
        let mut t = template("NoExt", vec!["1.3.6.1.5.5.7.3.2"]);
        t.no_security_extension = true;
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC9".to_string()]);
        assert_eq!(a.findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn esc13_requires_issuance_policy_group_link() {
        let mut t = template("Linked", vec!["1.3.6.1.5.5.7.3.2"]);
        t.issuance_policy_groups = vec!["MFA Users".to_string()];
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC13".to_string()]);
    }

    #[test]
    fn esc15_schema_version_one() {
        let mut t = template("Old", vec!["1.3.6.1.5.5.7.3.2"]);
        t.enrollee_supplies_subject = true;
        t.schema_version = Some(1);
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC1".to_string(), "ESC15".to_string()]);
    }

    #[test]
    fn disabled_templates_are_reported_with_low_confidence() {
        let mut t = template("Vuln", vec!["2.5.29.37.0"]);
        t.enabled = false;
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC2".to_string()]);
        assert_eq!(a.findings[0].confidence, Confidence::Low);
        assert!(a.findings[0].reason.contains("not issued"));
        assert_eq!(a.enabled_template_count, 0);
    }

    #[test]
    fn no_enrollment_rights_no_enrollment_findings() {
        let mut t = template("Vuln", vec!["2.5.29.37.0"]);
        t.enrollment_rights.clear();
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        assert!(escs(&a).is_empty());
    }

    fn ace(sid: &str, right: &str) -> Ace {
        Ace {
            principal_sid: sid.to_string(),
            principal_type: "User".to_string(),
            right_name: right.to_string(),
            is_inherited: false,
        }
    }

    #[test]
    fn esc4_for_non_admin_writers_only() {
        let mut t = template("User", vec!["1.3.6.1.5.5.7.3.2"]);
        t.base.aces = vec![
            ace("S-1-5-21-1-2-3-512", "Owns"),
            ace("S-1-5-32-544", "GenericAll"),
            ace("S-1-5-21-1-2-3-1105", "GenericWrite"),
        ];
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC4".to_string()]);
        assert_eq!(a.findings[0].principals.len(), 1);
        assert!(a.findings[0].principals[0].contains("S-1-5-21-1-2-3-1105"));
    }

    #[test]
    fn esc5_for_ca_object_writers() {
        let mut ca = AdCa {
            base: AdBase {
                object_identifier: "CA-GUID".into(),
                ..Default::default()
            },
            ca_name: "LAB-CA".into(),
            ..Default::default()
        };
        ca.base.aces = vec![
            ace("S-1-5-21-1-2-3-1109", "WriteDacl"),
            ace("S-1-5-21-1-2-3-519", "GenericAll"),
        ];
        let a = assess(&AdSnapshot {
            cas: vec![ca],
            ..Default::default()
        });
        assert_eq!(escs(&a), vec!["ESC5".to_string()]);
        assert_eq!(a.ca_count, 1);
    }

    #[test]
    fn not_assessed_classes_are_declared() {
        let a = assess(&AdSnapshot::default());
        assert!(a.findings.is_empty());
        assert!(a.not_assessed.iter().any(|n| n.starts_with("ESC6")));
        assert!(a.not_assessed.iter().any(|n| n.starts_with("ESC10")));
    }

    #[test]
    fn evidence_lists_attribute_values() {
        let mut t = template("Vuln", vec!["1.3.6.1.5.5.7.3.2"]);
        t.enrollee_supplies_subject = true;
        t.certificate_name_flag = Some(1);
        t.enrollment_flag = Some(0);
        let a = assess(&AdSnapshot {
            templates: vec![t],
            ..Default::default()
        });
        let joined = a.findings[0].evidence.join("\n");
        assert!(joined.contains("msPKI-Certificate-Name-Flag: 0x1"));
        assert!(joined.contains("Client Authentication"));
        assert!(joined.contains("Authenticated Users"));
    }
}
