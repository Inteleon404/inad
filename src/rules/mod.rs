//! Misconfiguration rules engine.
//!
//! A pure consumer of the normalised [`AdSnapshot`] plus the Kerberos and
//! ADCS assessments. Every finding names the affected objects and quotes the
//! attribute values or relationships it rests on. Findings are observations
//! of configuration exposure with a stated confidence; nothing is reported
//! for data that was not collected.

use crate::adcs::{AdcsAssessment, Confidence};
use crate::kerberos::{DelegationFinding, Exposure, KerberosAssessment};
use crate::objects::model::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// One object a finding applies to.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Affected {
    /// Account or object name.
    pub subject: String,
    /// SID or GUID.
    pub object_identifier: String,
    /// The values that make this object affected.
    pub evidence: Vec<String>,
}

/// A single finding.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Finding {
    /// Stable rule identifier, for example `AUTH-01`.
    pub id: String,
    /// Rule family: AUTH, DELEG, PRIV, POLICY, TRUST, ACL, GPO, ADCS.
    pub family: String,
    pub title: String,
    /// critical / high / medium / low / info.
    pub severity: String,
    pub confidence: Confidence,
    pub description: String,
    pub recommendation: String,
    pub affected: Vec<Affected>,
    /// Number of affected objects, repeated for quick sorting and display.
    pub count: usize,
}

/// Relationship that lets a principal take control of an object.
const CONTROL_RIGHTS: &[&str] = &[
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "AddMember",
    "AddSelf",
    "ForceChangePassword",
    "AddKeyCredentialLink",
    "WriteSPN",
    "AddAllowedToAct",
    "WriteAccountRestrictions",
    "ReadLAPSPassword",
    "ReadGMSAPassword",
    "AllExtendedRights",
];

/// SIDs that are administrative by definition, whatever the collected ACLs say.
fn is_builtin_admin(sid: &str) -> bool {
    sid == "S-1-5-18"
        || sid == "S-1-5-32-544"
        || sid
            .rsplit('-')
            .next()
            .is_some_and(|rid| matches!(rid, "512" | "516" | "518" | "519" | "498"))
}

/// Every principal that is already privileged: administrative groups
/// (`adminCount` or high value), the well-known administrative SIDs and the
/// accounts with `adminCount` set.
pub fn privileged_principals(snapshot: &AdSnapshot) -> HashSet<String> {
    let mut set: HashSet<String> = HashSet::new();
    for group in &snapshot.groups {
        if group.admin_count || group.high_value {
            set.insert(group.base.object_identifier.clone());
        }
    }
    for user in &snapshot.users {
        if user.high_value {
            set.insert(user.base.object_identifier.clone());
        }
    }
    for sid in ["S-1-5-18", "S-1-5-32-544", "S-1-5-9"] {
        set.insert(sid.to_string());
    }
    if let Some(domain) = &snapshot.domain_sid {
        for rid in [512, 516, 518, 519, 498] {
            set.insert(format!("{}-{}", domain, rid));
        }
    }
    set
}

/// Whole days between a Unix timestamp and `now`.
fn days_since(secs: i64, now: i64) -> i64 {
    (now - secs).div_euclid(86_400)
}

/// Collects the findings of one run.
#[derive(Default)]
struct Rules {
    findings: Vec<Finding>,
    now: i64,
}

impl Rules {
    // One parameter per field of the finding.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        id: &'static str,
        family: &'static str,
        title: &'static str,
        severity: &str,
        confidence: Confidence,
        description: String,
        recommendation: &str,
        affected: Vec<Affected>,
    ) {
        // A rule without affected objects is not a finding.
        if affected.is_empty() {
            return;
        }
        self.findings.push(Finding {
            id: id.to_string(),
            family: family.to_string(),
            title: title.to_string(),
            severity: severity.to_string(),
            confidence,
            description,
            recommendation: recommendation.to_string(),
            count: affected.len(),
            affected,
        });
    }
}

fn exposure_affected(list: &[Exposure]) -> Vec<Affected> {
    list.iter()
        .map(|x| Affected {
            subject: x.account.clone(),
            object_identifier: x.object_identifier.clone(),
            evidence: x.evidence.clone(),
        })
        .collect()
}

fn delegation_affected(list: &[DelegationFinding]) -> Vec<Affected> {
    list.iter()
        .map(|x| {
            let mut evidence = x.evidence.clone();
            if !x.targets.is_empty() {
                evidence.insert(0, format!("Targets: {}", x.targets.join(", ")));
            }
            Affected {
                subject: x.account.clone(),
                object_identifier: x.object_identifier.clone(),
                evidence,
            }
        })
        .collect()
}

/// Run the full rule set. `domain_sid` is accepted for compatibility; the
/// snapshot's own domain SID is what the rules use.
pub fn run_all(
    snapshot: &AdSnapshot,
    kerb: &KerberosAssessment,
    adcs: &AdcsAssessment,
    domain_sid: Option<&str>,
) -> Vec<Finding> {
    let _ = domain_sid;
    let mut r = Rules {
        findings: Vec::new(),
        now: chrono::Utc::now().timestamp(),
    };

    kerberos_rules(kerb, &mut r);
    privileged_rules(snapshot, &mut r);
    if let Some(domain) = snapshot.domains.first() {
        policy_rules(domain, &mut r);
    }
    trust_rules(snapshot, &mut r);
    acl_rules(snapshot, &mut r);
    adcs_rules(adcs, &mut r);

    r.findings.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.id.cmp(&b.id))
    });
    r.findings
}

fn kerberos_rules(kerb: &KerberosAssessment, r: &mut Rules) {
    let any_privileged = |list: &[Exposure]| list.iter().any(|x| x.privileged);

    if !kerb.asrep_roastable.is_empty() {
        r.add(
            "AUTH-01",
            "AUTH",
            "Accounts do not require Kerberos pre-authentication (AS-REP roasting)",
            if any_privileged(&kerb.asrep_roastable) {
                "critical"
            } else {
                "medium"
            },
            Confidence::High,
            "An attacker can request an authentication service reply for these accounts and attempt \
             to recover the password offline. Privileged accounts are rated critical because their \
             ticket grants immediate administrative access."
                .to_string(),
            "Clear \"Do not require Kerberos preauthentication\" on the accounts, or use long \
             random passwords (25+ characters) where the flag is required.",
            exposure_affected(&kerb.asrep_roastable),
        );
    }
    if !kerb.kerberoastable.is_empty() {
        let weak = kerb.kerberoastable.iter().any(|x| {
            x.evidence
                .iter()
                .any(|e| e.contains("RC4") || e.contains("DES"))
        });
        r.add(
            "AUTH-02",
            "AUTH",
            "Service accounts are exposed to Kerberoasting",
            if any_privileged(&kerb.kerberoastable) || weak {
                "high"
            } else {
                "medium"
            },
            Confidence::High,
            "Any authenticated user can request a service ticket for these SPNs and attempt to \
             recover the account password offline. Accounts using RC4 or DES encryption are \
             faster to attack."
                .to_string(),
            "Use group managed service accounts (gMSA) with random 25+ character passwords, set \
             AES-only encryption types, and remove unused SPNs.",
            exposure_affected(&kerb.kerberoastable),
        );
    }
    let non_dc: Vec<DelegationFinding> = kerb
        .unconstrained_delegation
        .iter()
        .filter(|x| x.account_type != "domain-controller")
        .cloned()
        .collect();
    if !non_dc.is_empty() {
        r.add(
            "DELEG-01",
            "DELEG",
            "Unconstrained delegation on member servers or workstations",
            if non_dc.iter().any(|x| x.privileged) {
                "critical"
            } else {
                "high"
            },
            Confidence::High,
            "A host with unconstrained delegation caches the Kerberos tickets of everyone who \
             authenticates to it. Anyone with code execution on the host can reuse a cached \
             administrator ticket and act as that administrator."
                .to_string(),
            "Remove \"Trust this computer for delegation to any service\"; use constrained or \
             resource-based constrained delegation for the services that need it.",
            delegation_affected(&non_dc),
        );
    }
    if !kerb.constrained_with_protocol_transition.is_empty() {
        r.add(
            "DELEG-02",
            "DELEG",
            "Constrained delegation with protocol transition",
            "high",
            Confidence::High,
            "These accounts can impersonate any user (including administrators) to the listed \
             services because protocol transition is allowed."
                .to_string(),
            "Disable \"Use any authentication protocol\" unless the service requires it, and \
             limit the delegation target list.",
            delegation_affected(&kerb.constrained_with_protocol_transition),
        );
    }
    if !kerb.constrained_delegation.is_empty() {
        r.add(
            "DELEG-03",
            "DELEG",
            "Constrained delegation configured",
            "low",
            Confidence::High,
            "These accounts can forward service tickets to the listed services. Review that each \
             entry is required and that the target accounts are not administrative."
                .to_string(),
            "Remove delegation entries that are no longer needed and prefer resource-based \
             constrained delegation.",
            delegation_affected(&kerb.constrained_delegation),
        );
    }
    if !kerb.rbcd_configured.is_empty() {
        r.add(
            "DELEG-04",
            "DELEG",
            "Resource-based constrained delegation is configured",
            "low",
            Confidence::High,
            "The listed computers accept service tickets for any principal named in their \
             msDS-AllowedToActOnBehalfOfOtherIdentity attribute; such principals can impersonate \
             any user to that computer."
                .to_string(),
            "Review the principals allowed to act on each computer and remove entries that are \
             not required.",
            delegation_affected(&kerb.rbcd_configured),
        );
    }
    if !kerb.weak_encryption.is_empty() {
        r.add(
            "AUTH-03",
            "AUTH",
            "Accounts use DES or RC4 Kerberos encryption",
            if kerb.des_only_accounts.is_empty() {
                "medium"
            } else {
                "high"
            },
            Confidence::High,
            "DES and RC4 encryption types allow very fast offline password attacks on Kerberos \
             tickets."
                .to_string(),
            "Set msDS-SupportedEncryptionTypes to AES128-SHA96 and AES256-SHA96 on the accounts, \
             then disable DES and RC4 for the domain once nothing depends on them.",
            exposure_affected(&kerb.weak_encryption),
        );
    }
    if !kerb.gmsa_password_readers.is_empty() {
        r.add(
            "DELEG-05",
            "DELEG",
            "Principals can read managed service account passwords",
            "low",
            Confidence::High,
            "The listed principals may retrieve the gMSA password, and with it authenticate as \
             the service account."
                .to_string(),
            "Confirm that each principal listed in msDS-GroupMSAMembership hosts the service \
             that uses the account.",
            delegation_affected(&kerb.gmsa_password_readers),
        );
    }
}

fn privileged_rules(snapshot: &AdSnapshot, r: &mut Rules) {
    let mut no_preauth = Vec::new();
    let mut spn = Vec::new();
    let mut never_expires = Vec::new();
    let mut unconstrained = Vec::new();
    let mut stale = Vec::new();
    for u in &snapshot.users {
        if !u.high_value {
            continue;
        }
        let affected = |evidence: Vec<String>| Affected {
            subject: u.sam_account_name.clone(),
            object_identifier: u.base.object_identifier.clone(),
            evidence,
        };
        let flags = uac_flag_names(u.user_account_control.unwrap_or(0)).join(", ");
        if u.enabled && u.dont_require_preauth {
            no_preauth.push(affected(vec![
                format!("adminCount=1; userAccountControl flags: {}", flags),
                "enabled".to_string(),
            ]));
        }
        if u.enabled && u.is_kerberoastable() {
            spn.push(affected(vec![
                format!("adminCount=1; servicePrincipalName: {}", u.spns.join("; ")),
                "enabled".to_string(),
            ]));
        }
        if u.enabled && u.password_never_expires {
            never_expires.push(affected(vec![format!(
                "adminCount=1; userAccountControl flags: {}",
                flags
            )]));
        }
        if u.enabled && u.unconstrained_delegation {
            unconstrained.push(affected(vec![format!(
                "adminCount=1; userAccountControl flags: {}",
                flags
            )]));
        }
        if let Some(last) = u.last_logon_timestamp {
            let days = days_since(last, r.now);
            if days > 180 {
                stale.push(affected(vec![format!(
                    "adminCount=1; lastLogonTimestamp: {} ({} days ago)",
                    unix_to_rfc3339(last),
                    days
                )]));
            }
        }
    }
    r.add(
        "PRIV-01",
        "PRIV",
        "Privileged account does not require Kerberos pre-authentication",
        "critical",
        Confidence::High,
        "The account has adminCount set and can be roasted offline; its password yields \
         administrative access."
            .to_string(),
        "Clear \"Do not require Kerberos preauthentication\" on privileged accounts.",
        no_preauth,
    );
    r.add(
        "PRIV-02",
        "PRIV",
        "Privileged account has a service principal name",
        "critical",
        Confidence::High,
        "A privileged account with an SPN can be Kerberoasted; recovering its password yields \
         administrative access."
            .to_string(),
        "Move service principal names to dedicated service accounts that are not members of \
         privileged groups.",
        spn,
    );
    r.add(
        "PRIV-03",
        "PRIV",
        "Privileged account password never expires",
        "medium",
        Confidence::High,
        "A password that never expires gives an attacker unlimited time to use a compromised \
         credential."
            .to_string(),
        "Remove \"Password never expires\" from privileged accounts and rotate their passwords.",
        never_expires,
    );
    r.add(
        "PRIV-04",
        "PRIV",
        "Privileged account is trusted for unconstrained delegation",
        "critical",
        Confidence::High,
        "Anyone who can use the account's credentials on the hosts it administers can capture \
         other users' tickets."
            .to_string(),
        "Clear \"Trusted for delegation\" on privileged accounts; use separate accounts for \
         delegation.",
        unconstrained,
    );
    r.add(
        "PRIV-05",
        "PRIV",
        "Privileged account has not logged on for more than 180 days",
        "low",
        Confidence::High,
        "Unused privileged accounts enlarge the attack surface without a business reason."
            .to_string(),
        "Disable or remove privileged accounts that are no longer used.",
        stale,
    );
}

fn policy_rules(domain: &AdDomain, r: &mut Rules) {
    let policy = |value: String| Affected {
        subject: domain.name.clone(),
        object_identifier: domain.base.object_identifier.clone(),
        evidence: vec![value],
    };
    if domain.lockout_threshold == Some(0) {
        r.add(
            "POLICY-01",
            "POLICY",
            "Account lockout is disabled",
            "high",
            Confidence::High,
            "Without a lockout threshold, passwords can be guessed online without limit."
                .to_string(),
            "Configure a lockout threshold of 10 or fewer failed attempts.",
            vec![policy("lockoutThreshold: 0".to_string())],
        );
    }
    if domain.min_password_length.is_some_and(|n| n < 8) {
        r.add(
            "POLICY-02",
            "POLICY",
            "Minimum password length is below 8 characters",
            "medium",
            Confidence::High,
            "Short passwords fall quickly to offline brute force.".to_string(),
            "Raise the minimum password length to at least 12, or preferably 14 or more.",
            vec![policy(format!(
                "minPwdLength: {}",
                domain.min_password_length.unwrap_or(0)
            ))],
        );
    }
    if domain.complexity_enabled == Some(false) {
        r.add(
            "POLICY-03",
            "POLICY",
            "Password complexity is not required",
            "medium",
            Confidence::High,
            "Without complexity requirements users tend to choose dictionary words.".to_string(),
            "Enable password complexity requirements.",
            vec![policy(format!(
                "pwdProperties: {} (complexity disabled)",
                domain.password_properties.unwrap_or(0)
            ))],
        );
    }
    if domain.reversible_encryption {
        r.add(
            "POLICY-04",
            "POLICY",
            "Passwords are stored with reversible encryption",
            "high",
            Confidence::High,
            "Anyone who can read the directory (or a domain backup) can recover clear-text \
             passwords."
                .to_string(),
            "Disable \"Store password using reversible encryption\" and have all users change \
             their passwords.",
            vec![policy(format!(
                "pwdProperties: {} (reversible encryption set)",
                domain.password_properties.unwrap_or(0)
            ))],
        );
    }
    if domain.password_history_length.is_some_and(|n| n < 12) {
        r.add(
            "POLICY-05",
            "POLICY",
            "Password history is shorter than 12 passwords",
            "low",
            Confidence::High,
            "A short history lets users cycle back to a small set of passwords.".to_string(),
            "Set the password history to 24 or more passwords.",
            vec![policy(format!(
                "pwdHistoryLength: {}",
                domain.password_history_length.unwrap_or(0)
            ))],
        );
    }
    if domain.machine_account_quota.is_some_and(|q| q > 0) {
        r.add(
            "POLICY-06",
            "POLICY",
            "Domain users can create computer accounts",
            "low",
            Confidence::High,
            "Any user can join this many computers to the domain, which grants a machine account \
             that can be configured for resource-based delegation."
                .to_string(),
            "Set ms-DS-MachineAccountQuota to 0 unless users need to join computers.",
            vec![policy(format!(
                "ms-DS-MachineAccountQuota: {}",
                domain.machine_account_quota.unwrap_or(0)
            ))],
        );
    }
    if domain.max_pwd_age.is_none() && domain.base.has_security_descriptor {
        r.add(
            "POLICY-07",
            "POLICY",
            "Passwords never expire domain-wide",
            "medium",
            Confidence::High,
            "The maximum password age is unset, so a compromised password stays valid forever."
                .to_string(),
            "Set a maximum password age that matches your password policy.",
            vec![policy("maxPwdAge: 0 (never)".to_string())],
        );
    }
}

fn trust_rules(snapshot: &AdSnapshot, r: &mut Rules) {
    let mut unfiltered = Vec::new();
    let mut tgt = Vec::new();
    let ffl = snapshot
        .domains
        .first()
        .and_then(|d| d.forest_functional_level);
    for t in &snapshot.trusts {
        let affected = Affected {
            subject: t.name.clone(),
            object_identifier: t.base.object_identifier.clone(),
            evidence: vec![
                format!("trustType: {}", t.type_name),
                format!("trustDirection: {}", t.direction_name),
                format!("trustAttributes: 0x{:X}", t.attributes),
                format!(
                    "SID filtering: {}",
                    if t.sid_filtering_enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ),
            ],
        };
        if !t.sid_filtering_enabled && t.type_name != "ParentChild" {
            unfiltered.push(affected.clone());
        }
        if t.tgt_delegation_enabled(ffl) == Some(true) {
            tgt.push(affected);
        }
    }
    r.add(
        "TRUST-01",
        "TRUST",
        "Trust to another forest or domain does not filter SIDs",
        "high",
        Confidence::High,
        "Without SID filtering, administrators of the trusted domain can add privileged SIDs \
         (such as Enterprise Admins) to tokens presented to this domain."
            .to_string(),
        "Enable SID filtering on forest and external trusts (quarantine), or remove the trust.",
        unfiltered,
    );
    r.add(
        "TRUST-02",
        "TRUST",
        "Forest trust allows unconstrained ticket delegation",
        "high",
        Confidence::Medium,
        "A forest trust without TGT delegation disabled, to a partner forest below the 2012 R2 \
         functional level, forwards usable ticket-granting tickets across the trust. The \
         partner forest's functional level is not collected, so this needs confirming."
            .to_string(),
        "Disable TGT delegation on the trust (netdom trust /enableViewFlag 0x8) or raise both \
         forests to the 2012 R2 functional level or higher.",
        tgt,
    );
}

fn acl_rules(snapshot: &AdSnapshot, r: &mut Rules) {
    // Only report access-control rules when descriptors were actually read.
    // Every object kind whose descriptor inAD reads can carry the rights.
    let any_descriptor = snapshot
        .groups
        .iter()
        .any(|g| g.base.has_security_descriptor)
        || snapshot
            .users
            .iter()
            .any(|u| u.base.has_security_descriptor)
        || snapshot
            .computers
            .iter()
            .any(|c| c.base.has_security_descriptor)
        || snapshot
            .domains
            .iter()
            .any(|d| d.base.has_security_descriptor)
        || snapshot.ous.iter().any(|o| o.base.has_security_descriptor)
        || snapshot.gpos.iter().any(|g| g.base.has_security_descriptor)
        || snapshot
            .containers
            .iter()
            .any(|c| c.base.has_security_descriptor);
    if !any_descriptor {
        return;
    }
    let privileged = privileged_principals(snapshot);
    let mut replicators: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut high_value_control = Vec::new();
    let mut control = Vec::new();
    let mut gpo_control = Vec::new();

    let mut collect = |base: &AdBase, target: &str, high_value: bool, is_gpo: bool| {
        for holder in &base.aces {
            let right = holder.right_name.as_str();
            if !CONTROL_RIGHTS.contains(&right) && right != "GetChangesAll" {
                continue;
            }
            // Rights held by administrative principals are expected.
            if privileged.contains(&holder.principal_sid) || is_builtin_admin(&holder.principal_sid)
            {
                continue;
            }
            let line = format!(
                "{} ({}) on {} ({}){}",
                holder.right_name,
                snapshot.principal_display_name(&holder.principal_sid),
                target,
                base.object_identifier,
                if holder.is_inherited {
                    ", inherited"
                } else {
                    ""
                }
            );
            if right == "GetChangesAll" {
                // DCSync needs both replication rights from the same principal.
                let also_gets_changes = base.aces.iter().any(|a| {
                    a.principal_sid == holder.principal_sid && a.right_name == "GetChanges"
                });
                if also_gets_changes {
                    replicators
                        .entry(holder.principal_sid.clone())
                        .or_default()
                        .push(line);
                }
                continue;
            }
            let affected = Affected {
                subject: snapshot.principal_display_name(&holder.principal_sid),
                object_identifier: holder.principal_sid.clone(),
                evidence: vec![line],
            };
            if is_gpo {
                gpo_control.push(affected);
            } else if high_value {
                high_value_control.push(affected);
            } else {
                control.push(affected);
            }
        }
    };

    for g in &snapshot.groups {
        collect(
            &g.base,
            &format!("group {}", g.sam_account_name),
            g.high_value,
            false,
        );
    }
    for u in &snapshot.users {
        collect(
            &u.base,
            &format!("user {}", u.sam_account_name),
            u.high_value,
            false,
        );
    }
    for c in &snapshot.computers {
        collect(
            &c.base,
            &format!("computer {}", c.sam_account_name),
            c.high_value,
            false,
        );
    }
    if let Some(d) = snapshot.domains.first() {
        collect(&d.base, "the domain object", true, false);
    }
    for g in &snapshot.gpos {
        collect(&g.base, &format!("GPO {}", g.display_name), false, true);
    }

    let replication: Vec<Affected> = replicators
        .into_iter()
        .map(|(sid, evidence)| Affected {
            subject: snapshot.principal_display_name(&sid),
            object_identifier: sid,
            evidence,
        })
        .collect();
    r.add(
        "ACL-01",
        "ACL",
        "Non-administrative principal can replicate directory changes (DCSync)",
        "critical",
        Confidence::High,
        "The principal holds both \"Replicate Directory Changes\" and \"Replicate Directory \
         Changes All\" on the domain, which lets it request the password hashes of any account."
            .to_string(),
        "Remove the replication rights from these principals; only domain controllers and \
         backup software need them.",
        replication,
    );
    r.add(
        "ACL-02",
        "ACL",
        "Non-administrative principal has control over a privileged object",
        "high",
        Confidence::High,
        "Control (full control, write, ownership, membership changes, password reset and the \
         like) over a privileged group, account, domain controller or the domain object is a \
         direct path to the privileges of that object."
            .to_string(),
        "Remove the listed rights from these principals, or add the principals to the \
         privileged groups they effectively belong to so the relationship is governed.",
        high_value_control,
    );
    r.add(
        "ACL-03",
        "ACL",
        "Principal has direct control over other accounts or groups",
        "medium",
        Confidence::High,
        "Rights such as resetting a password, adding group members or writing account \
         properties let the holder take over the target account."
            .to_string(),
        "Review each right and remove the ones that are not required.",
        control,
    );
    r.add(
        "GPO-01",
        "GPO",
        "Non-administrative principal can modify a group policy object",
        "high",
        Confidence::High,
        "Whoever can change a GPO can run code as SYSTEM, or change local group membership, \
         on every computer the GPO applies to."
            .to_string(),
        "Restrict write access on GPOs to the accounts that administer them.",
        gpo_control,
    );
}

fn adcs_rules(adcs: &AdcsAssessment, r: &mut Rules) {
    if adcs.template_count == 0 && adcs.ca_count == 0 {
        return;
    }
    let classes: &[(&str, &str, &str, &str)] = &[
        // (ESC, rule id, title, severity)
        (
            "ESC1",
            "ADCS-01",
            "Certificate template lets the enrollee choose any subject (ESC1)",
            "critical",
        ),
        (
            "ESC2",
            "ADCS-02",
            "Certificate template allows any purpose (ESC2)",
            "high",
        ),
        (
            "ESC3",
            "ADCS-03",
            "Certificate template issues enrollment-agent certificates (ESC3)",
            "medium",
        ),
        (
            "ESC4",
            "ADCS-04",
            "Certificate template can be modified by non-administrators (ESC4)",
            "high",
        ),
        (
            "ESC5",
            "ADCS-05",
            "Certificate authority object can be modified by non-administrators (ESC5)",
            "high",
        ),
        (
            "ESC9",
            "ADCS-09",
            "Certificate template omits the security extension (ESC9)",
            "medium",
        ),
        (
            "ESC13",
            "ADCS-13",
            "Certificate issuance policy is linked to a group (ESC13)",
            "medium",
        ),
        (
            "ESC15",
            "ADCS-15",
            "Schema version 1 template lets the enrollee choose the subject (ESC15)",
            "medium",
        ),
    ];
    for (esc, id, title, severity) in classes {
        let findings: Vec<&crate::adcs::TemplateFinding> =
            adcs.findings.iter().filter(|f| f.esc == *esc).collect();
        if findings.is_empty() {
            continue;
        }
        let confidence = if findings.iter().all(|f| f.confidence == Confidence::High) {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let description = findings
            .iter()
            .map(|f| f.reason.clone())
            .collect::<Vec<_>>()
            .join(" ");
        let recommendation = findings
            .iter()
            .find(|f| !f.remediation.is_empty())
            .map(|f| f.remediation.clone())
            .unwrap_or_else(|| "Review the certificate services configuration.".to_string());
        let affected: Vec<Affected> = findings
            .iter()
            .map(|f| Affected {
                subject: f.template.clone(),
                object_identifier: f.object_identifier.clone(),
                evidence: f
                    .evidence
                    .iter()
                    .cloned()
                    .chain(std::iter::once(format!("Confidence: {}", f.confidence)))
                    .collect(),
            })
            .collect();
        r.add(
            id,
            "ADCS",
            title,
            severity,
            confidence,
            description,
            recommendation.as_str(),
            affected,
        );
    }
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adcs::TemplateFinding;

    fn snap_with_domain() -> AdSnapshot {
        let mut s = AdSnapshot {
            domain: "LAB.CORP".into(),
            domain_sid: Some("S-1-5-21-1-2-3".into()),
            ..Default::default()
        };
        s.domains.push(AdDomain {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3".into(),
                ..Default::default()
            },
            name: "LAB.CORP".into(),
            min_password_length: Some(7),
            password_history_length: Some(24),
            lockout_threshold: Some(10),
            password_properties: Some(1),
            machine_account_quota: Some(10),
            ..Default::default()
        });
        s
    }

    fn run(s: &AdSnapshot, kerb: &KerberosAssessment, adcs: &AdcsAssessment) -> Vec<Finding> {
        run_all(s, kerb, adcs, None)
    }

    fn ids(findings: &[Finding]) -> Vec<String> {
        findings.iter().map(|f| f.id.clone()).collect()
    }

    fn has(findings: &[Finding], id: &str) -> bool {
        findings.iter().any(|f| f.id == id)
    }

    fn get<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
        findings
            .iter()
            .find(|f| f.id == id)
            .unwrap_or_else(|| panic!("no finding {}", id))
    }

    fn ace(sid: &str, right: &str) -> Ace {
        Ace {
            principal_sid: sid.to_string(),
            principal_type: "User".into(),
            right_name: right.to_string(),
            is_inherited: false,
        }
    }

    #[test]
    fn asrep_finding_generated() {
        let kerb = KerberosAssessment {
            asrep_roastable: vec![Exposure {
                account: "svc".into(),
                object_identifier: "S-1-5-21-1-2-3-1105".into(),
                evidence: vec!["userAccountControl has DONT_REQ_PREAUTH".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let findings = run(&snap_with_domain(), &kerb, &AdcsAssessment::default());
        let f = get(&findings, "AUTH-01");
        assert_eq!(f.severity, "medium");
        assert_eq!(f.count, 1);
        assert_eq!(
            f.affected[0].evidence,
            vec!["userAccountControl has DONT_REQ_PREAUTH".to_string()]
        );
        assert!(!f.recommendation.is_empty());
    }

    #[test]
    fn asrep_on_privileged_account_is_critical() {
        let mut kerb = KerberosAssessment::default();
        kerb.asrep_roastable.push(Exposure {
            account: "admin".into(),
            privileged: true,
            ..Default::default()
        });
        let findings = run(&snap_with_domain(), &kerb, &AdcsAssessment::default());
        assert_eq!(get(&findings, "AUTH-01").severity, "critical");
    }

    #[test]
    fn domain_controllers_are_not_reported_for_unconstrained_delegation() {
        let mut kerb = KerberosAssessment::default();
        kerb.unconstrained_delegation.push(DelegationFinding {
            account: "DC01$".into(),
            account_type: "domain-controller".into(),
            ..Default::default()
        });
        let findings = run(&snap_with_domain(), &kerb, &AdcsAssessment::default());
        assert!(!has(&findings, "DELEG-01"));
    }

    #[test]
    fn delegation_rules() {
        let mut kerb = KerberosAssessment::default();
        kerb.constrained_with_protocol_transition
            .push(DelegationFinding {
                account: "svc".into(),
                targets: vec!["cifs/file01".into()],
                ..Default::default()
            });
        kerb.constrained_delegation.push(DelegationFinding {
            account: "web".into(),
            ..Default::default()
        });
        kerb.rbcd_configured.push(DelegationFinding {
            account: "WEB01$".into(),
            ..Default::default()
        });
        let findings = run(&snap_with_domain(), &kerb, &AdcsAssessment::default());
        let got = ids(&findings);
        assert!(
            got.iter().any(|i| i == "DELEG-02")
                && got.iter().any(|i| i == "DELEG-03")
                && got.iter().any(|i| i == "DELEG-04")
        );
        assert!(get(&findings, "DELEG-02").affected[0].evidence[0].contains("cifs/file01"));
    }

    #[test]
    fn policy_findings_generated() {
        let findings = run(
            &snap_with_domain(),
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        let got = ids(&findings);
        assert!(got.iter().any(|i| i == "POLICY-02"), "min length 7");
        assert!(
            got.iter().any(|i| i == "POLICY-06"),
            "machine account quota 10"
        );
        assert!(
            !got.iter().any(|i| i == "POLICY-01"),
            "lockout is configured"
        );
        assert!(!got.iter().any(|i| i == "POLICY-05"), "history 24");
        assert!(get(&findings, "POLICY-02").affected[0].evidence[0].contains("minPwdLength: 7"));
    }

    #[test]
    fn lockout_and_reversible_encryption_findings() {
        let mut s = snap_with_domain();
        s.domains[0].lockout_threshold = Some(0);
        s.domains[0].password_properties = Some(21); // complex + reversible
        s.domains[0].reversible_encryption = true;
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        let got = ids(&findings);
        assert!(got.iter().any(|i| i == "POLICY-01"));
        assert!(got.iter().any(|i| i == "POLICY-04"));
        assert!(!got.iter().any(|i| i == "POLICY-03"), "complexity is on");
    }

    #[test]
    fn trust_sid_filtering_finding() {
        let mut s = snap_with_domain();
        s.trusts.push(AdTrust {
            name: "PARTNER.EXTERNAL".into(),
            type_name: "External".into(),
            direction_name: "Outbound".into(),
            sid_filtering_enabled: false,
            ..Default::default()
        });
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        let f = get(&findings, "TRUST-01");
        assert!(f.affected[0]
            .evidence
            .iter()
            .any(|e| e.contains("disabled")));
    }

    #[test]
    fn intra_forest_trust_not_flagged() {
        let mut s = snap_with_domain();
        s.trusts.push(AdTrust {
            name: "CHILD.LAB.CORP".into(),
            type_name: "ParentChild".into(),
            sid_filtering_enabled: false,
            ..Default::default()
        });
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        assert!(!has(&findings, "TRUST-01"));
    }

    #[test]
    fn tgt_delegation_finding_needs_functional_level() {
        let mut s = snap_with_domain();
        let mut t = AdTrust {
            name: "FOREST.B".into(),
            attributes: TRUST_ATTRIBUTE_FOREST_TRANSITIVE,
            ..Default::default()
        };
        t.classify();
        s.trusts.push(t);
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        assert!(!has(&findings, "TRUST-02"), "functional level unknown");
        s.domains[0].forest_functional_level = Some(5);
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        assert_eq!(get(&findings, "TRUST-02").confidence, Confidence::Medium);
    }

    #[test]
    fn dcsync_rights_on_domain_object() {
        let mut s = snap_with_domain();
        s.domains[0].base.has_security_descriptor = true;
        s.domains[0].base.aces = vec![
            ace("S-1-5-21-1-2-3-1105", "GetChanges"),
            ace("S-1-5-21-1-2-3-1105", "GetChangesAll"),
            ace("S-1-5-21-1-2-3-516", "GetChanges"),
            ace("S-1-5-21-1-2-3-516", "GetChangesAll"),
        ];
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        let f = get(&findings, "ACL-01");
        assert_eq!(f.severity, "critical");
        assert_eq!(f.count, 1, "domain controllers are expected to replicate");
        assert_eq!(f.affected[0].object_identifier, "S-1-5-21-1-2-3-1105");
        assert!(
            !has(&findings, "ACL-02"),
            "replication rights are reported once"
        );
    }

    #[test]
    fn control_over_high_value_group() {
        let mut s = snap_with_domain();
        s.groups.push(AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-512".into(),
                has_security_descriptor: true,
                aces: vec![
                    ace("S-1-5-21-1-2-3-1105", "GenericAll"),
                    ace("S-1-5-21-1-2-3-519", "GenericAll"),
                ],
                ..Default::default()
            },
            sam_account_name: "Domain Admins".into(),
            high_value: true,
            ..Default::default()
        });
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        let f = get(&findings, "ACL-02");
        assert_eq!(f.count, 1);
        assert!(f.affected[0].evidence[0].contains("group Domain Admins"));
        assert!(!has(&findings, "ACL-03"));
    }

    #[test]
    fn control_over_regular_accounts() {
        let mut s = snap_with_domain();
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1106".into(),
                has_security_descriptor: true,
                aces: vec![ace("S-1-5-21-1-2-3-1105", "ForceChangePassword")],
                ..Default::default()
            },
            sam_account_name: "target".into(),
            ..Default::default()
        });
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        assert_eq!(get(&findings, "ACL-03").count, 1);
    }

    #[test]
    fn acl_rules_skip_when_no_descriptors_were_read() {
        let mut s = snap_with_domain();
        s.groups.push(AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-512".into(),
                aces: vec![ace("S-1-5-21-1-2-3-1105", "GenericAll")],
                ..Default::default()
            },
            high_value: true,
            ..Default::default()
        });
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        assert!(!has(&findings, "ACL-02"));
    }

    #[test]
    fn gpo_control_finding() {
        let mut s = snap_with_domain();
        s.groups.push(AdGroup {
            base: AdBase {
                has_security_descriptor: true,
                ..Default::default()
            },
            ..Default::default()
        });
        s.gpos.push(AdGpo {
            base: AdBase {
                object_identifier: "GPO-GUID".into(),
                has_security_descriptor: true,
                aces: vec![ace("S-1-5-21-1-2-3-1109", "GenericWrite")],
                ..Default::default()
            },
            display_name: "Baseline".into(),
            ..Default::default()
        });
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        assert!(has(&findings, "GPO-01"));
        assert!(!has(&findings, "ACL-03"));
    }

    #[test]
    fn privileged_account_rules() {
        let mut s = snap_with_domain();
        let now = chrono::Utc::now().timestamp();
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1150".into(),
                ..Default::default()
            },
            sam_account_name: "svc-admin".into(),
            enabled: true,
            high_value: true,
            admin_count: true,
            spns: vec!["HTTP/svc".into()],
            last_logon_timestamp: Some(now - 200 * 86_400),
            ..Default::default()
        });
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1151".into(),
                ..Default::default()
            },
            sam_account_name: "da_user".into(),
            enabled: true,
            high_value: true,
            password_never_expires: true,
            ..Default::default()
        });
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        let got = ids(&findings);
        assert!(
            got.iter().any(|i| i == "PRIV-02"),
            "privileged account with SPN"
        );
        assert!(got.iter().any(|i| i == "PRIV-03"), "never expires");
        assert!(got.iter().any(|i| i == "PRIV-05"), "stale");
        assert!(!got.iter().any(|i| i == "PRIV-01"));
        let f = get(&findings, "PRIV-02");
        assert_eq!(f.severity, "critical");
        assert_eq!(f.count, 1);
    }

    #[test]
    fn adcs_findings_are_grouped_by_esc() {
        let adcs = AdcsAssessment {
            template_count: 2,
            findings: vec![
                TemplateFinding {
                    esc: "ESC1".into(),
                    template: "A".into(),
                    confidence: Confidence::High,
                    reason: "A lets the enrollee choose the subject.".into(),
                    remediation: "Remove the flag.".into(),
                    ..Default::default()
                },
                TemplateFinding {
                    esc: "ESC1".into(),
                    template: "B".into(),
                    confidence: Confidence::Low,
                    reason: "B lets the enrollee choose the subject.".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let findings = run(&snap_with_domain(), &KerberosAssessment::default(), &adcs);
        let f = get(&findings, "ADCS-01");
        assert_eq!(f.count, 2);
        assert_eq!(f.severity, "critical");
        assert_eq!(
            f.confidence,
            Confidence::Medium,
            "one template is not issued by a CA"
        );
        assert!(f.description.contains("A lets") && f.description.contains("B lets"));
        assert_eq!(f.recommendation, "Remove the flag.");
    }

    #[test]
    fn findings_sorted_by_severity() {
        let mut kerb = KerberosAssessment::default();
        kerb.asrep_roastable.push(Exposure {
            account: "x".into(),
            ..Default::default()
        });
        kerb.constrained_delegation.push(DelegationFinding {
            account: "y".into(),
            ..Default::default()
        });
        let mut s = snap_with_domain();
        s.domains[0].lockout_threshold = Some(0);
        let findings = run(&s, &kerb, &AdcsAssessment::default());
        let ranks: Vec<u8> = findings
            .iter()
            .map(|f| severity_rank(&f.severity))
            .collect();
        let mut sorted = ranks.clone();
        sorted.sort();
        assert_eq!(ranks, sorted);
        assert_eq!(findings[0].id, "POLICY-01");
    }

    #[test]
    fn no_findings_without_data() {
        assert!(run(
            &AdSnapshot::default(),
            &KerberosAssessment::default(),
            &AdcsAssessment::default()
        )
        .is_empty());
    }

    #[test]
    fn privileged_principals_include_admin_groups() {
        let mut s = snap_with_domain();
        s.groups.push(AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-553".into(),
                ..Default::default()
            },
            admin_count: true,
            ..Default::default()
        });
        let p = privileged_principals(&s);
        assert!(p.contains("S-1-5-21-1-2-3-553"));
        assert!(p.contains("S-1-5-21-1-2-3-512"));
        assert!(p.contains("S-1-5-32-544"));
    }

    #[test]
    fn findings_serialize_with_confidence() {
        let mut s = snap_with_domain();
        s.domains[0].lockout_threshold = Some(0);
        let findings = run(
            &s,
            &KerberosAssessment::default(),
            &AdcsAssessment::default(),
        );
        let json = serde_json::to_string(&findings[0]).unwrap();
        assert!(json.contains("\"confidence\":\"high\""));
        assert!(json.contains("\"count\":1"));
        let back: Vec<Finding> =
            serde_json::from_str(&serde_json::to_string(&findings).unwrap()).unwrap();
        assert_eq!(back.len(), findings.len());
    }
}
