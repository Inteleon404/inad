//! Kerberos configuration assessment.
//!
//! Analyses the collected snapshot for Kerberos-related exposure. This is a
//! configuration-based assessment driven by LDAP attributes (flags, SPNs,
//! delegation settings, encryption types): it identifies accounts whose
//! configuration exposes them to Kerberoasting, AS-REP roasting or dangerous
//! delegation, without performing any online authentication attempt against
//! the KDC. Read-only and passive by design.
//!
//! Active verification (requesting service tickets, offline hash cracking)
//! is out of scope. Every item lists the attribute values it is based on.

use crate::objects::model::*;
use serde::{Deserialize, Serialize};

/// Kerberos assessment result.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KerberosAssessment {
    /// Enabled accounts whose TGT can be requested without pre-authentication
    /// (`DONT_REQ_PREAUTH`) - AS-REP roasting exposure.
    pub asrep_roastable: Vec<Exposure>,
    /// Enabled accounts with SPNs (Kerberoastable service accounts).
    pub kerberoastable: Vec<Exposure>,
    /// Accounts with unconstrained delegation (`TRUSTED_FOR_DELEGATION`).
    pub unconstrained_delegation: Vec<DelegationFinding>,
    /// Accounts with constrained delegation (`msDS-AllowedToDelegateTo`).
    pub constrained_delegation: Vec<DelegationFinding>,
    /// Constrained delegation with protocol transition
    /// (`TRUSTED_TO_AUTH_FOR_DELEGATION`): the account can impersonate any
    /// user to the listed services.
    pub constrained_with_protocol_transition: Vec<DelegationFinding>,
    /// Resource-based constrained delegation is configured
    /// (`msDS-AllowedToActOnBehalfOfOtherIdentity`).
    pub rbcd_configured: Vec<DelegationFinding>,
    /// Accounts that use DES or RC4 encryption types.
    pub weak_encryption: Vec<Exposure>,
    /// Accounts with `USE_DES_KEY_ONLY`.
    pub des_only_accounts: Vec<Exposure>,
    /// KDCs discovered via DNS SRV records (from discovery).
    pub kdcs: Vec<String>,
    /// SPN count summary.
    pub spn_count: usize,
    /// Managed service accounts and who can read their password.
    pub gmsa_password_readers: Vec<DelegationFinding>,
}

/// A single exposure with evidence.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Exposure {
    pub account: String,
    pub object_identifier: String,
    pub distinguished_name: String,
    pub account_type: String,
    /// The attribute values the exposure is based on.
    pub evidence: Vec<String>,
    /// `high` when the account is privileged (`adminCount`), else `standard`.
    pub privileged: bool,
}

/// A delegation finding with target detail.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DelegationFinding {
    pub account: String,
    pub object_identifier: String,
    pub distinguished_name: String,
    pub account_type: String,
    /// Constrained/RBCD delegation targets.
    pub targets: Vec<String>,
    pub evidence: Vec<String>,
    pub privileged: bool,
}

/// Map an encryption-type bitmask to human-readable names.
pub fn etype_names(mask: i64) -> Vec<String> {
    let mut out = Vec::new();
    if mask & ENCTYPE_DES_CBC_CRC != 0 {
        out.push("DES-CBC-CRC".to_string());
    }
    if mask & ENCTYPE_DES_CBC_MD5 != 0 {
        out.push("DES-CBC-MD5".to_string());
    }
    if mask & ENCTYPE_RC4_HMAC != 0 {
        out.push("RC4-HMAC".to_string());
    }
    if mask & ENCTYPE_AES128_HMAC != 0 {
        out.push("AES128-HMAC-SHA96".to_string());
    }
    if mask & ENCTYPE_AES256_HMAC != 0 {
        out.push("AES256-HMAC-SHA96".to_string());
    }
    out
}

fn uac_evidence(uac: Option<i64>) -> String {
    let uac = uac.unwrap_or(0);
    format!(
        "userAccountControl=0x{:X} ({})",
        uac,
        uac_flag_names(uac).join(", ")
    )
}

fn encryption_evidence(etypes: Option<i64>) -> (Vec<String>, bool, bool) {
    // (evidence lines, uses des or rc4, des-only)
    match etypes {
        Some(mask) if mask > 0 => {
            let names = etype_names(mask);
            let weak = mask & (ENCTYPE_DES_CBC_CRC | ENCTYPE_DES_CBC_MD5 | ENCTYPE_RC4_HMAC) != 0;
            let des_only = names.iter().all(|n| n.starts_with("DES"));
            (
                vec![format!("msDS-SupportedEncryptionTypes=0x{:X} ({})", mask, names.join(", "))],
                weak,
                des_only,
            )
        }
        // Without the attribute the KDC falls back to the legacy default,
        // RC4-HMAC, for accounts (DES only where the domain still allows it).
        _ => (
            vec![
                "msDS-SupportedEncryptionTypes is not set; the account uses the legacy RC4-HMAC default".to_string(),
            ],
            true,
            false,
        ),
    }
}

/// Run the assessment over a snapshot.
pub fn assess(snapshot: &AdSnapshot, kdcs: Vec<String>) -> KerberosAssessment {
    let mut result = KerberosAssessment {
        kdcs,
        spn_count: snapshot.spn_index.len(),
        ..Default::default()
    };

    for u in &snapshot.users {
        let base = (
            u.sam_account_name.clone(),
            u.base.object_identifier.clone(),
            u.base.distinguished_name.clone(),
        );
        if u.enabled {
            if u.dont_require_preauth {
                // The response is encrypted with the account's key: say of
                // which type, since that decides how fast it can be attacked.
                let mut evidence =
                    vec![uac_evidence(u.user_account_control), "enabled".to_string()];
                evidence.extend(encryption_evidence(u.supported_encryption_types).0);
                result.asrep_roastable.push(Exposure {
                    account: base.0.clone(),
                    object_identifier: base.1.clone(),
                    distinguished_name: base.2.clone(),
                    account_type: "user".to_string(),
                    evidence,
                    privileged: u.high_value,
                });
            }
            if u.is_kerberoastable() {
                let (ev, _, _) = encryption_evidence(u.supported_encryption_types);
                let mut evidence = vec![
                    format!("servicePrincipalName: {}", u.spns.join("; ")),
                    "enabled".to_string(),
                ];
                evidence.extend(ev);
                if u.is_service_account {
                    evidence.push("sAMAccountType: managed service account".to_string());
                }
                result.kerberoastable.push(Exposure {
                    account: base.0.clone(),
                    object_identifier: base.1.clone(),
                    distinguished_name: base.2.clone(),
                    account_type: if u.is_service_account {
                        "service"
                    } else {
                        "user"
                    }
                    .to_string(),
                    evidence,
                    privileged: u.high_value,
                });
            }
            if u.unconstrained_delegation {
                result.unconstrained_delegation.push(DelegationFinding {
                    account: base.0.clone(),
                    object_identifier: base.1.clone(),
                    distinguished_name: base.2.clone(),
                    account_type: "user".to_string(),
                    targets: Vec::new(),
                    evidence: vec![uac_evidence(u.user_account_control), "enabled".to_string()],
                    privileged: u.high_value,
                });
            }
            if !u.allowed_to_delegate_to.is_empty() {
                let finding = DelegationFinding {
                    account: base.0.clone(),
                    object_identifier: base.1.clone(),
                    distinguished_name: base.2.clone(),
                    account_type: "user".to_string(),
                    targets: u.allowed_to_delegate_to.clone(),
                    evidence: vec![
                        format!(
                            "msDS-AllowedToDelegateTo: {}",
                            u.allowed_to_delegate_to.join("; ")
                        ),
                        uac_evidence(u.user_account_control),
                    ],
                    privileged: u.high_value,
                };
                if u.trusted_to_auth {
                    result.constrained_with_protocol_transition.push(finding);
                } else {
                    result.constrained_delegation.push(finding);
                }
            }
            let (ev, weak, des_only) = encryption_evidence(u.supported_encryption_types);
            // Without the attribute, an account's key is RC4. That is the
            // default for ordinary user accounts and exposes nothing unless a
            // ticket encrypted with that key can be collected, which takes a
            // service principal name. Such accounts are not listed here.
            let exposes_key = u.supported_encryption_types.unwrap_or(0) > 0 || !u.spns.is_empty();
            if weak && exposes_key {
                result.weak_encryption.push(Exposure {
                    account: base.0.clone(),
                    object_identifier: base.1.clone(),
                    distinguished_name: base.2.clone(),
                    account_type: "user".to_string(),
                    evidence: ev.clone(),
                    privileged: u.high_value,
                });
            }
            if des_only || u.use_des_key_only {
                result.des_only_accounts.push(Exposure {
                    account: base.0.clone(),
                    object_identifier: base.1.clone(),
                    distinguished_name: base.2.clone(),
                    account_type: "user".to_string(),
                    evidence: ev,
                    privileged: u.high_value,
                });
            }
        }
        if u.is_gmsa && !u.gmsa_readers.is_empty() {
            result.gmsa_password_readers.push(DelegationFinding {
                account: base.0,
                object_identifier: base.1,
                distinguished_name: base.2,
                account_type: "service".to_string(),
                targets: u
                    .gmsa_readers
                    .iter()
                    .map(|r| r.object_identifier.clone())
                    .collect(),
                evidence: vec![format!(
                    "msDS-GroupMSAMembership lists {} principal(s) allowed to read the password",
                    u.gmsa_readers.len()
                )],
                privileged: false,
            });
        }
    }

    for c in &snapshot.computers {
        if !c.enabled {
            continue;
        }
        let base = (
            c.sam_account_name.clone(),
            c.base.object_identifier.clone(),
            c.base.distinguished_name.clone(),
        );
        let kind = if c.is_dc {
            "domain-controller"
        } else {
            "computer"
        };
        if c.unconstrained_delegation {
            result.unconstrained_delegation.push(DelegationFinding {
                account: base.0.clone(),
                object_identifier: base.1.clone(),
                distinguished_name: base.2.clone(),
                account_type: kind.to_string(),
                targets: Vec::new(),
                evidence: vec![
                    uac_evidence(c.user_account_control),
                    if c.is_dc {
                        "domain controllers hold this flag by default".to_string()
                    } else {
                        "member server or workstation".to_string()
                    },
                ],
                privileged: c.is_dc,
            });
        }
        if !c.allowed_to_delegate_to.is_empty() {
            let finding = DelegationFinding {
                account: base.0.clone(),
                object_identifier: base.1.clone(),
                distinguished_name: base.2.clone(),
                account_type: kind.to_string(),
                targets: c.allowed_to_delegate_to.clone(),
                evidence: vec![
                    format!(
                        "msDS-AllowedToDelegateTo: {}",
                        c.allowed_to_delegate_to.join("; ")
                    ),
                    uac_evidence(c.user_account_control),
                ],
                privileged: c.is_dc,
            };
            if c.trusted_to_auth {
                result.constrained_with_protocol_transition.push(finding);
            } else {
                result.constrained_delegation.push(finding);
            }
        }
        if !c.allowed_to_act.is_empty() {
            result.rbcd_configured.push(DelegationFinding {
                account: base.0.clone(),
                object_identifier: base.1.clone(),
                distinguished_name: base.2.clone(),
                account_type: kind.to_string(),
                targets: c
                    .allowed_to_act
                    .iter()
                    .map(|r| r.object_identifier.clone())
                    .collect(),
                evidence: vec![format!(
                    "msDS-AllowedToActOnBehalfOfOtherIdentity names {} principal(s)",
                    c.allowed_to_act.len()
                )],
                privileged: c.is_dc,
            });
        }
        let (ev, weak, des_only) = encryption_evidence(c.supported_encryption_types);
        if weak {
            result.weak_encryption.push(Exposure {
                account: base.0.clone(),
                object_identifier: base.1.clone(),
                distinguished_name: base.2.clone(),
                account_type: kind.to_string(),
                evidence: ev.clone(),
                privileged: c.is_dc,
            });
        }
        if des_only
            || (c
                .user_account_control
                .is_some_and(|u| u & UAC_USE_DES_KEY_ONLY != 0))
        {
            result.des_only_accounts.push(Exposure {
                account: base.0,
                object_identifier: base.1,
                distinguished_name: base.2,
                account_type: kind.to_string(),
                evidence: ev,
                privileged: c.is_dc,
            });
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, uac: i64, spns: Vec<&str>, delegates: Vec<&str>) -> AdUser {
        AdUser {
            base: AdBase {
                object_identifier: format!("S-1-5-21-1-2-3-{}", 1100 + name.len()),
                ..Default::default()
            },
            sam_account_name: name.to_string(),
            enabled: uac & UAC_ACCOUNTDISABLE == 0,
            dont_require_preauth: uac & UAC_DONT_REQ_PREAUTH != 0,
            unconstrained_delegation: uac & UAC_TRUSTED_FOR_DELEGATION != 0,
            trusted_to_auth: uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION != 0,
            use_des_key_only: uac & UAC_USE_DES_KEY_ONLY != 0,
            user_account_control: Some(uac),
            spns: spns.iter().map(|s| s.to_string()).collect(),
            allowed_to_delegate_to: delegates.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn computer(name: &str, uac: i64, delegates: Vec<&str>) -> AdComputer {
        AdComputer {
            base: AdBase {
                object_identifier: format!("S-1-5-21-1-2-3-{}", 2000 + name.len()),
                ..Default::default()
            },
            sam_account_name: name.to_string(),
            enabled: uac & UAC_ACCOUNTDISABLE == 0,
            trusted_to_auth: uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION != 0,
            unconstrained_delegation: uac & UAC_TRUSTED_FOR_DELEGATION != 0,
            allowed_to_delegate_to: delegates.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn snap_with(users: Vec<AdUser>, computers: Vec<AdComputer>) -> AdSnapshot {
        let spn_index = crate::objects::build_spn_index(&users, &computers);
        AdSnapshot {
            users,
            computers,
            spn_index,
            ..Default::default()
        }
    }

    #[test]
    fn asrep_roastable_detected() {
        let s = snap_with(
            vec![user(
                "svc",
                UAC_NORMAL_ACCOUNT | UAC_DONT_REQ_PREAUTH,
                vec![],
                vec![],
            )],
            vec![],
        );
        let k = assess(&s, vec![]);
        assert_eq!(k.asrep_roastable.len(), 1);
        assert!(k.asrep_roastable[0].evidence[0].contains("DONT_REQ_PREAUTH"));
        assert_eq!(k.spn_count, 0);
    }

    #[test]
    fn disabled_asrep_not_flagged() {
        let s = snap_with(
            vec![user(
                "svc",
                UAC_NORMAL_ACCOUNT | UAC_ACCOUNTDISABLE | UAC_DONT_REQ_PREAUTH,
                vec![],
                vec![],
            )],
            vec![],
        );
        assert!(assess(&s, vec![]).asrep_roastable.is_empty());
    }

    #[test]
    fn kerberoastable_requires_spns_and_enabled() {
        let s = snap_with(
            vec![
                user("sql", UAC_NORMAL_ACCOUNT, vec!["MSSQLSvc/db01"], vec![]),
                user(
                    "off",
                    UAC_NORMAL_ACCOUNT | UAC_ACCOUNTDISABLE,
                    vec!["HTTP/web01"],
                    vec![],
                ),
                user("plain", UAC_NORMAL_ACCOUNT, vec![], vec![]),
            ],
            vec![],
        );
        let k = assess(&s, vec!["dc01:88".to_string()]);
        assert_eq!(k.kerberoastable.len(), 1);
        assert_eq!(k.kerberoastable[0].account, "sql");
        assert_eq!(k.kdcs, vec!["dc01:88".to_string()]);
        assert_eq!(k.spn_count, 2);
    }

    #[test]
    fn unconstrained_and_constrained_split() {
        let s = snap_with(
            vec![
                user(
                    "u1",
                    UAC_NORMAL_ACCOUNT | UAC_TRUSTED_FOR_DELEGATION,
                    vec![],
                    vec![],
                ),
                user("u2", UAC_NORMAL_ACCOUNT, vec![], vec!["cifs/a"]),
                user(
                    "u3",
                    UAC_NORMAL_ACCOUNT | UAC_TRUSTED_TO_AUTH_FOR_DELEGATION,
                    vec![],
                    vec!["cifs/a"],
                ),
            ],
            vec![],
        );
        let k = assess(&s, vec![]);
        assert_eq!(k.unconstrained_delegation.len(), 1);
        assert_eq!(k.constrained_delegation.len(), 1);
        assert_eq!(k.constrained_with_protocol_transition.len(), 1);
    }

    #[test]
    fn computer_delegation_collected() {
        let s = snap_with(
            vec![],
            vec![
                computer("PC01$", UAC_WORKSTATION_TRUST_ACCOUNT, vec!["host/other"]),
                computer("PC02$", UAC_WORKSTATION_TRUST_ACCOUNT, vec![]),
                computer(
                    "SRV01$",
                    UAC_WORKSTATION_TRUST_ACCOUNT | UAC_TRUSTED_FOR_DELEGATION,
                    vec![],
                ),
            ],
        );
        let k = assess(&s, vec![]);
        assert_eq!(k.constrained_delegation.len(), 1);
        assert_eq!(k.unconstrained_delegation.len(), 1);
        assert_eq!(k.unconstrained_delegation[0].account, "SRV01$");
        assert!(!k.unconstrained_delegation[0].privileged);
    }

    #[test]
    fn domain_controllers_with_unconstrained_delegation_are_not_privileged_noise() {
        let s = snap_with(
            vec![],
            vec![AdComputer {
                base: AdBase::default(),
                sam_account_name: "DC01$".into(),
                enabled: true,
                unconstrained_delegation: true,
                is_dc: true,
                high_value: true,
                ..Default::default()
            }],
        );
        let k = assess(&s, vec![]);
        assert_eq!(k.unconstrained_delegation.len(), 1);
        assert!(k.unconstrained_delegation[0].evidence[1].contains("by default"));
    }

    #[test]
    fn weak_encryption_detected() {
        let mut rc4 = user("rc4", UAC_NORMAL_ACCOUNT, vec![], vec![]);
        rc4.supported_encryption_types = Some(ENCTYPE_RC4_HMAC);
        let mut aes = user("aes", UAC_NORMAL_ACCOUNT, vec![], vec![]);
        aes.supported_encryption_types = Some(ENCTYPE_AES256_HMAC);
        // The attribute is not set: ordinary accounts keep the RC4 default
        // and are not listed; an account with a service principal name is,
        // because its service tickets use that key.
        let unset = user("unset", UAC_NORMAL_ACCOUNT, vec![], vec![]);
        let unset_spn = user("unset-spn", UAC_NORMAL_ACCOUNT, vec!["HTTP/svc"], vec![]);
        let k = assess(&snap_with(vec![rc4, aes, unset, unset_spn], vec![]), vec![]);
        let weak: Vec<&str> = k
            .weak_encryption
            .iter()
            .map(|e| e.account.as_str())
            .collect();
        assert_eq!(weak, vec!["rc4", "unset-spn"]);
        assert!(k.weak_encryption[1].evidence[0].contains("not set"));
        assert!(k.des_only_accounts.is_empty());
    }

    #[test]
    fn des_only_accounts() {
        let mut des = user(
            "des",
            UAC_NORMAL_ACCOUNT | UAC_USE_DES_KEY_ONLY,
            vec![],
            vec![],
        );
        des.supported_encryption_types = Some(ENCTYPE_DES_CBC_CRC);
        let k = assess(&snap_with(vec![des], vec![]), vec![]);
        assert_eq!(k.des_only_accounts.len(), 1);
    }

    #[test]
    fn etype_names_full_mask() {
        let names = etype_names(0x1F);
        assert_eq!(names.len(), 5);
        assert!(names.contains(&"RC4-HMAC".to_string()));
    }

    #[test]
    fn rbcd_flagged() {
        let s = snap_with(
            vec![],
            vec![AdComputer {
                base: AdBase {
                    object_identifier: "S-1-5-21-1-2-3-1108".into(),
                    ..Default::default()
                },
                sam_account_name: "WEB01$".into(),
                enabled: true,
                allowed_to_act: vec![TypedRef::new("S-1-5-21-1-2-3-1105", "User")],
                ..Default::default()
            }],
        );
        let k = assess(&s, vec![]);
        assert_eq!(k.rbcd_configured.len(), 1);
        assert_eq!(
            k.rbcd_configured[0].targets,
            vec!["S-1-5-21-1-2-3-1105".to_string()]
        );
    }

    #[test]
    fn gmsa_password_readers_listed() {
        let mut gmsa = user("gmsa$", UAC_NORMAL_ACCOUNT, vec![], vec![]);
        gmsa.is_gmsa = true;
        gmsa.gmsa_readers = vec![TypedRef::new("S-1-5-21-1-2-3-1105", "User")];
        let k = assess(&snap_with(vec![gmsa], vec![]), vec![]);
        assert_eq!(k.gmsa_password_readers.len(), 1);
        assert_eq!(k.gmsa_password_readers[0].account_type, "service");
    }
}
