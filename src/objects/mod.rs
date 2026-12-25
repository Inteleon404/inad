//! Directory collectors.
//!
//! Every collector runs one paged LDAP search with an explicit attribute list
//! and converts the returned entries into the normalised model. Two rules
//! hold throughout:
//!
//! - **No secret attribute is ever requested.** Passwords, password history,
//!   LAPS passwords and managed-account passwords are not in any list below;
//!   LAPS adoption is detected by testing for the *presence* of the attribute
//!   with a filter, not by reading it.
//! - **A failing search is an error, not an empty result.** Only the "this
//!   attribute does not exist in the schema" case is tolerated, and only for
//!   optional schema extensions.

use crate::error::Result;
use crate::ldap::{LdapEngine, LdapEntry, LdapError};
use std::collections::{BTreeMap, HashMap};

pub mod model;
use model::*;

// ━━ Attribute lists ━━

/// Attributes returned with every principal.
const PRINCIPAL_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "objectSid",
    "sAMAccountName",
    "sAMAccountType",
    "displayName",
    "description",
    "userAccountControl",
    "msDS-User-Account-Control-Computed",
    "adminCount",
    "primaryGroupID",
    "sIDHistory",
    "memberOf",
    "servicePrincipalName",
    "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "msDS-GroupMSAMembership",
    "msDS-SupportedEncryptionTypes",
    "lastLogon",
    "lastLogonTimestamp",
    "pwdLastSet",
    "accountExpires",
    "lockoutTime",
    "whenCreated",
    "whenChanged",
    "isDeleted",
    "nTSecurityDescriptor",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "operatingSystemHotfix",
    "mail",
    "title",
    "department",
];

const GROUP_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "objectSid",
    "sAMAccountName",
    "sAMAccountType",
    "groupType",
    "member",
    "memberOf",
    "primaryGroupID",
    "sIDHistory",
    "adminCount",
    "displayName",
    "description",
    "whenCreated",
    "whenChanged",
    "isDeleted",
    "nTSecurityDescriptor",
];

const OU_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "name",
    "cn",
    "description",
    "gPLink",
    "gPOptions",
    "whenCreated",
    "whenChanged",
    "isDeleted",
    "nTSecurityDescriptor",
];

const GPO_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "cn",
    "displayName",
    "description",
    "gPCFileSysPath",
    "flags",
    "versionNumber",
    "gPCMachineExtensionNames",
    "gPCUserExtensionNames",
    "whenCreated",
    "whenChanged",
    "isDeleted",
    "nTSecurityDescriptor",
];

const DOMAIN_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "objectSid",
    "description",
    "gPLink",
    "gPOptions",
    "msDS-Behavior-Version",
    "minPwdLength",
    "pwdHistoryLength",
    "pwdProperties",
    "maxPwdAge",
    "minPwdAge",
    "lockoutThreshold",
    "lockoutDuration",
    "lockoutObservationWindow",
    "ms-DS-MachineAccountQuota",
    "dsHeuristics",
    "whenCreated",
    "whenChanged",
    "nTSecurityDescriptor",
];

const TRUST_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "name",
    "cn",
    "flatName",
    "securityIdentifier",
    "trustDirection",
    "trustType",
    "trustAttributes",
    "description",
    "whenCreated",
    "whenChanged",
];

const CA_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "cn",
    "dNSHostName",
    "certificateTemplates",
    "flags",
    "whenCreated",
    "whenChanged",
    "nTSecurityDescriptor",
];

const TEMPLATE_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "cn",
    "displayName",
    "msPKI-Template-Schema-Version",
    "msPKI-Certificate-Name-Flag",
    "msPKI-Enrollment-Flag",
    "msPKI-Private-Key-Flag",
    "msPKI-RA-Signature",
    "msPKI-RA-Application-Policy",
    "msPKI-Minimal-Key-Size",
    "pKIExtendedKeyUsage",
    "msPKI-Certificate-Policy",
    "whenCreated",
    "whenChanged",
    "nTSecurityDescriptor",
];

const OID_ATTRS: &[&str] = &[
    "distinguishedName",
    "objectClass",
    "displayName",
    "msPKI-Cert-Template-OID",
    "msDS-OIDToGroupLink",
];

const SCHEMA_ATTRS: &[&str] = &[
    "lDAPDisplayName",
    "schemaIDGUID",
    "objectClass",
    "name",
    "cn",
];
const EXTENDED_RIGHT_ATTRS: &[&str] = &["rightsGuid", "displayName", "objectClass"];

/// Secret-bearing attributes that no collector may request. The test module
/// asserts this against every attribute list.
#[cfg(test)]
const NEVER_REQUESTED_ATTRS: &[&str] = &[
    "unicodePwd",
    "userPassword",
    "msDS-ManagedPassword",
    "msDS-ManagedPasswordId",
    "msDS-ManagedPasswordPreviousId",
    "msMcs-AdmPwd",
    "msLAPS-Password",
    "msLAPS-EncryptedPassword",
    "msLAPS-PasswordExpirationTime",
    "dBCSPwd",
    "lmPwdHistory",
    "ntPwdHistory",
    "supplementalCredentials",
    "currentValue",
];

// Values of the certificate template flags, as in [MS-CRTD] (2.26, 2.27
// and 2.28) and `certca.h`.
/// `msPKI-Certificate-Name-Flag`: `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`. When it
/// is set the certificate authority takes the subject and the alternative
/// name from the request ([MS-WCCE] 3.2.2.6.2.1.4.5.9).
pub const CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT: i64 = 0x1;
/// `msPKI-Enrollment-Flag`: `CT_FLAG_PEND_ALL_REQUESTS` (manager approval).
pub const CT_FLAG_PEND_ALL_REQUESTS: i64 = 0x2;
/// `msPKI-Enrollment-Flag`: `CT_FLAG_NO_SECURITY_EXTENSION`.
pub const CT_FLAG_NO_SECURITY_EXTENSION: i64 = 0x8_0000;
/// `msPKI-Private-Key-Flag`: `CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL`.
pub const CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL: i64 = 0x1;

/// Bits of `msPKI-Certificate-Name-Flag`, by name.
const CERTIFICATE_NAME_FLAGS: &[(i64, &str)] = &[
    (0x0000_0001, "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"),
    (
        0x0000_0008,
        "CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME",
    ),
    // The certificate authority ignores this flag; it only tells the
    // client to send the alternative name.
    (0x0001_0000, "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME"),
    (0x0040_0000, "CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS"),
    (0x0080_0000, "CT_FLAG_SUBJECT_ALT_REQUIRE_SPN"),
    (0x0100_0000, "CT_FLAG_SUBJECT_ALT_REQUIRE_DIRECTORY_GUID"),
    (0x0200_0000, "CT_FLAG_SUBJECT_ALT_REQUIRE_UPN"),
    (0x0400_0000, "CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL"),
    (0x0800_0000, "CT_FLAG_SUBJECT_ALT_REQUIRE_DNS"),
    (0x1000_0000, "CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN"),
    (0x2000_0000, "CT_FLAG_SUBJECT_REQUIRE_EMAIL"),
    (0x4000_0000, "CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME"),
    (-0x8000_0000, "CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH"),
];

/// Bits of `msPKI-Enrollment-Flag`, by name.
const ENROLLMENT_FLAGS: &[(i64, &str)] = &[
    (0x0000_0001, "CT_FLAG_INCLUDE_SYMMETRIC_ALGORITHMS"),
    (0x0000_0002, "CT_FLAG_PEND_ALL_REQUESTS"),
    (0x0000_0004, "CT_FLAG_PUBLISH_TO_KRA_CONTAINER"),
    (0x0000_0008, "CT_FLAG_PUBLISH_TO_DS"),
    (
        0x0000_0010,
        "CT_FLAG_AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE",
    ),
    (0x0000_0020, "CT_FLAG_AUTO_ENROLLMENT"),
    (
        0x0000_0040,
        "CT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT",
    ),
    (0x0000_0100, "CT_FLAG_USER_INTERACTION_REQUIRED"),
    (
        0x0000_0400,
        "CT_FLAG_REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE",
    ),
    (0x0000_0800, "CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF"),
    (0x0000_1000, "CT_FLAG_ADD_OCSP_NOCHECK"),
    (
        0x0000_2000,
        "CT_FLAG_ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL",
    ),
    (0x0000_4000, "CT_FLAG_NOREVOCATIONINFOINISSUEDCERTS"),
    (
        0x0000_8000,
        "CT_FLAG_INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS",
    ),
    (
        0x0001_0000,
        "CT_FLAG_ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT",
    ),
    (0x0002_0000, "CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST"),
    (0x0004_0000, "CT_FLAG_SKIP_AUTO_RENEWAL"),
    (0x0008_0000, "CT_FLAG_NO_SECURITY_EXTENSION"),
];

/// Bits of `msPKI-Private-Key-Flag`, by name.
const PRIVATE_KEY_FLAGS: &[(i64, &str)] = &[
    (0x0000_0001, "CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL"),
    (0x0000_0010, "CT_FLAG_EXPORTABLE_KEY"),
    (0x0000_0020, "CT_FLAG_STRONG_KEY_PROTECTION_REQUIRED"),
    (0x0000_0040, "CT_FLAG_REQUIRE_ALTERNATE_SIGNATURE_ALGORITHM"),
    (0x0000_0080, "CT_FLAG_REQUIRE_SAME_KEY_RENEWAL"),
    (0x0000_0100, "CT_FLAG_USE_LEGACY_PROVIDER"),
    (0x0000_0200, "CT_FLAG_EK_TRUST_ON_USE"),
    (0x0000_0400, "CT_FLAG_EK_VALIDATE_CERT"),
    (0x0000_0800, "CT_FLAG_EK_VALIDATE_KEY"),
    (0x0000_1000, "CT_FLAG_ATTEST_PREFERRED"),
    (0x0000_2000, "CT_FLAG_ATTEST_REQUIRED"),
    (0x0000_4000, "CT_FLAG_ATTESTATION_WITHOUT_POLICY"),
    (0x0000_8000, "CT_FLAG_REQUIRE_V2_ATTESTATION"),
];

/// The documented names of the bits set in `mask`; bits without a name are
/// listed as `undocumented bits 0x…`.
fn flag_names(mask: i64, flags: &[(i64, &str)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = mask;
    for (bit, name) in flags {
        if mask & bit == *bit {
            out.push((*name).to_string());
            rest &= !bit;
        }
    }
    if rest != 0 {
        out.push(format!("undocumented bits 0x{:X}", rest));
    }
    out
}

/// Names of the bits set in an `msPKI-Certificate-Name-Flag` value.
pub fn certificate_name_flag_names(mask: i64) -> Vec<String> {
    flag_names(mask, CERTIFICATE_NAME_FLAGS)
}

/// Names of the bits set in an `msPKI-Enrollment-Flag` value.
pub fn enrollment_flag_names(mask: i64) -> Vec<String> {
    flag_names(mask, ENROLLMENT_FLAGS)
}

/// Names of the bits set in an `msPKI-Private-Key-Flag` value.
pub fn private_key_flag_names(mask: i64) -> Vec<String> {
    flag_names(mask, PRIVATE_KEY_FLAGS)
}
/// Extended right "Enroll" on a certificate template.
pub const EXTENDED_RIGHT_ENROLL: &str = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
/// Extended right "Auto-enrollment" on a certificate template.
pub const EXTENDED_RIGHT_AUTO_ENROLL: &str = "a05b8cc2-17ba-4768-8912-d489b1c7c2c4";

/// LDAP filter: user accounts, including managed service accounts, but not
/// computer accounts.
const FILTER_USERS: &str =
    "(&(|(sAMAccountType=805306368)(sAMAccountType=2048))(!(objectClass=computer)))";
/// LDAP filter: workstations, member servers and domain controllers.
const FILTER_COMPUTERS: &str = "(|(sAMAccountType=805306369)(sAMAccountType=805306370))";
/// LDAP filter: security groups (distribution groups are excluded by the
/// `SE_GROUP_SECURITY` bit).
const FILTER_SECURITY_GROUPS: &str =
    "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648))";
const FILTER_OUS: &str = "(objectClass=organizationalUnit)";
const FILTER_GPOS: &str = "(objectClass=groupPolicyContainer)";
/// Structural containers other than OUs, GPOs and the domain itself. Group
/// policy objects are a subclass of `container` in the schema, so a plain
/// class filter would return them here a second time.
const FILTER_CONTAINERS: &str =
    "(&(|(objectClass=container)(objectClass=builtinDomain)(objectClass=lostAndFound))\
                                 (!(objectClass=groupPolicyContainer)))";
const FILTER_TRUSTS: &str = "(objectClass=trustedDomain)";
const FILTER_FOREIGN_PRINCIPALS: &str = "(objectClass=foreignSecurityPrincipal)";
const FILTER_CAS: &str = "(objectClass=pKIEnrollmentService)";
const FILTER_TEMPLATES: &str = "(objectClass=pKICertificateTemplate)";
const FILTER_OIDS: &str = "(objectClass=msPKI-Enterprise-Oid)";
const FILTER_SCHEMA: &str = "(|(objectClass=attributeSchema)(objectClass=classSchema))";
const FILTER_EXTENDED_RIGHTS: &str = "(objectClass=controlAccessRight)";
/// Attributes whose *presence* marks a computer as having LAPS. The values
/// are never requested.
const LAPS_ATTRIBUTE_NAMES: &[&str] = &[
    "msMcs-AdmPwd",
    "msLAPS-Password",
    "msLAPS-EncryptedPassword",
];

/// A collector bound to an authenticated LDAP session.
pub struct Collector<'a> {
    ldap: &'a mut LdapEngine,
    oid_names: BTreeMap<String, String>,
}

impl<'a> Collector<'a> {
    pub fn new(ldap: &'a mut LdapEngine) -> Self {
        Self {
            ldap,
            oid_names: BTreeMap::new(),
        }
    }

    /// The session the collector is bound to.
    pub fn engine(&self) -> &LdapEngine {
        self.ldap
    }

    /// User accounts.
    pub fn users(&mut self) -> Result<Vec<AdUser>> {
        let base = self.ldap.base_dn.clone();
        let entries = self.ldap.search(&base, FILTER_USERS, PRINCIPAL_ATTRS)?;
        Ok(entries.iter().map(user_from_entry).collect())
    }

    /// Computers.
    pub fn computers(&mut self) -> Result<Vec<AdComputer>> {
        let base = self.ldap.base_dn.clone();
        let entries = self.ldap.search(&base, FILTER_COMPUTERS, PRINCIPAL_ATTRS)?;
        Ok(entries.iter().map(computer_from_entry).collect())
    }

    /// DNs (lower-case) of computers with a LAPS password attribute set. Only
    /// visible to accounts that may read the attribute; an unknown attribute
    /// (LAPS not in the schema) is not an error.
    pub fn laps_enabled_computers(&mut self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for attr in LAPS_ATTRIBUTE_NAMES {
            let filter = format!(
                "(&(|(sAMAccountType=805306369)(sAMAccountType=805306370))({}=*))",
                attr
            );
            let base = self.ldap.base_dn.clone();
            match self.ldap.search(&base, &filter, &["distinguishedName"]) {
                Ok(entries) => out.extend(entries.iter().map(|e| e.dn.to_ascii_lowercase())),
                // 16: no such attribute, 17: undefined attribute type.
                Err(LdapError::Operation { code: 16 | 17, .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Security groups.
    pub fn groups(&mut self) -> Result<Vec<AdGroup>> {
        let base = self.ldap.base_dn.clone();
        let entries = self
            .ldap
            .search(&base, FILTER_SECURITY_GROUPS, GROUP_ATTRS)?;
        Ok(entries.iter().map(group_from_entry).collect())
    }

    /// Organizational units.
    pub fn ous(&mut self) -> Result<Vec<AdOu>> {
        let base = self.ldap.base_dn.clone();
        let entries = self.ldap.search(&base, FILTER_OUS, OU_ATTRS)?;
        Ok(entries.iter().map(ou_from_entry).collect())
    }

    /// Group policy objects.
    pub fn gpos(&mut self) -> Result<Vec<AdGpo>> {
        let base = self.ldap.base_dn.clone();
        let entries = self.ldap.search(&base, FILTER_GPOS, GPO_ATTRS)?;
        Ok(entries.iter().map(gpo_from_entry).collect())
    }

    /// Containers (`CN=Users`, `CN=System`, ...).
    pub fn containers(&mut self) -> Result<Vec<AdContainer>> {
        let base = self.ldap.base_dn.clone();
        let entries = self.ldap.search(&base, FILTER_CONTAINERS, OU_ATTRS)?;
        Ok(entries.iter().map(container_from_entry).collect())
    }

    /// The domain object of the connected domain.
    pub fn domain(&mut self) -> Result<AdDomain> {
        let base = self.ldap.base_dn.clone();
        let mut entries = self
            .ldap
            .search_base(&base, "(objectClass=domain)", DOMAIN_ATTRS)?;
        entries.retain(|e| e.dn.eq_ignore_ascii_case(&base));
        let entry = entries
            .into_iter()
            .next()
            .ok_or_else(|| LdapError::Operation {
                operation: "domain object lookup",
                code: 32,
                reason: "the domain object was not returned".to_string(),
                detail: String::new(),
            })?;
        Ok(domain_from_entry(&entry, &self.ldap.root_dse))
    }

    /// NetBIOS name of the connected domain, from the Partitions container.
    pub fn netbios_name(&mut self) -> Result<Option<String>> {
        let base = format!("CN=Partitions,{}", self.ldap.config_dn);
        let filter = format!(
            "(&(objectClass=crossRef)(nETBIOSName=*)(nCName={}))",
            self.ldap.base_dn
        );
        let entries = self
            .ldap
            .search(&base, &filter, &["nETBIOSName", "nCName"])?;
        Ok(entries
            .iter()
            .filter(|e| {
                e.str_ci("nCName")
                    .is_some_and(|nc| nc.eq_ignore_ascii_case(&self.ldap.base_dn))
            })
            .find_map(|e| e.str_ci("nETBIOSName")))
    }

    /// Trusts defined in this domain.
    pub fn trusts(&mut self) -> Result<Vec<AdTrust>> {
        let base = self.ldap.base_dn.clone();
        let entries = self.ldap.search(&base, FILTER_TRUSTS, TRUST_ATTRS)?;
        Ok(entries.iter().map(trust_from_entry).collect())
    }

    /// Enterprise certificate authorities.
    pub fn cas(&mut self) -> Result<Vec<AdCa>> {
        let config = self.ldap.config_dn.clone();
        let entries = self.ldap.search(&config, FILTER_CAS, CA_ATTRS)?;
        Ok(entries.iter().map(ca_from_entry).collect())
    }

    /// Certificate templates. Issuance-policy OIDs are resolved to their
    /// display names from the PKI OID objects of the configuration NC.
    pub fn templates(&mut self) -> Result<Vec<AdTemplate>> {
        let config = self.ldap.config_dn.clone();
        let templates = self
            .ldap
            .search(&config, FILTER_TEMPLATES, TEMPLATE_ATTRS)?;
        let oids = self.ldap.search(&config, FILTER_OIDS, OID_ATTRS)?;
        self.oid_names.clear();
        let mut policy_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for oid in &oids {
            let Some(value) = oid.str_ci("msPKI-Cert-Template-OID") else {
                continue;
            };
            let value = value.trim().to_string();
            if let Some(name) = oid.str_ci("displayName") {
                self.oid_names
                    .insert(value.clone(), name.trim().to_string());
            }
            // Issuance policies linked to a group (ESC13).
            for dn in oid.strs_ci("msDS-OIDToGroupLink") {
                let name = dn
                    .split(',')
                    .next()
                    .and_then(|cn| cn.split_once('='))
                    .map(|(_, cn)| cn.trim().to_string())
                    .unwrap_or(dn.clone());
                policy_groups.entry(value.clone()).or_default().push(name);
            }
        }
        let names = &self.oid_names;
        Ok(templates
            .iter()
            .map(|e| template_from_entry(e, names, &policy_groups))
            .collect())
    }

    /// Foreign security principals (SIDs from trusted domains).
    pub fn foreign_principals(&mut self) -> Result<Vec<AdForeignPrincipal>> {
        let base = self.ldap.base_dn.clone();
        let entries = self.ldap.search(
            &base,
            FILTER_FOREIGN_PRINCIPALS,
            &["distinguishedName", "objectSid"],
        )?;
        Ok(entries
            .iter()
            .filter_map(|e| {
                e.bin("objectSid")
                    .and_then(|b| sid_to_string(&b))
                    .map(|sid| AdForeignPrincipal {
                        distinguished_name: e.dn.clone(),
                        sid,
                    })
            })
            .collect())
    }

    /// Attribute and class GUID maps from the schema, and extended rights
    /// from the configuration NC.
    pub fn schema(&mut self) -> Result<SchemaMap> {
        let schema_dn = self.ldap.schema_dn.clone();
        let entries = self.ldap.search(&schema_dn, FILTER_SCHEMA, SCHEMA_ATTRS)?;
        let mut map = SchemaMap::default();
        for entry in &entries {
            let (Some(guid_bytes), Some(display_name)) =
                (entry.bin("schemaIDGUID"), entry.str_ci("lDAPDisplayName"))
            else {
                continue;
            };
            let Some(guid) = guid_to_string(&guid_bytes) else {
                continue;
            };
            // Index the LDAP display name and the schema object's common name
            // (`Organizational-Unit`, `ms-DS-Key-Credential-Link`, ...) so a
            // lookup succeeds whichever spelling a caller uses.
            let mut names = vec![display_name.trim().to_string()];
            names.extend(entry.str_ci("name").map(|n| n.trim().to_string()));
            names.extend(entry.str_ci("cn").map(|n| n.trim().to_string()));
            if entry.is_class("attributeSchema") {
                map.attribute_guids
                    .insert(guid.clone(), display_name.trim().to_string());
                for name in names {
                    map.attribute_by_name
                        .insert(schema_key(&name), guid.clone());
                }
            } else if entry.is_class("classSchema") {
                map.class_guids
                    .insert(guid.clone(), display_name.trim().to_string());
                for name in names {
                    map.class_by_name.insert(schema_key(&name), guid.clone());
                }
            }
        }
        let base = format!("CN=Extended-Rights,{}", self.ldap.config_dn);
        match self
            .ldap
            .search(&base, FILTER_EXTENDED_RIGHTS, EXTENDED_RIGHT_ATTRS)
        {
            Ok(rights) => {
                for right in &rights {
                    if let (Some(guid), Some(name)) =
                        (right.str_ci("rightsGuid"), right.str_ci("displayName"))
                    {
                        map.extended_rights
                            .insert(normalize_guid(guid.as_str()), name.trim().to_string());
                    }
                }
            }
            // Directories without the Extended-Rights container.
            Err(LdapError::Operation { code: 32, .. }) => {}
            Err(e) => return Err(e.into()),
        }
        map.loaded = true;
        Ok(map)
    }
}

// ━━ Entry conversion ━━

fn flag(value: Option<i64>, bit: i64) -> bool {
    value.is_some_and(|v| v & bit != 0)
}

fn sids(e: &LdapEntry, attr: &str) -> Vec<String> {
    let mut out: Vec<String> = e
        .bins(attr)
        .iter()
        .filter_map(|b| sid_to_string(b))
        .collect();
    if out.is_empty() {
        out.extend(
            e.strs_ci(attr)
                .into_iter()
                .filter(|s| s.starts_with("S-1-")),
        );
    }
    out
}

/// Identifier of an entry, as BloodHound names it: the SID for principals
/// and the domain, the object GUID for structural objects, and the
/// upper-cased DN when the server gave neither.
pub fn entry_identifier(e: &LdapEntry, object_type: &str) -> String {
    if identified_by_sid(object_type) {
        if let Some(sid) = e.bin("objectSid").and_then(|b| sid_to_string(&b)) {
            return sid;
        }
        if let Some(sid) = e.str_ci("objectSid").filter(|s| s.starts_with("S-1-")) {
            return sid;
        }
    }
    e.bin("objectGUID")
        .and_then(|b| guid_to_string_upper(&b))
        .unwrap_or_else(|| e.dn.to_ascii_uppercase())
}

/// Object types identified by their SID; everything else is identified by
/// its object GUID.
fn identified_by_sid(object_type: &str) -> bool {
    matches!(object_type, "User" | "Group" | "Computer" | "Domain")
}

fn base_from_entry(e: &LdapEntry, object_type: &str, name: String) -> AdBase {
    AdBase {
        object_identifier: entry_identifier(e, object_type),
        object_type: object_type.to_string(),
        distinguished_name: e.dn.clone(),
        name,
        description: e.str_ci("description"),
        object_classes: e.object_classes(),
        object_guid: e.bin("objectGUID").and_then(|b| guid_to_string_upper(&b)),
        when_created: ad_time_to_unix(e.str_ci("whenCreated")),
        when_changed: ad_time_to_unix(e.str_ci("whenChanged")),
        is_deleted: e
            .str_ci("isDeleted")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1"),
        is_acl_protected: false,
        has_security_descriptor: e.bin("nTSecurityDescriptor").is_some(),
        owner_sid: None,
        aces: Vec::new(),
        contained_by: None,
        security_descriptor: e.bin("nTSecurityDescriptor"),
    }
}

/// Build a user account from its directory entry.
pub fn user_from_entry(e: &LdapEntry) -> AdUser {
    let sam = e.str_ci("sAMAccountName").unwrap_or_default();
    let uac = e.int_ci("userAccountControl");
    // The computed control has the live lockout / expiry / smart-card state.
    let computed = e.int_ci("msDS-User-Account-Control-Computed");
    let live_bits = UAC_LOCKOUT | UAC_SMARTCARD_REQUIRED | UAC_PASSWORD_EXPIRED;
    let effective = match (uac, computed) {
        (Some(u), Some(c)) => Some((u & !live_bits) | (c & live_bits)),
        (u, c) => u.or(c),
    };
    let account_type = e.int_ci("sAMAccountType");
    let is_gmsa = e.is_class("msDS-GroupManagedServiceAccount");
    let is_smsa = e.is_class("msDS-ManagedServiceAccount");
    let allowed_to_delegate_to = e.strs_ci("msDS-AllowedToDelegateTo");
    AdUser {
        base: base_from_entry(e, "User", sam.clone()),
        sam_account_name: sam,
        display_name: e.str_ci("displayName").filter(|s| !s.is_empty()),
        email: e.str_ci("mail").filter(|s| !s.is_empty()),
        title: e.str_ci("title").filter(|s| !s.is_empty()),
        department: e.str_ci("department").filter(|s| !s.is_empty()),
        enabled: !flag(effective, UAC_ACCOUNTDISABLE),
        password_never_expires: flag(effective, UAC_DONT_EXPIRE_PASSWORD),
        password_not_required: flag(effective, UAC_PASSWD_NOTREQD),
        dont_require_preauth: flag(effective, UAC_DONT_REQ_PREAUTH),
        smartcard_required: flag(effective, UAC_SMARTCARD_REQUIRED),
        password_cant_change: flag(effective, UAC_PASSWD_CANT_CHANGE),
        not_delegated: flag(effective, UAC_NOT_DELEGATED),
        use_des_key_only: flag(effective, UAC_USE_DES_KEY_ONLY),
        trusted_to_auth: flag(effective, UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
        // "Trusted for delegation" with a delegation list is constrained
        // delegation: only the flag without a list is unconstrained.
        unconstrained_delegation: flag(effective, UAC_TRUSTED_FOR_DELEGATION)
            && allowed_to_delegate_to.is_empty(),
        locked_out: flag(effective, UAC_LOCKOUT),
        password_expired: flag(effective, UAC_PASSWORD_EXPIRED),
        reversible_encryption: flag(effective, UAC_ENCRYPTED_TEXT_PWD_ALLOWED),
        admin_count: e.int_ci("adminCount") == Some(1),
        high_value: false,
        user_account_control: uac,
        account_type,
        is_service_account: account_type == Some(SAM_SERVICE_ACCOUNT) || is_gmsa || is_smsa,
        is_gmsa,
        primary_group_id: e.int_ci("primaryGroupID"),
        primary_group_sid: None,
        sid_history: sids(e, "sIDHistory"),
        spns: e.strs_ci("servicePrincipalName"),
        member_of: e.strs_ci("memberOf"),
        allowed_to_delegate_to,
        gmsa_readers: e
            .bin("msDS-GroupMSAMembership")
            .and_then(|bytes| crate::acl::parse_security_descriptor(&bytes))
            .map(|sd| {
                crate::acl::allowed_trustees(&sd)
                    .into_iter()
                    .map(|sid| TypedRef::new(sid, ""))
                    .collect()
            })
            .unwrap_or_default(),
        supported_encryption_types: e.int_ci("msDS-SupportedEncryptionTypes"),
        last_logon: filetime_to_unix(e.str_ci("lastLogon")),
        last_logon_timestamp: filetime_to_unix(e.str_ci("lastLogonTimestamp")),
        pwd_last_set: filetime_to_unix(e.str_ci("pwdLastSet")),
        account_expires: filetime_to_unix(e.str_ci("accountExpires")),
    }
}

/// Build a computer account from its directory entry.
pub fn computer_from_entry(e: &LdapEntry) -> AdComputer {
    let sam = e.str_ci("sAMAccountName").unwrap_or_default();
    let uac = e.int_ci("userAccountControl");
    let account_type = e.int_ci("sAMAccountType");
    let is_dc = account_type == Some(SAM_SERVER_TRUST) || flag(uac, UAC_SERVER_TRUST_ACCOUNT);
    let is_read_only_dc = is_dc && flag(uac, UAC_PARTIAL_SECRETS_ACCOUNT);
    let allowed_to_delegate_to = e.strs_ci("msDS-AllowedToDelegateTo");
    // The trustees of the resource-bound ACL are the principals that may act
    // in the computer's name; their types are resolved once the index exists.
    let allowed_to_act = e
        .bin("msDS-AllowedToActOnBehalfOfOtherIdentity")
        .and_then(|bytes| crate::acl::parse_security_descriptor(&bytes))
        .map(|sd| {
            crate::acl::allowed_trustees(&sd)
                .into_iter()
                .map(|sid| TypedRef::new(sid, ""))
                .collect()
        })
        .unwrap_or_default();
    let version = match (
        e.str_ci("operatingSystemVersion"),
        e.str_ci("operatingSystemHotfix").filter(|s| !s.is_empty()),
    ) {
        (Some(v), Some(h)) => Some(format!("{} ({})", v, h)),
        (v, _) => v,
    };
    AdComputer {
        base: base_from_entry(e, "Computer", sam.clone()),
        sam_account_name: sam,
        dns_host_name: e.str_ci("dNSHostName").filter(|s| !s.is_empty()),
        operating_system: e.str_ci("operatingSystem").filter(|s| !s.is_empty()),
        operating_system_version: version,
        enabled: !flag(uac, UAC_ACCOUNTDISABLE),
        unconstrained_delegation: flag(uac, UAC_TRUSTED_FOR_DELEGATION)
            && allowed_to_delegate_to.is_empty(),
        trusted_to_auth: flag(uac, UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
        allowed_to_delegate_to,
        allowed_to_act,
        has_laps: false,
        is_dc,
        is_read_only_dc,
        high_value: is_dc,
        admin_count: e.int_ci("adminCount") == Some(1),
        password_not_required: flag(uac, UAC_PASSWD_NOTREQD),
        password_never_expires: flag(uac, UAC_DONT_EXPIRE_PASSWORD),
        user_account_control: uac,
        account_type,
        primary_group_id: e.int_ci("primaryGroupID"),
        primary_group_sid: None,
        sid_history: sids(e, "sIDHistory"),
        spns: e.strs_ci("servicePrincipalName"),
        member_of: e.strs_ci("memberOf"),
        supported_encryption_types: e.int_ci("msDS-SupportedEncryptionTypes"),
        last_logon: filetime_to_unix(e.str_ci("lastLogon")),
        last_logon_timestamp: filetime_to_unix(e.str_ci("lastLogonTimestamp")),
        pwd_last_set: filetime_to_unix(e.str_ci("pwdLastSet")),
    }
}

/// Build a security group from its directory entry.
pub fn group_from_entry(e: &LdapEntry) -> AdGroup {
    let sam = e.str_ci("sAMAccountName").unwrap_or_default();
    let group_type = e.int_ci("groupType");
    let account_type = e.int_ci("sAMAccountType");
    let scope = if account_type == Some(SAM_ALIAS) {
        let scope = if e.dn.to_ascii_uppercase().contains(",CN=BUILTIN,") {
            "Builtin"
        } else {
            "DomainLocal"
        };
        Some(scope.to_string())
    } else {
        group_type.map(|t| {
            if t & GROUP_TYPE_RESOURCE_GROUP != 0 {
                "Resource"
            } else if t & GROUP_TYPE_UNIVERSAL != 0 {
                "Universal"
            } else if t & GROUP_TYPE_DOMAIN_LOCAL != 0 {
                "DomainLocal"
            } else if t & GROUP_TYPE_GLOBAL != 0 {
                "Global"
            } else {
                "Unknown"
            }
            .to_string()
        })
    };
    AdGroup {
        base: base_from_entry(e, "Group", sam.clone()),
        sam_account_name: sam,
        account_type,
        group_type,
        scope,
        admin_count: e.int_ci("adminCount") == Some(1),
        high_value: false,
        members: e.strs_ci("member"),
        member_of: e.strs_ci("memberOf"),
        sid_history: sids(e, "sIDHistory"),
    }
}

fn link_fields(e: &LdapEntry) -> (Option<String>, Option<i64>, Vec<GpoLink>, bool) {
    let gplink = e.str_ci("gPLink").filter(|s| !s.is_empty());
    let gpo_options = e.int_ci("gPOptions");
    let linked = gplink.as_deref().map(parse_gplink).unwrap_or_default();
    let blocks = gpo_options.is_some_and(|o| o & GPOPTIONS_BLOCK_INHERITANCE != 0);
    (gplink, gpo_options, linked, blocks)
}

/// Build an organizational unit from its directory entry.
pub fn ou_from_entry(e: &LdapEntry) -> AdOu {
    let name = e
        .str_ci("name")
        .or_else(|| e.str_ci("cn"))
        .unwrap_or_else(|| e.dn.clone());
    let (gplink, gpo_options, linked_gpos, blocks_inheritance) = link_fields(e);
    AdOu {
        base: base_from_entry(e, "OU", name),
        gplink,
        gpo_options,
        linked_gpos,
        blocks_inheritance,
    }
}

/// Build a container from its directory entry.
pub fn container_from_entry(e: &LdapEntry) -> AdContainer {
    let name = e
        .str_ci("cn")
        .or_else(|| e.str_ci("name"))
        .unwrap_or_else(|| e.dn.clone());
    AdContainer {
        base: base_from_entry(e, "Container", name),
    }
}

/// Build a GPO from its directory entry.
pub fn gpo_from_entry(e: &LdapEntry) -> AdGpo {
    let cn = e.str_ci("cn").unwrap_or_else(|| e.dn.clone());
    let display_name = e
        .str_ci("displayName")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cn.clone());
    let flags = e.int_ci("flags");
    let status = flags.map(|f| match f {
        0 => "Enabled",
        1 => "User settings disabled",
        2 => "Computer settings disabled",
        _ => "All settings disabled",
    });
    AdGpo {
        base: base_from_entry(e, "GPO", cn),
        display_name,
        gpc_file_sys_path: e.str_ci("gPCFileSysPath").filter(|s| !s.is_empty()),
        flags,
        status: status.map(str::to_string),
    }
}

/// Derive the DNS name of a domain from its DN (`DC=x,DC=y` → `X.Y`).
pub fn domain_name_from_dn(dn: &str) -> String {
    let labels: Vec<String> = dn
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            part.strip_prefix("DC=")
                .or_else(|| part.strip_prefix("dc="))
                .or_else(|| part.strip_prefix("Dc="))
        })
        .map(|label| label.to_string())
        .collect();
    // A DN names the most specific component first: `DC=lab,DC=corp` is
    // `LAB.CORP`.
    labels.join(".").to_ascii_uppercase()
}

/// Name of an AD functional level value (0 = 2000 ... 10 = 2025).
pub fn functional_level_name(level: Option<i64>) -> Option<String> {
    Some(
        match level? {
            0 => "2000",
            1 => "2003 Interim",
            2 => "2003",
            3 => "2008",
            4 => "2008 R2",
            5 => "2012",
            6 => "2012 R2",
            7 => "2016",
            10 => "2025",
            other => return Some(format!("unknown ({})", other)),
        }
        .to_string(),
    )
}

/// Build the domain object from its directory entry.
pub fn domain_from_entry(e: &LdapEntry, root_dse: &crate::ldap::RootDse) -> AdDomain {
    let name = domain_name_from_dn(&e.dn);
    let forest_root_dn = root_dse.root_domain_naming_context.clone();
    let forest_name = forest_root_dn.as_deref().map(domain_name_from_dn);
    let dfl = e.int_ci("msDS-Behavior-Version");
    let ffl = root_dse
        .forest_functionality
        .as_deref()
        .and_then(|v| v.trim().parse().ok());
    let (gplink, gpo_options, linked_gpos, _) = link_fields(e);
    let password_properties = e.int_ci("pwdProperties");
    AdDomain {
        base: base_from_entry(e, "Domain", name.clone()),
        name,
        netbios_name: None,
        forest_name,
        forest_root_dn,
        domain_functional_level: dfl,
        forest_functional_level: ffl,
        domain_functional_level_name: functional_level_name(dfl),
        forest_functional_level_name: functional_level_name(ffl),
        min_password_length: e.int_ci("minPwdLength"),
        password_history_length: e.int_ci("pwdHistoryLength"),
        password_properties,
        reversible_encryption: password_properties
            .is_some_and(|p| p & DOMAIN_PASSWORD_STORE_CLEARTEXT != 0),
        complexity_enabled: password_properties.map(|p| p & DOMAIN_PASSWORD_COMPLEX != 0),
        lockout_threshold: e.int_ci("lockoutThreshold"),
        lockout_duration: duration_string(e.str_ci("lockoutDuration")),
        lockout_observation_window: duration_string(e.str_ci("lockoutObservationWindow")),
        min_pwd_age: duration_string(e.str_ci("minPwdAge")),
        max_pwd_age: duration_string(e.str_ci("maxPwdAge")),
        machine_account_quota: e.int_ci("ms-DS-MachineAccountQuota"),
        ds_heuristics: e.str_ci("dsHeuristics").filter(|s| !s.is_empty()),
        gplink,
        gpo_options,
        linked_gpos,
    }
}

/// Build a trust from its directory entry.
pub fn trust_from_entry(e: &LdapEntry) -> AdTrust {
    let name = e
        .str_ci("name")
        .or_else(|| e.str_ci("cn"))
        .unwrap_or_else(|| e.dn.clone())
        .trim_end_matches('.')
        .to_ascii_uppercase();
    let mut trust = AdTrust {
        base: base_from_entry(e, "Trust", name.clone()),
        name,
        flat_name: e.str_ci("flatName").filter(|s| !s.is_empty()),
        target_domain_sid: e.bin("securityIdentifier").and_then(|b| sid_to_string(&b)),
        direction: e.int_ci("trustDirection").unwrap_or(0),
        trust_type: e.int_ci("trustType").unwrap_or(0),
        attributes: e.int_ci("trustAttributes").unwrap_or(0),
        direction_name: String::new(),
        type_name: String::new(),
        is_transitive: false,
        sid_filtering_enabled: false,
        intra_forest: false,
        created: ad_time_to_unix(e.str_ci("whenCreated")),
    };
    trust.classify();
    trust
}

/// Build an enterprise CA from its directory entry.
pub fn ca_from_entry(e: &LdapEntry) -> AdCa {
    let ca_name = e.str_ci("cn").unwrap_or_else(|| e.dn.clone());
    AdCa {
        base: base_from_entry(e, "EnterpriseCA", ca_name.clone()),
        ca_name,
        dns_host_name: e.str_ci("dNSHostName").filter(|s| !s.is_empty()),
        certificate_templates: e.strs_ci("certificateTemplates"),
        flags: e.int_ci("flags"),
    }
}

/// Build a certificate template from its directory entry.
pub fn template_from_entry(
    e: &LdapEntry,
    oid_names: &BTreeMap<String, String>,
    policy_groups: &BTreeMap<String, Vec<String>>,
) -> AdTemplate {
    let cn = e.str_ci("cn").unwrap_or_else(|| e.dn.clone());
    let name_flag = e.int_ci("msPKI-Certificate-Name-Flag");
    let schema_version = e.int_ci("msPKI-Template-Schema-Version");
    let enrollee_supplies_subject = flag(name_flag, CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT);
    let enrollment_flag = e.int_ci("msPKI-Enrollment-Flag");
    let ekus = e.strs_ci("pKIExtendedKeyUsage");
    let eku_names = ekus.iter().map(|oid| eku_name(oid).to_string()).collect();
    AdTemplate {
        base: base_from_entry(e, "CertTemplate", cn),
        display_name: e.str_ci("displayName").filter(|s| !s.is_empty()),
        schema_version,
        certificate_name_flag: name_flag,
        enrollment_flag,
        private_key_flag: e.int_ci("msPKI-Private-Key-Flag"),
        enrollee_supplies_subject,
        requires_manager_approval: flag(enrollment_flag, CT_FLAG_PEND_ALL_REQUESTS),
        no_security_extension: flag(enrollment_flag, CT_FLAG_NO_SECURITY_EXTENSION),
        authorized_signatures_required: e.int_ci("msPKI-RA-Signature"),
        application_policies: e.strs_ci("msPKI-RA-Application-Policy"),
        ekus,
        eku_names,
        issuance_policies: e
            .strs_ci("msPKI-Certificate-Policy")
            .iter()
            .map(|oid| {
                oid_names
                    .get(oid.trim())
                    .cloned()
                    .unwrap_or_else(|| oid.clone())
            })
            .collect(),
        issuance_policy_groups: e
            .strs_ci("msPKI-Certificate-Policy")
            .iter()
            .filter_map(|oid| policy_groups.get(oid.trim()))
            .flatten()
            .cloned()
            .collect(),
        enrollment_rights: Vec::new(),
        enabled: false,
        issuing_cas: Vec::new(),
    }
}

impl AdTemplate {
    /// Key archival means the CA holds the private key.
    pub fn requires_key_archival(&self) -> bool {
        flag(self.private_key_flag, CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL)
    }

    /// A signature is required before issuance (`msPKI-RA-Signature > 0`).
    pub fn requires_authorized_signature(&self) -> bool {
        self.authorized_signatures_required.is_some_and(|n| n > 0)
    }
}

// ━━ Post-collection resolution ━━

/// Build the SPN index from users and computers.
pub fn build_spn_index(users: &[AdUser], computers: &[AdComputer]) -> Vec<SpnEntry> {
    let mut out = Vec::new();
    for user in users {
        for spn in &user.spns {
            out.push(SpnEntry {
                spn: spn.clone(),
                account: user.sam_account_name.clone(),
                account_sid: user.base.object_identifier.clone(),
                account_type: "User".to_string(),
            });
        }
    }
    for computer in computers {
        for spn in &computer.spns {
            out.push(SpnEntry {
                spn: spn.clone(),
                account: computer.sam_account_name.clone(),
                account_sid: computer.base.object_identifier.clone(),
                account_type: "Computer".to_string(),
            });
        }
    }
    out.sort_by(|a, b| a.spn.cmp(&b.spn).then(a.account.cmp(&b.account)));
    out
}

/// Resolve everything that needs the whole collection: the domain SID, the
/// identifier and DN indexes, primary-group SIDs, containment, typed
/// delegation principals, group flags and the SPN index.
pub fn finalize(snapshot: &mut AdSnapshot) {
    if snapshot.domain_sid.is_none() {
        snapshot.domain_sid = snapshot
            .domains
            .first()
            .map(|d| d.base.object_identifier.clone())
            .filter(|id| id.starts_with("S-1-"));
    }
    let domain_sid = snapshot.domain_sid.clone();

    // Indexes.
    let mut index = SnapshotIndex::default();
    macro_rules! index_objects {
        ($list:expr, $kind:literal) => {
            for object in &$list {
                index.by_dn.insert(
                    object.base.distinguished_name.to_ascii_lowercase(),
                    TypedRef::new(&object.base.object_identifier, $kind),
                );
                index
                    .by_identifier
                    .insert(object.base.object_identifier.clone(), $kind);
            }
        };
    }
    index_objects!(snapshot.users, "User");
    index_objects!(snapshot.groups, "Group");
    index_objects!(snapshot.computers, "Computer");
    index_objects!(snapshot.ous, "OU");
    index_objects!(snapshot.gpos, "GPO");
    index_objects!(snapshot.containers, "Container");
    index_objects!(snapshot.domains, "Domain");
    for trust in &snapshot.trusts {
        // A domain SID is the namespace of every principal in that domain.
        if let Some(target) = trust
            .target_domain_sid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            index
                .trust_domains
                .entry(target.to_string())
                .or_insert_with(|| trust.name.clone());
        }
    }
    for fsp in &snapshot.foreign_principals {
        index
            .foreign_sids
            .insert(fsp.sid.clone(), fsp.distinguished_name.to_ascii_lowercase());
        index.by_dn.insert(
            fsp.distinguished_name.to_ascii_lowercase(),
            TypedRef::new(&fsp.sid, "ForeignPrincipal"),
        );
        index
            .by_identifier
            .insert(fsp.sid.clone(), "ForeignPrincipal");
    }

    // Containment.
    let base_dn = snapshot.base_dn.to_ascii_lowercase();
    macro_rules! set_containment {
        ($list:expr) => {
            for object in &mut $list {
                object.base.contained_by = None;
                if let Some(parent) = parent_dn(&object.base.distinguished_name) {
                    let key = parent.to_ascii_lowercase();
                    object.base.contained_by = if key == base_dn {
                        domain_sid.clone().map(|sid| TypedRef::new(sid, "Domain"))
                    } else {
                        index.by_dn(&parent).cloned()
                    };
                }
            }
        };
    }
    set_containment!(snapshot.users);
    set_containment!(snapshot.groups);
    set_containment!(snapshot.computers);
    set_containment!(snapshot.ous);
    set_containment!(snapshot.gpos);
    set_containment!(snapshot.containers);
    set_containment!(snapshot.cas);
    set_containment!(snapshot.templates);

    // Primary groups and flags that need the domain SID.
    for user in &mut snapshot.users {
        if let (Some(domain), Some(rid)) = (&domain_sid, user.primary_group_id) {
            user.primary_group_sid = Some(format!("{}-{}", domain, rid));
        }
        user.high_value = user.admin_count
            || (domain_sid.is_some()
                && user.base.object_identifier.ends_with("-500")
                && sid_in_domain(
                    &user.base.object_identifier,
                    domain_sid.as_deref().unwrap_or(""),
                ));
        for reader in &mut user.gmsa_readers {
            reader.object_type = index
                .object_type(&reader.object_identifier)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    principal_type_for_sid(&reader.object_identifier, domain_sid.as_deref())
                        .to_string()
                });
        }
    }
    for computer in &mut snapshot.computers {
        if let (Some(domain), Some(rid)) = (&domain_sid, computer.primary_group_id) {
            computer.primary_group_sid = Some(format!("{}-{}", domain, rid));
        }
        for principal in &mut computer.allowed_to_act {
            principal.object_type = index
                .object_type(&principal.object_identifier)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    principal_type_for_sid(&principal.object_identifier, domain_sid.as_deref())
                        .to_string()
                });
        }
    }
    for group in &mut snapshot.groups {
        group.high_value = group.admin_count
            || is_high_value_group(&group.base.object_identifier, domain_sid.as_deref());
    }

    // Group membership: explicit members plus primary-group members.
    let mut members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for group in &snapshot.groups {
        members.insert(group.base.object_identifier.clone(), group.members.clone());
    }
    for user in &snapshot.users {
        if let Some(group_sid) = &user.primary_group_sid {
            members
                .entry(group_sid.clone())
                .or_default()
                .push(user.base.distinguished_name.clone());
        }
    }
    for computer in &snapshot.computers {
        if let Some(group_sid) = &computer.primary_group_sid {
            members
                .entry(group_sid.clone())
                .or_default()
                .push(computer.base.distinguished_name.clone());
        }
    }
    // An account listed explicitly in its own primary group is one member.
    for list in members.values_mut() {
        list.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    }
    index.group_members = members;

    snapshot.spn_index = build_spn_index(&snapshot.users, &snapshot.computers);
    snapshot.index = index;
}

/// LAPS adoption: mark computers whose DN is in `laps_dns` (lower-case).
/// Returns the number of computers marked.
pub fn apply_laps(snapshot: &mut AdSnapshot, laps_dns: &[String]) -> usize {
    let set: std::collections::HashSet<&str> = laps_dns.iter().map(String::as_str).collect();
    let mut marked = 0;
    for computer in &mut snapshot.computers {
        if set.contains(
            computer
                .base
                .distinguished_name
                .to_ascii_lowercase()
                .as_str(),
        ) {
            computer.has_laps = true;
            marked += 1;
        }
    }
    marked
}

/// Mark templates that at least one CA is configured to issue.
/// The template an enrollment service's `certificateTemplates` value names.
/// Active Directory lists templates by common name (`User`); a DN is
/// accepted as well, as some migrations leave it in that form.
pub fn template_name(value: &str) -> String {
    template_name_option(value).unwrap_or_else(|| value.trim().to_string())
}

fn template_name_option(value: &str) -> Option<String> {
    let first = value.split(',').next()?.trim();
    match first.split_once('=') {
        Some((key, name)) if key.trim().eq_ignore_ascii_case("cn") => Some(name.trim().to_string()),
        _ => Some(first.to_string()),
    }
}

/// Mark the templates at least one enrollment service is configured to
/// issue, and name the services issuing them.
pub fn apply_enabled_templates(cas: &mut [AdCa], templates: &mut [AdTemplate]) {
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    for ca in cas.iter_mut() {
        ca.certificate_templates.sort();
        for value in &ca.certificate_templates {
            by_name
                .entry(template_name(value).to_ascii_lowercase())
                .or_default()
                .push(ca.ca_name.clone());
        }
    }
    for template in templates.iter_mut() {
        // The template's own common name, or the one its DN carries.
        let name = template_name_option(&template.base.name)
            .filter(|name| !name.is_empty())
            .or_else(|| template_name_option(&template.base.distinguished_name))
            .unwrap_or_default();
        let issuing = by_name
            .get(&name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default();
        template.enabled = !issuing.is_empty();
        template.issuing_cas = issuing;
    }
}

/// Count of objects per collection, for the manifest and the report.
pub fn object_counts(snapshot: &AdSnapshot) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    counts.insert("users".to_string(), snapshot.users.len());
    counts.insert("groups".to_string(), snapshot.groups.len());
    counts.insert("computers".to_string(), snapshot.computers.len());
    counts.insert("ous".to_string(), snapshot.ous.len());
    counts.insert("gpos".to_string(), snapshot.gpos.len());
    counts.insert("containers".to_string(), snapshot.containers.len());
    counts.insert("domains".to_string(), snapshot.domains.len());
    counts.insert("trusts".to_string(), snapshot.trusts.len());
    counts.insert("cas".to_string(), snapshot.cas.len());
    counts.insert("templates".to_string(), snapshot.templates.len());
    counts.insert(
        "foreign_principals".to_string(),
        snapshot.foreign_principals.len(),
    );
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn entry(dn: &str, attrs: Vec<(&str, Vec<&str>)>) -> LdapEntry {
        let mut e = LdapEntry {
            dn: dn.to_string(),
            attrs: HashMap::new(),
            bin_attrs: HashMap::new(),
        };
        for (k, vals) in attrs {
            e.attrs
                .insert(k.to_string(), vals.iter().map(|s| s.to_string()).collect());
        }
        e
    }

    fn bin_entry(dn: &str, attrs: Vec<(&str, Vec<&str>)>, bins: Vec<(&str, Vec<u8>)>) -> LdapEntry {
        let mut e = entry(dn, attrs);
        for (k, v) in bins {
            e.bin_attrs
                .insert(k.to_string(), vec![crate::ldap::hex_encode(&v)]);
        }
        e
    }

    fn sid(subs: &[u32]) -> Vec<u8> {
        let mut b = vec![0x01, subs.len() as u8, 0, 0, 0, 0, 0, 5];
        for s in subs {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    fn user_attrs() -> Vec<(&'static str, Vec<&'static str>)> {
        vec![
            ("sAMAccountName", vec!["jdoe"]),
            (
                "objectClass",
                vec!["top", "person", "organizationalPerson", "user"],
            ),
            ("userAccountControl", vec!["66048"]), // DONT_EXPIRE_PASSWORD | NORMAL_ACCOUNT
            ("sAMAccountType", vec!["805306368"]),
            ("primaryGroupID", vec!["513"]),
            ("whenCreated", vec!["132215846000000000"]),
        ]
    }

    fn user_with(attrs: Vec<(&'static str, Vec<&'static str>)>) -> LdapEntry {
        bin_entry(
            "CN=jdoe,CN=Users,DC=lab,DC=corp",
            attrs,
            vec![("objectSid", sid(&[21, 1, 2, 3, 1105]))],
        )
    }

    #[test]
    fn user_from_entry_full_flags() {
        // 0x01050220: PASSWD_NOTREQD (0x20) | NORMAL_ACCOUNT (0x200) |
        // DONT_EXPIRE_PASSWORD (0x10000) | SMARTCARD_REQUIRED (0x40000) |
        // TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000)
        let mut attrs = user_attrs();
        attrs[3] = ("userAccountControl", vec!["17133024"]);
        let u = user_from_entry(&user_with(attrs));
        assert_eq!(u.sam_account_name, "jdoe");
        assert_eq!(u.base.object_identifier, "S-1-5-21-1-2-3-1105");
        assert!(u.enabled && u.trusted_to_auth && u.smartcard_required);
        assert!(u.password_not_required && u.password_never_expires);
        assert!(!u.unconstrained_delegation && !u.dont_require_preauth);
        assert_eq!(u.user_account_control, Some(17133024));
        // FILETIME 132215846000000000 = 2019-12-23T16:36:40Z
        assert_eq!(u.base.when_created, Some(1577111000));
        assert_eq!(u.base.object_type, "User");
        assert!(!u.is_service_account);
    }

    #[test]
    fn user_disabled_flag() {
        let mut attrs = user_attrs();
        attrs[3] = ("userAccountControl", vec!["514"]); // NORMAL_ACCOUNT | ACCOUNTDISABLE
        let u = user_from_entry(&user_with(attrs));
        assert!(!u.enabled);
    }

    #[test]
    fn computed_control_wins_for_live_state() {
        let mut attrs = user_attrs();
        // Same as userAccountControl but with LOCKOUT (0x10) set.
        attrs.push(("msDS-User-Account-Control-Computed", vec!["66064"]));
        let u = user_from_entry(&user_with(attrs));
        assert!(u.locked_out);
        assert!(u.enabled);
        assert_eq!(u.user_account_control, Some(66048));
    }

    #[test]
    fn managed_service_accounts_are_flagged() {
        let mut attrs = user_attrs();
        attrs[1] = (
            "objectClass",
            vec!["top", "msDS-GroupManagedServiceAccount"],
        );
        attrs[3] = ("userAccountControl", vec!["4096"]);
        attrs[2] = ("sAMAccountType", vec!["2048"]);
        let u = user_from_entry(&user_with(attrs));
        assert!(u.is_service_account && u.is_gmsa);
    }

    #[test]
    fn account_expiry_markers_are_none() {
        let mut attrs = user_attrs();
        attrs.push(("accountExpires", vec!["9223372036854775807"]));
        assert!(user_from_entry(&user_with(attrs.clone()))
            .account_expires
            .is_none());
        attrs.pop();
        attrs.push(("accountExpires", vec!["2650466432000000000"]));
        assert!(user_from_entry(&user_with(attrs)).account_expires.is_some());
    }

    #[test]
    fn computer_flags_and_dc_state() {
        let e = bin_entry(
            "CN=DC01,OU=Domain Controllers,DC=lab,DC=corp",
            vec![
                ("sAMAccountName", vec!["DC01$"]),
                ("objectClass", vec!["top", "computer"]),
                ("userAccountControl", vec!["8192"]), // SERVER_TRUST_ACCOUNT
                ("sAMAccountType", vec!["805306370"]),
                ("dNSHostName", vec!["DC01.lab.corp"]),
                ("operatingSystem", vec!["Windows Server 2019 Datacenter"]),
                ("operatingSystemVersion", vec!["10.0 (17763)"]),
                ("operatingSystemHotfix", vec![""]),
                ("primaryGroupID", vec!["516"]),
                (
                    "memberOf",
                    vec!["CN=Domain Controllers,CN=Users,DC=lab,DC=corp"],
                ),
            ],
            vec![("objectSid", sid(&[21, 1, 2, 3, 1000]))],
        );
        let c = computer_from_entry(&e);
        assert_eq!(c.sam_account_name, "DC01$");
        assert!(c.is_dc && c.high_value && !c.is_read_only_dc);
        assert_eq!(c.primary_group_id, Some(516));
        assert_eq!(c.member_of.len(), 1);
        assert_eq!(c.operating_system_version.as_deref(), Some("10.0 (17763)"));
        assert_eq!(c.base.object_type, "Computer");
    }

    #[test]
    fn computer_rodc_flag() {
        let e = bin_entry(
            "CN=RODC1,OU=Domain Controllers,DC=lab,DC=corp",
            vec![
                ("sAMAccountName", vec!["RODC1$"]),
                ("userAccountControl", vec!["67141632"]), // SERVER_TRUST | PARTIAL_SECRETS
                ("sAMAccountType", vec!["805306370"]),
            ],
            vec![("objectSid", sid(&[21, 1, 2, 3, 1001]))],
        );
        let c = computer_from_entry(&e);
        assert!(c.is_dc && c.is_read_only_dc);
    }

    #[test]
    fn group_scope_from_group_type() {
        let e = bin_entry(
            "CN=Admins,OU=Groups,DC=lab,DC=corp",
            vec![
                ("sAMAccountName", vec!["Admins"]),
                ("groupType", vec!["-2147483646"]), // GLOBAL | SECURITY
                ("sAMAccountType", vec!["268435456"]),
                ("member", vec!["CN=jdoe,CN=Users,DC=lab,DC=corp"]),
            ],
            vec![("objectSid", sid(&[21, 1, 2, 3, 1104]))],
        );
        let g = group_from_entry(&e);
        assert_eq!(g.scope.as_deref(), Some("Global"));
        assert_eq!(g.members.len(), 1);
        assert_eq!(g.base.object_type, "Group");
    }

    #[test]
    fn builtin_group_scope() {
        let e = bin_entry(
            "CN=Administrators,CN=Builtin,DC=lab,DC=corp",
            vec![
                ("sAMAccountName", vec!["Administrators"]),
                ("sAMAccountType", vec!["536870912"]),
                ("groupType", vec!["-2147483643"]),
            ],
            vec![("objectSid", sid(&[32, 544]))],
        );
        let g = group_from_entry(&e);
        assert_eq!(g.scope.as_deref(), Some("Builtin"));
    }

    #[test]
    fn ou_gplink_parsed() {
        let e = entry(
            "OU=Servers,DC=lab,DC=corp",
            vec![
                ("name", vec!["Servers"]),
                ("gPLink", vec!["[LDAP://cn={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=corp;0]"]),
                ("gPOptions", vec!["1"]),
            ],
        );
        let ou = ou_from_entry(&e);
        assert_eq!(ou.linked_gpos.len(), 1);
        assert!(ou.blocks_inheritance);
        assert_eq!(
            ou.linked_gpos[0].guid,
            "6AC1786C-016F-11D2-945F-00C04FB984F9"
        );
    }

    #[test]
    fn container_name_falls_back_to_dn() {
        let e = entry(
            "CN=System,DC=lab,DC=corp",
            vec![("objectClass", vec!["container"])],
        );
        let c = container_from_entry(&e);
        assert_eq!(c.base.name, "CN=System,DC=lab,DC=corp");
        assert_eq!(c.base.object_identifier, "CN=SYSTEM,DC=LAB,DC=CORP");
    }

    #[test]
    fn gpo_status_from_flags() {
        let e = entry(
            "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=corp",
            vec![
                ("cn", vec!["{6AC1786C-016F-11D2-945F-00C04FB984F9}"]),
                ("displayName", vec!["Server Baseline"]),
                ("flags", vec!["2"]),
                ("gPCFileSysPath", vec!["\\\\lab.corp\\sysvol\\lab.corp\\Policies\\{6AC1786C-016F-11D2-945F-00C04FB984F9}"]),
            ],
        );
        let g = gpo_from_entry(&e);
        assert_eq!(g.display_name, "Server Baseline");
        assert_eq!(g.status.as_deref(), Some("Computer settings disabled"));
        assert!(g.gpc_file_sys_path.as_deref().unwrap().contains("sysvol"));
    }

    #[test]
    fn domain_password_policy_uses_history_attribute() {
        let e = bin_entry(
            "DC=lab,DC=corp",
            vec![
                ("dc", vec!["lab"]),
                ("msDS-Behavior-Version", vec!["7"]),
                ("minPwdLength", vec!["7"]),
                ("pwdHistoryLength", vec!["24"]),
                ("pwdProperties", vec!["21"]),
                ("maxPwdAge", vec!["-3628800000000000"]),
                ("minPwdAge", vec!["-864000000000"]),
                ("lockoutThreshold", vec!["0"]),
                ("lockoutDuration", vec!["-6000000000"]),
                ("lockoutObservationWindow", vec!["-6000000000"]),
                ("ms-DS-MachineAccountQuota", vec!["10"]),
            ],
            vec![("objectSid", sid(&[21, 1, 2, 3]))],
        );
        let root = crate::ldap::RootDse {
            root_domain_naming_context: Some("DC=lab,DC=corp".to_string()),
            forest_functionality: Some("7".to_string()),
            ..Default::default()
        };
        let d = domain_from_entry(&e, &root);
        assert_eq!(d.name, "LAB.CORP");
        assert_eq!(d.password_history_length, Some(24));
        assert_eq!(d.min_password_length, Some(7));
        assert_eq!(d.lockout_threshold, Some(0));
        assert_eq!(d.lockout_duration.as_deref(), Some("-6000000000"));
        // Bit 1 is complexity and bit 16 reversible encryption.
        assert!(d.reversible_encryption && d.complexity_enabled == Some(true));
        assert_eq!(d.machine_account_quota, Some(10));

        // The usual domain (complexity on, nothing stored in clear text)
        // must not be reported as reversible encryption.
        let plain = bin_entry(
            "DC=lab,DC=corp",
            vec![("dc", vec!["lab"]), ("pwdProperties", vec!["5"])],
            vec![("objectSid", sid(&[21, 1, 2, 3]))],
        );
        let usual = domain_from_entry(&plain, &root);
        assert!(!usual.reversible_encryption && usual.complexity_enabled == Some(true));
        let legacy = bin_entry(
            "DC=lab,DC=corp",
            vec![("dc", vec!["lab"]), ("pwdProperties", vec!["4"])],
            vec![("objectSid", sid(&[21, 1, 2, 3]))],
        );
        let without = domain_from_entry(&legacy, &root);
        assert!(!without.reversible_encryption && without.complexity_enabled == Some(false));
        assert_eq!(d.domain_functional_level_name.as_deref(), Some("2016"));
        assert_eq!(d.forest_functional_level_name.as_deref(), Some("2016"));
        assert_eq!(d.forest_name.as_deref(), Some("LAB.CORP"));
        assert_eq!(d.base.object_identifier, "S-1-5-21-1-2-3");
    }

    #[test]
    fn trust_parsing_and_classification() {
        let e = bin_entry(
            "CN=CHILD.CORP,System,DC=lab,DC=corp",
            vec![
                ("name", vec!["CHILD.CORP"]),
                ("flatName", vec!["CHILD"]),
                ("trustDirection", vec!["3"]),
                ("trustType", vec!["2"]),
                ("trustAttributes", vec!["32"]),
            ],
            vec![("securityIdentifier", sid(&[21, 9, 9, 9]))],
        );
        let t = trust_from_entry(&e);
        assert_eq!(t.name, "CHILD.CORP");
        assert_eq!(t.direction_name, "Bidirectional");
        assert_eq!(t.type_name, "ParentChild");
        assert!(!t.sid_filtering_enabled);
        assert_eq!(t.target_domain_sid.as_deref(), Some("S-1-5-21-9-9-9"));
    }

    #[test]
    fn ca_from_entry_lists_templates() {
        let e = entry(
            "CN=LAB-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=corp",
            vec![
                ("cn", vec!["LAB-CA"]),
                ("dNSHostName", vec!["ca01.lab.corp"]),
                ("certificateTemplates", vec!["CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=corp"]),
            ],
        );
        let ca = ca_from_entry(&e);
        assert_eq!(ca.ca_name, "LAB-CA");
        assert_eq!(ca.certificate_templates.len(), 1);
        assert_eq!(ca.base.object_type, "EnterpriseCA");
    }

    #[test]
    fn enrollment_services_name_templates_by_common_name() {
        // What a domain controller returns for certificateTemplates.
        assert_eq!(template_name("User"), "User");
        assert_eq!(template_name("Corp Web Server"), "Corp Web Server");
        // The DN form some directories use.
        assert_eq!(
            template_name("CN=Corp Web Server,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=corp"),
            "Corp Web Server"
        );
        assert_eq!(template_name("  cn = Machine , CN=x "), "Machine");

        let mut cas = vec![AdCa {
            certificate_templates: vec!["Machine".to_string(), "Corp Web Server".to_string()],
            ca_name: "LAB-CA".to_string(),
            ..Default::default()
        }];
        let template = |cn: &str| AdTemplate {
            base: AdBase {
                name: cn.to_string(),
                distinguished_name: format!("CN={cn},CN=Certificate Templates,DC=lab,DC=corp"),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut templates = vec![
            template("User"),
            template("Corp Web Server"),
            template("Corp Scoped"),
        ];
        apply_enabled_templates(&mut cas, &mut templates);
        assert!(!templates[0].enabled, "User is not issued");
        assert!(templates[1].enabled, "matched by name, case-insensitively");
        assert_eq!(templates[1].issuing_cas, vec!["LAB-CA".to_string()]);
        assert!(!templates[2].enabled);
    }

    fn template_entry(name_flag: &str, enrollment_flag: &str, ekus: Vec<&str>) -> LdapEntry {
        entry(
            "CN=Test,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=corp",
            vec![
                ("cn", vec!["Test"]),
                ("msPKI-Template-Schema-Version", vec!["2"]),
                ("msPKI-Certificate-Name-Flag", vec![name_flag]),
                ("msPKI-Enrollment-Flag", vec![enrollment_flag]),
                ("msPKI-RA-Signature", vec!["0"]),
                ("pKIExtendedKeyUsage", ekus),
            ],
        )
    }

    #[test]
    fn template_esc1_pattern_detected() {
        let t = template_from_entry(
            &template_entry("1", "0", vec!["1.3.6.1.5.5.7.3.2"]),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(t.enrollee_supplies_subject && t.client_authentication());
        assert!(!t.requires_manager_approval && !t.requires_authorized_signature());
    }

    #[test]
    fn template_any_purpose_when_no_eku() {
        let t = template_from_entry(
            &template_entry("0", "0", vec![]),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(t.any_purpose() && t.client_authentication());
    }

    #[test]
    fn template_request_agent_eku_is_esc3() {
        let t = template_from_entry(
            &template_entry("0", "0", vec!["1.3.6.1.4.1.311.20.2.1"]),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(t.enrollment_agent());
        // Document Signing is a different EKU and must not count (the old
        // implementation treated it as the request-agent EKU).
        let t2 = template_from_entry(
            &template_entry("0", "0", vec!["1.3.6.1.4.1.311.10.3.12"]),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(!t2.enrollment_agent());
    }

    #[test]
    fn template_flags_manager_approval_and_no_security_extension() {
        // 0x80002: CT_FLAG_PEND_ALL_REQUESTS | CT_FLAG_NO_SECURITY_EXTENSION
        // ([MS-CRTD] 2.26).
        let t = template_from_entry(
            &template_entry("0", "524290", vec![]),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(t.requires_manager_approval && t.no_security_extension);
        // 0x800 is CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF, not the missing
        // security extension.
        let t = template_from_entry(
            &template_entry("0", "2048", vec![]),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(!t.no_security_extension);
    }

    #[test]
    fn only_the_subject_flag_lets_the_enrollee_name_the_subject() {
        for version in ["1", "3", "4"] {
            let mut e = template_entry("1", "0", vec![]);
            e.attrs
                .insert("msPKI-Template-Schema-Version".into(), vec![version.into()]);
            assert!(
                template_from_entry(&e, &BTreeMap::new(), &BTreeMap::new())
                    .enrollee_supplies_subject
            );
        }
        // CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME (0x10000) only tells the
        // client to send the name; the certificate authority ignores it
        // ([MS-WCCE] 3.2.2.6.2.1.4.5.9).
        for version in ["1", "3", "4"] {
            let mut e = template_entry("65536", "0", vec![]);
            e.attrs
                .insert("msPKI-Template-Schema-Version".into(), vec![version.into()]);
            assert!(
                !template_from_entry(&e, &BTreeMap::new(), &BTreeMap::new())
                    .enrollee_supplies_subject
            );
        }
        assert!(
            !template_from_entry(
                &template_entry("0", "0", vec![]),
                &BTreeMap::new(),
                &BTreeMap::new()
            )
            .enrollee_supplies_subject
        );
    }

    #[test]
    fn key_archival_is_the_lowest_private_key_flag() {
        let mut e = template_entry("0", "0", vec![]);
        e.attrs
            .insert("msPKI-Private-Key-Flag".into(), vec!["17".into()]);
        let t = template_from_entry(&e, &BTreeMap::new(), &BTreeMap::new());
        assert!(t.requires_key_archival(), "archival and exportable");
        // 0x100 is CT_FLAG_USE_LEGACY_PROVIDER.
        e.attrs
            .insert("msPKI-Private-Key-Flag".into(), vec!["256".into()]);
        assert!(
            !template_from_entry(&e, &BTreeMap::new(), &BTreeMap::new()).requires_key_archival()
        );
    }

    #[test]
    fn template_flag_names_follow_the_specification() {
        assert_eq!(
            enrollment_flag_names(0x8_0002),
            vec![
                "CT_FLAG_PEND_ALL_REQUESTS".to_string(),
                "CT_FLAG_NO_SECURITY_EXTENSION".to_string()
            ]
        );
        assert_eq!(
            certificate_name_flag_names(0x1_0001),
            vec![
                "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT".to_string(),
                "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME".to_string()
            ]
        );
        assert_eq!(
            private_key_flag_names(0x11),
            vec![
                "CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL".to_string(),
                "CT_FLAG_EXPORTABLE_KEY".to_string()
            ]
        );
        // The highest bit is signed in a 32-bit value stored as an integer.
        assert_eq!(
            certificate_name_flag_names(-0x8000_0000),
            vec!["CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH".to_string()]
        );
        assert_eq!(
            enrollment_flag_names(0x800),
            vec!["CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF".to_string()]
        );
        assert_eq!(
            certificate_name_flag_names(0x10_0000),
            vec!["undocumented bits 0x100000".to_string()]
        );
        assert!(enrollment_flag_names(0).is_empty());
    }

    #[test]
    fn template_issuance_policy_names_resolved() {
        let mut e = template_entry("0", "0", vec![]);
        e.attrs.insert(
            "msPKI-Certificate-Policy".into(),
            vec!["1.3.6.1.4.1.311.21.31".into()],
        );
        let mut names = BTreeMap::new();
        names.insert(
            "1.3.6.1.4.1.311.21.31".to_string(),
            "High Assurance".to_string(),
        );
        let mut policy_groups = BTreeMap::new();
        policy_groups.insert(
            "1.3.6.1.4.1.311.21.31".to_string(),
            vec!["High Assurance Users".to_string()],
        );
        let t = template_from_entry(&e, &names, &policy_groups);
        assert_eq!(t.issuance_policies, vec!["High Assurance".to_string()]);
        assert_eq!(
            t.issuance_policy_groups,
            vec!["High Assurance Users".to_string()]
        );
    }

    #[test]
    fn rbcd_principals_extracted_from_descriptor() {
        let sd = crate::acl::tests::build_sd(
            "S-1-5-21-1-2-3-1105",
            &[(0x00, 0x00, 0x100, "S-1-5-21-1-2-3-1109", None, None)],
        );
        let e = bin_entry(
            "CN=WEB01,CN=Computers,DC=lab,DC=corp",
            vec![
                ("sAMAccountName", vec!["WEB01$"]),
                ("sAMAccountType", vec!["805306369"]),
                ("userAccountControl", vec!["4096"]),
            ],
            vec![
                ("objectSid", sid(&[21, 1, 2, 3, 1108])),
                ("msDS-AllowedToActOnBehalfOfOtherIdentity", sd),
            ],
        );
        let c = computer_from_entry(&e);
        assert_eq!(c.allowed_to_act.len(), 1);
        assert_eq!(c.allowed_to_act[0].object_identifier, "S-1-5-21-1-2-3-1109");
    }

    #[test]
    fn domain_name_from_dn_cases() {
        assert_eq!(domain_name_from_dn("DC=lab,DC=corp"), "LAB.CORP");
        assert_eq!(
            domain_name_from_dn("dc=child,DC=lab,DC=corp"),
            "CHILD.LAB.CORP"
        );
        assert_eq!(domain_name_from_dn("OU=x,DC=lab"), "LAB");
    }

    #[test]
    fn functional_level_names() {
        assert_eq!(functional_level_name(Some(7)).as_deref(), Some("2016"));
        assert_eq!(functional_level_name(Some(10)).as_deref(), Some("2025"));
        assert_eq!(functional_level_name(None), None);
        assert!(functional_level_name(Some(99))
            .unwrap()
            .starts_with("unknown"));
    }

    #[test]
    fn no_secret_attribute_is_requested() {
        let lists = [
            PRINCIPAL_ATTRS,
            GROUP_ATTRS,
            OU_ATTRS,
            GPO_ATTRS,
            DOMAIN_ATTRS,
            TRUST_ATTRS,
            CA_ATTRS,
            TEMPLATE_ATTRS,
            OID_ATTRS,
            SCHEMA_ATTRS,
            EXTENDED_RIGHT_ATTRS,
        ];
        for list in lists {
            for attr in list {
                for secret in NEVER_REQUESTED_ATTRS {
                    assert!(
                        !attr.eq_ignore_ascii_case(secret),
                        "collector requests secret attribute {}",
                        attr
                    );
                }
            }
        }
        for attr in LAPS_ATTRIBUTE_NAMES {
            assert!(NEVER_REQUESTED_ATTRS
                .iter()
                .any(|s| s.eq_ignore_ascii_case(attr)));
        }
    }

    #[test]
    fn spn_index_dedups_by_source() {
        let users = vec![AdUser {
            base: AdBase {
                object_identifier: "S-1-1".into(),
                ..Default::default()
            },
            sam_account_name: "svc".into(),
            spns: vec![
                "HTTP/web01.lab.corp".into(),
                "MSSQLSvc/db01.lab.corp".into(),
            ],
            ..Default::default()
        }];
        let index = build_spn_index(&users, &[]);
        assert_eq!(index.len(), 2);
        assert_eq!(index[0].spn, "HTTP/web01.lab.corp");
        assert_eq!(index[0].account_type, "User");
    }

    #[test]
    fn finalize_resolves_cross_references() {
        let mut snap = AdSnapshot {
            base_dn: "DC=lab,DC=corp".to_string(),
            ..Default::default()
        };
        snap.domains.push(AdDomain {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3".into(),
                object_type: "Domain".into(),
                distinguished_name: "DC=lab,DC=corp".into(),
                ..Default::default()
            },
            name: "LAB.CORP".into(),
            ..Default::default()
        });
        snap.containers.push(AdContainer {
            base: AdBase {
                object_identifier: "AAAABBBB-CCCC-DDDD-EEEE-FFFF00001111".into(),
                object_type: "Container".into(),
                distinguished_name: "CN=Users,DC=lab,DC=corp".into(),
                ..Default::default()
            },
        });
        snap.groups.push(AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-513".into(),
                object_type: "Group".into(),
                distinguished_name: "CN=Domain Users,CN=Users,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            ..Default::default()
        });
        snap.groups.push(AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-512".into(),
                object_type: "Group".into(),
                distinguished_name: "CN=Domain Admins,CN=Users,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            ..Default::default()
        });
        snap.ous.push(AdOu {
            base: AdBase {
                object_identifier: "BBBBCCCC-DDDD-EEEE-FFFF-000011112222".into(),
                object_type: "OU".into(),
                distinguished_name: "OU=People,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            ..Default::default()
        });
        snap.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1105".into(),
                object_type: "User".into(),
                distinguished_name: "CN=jdoe,OU=People,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            sam_account_name: "jdoe".into(),
            primary_group_id: Some(513),
            ..Default::default()
        });
        snap.computers.push(AdComputer {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1108".into(),
                object_type: "Computer".into(),
                distinguished_name: "CN=WEB01,CN=Computers,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            sam_account_name: "WEB01$".into(),
            allowed_to_act: vec![
                TypedRef::new("S-1-5-21-1-2-3-1105", ""),
                TypedRef::new("S-1-5-21-9-9-9-5", ""),
                TypedRef::new("S-1-5-21-9-9-9-513", ""),
            ],
            ..Default::default()
        });
        finalize(&mut snap);
        assert_eq!(snap.domain_sid.as_deref(), Some("S-1-5-21-1-2-3"));
        assert_eq!(
            snap.users[0].base.contained_by,
            Some(TypedRef::new("BBBBCCCC-DDDD-EEEE-FFFF-000011112222", "OU"))
        );
        assert_eq!(
            snap.ous[0].base.contained_by,
            Some(TypedRef::new("S-1-5-21-1-2-3", "Domain"))
        );
        assert_eq!(
            snap.groups[0].base.contained_by,
            Some(TypedRef::new(
                "AAAABBBB-CCCC-DDDD-EEEE-FFFF00001111",
                "Container"
            ))
        );
        // A parent that was not collected yields no containment edge rather
        // than an invented identifier.
        assert_eq!(snap.computers[0].base.contained_by, None);
        assert_eq!(
            snap.users[0].primary_group_sid.as_deref(),
            Some("S-1-5-21-1-2-3-513")
        );
        let members = snap.index.group_members.get("S-1-5-21-1-2-3-513").unwrap();
        assert_eq!(members.len(), 1);
        assert!(members[0].contains("jdoe"));
        assert!(snap.index.object_type("S-1-5-21-1-2-3-1105").is_some());
        assert!(snap.groups[1].high_value);
        assert!(!snap.groups[0].high_value);
        assert_eq!(snap.computers[0].allowed_to_act[0].object_type, "User");
        // Foreign principals are not in the index: a RID below 1000 is a group.
        assert_eq!(snap.computers[0].allowed_to_act[1].object_type, "Group");
        assert_eq!(snap.computers[0].allowed_to_act[2].object_type, "Group");
    }

    #[test]
    fn laps_and_enabled_templates() {
        let mut snap = AdSnapshot::default();
        snap.computers.push(AdComputer {
            base: AdBase {
                distinguished_name: "CN=PC01,CN=Computers,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            ..Default::default()
        });
        let mut cas = vec![AdCa {
            ca_name: "LAB-CA".into(),
            certificate_templates: vec!["CN=User,CN=Certificate Templates,DC=x".to_string()],
            ..Default::default()
        }];
        let mut templates = vec![AdTemplate {
            base: AdBase {
                distinguished_name: "cn=user,cn=certificate templates,dc=x".into(),
                ..Default::default()
            },
            ..Default::default()
        }];
        let marked = apply_laps(
            &mut snap,
            &["cn=pc01,cn=computers,dc=lab,dc=corp".to_string()],
        );
        assert_eq!(marked, 1);
        assert!(snap.computers[0].has_laps);
        apply_enabled_templates(&mut cas, &mut templates);
        assert!(templates[0].enabled);
        assert_eq!(templates[0].issuing_cas, vec!["LAB-CA".to_string()]);
        let counts = object_counts(&snap);
        assert_eq!(counts.get("computers"), Some(&1));
    }
}
