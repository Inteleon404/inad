//! Normalised directory object model.
//!
//! Collectors in [`super`] turn raw LDAP entries into these types. Every
//! object carries an [`AdBase`] with its identifier, containment and the
//! access-control relationships resolved on it, so the BloodHound exporter,
//! the rules engine and the reports all read from one representation.
//!
//! Identifiers follow the BloodHound convention: principals (users, groups,
//! computers, the domain) are identified by SID, structural objects (OUs,
//! GPOs, containers, certificate templates) by object GUID in upper-case
//! braces-free form.
//!
//! Timestamps are stored as Unix seconds (`None` when the attribute is absent
//! or "never"), and password duration attributes are kept as the raw signed
//! FILETIME string AD returns, which is also what BloodHound expects.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ━━ userAccountControl flags (MS-SAMR) ━━

pub const UAC_SCRIPT: i64 = 0x0001;
pub const UAC_ACCOUNTDISABLE: i64 = 0x0002;
pub const UAC_HOMEDIR_REQUIRED: i64 = 0x0008;
pub const UAC_LOCKOUT: i64 = 0x0010;
pub const UAC_PASSWD_NOTREQD: i64 = 0x0020;
pub const UAC_PASSWD_CANT_CHANGE: i64 = 0x0040;
pub const UAC_ENCRYPTED_TEXT_PWD_ALLOWED: i64 = 0x0080;
pub const UAC_TEMP_DUPLICATE_ACCOUNT: i64 = 0x0100;
pub const UAC_NORMAL_ACCOUNT: i64 = 0x0200;
pub const UAC_INTERDOMAIN_TRUST_ACCOUNT: i64 = 0x0800;
pub const UAC_WORKSTATION_TRUST_ACCOUNT: i64 = 0x1000;
pub const UAC_SERVER_TRUST_ACCOUNT: i64 = 0x2000;
pub const UAC_DONT_EXPIRE_PASSWORD: i64 = 0x10000;
pub const UAC_MNS_LOGON_ACCOUNT: i64 = 0x20000;
pub const UAC_SMARTCARD_REQUIRED: i64 = 0x40000;
pub const UAC_TRUSTED_FOR_DELEGATION: i64 = 0x80000;
pub const UAC_NOT_DELEGATED: i64 = 0x100000;
pub const UAC_USE_DES_KEY_ONLY: i64 = 0x200000;
pub const UAC_DONT_REQ_PREAUTH: i64 = 0x400000;
pub const UAC_PASSWORD_EXPIRED: i64 = 0x800000;
pub const UAC_TRUSTED_TO_AUTH_FOR_DELEGATION: i64 = 0x1000000;
pub const UAC_PARTIAL_SECRETS_ACCOUNT: i64 = 0x0400_0000;

// ━━ sAMAccountType values (MS-SAMR) ━━

/// `SAM_TRUST_ACCOUNT` (domain controllers and inter-domain trusts)
pub const SAM_SERVER_TRUST: i64 = 0x3000_0002;
/// `SAM_SERVICE_ACCOUNT` (managed service accounts: gMSA and sMSA)
pub const SAM_SERVICE_ACCOUNT: i64 = 0x0800;
/// `SAM_ALIAS_OBJECT` (domain-local and built-in groups)
pub const SAM_ALIAS: i64 = 0x2000_0000;

// ━━ Kerberos encryption types (msDS-SupportedEncryptionTypes) ━━

pub const ENCTYPE_DES_CBC_CRC: i64 = 0x01;
pub const ENCTYPE_DES_CBC_MD5: i64 = 0x02;
pub const ENCTYPE_RC4_HMAC: i64 = 0x04;
pub const ENCTYPE_AES128_HMAC: i64 = 0x08;
pub const ENCTYPE_AES256_HMAC: i64 = 0x10;

pub const GROUP_TYPE_GLOBAL: i64 = 0x0000_0002;
pub const GROUP_TYPE_DOMAIN_LOCAL: i64 = 0x0000_0004;
pub const GROUP_TYPE_UNIVERSAL: i64 = 0x0000_0008;
pub const GROUP_TYPE_RESOURCE_GROUP: i64 = 0x2000_0000;

// ━━ Trust attributes (MS-ADTS) ━━

pub const TRUST_ATTRIBUTE_NON_TRANSITIVE: i64 = 0x0000_0001;
pub const TRUST_ATTRIBUTE_QUARANTINED_DOMAIN: i64 = 0x0000_0004;
pub const TRUST_ATTRIBUTE_FOREST_TRANSITIVE: i64 = 0x0000_0008;
pub const TRUST_ATTRIBUTE_CROSS_ORGANIZATION: i64 = 0x0000_0010;
pub const TRUST_ATTRIBUTE_WITHIN_FOREST: i64 = 0x0000_0020;
pub const TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL: i64 = 0x0000_0040;
pub const TRUST_ATTRIBUTE_NO_TGT_DELEGATION: i64 = 0x0000_0800;

pub const TRUST_DIRECTION_INBOUND: i64 = 0x0001;
pub const TRUST_DIRECTION_OUTBOUND: i64 = 0x0002;
pub const TRUST_DIRECTION_BIDIRECTIONAL: i64 = 0x0003;

/// The domain controller functional level below which unconstrained TGT
/// delegation is granted on a forest trust (`TGTDelegationEnabled`).
pub const FOREST_FUNCTIONAL_LEVEL_2012R2_OR_HIGHER: i64 = 6;

/// `gPLink` option bit: the link is disabled.
pub const GPLINK_DISABLED: i64 = 1;
/// `gPLink` option bit: the link is enforced.
pub const GPLINK_ENFORCED: i64 = 2;
/// `gPOptions` bit: inheritance from the parent container is blocked.
pub const GPOPTIONS_BLOCK_INHERITANCE: i64 = 1;

/// Names of the `userAccountControl` flags that are set.
pub fn uac_flag_names(uac: i64) -> Vec<&'static str> {
    let mut names = Vec::new();
    macro_rules! flag {
        ($value:expr, $name:expr) => {
            if uac & $value != 0 {
                names.push($name);
            }
        };
    }
    flag!(UAC_SCRIPT, "SCRIPT");
    flag!(UAC_ACCOUNTDISABLE, "ACCOUNTDISABLE");
    flag!(UAC_HOMEDIR_REQUIRED, "HOMEDIR_REQUIRED");
    flag!(UAC_LOCKOUT, "LOCKOUT");
    flag!(UAC_PASSWD_NOTREQD, "PASSWD_NOTREQD");
    flag!(UAC_PASSWD_CANT_CHANGE, "PASSWD_CANT_CHANGE");
    flag!(UAC_ENCRYPTED_TEXT_PWD_ALLOWED, "ENCRYPTED_TEXT_PWD_ALLOWED");
    flag!(UAC_TEMP_DUPLICATE_ACCOUNT, "TEMP_DUPLICATE_ACCOUNT");
    flag!(UAC_NORMAL_ACCOUNT, "NORMAL_ACCOUNT");
    flag!(UAC_INTERDOMAIN_TRUST_ACCOUNT, "INTERDOMAIN_TRUST_ACCOUNT");
    flag!(UAC_WORKSTATION_TRUST_ACCOUNT, "WORKSTATION_TRUST_ACCOUNT");
    flag!(UAC_SERVER_TRUST_ACCOUNT, "SERVER_TRUST_ACCOUNT");
    flag!(UAC_DONT_EXPIRE_PASSWORD, "DONT_EXPIRE_PASSWORD");
    flag!(UAC_MNS_LOGON_ACCOUNT, "MNS_LOGON_ACCOUNT");
    flag!(UAC_SMARTCARD_REQUIRED, "SMARTCARD_REQUIRED");
    flag!(UAC_TRUSTED_FOR_DELEGATION, "TRUSTED_FOR_DELEGATION");
    flag!(UAC_NOT_DELEGATED, "NOT_DELEGATED");
    flag!(UAC_USE_DES_KEY_ONLY, "USE_DES_KEY_ONLY");
    flag!(UAC_DONT_REQ_PREAUTH, "DONT_REQ_PREAUTH");
    flag!(UAC_PASSWORD_EXPIRED, "PASSWORD_EXPIRED");
    flag!(
        UAC_TRUSTED_TO_AUTH_FOR_DELEGATION,
        "TRUSTED_TO_AUTH_FOR_DELEGATION"
    );
    flag!(UAC_PARTIAL_SECRETS_ACCOUNT, "PARTIAL_SECRETS_ACCOUNT");
    names
}

/// Convert a binary SID to its string form:
/// byte 0: revision (1), byte 1: subauthority count,
/// bytes 2..8: authority big-endian, then `count` little-endian u32s.
pub fn sid_to_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    if bytes[0] != 1 {
        return None;
    }
    let count = bytes[1] as usize;
    if count > 15 || bytes.len() < 8 + count * 4 {
        return None;
    }
    let authority = u64::from_be_bytes([
        0, 0, bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let mut s = format!("S-1-{}", authority);
    for i in 0..count {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        s.push('-');
        s.push_str(&sub.to_string());
    }
    Some(s)
}

/// Convert a binary objectGUID to its string form (lower-case, hyphenated).
pub fn guid_to_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 {
        return None;
    }
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        // data1 (LE), data2 (LE), data3 (LE), data4 and data5 (verbatim)
        bytes[3], bytes[2], bytes[1], bytes[0], bytes[5], bytes[4], bytes[7], bytes[6],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ))
}

/// BloodHound form of a GUID: upper-case, hyphenated, no braces.
pub fn guid_to_string_upper(bytes: &[u8]) -> Option<String> {
    guid_to_string(bytes).map(|g| g.to_uppercase())
}

/// Normalise any GUID spelling (braces, upper/lower case, no hyphens) to the
/// lower-case hyphenated form used as a map key.
pub fn normalize_guid(raw: &str) -> String {
    let compact: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if compact.len() != 32 {
        return raw.trim().trim_matches(['{', '}']).to_ascii_lowercase();
    }
    format!(
        "{}-{}-{}-{}-{}",
        &compact[0..8],
        &compact[8..12],
        &compact[12..16],
        &compact[16..20],
        &compact[20..32]
    )
}

// ━━ Domain password properties (pwdProperties) ━━

/// Passwords must meet complexity requirements.
pub const DOMAIN_PASSWORD_COMPLEX: i64 = 0x1;
/// Passwords are stored with reversible encryption.
pub const DOMAIN_PASSWORD_STORE_CLEARTEXT: i64 = 0x10;

/// FILETIME value AD uses for "never expires".
pub const FILETIME_NEVER: i64 = 9_223_372_036_854_775_807;

/// Seconds between 1601-01-01 and 1970-01-01.
const FILETIME_EPOCH_DIFF: i64 = 11_644_473_600;

/// Convert an LDAP integer attribute (FILETIME, 100 ns since 1601) to Unix
/// seconds. Zero, the "never" marker and out-of-range values yield `None`.
pub fn filetime_to_unix(raw: Option<String>) -> Option<i64> {
    filetime_value_to_unix(raw?.trim().parse().ok()?)
}

/// Convert a FILETIME integer to Unix seconds; `None` for 0 and "never".
pub fn filetime_value_to_unix(value: i64) -> Option<i64> {
    if value <= 0 || value == FILETIME_NEVER {
        return None;
    }
    let unix = value / 10_000_000 - FILETIME_EPOCH_DIFF;
    chrono::DateTime::from_timestamp(unix, 0)?;
    Some(unix)
}

/// Convert `whenCreated` / `whenChanged` to Unix seconds.
///
/// Active Directory returns both as GeneralizedTime strings
/// (`20190916152218.0Z`); some servers return ISO 8601 instead. A plain
/// integer is read as a FILETIME, so either representation yields a value.
/// Zero, the "never" marker and unparseable text yield `None`.
pub fn ad_time_to_unix(raw: Option<String>) -> Option<i64> {
    let raw = raw?.trim().to_string();
    if raw.is_empty() {
        return None;
    }
    if let Ok(value) = raw.parse::<i64>() {
        return filetime_value_to_unix(value);
    }
    if raw.len() >= 5 && raw.as_bytes()[4] == b'-' {
        return chrono::DateTime::parse_from_rfc3339(&raw)
            .ok()
            .map(|dt| dt.timestamp());
    }
    generalized_time_to_unix(&raw)
}

/// `YYYYMMDDHHMMSS[.fraction][Z|+HH[[:]MM]|-HH[[:]MM]]`, the LDAP
/// GeneralizedTime form; a missing zone means UTC.
fn generalized_time_to_unix(text: &str) -> Option<i64> {
    let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
    let number = |from: usize, len: usize| digits.get(from..from + len)?.parse::<u32>().ok();
    let (year, month, day, hour, minute, second) = match digits.len() {
        14 => (
            number(0, 4)?,
            number(4, 2)?,
            number(6, 2)?,
            number(8, 2)?,
            number(10, 2)?,
            number(12, 2)?,
        ),
        8 => (number(0, 4)?, number(4, 2)?, number(6, 2)?, 0, 0, 0),
        _ => return None,
    };
    let rest = &text[digits.len()..];
    // The fraction of a second is dropped.
    let zone = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let offset = if zone.is_empty() || zone.eq_ignore_ascii_case("z") {
        0
    } else {
        let (sign, zone) = match zone.chars().next()? {
            '+' => (1, &zone[1..]),
            '-' => (-1, &zone[1..]),
            _ => return None,
        };
        let zone = zone.replace(':', "");
        if zone.len() == 2 {
            sign * 3600 * zone.parse::<i64>().ok()?
        } else if zone.len() == 4 {
            sign * (3600 * zone[..2].parse::<i64>().ok()? + 60 * zone[2..].parse::<i64>().ok()?)
        } else {
            return None;
        }
    };
    let naive = chrono::NaiveDate::from_ymd_opt(year as i32, month, day)?
        .and_hms_opt(hour, minute, second)?;
    Some(naive.and_utc().timestamp() - offset)
}

/// Render Unix seconds as an RFC 3339 timestamp (UTC).
pub fn unix_to_rfc3339(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| secs.to_string())
}

/// Render an optional Unix timestamp for people reading a report.
pub fn unix_to_rfc3339_opt(secs: Option<i64>) -> Option<String> {
    secs.map(unix_to_rfc3339)
}

/// Password-policy durations are negative FILETIME strings in AD ("how long").
/// They are passed through unchanged, as BloodHound does, except that the
/// "never" markers become `None`.
pub fn duration_string(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    let value: i64 = raw.trim().parse().ok()?;
    if value == 0 || value == FILETIME_NEVER || value == i64::MIN || value == i64::MAX {
        return None;
    }
    Some(value.to_string())
}

/// The last sub-authority of a SID.
pub fn sid_rid(sid: &str) -> Option<u32> {
    sid.trim_end_matches('.')
        .rsplit('-')
        .next()
        .and_then(|rid| rid.parse().ok())
}

/// True when `sid` belongs to the domain identified by `domain_sid`.
pub fn sid_in_domain(sid: &str, domain_sid: &str) -> bool {
    sid_rid(sid).is_some()
        && (sid == domain_sid || sid.starts_with(&format!("{}-", domain_sid.trim_end_matches('-'))))
}

/// Well-known RIDs within a domain.
pub fn well_known_rid_name(rid: u32) -> Option<&'static str> {
    Some(match rid {
        498 => "Enterprise Read-only Domain Controllers",
        512 => "Domain Admins",
        513 => "Domain Users",
        516 => "Domain Controllers",
        517 => "Cert Publishers",
        518 => "Schema Admins",
        519 => "Enterprise Admins",
        520 => "Group Policy Creator Owners",
        521 => "Read-only Domain Controllers",
        522 => "Cloneable Domain Controllers",
        525 => "Protected Users",
        526 => "Key Admins",
        527 => "Enterprise Key Admins",
        553 => "RAS and IAS Servers",
        571 => "Allowed RODC Password Replication Group",
        572 => "Denied RODC Password Replication Group",
        _ => return None,
    })
}

/// Groups whose membership (or control) is a direct path to domain or forest
/// administration. Used for the `highvalue` flag and for reports. The RID
/// namespaces are distinguished by the SID itself so the answer does not
/// depend on whether the domain SID is known.
pub fn is_high_value_group(sid: &str, domain_sid: Option<&str>) -> bool {
    let rid = match sid_rid(sid) {
        Some(rid) => rid,
        None => return false,
    };
    let own_domain =
        sid.starts_with("S-1-5-21-") || domain_sid.is_some_and(|domain| sid_in_domain(sid, domain));
    if own_domain {
        matches!(rid, 498 | 512 | 516 | 518 | 519 | 521 | 526 | 527)
    } else if sid.starts_with("S-1-5-32-") {
        matches!(rid, 544 | 548 | 549 | 550 | 551 | 552 | 562)
    } else {
        false
    }
}

/// Well-known built-in SIDs (non-domain-relative).
pub fn builtin_sid_name(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-2-0" => "Local",
        "S-1-3-0" => "Creator Owner",
        "S-1-3-1" => "Creator Group",
        "S-1-5-7" => "Anonymous",
        "S-1-5-9" => "Enterprise Domain Controllers",
        "S-1-5-10" => "SELF",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-12" => "Restricted Code",
        "S-1-5-13" => "Terminal Server Users",
        "S-1-5-14" => "Remote Interactive Logon",
        "S-1-5-15" => "This Organization",
        "S-1-5-17" => "IUSR",
        "S-1-5-18" => "SYSTEM",
        "S-1-5-19" => "LOCAL SERVICE",
        "S-1-5-20" => "NETWORK SERVICE",
        "S-1-5-32-544" => "BUILTIN\\Administrators",
        "S-1-5-32-545" => "BUILTIN\\Users",
        "S-1-5-32-546" => "BUILTIN\\Guests",
        "S-1-5-32-547" => "BUILTIN\\Power Users",
        "S-1-5-32-548" => "BUILTIN\\Account Operators",
        "S-1-5-32-549" => "BUILTIN\\Server Operators",
        "S-1-5-32-550" => "BUILTIN\\Print Operators",
        "S-1-5-32-551" => "BUILTIN\\Backup Operators",
        "S-1-5-32-552" => "BUILTIN\\Replicators",
        "S-1-5-32-557" => "BUILTIN\\Incoming Forest Trust Builders",
        "S-1-5-32-558" => "BUILTIN\\Performance Log Users",
        "S-1-5-32-559" => "BUILTIN\\Performance Monitor Users",
        "S-1-5-32-562" => "BUILTIN\\Hyper-V Administrators",
        "S-1-5-32-569" => "BUILTIN\\Certificate Service DCOM Access",
        _ => return None,
    })
}

/// BloodHound object type for a principal SID. Known principals come from
/// the snapshot index; this is the fallback for SIDs that were not collected
/// (well-known, built-in, or from another domain).
pub fn principal_type_for_sid(sid: &str, domain_sid: Option<&str>) -> &'static str {
    if sid.starts_with("S-1-5-21-") || domain_sid.is_some_and(|domain| sid_in_domain(sid, domain)) {
        // Domain-relative SIDs below the first account RID belong to
        // (well-known or custom) groups; everything else is assumed to be an
        // account, as the BloodHound collectors do.
        return match sid_rid(sid) {
            Some(rid) if rid < 1000 => "Group",
            _ => "User",
        };
    }
    match sid {
        "S-1-3-0" | "S-1-3-1" | "S-1-5-7" | "S-1-5-9" | "S-1-5-10" | "S-1-5-17" | "S-1-5-18"
        | "S-1-5-19" | "S-1-5-20" => "User",
        _ if sid.starts_with("S-1-5-21-") => match sid_rid(sid) {
            Some(
                498 | 512 | 513 | 516 | 517 | 518 | 519 | 520 | 521 | 522 | 525 | 526 | 527 | 553
                | 571 | 572,
            ) => "Group",
            _ => "User",
        },
        _ => "Group",
    }
}

// ━━ Normalised object types ━━

/// A reference to another object by identifier, as BloodHound stores it.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct TypedRef {
    pub object_identifier: String,
    /// One of `User`, `Group`, `Computer`, `Domain`, `OU`, `GPO`, `Container`,
    /// `ForeignPrincipal`, `CertTemplate`.
    pub object_type: String,
}

impl TypedRef {
    pub fn new(object_identifier: impl Into<String>, object_type: &str) -> Self {
        Self {
            object_identifier: object_identifier.into(),
            object_type: object_type.to_string(),
        }
    }
}

/// One access-control relationship granted *on* an object.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Ace {
    /// SID of the principal holding the right.
    pub principal_sid: String,
    pub principal_type: String,
    /// BloodHound edge name (`GenericAll`, `WriteDacl`, `AddMember`, ...).
    pub right_name: String,
    pub is_inherited: bool,
}

/// Fields every collected object has.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdBase {
    /// SID for principals; object GUID (upper-case, no braces) otherwise.
    pub object_identifier: String,
    /// `User`, `Group`, `Computer`, `Domain`, `OU`, `GPO`, `Container`,
    /// `EnterpriseCA` or `CertTemplate`.
    pub object_type: String,
    pub distinguished_name: String,
    /// `sAMAccountName`, `cn` or the LDAP name of the object.
    pub name: String,
    pub description: Option<String>,
    pub object_classes: Vec<String>,
    pub object_guid: Option<String>,
    pub when_created: Option<i64>,
    pub when_changed: Option<i64>,
    pub is_deleted: bool,
    /// The security descriptor has the "DACL protected" bit: inherited ACEs
    /// from the parent are not applied.
    pub is_acl_protected: bool,
    /// A security descriptor was returned for this object.
    pub has_security_descriptor: bool,
    /// Owner from the security descriptor.
    pub owner_sid: Option<String>,
    /// Relationships resolved from the security descriptor.
    pub aces: Vec<Ace>,
    /// The parent container, OU or domain.
    pub contained_by: Option<TypedRef>,
    /// Raw `nTSecurityDescriptor` of the collected object. Kept only while
    /// the collection is being analysed; never serialized.
    #[serde(skip)]
    pub security_descriptor: Option<Vec<u8>>,
}

/// A user account (also covers managed service accounts).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdUser {
    #[serde(flatten)]
    pub base: AdBase,
    /// As stored in the directory (no `@domain` suffix).
    pub sam_account_name: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub title: Option<String>,
    pub department: Option<String>,
    pub enabled: bool,
    pub password_never_expires: bool,
    pub password_not_required: bool,
    pub dont_require_preauth: bool,
    pub smartcard_required: bool,
    pub password_cant_change: bool,
    /// Account is marked "sensitive and cannot be delegated".
    pub not_delegated: bool,
    pub use_des_key_only: bool,
    /// Protocol transition is allowed (`TRUSTED_TO_AUTH_FOR_DELEGATION`).
    pub trusted_to_auth: bool,
    pub unconstrained_delegation: bool,
    pub locked_out: bool,
    pub password_expired: bool,
    /// The password is stored with reversible encryption.
    pub reversible_encryption: bool,
    pub admin_count: bool,
    pub high_value: bool,
    pub user_account_control: Option<i64>,
    pub account_type: Option<i64>,
    /// Managed service account (gMSA or sMSA).
    pub is_service_account: bool,
    pub is_gmsa: bool,
    pub primary_group_id: Option<i64>,
    /// `primaryGroupID` resolved to a full SID once the domain SID is known.
    pub primary_group_sid: Option<String>,
    pub sid_history: Vec<String>,
    pub spns: Vec<String>,
    /// DNs of groups listed in `memberOf`.
    pub member_of: Vec<String>,
    /// SPNs an account (with protocol transition) may act on behalf of.
    pub allowed_to_delegate_to: Vec<String>,
    /// Principals named in `msDS-GroupMSAMembership`: they may read the
    /// managed account's password. The attribute itself is never requested.
    pub gmsa_readers: Vec<TypedRef>,
    pub supported_encryption_types: Option<i64>,
    pub last_logon: Option<i64>,
    pub last_logon_timestamp: Option<i64>,
    pub pwd_last_set: Option<i64>,
    pub account_expires: Option<i64>,
}

impl AdUser {
    pub fn is_kerberoastable(&self) -> bool {
        self.enabled && !self.spns.is_empty()
    }

    pub fn is_asreproastable(&self) -> bool {
        self.enabled && self.dont_require_preauth
    }
}

/// A security group.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdGroup {
    #[serde(flatten)]
    pub base: AdBase,
    pub sam_account_name: String,
    pub account_type: Option<i64>,
    pub group_type: Option<i64>,
    /// `DomainLocal`, `Global`, `Universal`, `Builtin` or `Resource`.
    pub scope: Option<String>,
    pub admin_count: bool,
    pub high_value: bool,
    /// DNs from `member`.
    pub members: Vec<String>,
    /// DNs from `memberOf`.
    pub member_of: Vec<String>,
    pub sid_history: Vec<String>,
}

/// A computer account (workstations, member servers and domain controllers).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdComputer {
    #[serde(flatten)]
    pub base: AdBase,
    /// As stored, i.e. normally ending in `$`.
    pub sam_account_name: String,
    pub dns_host_name: Option<String>,
    pub operating_system: Option<String>,
    pub operating_system_version: Option<String>,
    pub enabled: bool,
    pub unconstrained_delegation: bool,
    pub trusted_to_auth: bool,
    pub allowed_to_delegate_to: Vec<String>,
    /// Principals named in `msDS-AllowedToActOnBehalfOfOtherIdentity`.
    pub allowed_to_act: Vec<TypedRef>,
    /// The machine account has a LAPS password attribute set (only visible
    /// when the collecting account may read it).
    pub has_laps: bool,
    pub is_dc: bool,
    pub is_read_only_dc: bool,
    pub high_value: bool,
    pub admin_count: bool,
    pub password_not_required: bool,
    pub password_never_expires: bool,
    pub user_account_control: Option<i64>,
    pub account_type: Option<i64>,
    pub primary_group_id: Option<i64>,
    pub primary_group_sid: Option<String>,
    pub sid_history: Vec<String>,
    pub spns: Vec<String>,
    pub member_of: Vec<String>,
    pub supported_encryption_types: Option<i64>,
    pub last_logon: Option<i64>,
    pub last_logon_timestamp: Option<i64>,
    pub pwd_last_set: Option<i64>,
}

/// An organizational unit.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdOu {
    #[serde(flatten)]
    pub base: AdBase,
    pub gplink: Option<String>,
    pub gpo_options: Option<i64>,
    pub linked_gpos: Vec<GpoLink>,
    pub blocks_inheritance: bool,
}

/// One `gPLink` entry.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct GpoLink {
    /// GPO object GUID (upper-case, no braces).
    pub guid: String,
    pub distinguished_name: String,
    /// Raw `gPLink` option value.
    pub options: i64,
    pub enabled: bool,
    pub enforced: bool,
}

/// A group policy object.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdGpo {
    #[serde(flatten)]
    pub base: AdBase,
    pub display_name: String,
    pub gpc_file_sys_path: Option<String>,
    /// `gPCStatus`/`flags` of the GPO part (`0` enabled).
    pub flags: Option<i64>,
    pub status: Option<String>,
}

/// Any other container object (`CN=Users`, `CN=System`, ...).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdContainer {
    #[serde(flatten)]
    pub base: AdBase,
}

/// The domain object with its password policy.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdDomain {
    #[serde(flatten)]
    pub base: AdBase,
    /// DNS name of the domain. The base carries the same value as `name`;
    /// this key is `dns_name` so that the JSON holds no duplicate field.
    #[serde(rename = "dns_name")]
    pub name: String,
    pub netbios_name: Option<String>,
    /// Forest root DNS name and DN, from the rootDSE.
    pub forest_name: Option<String>,
    pub forest_root_dn: Option<String>,
    /// `msDS-Behavior-Version` of the domain and the forest.
    pub domain_functional_level: Option<i64>,
    pub forest_functional_level: Option<i64>,
    pub domain_functional_level_name: Option<String>,
    pub forest_functional_level_name: Option<String>,
    pub min_password_length: Option<i64>,
    /// `pwdHistoryLength` (the old implementation used `minPwdAge`).
    pub password_history_length: Option<i64>,
    /// `pwdProperties` bitmask (1 = reversible, 4 = complex).
    pub password_properties: Option<i64>,
    pub reversible_encryption: bool,
    pub complexity_enabled: Option<bool>,
    pub lockout_threshold: Option<i64>,
    /// Negative FILETIME strings.
    pub lockout_duration: Option<String>,
    pub lockout_observation_window: Option<String>,
    pub min_pwd_age: Option<String>,
    pub max_pwd_age: Option<String>,
    pub machine_account_quota: Option<i64>,
    pub ds_heuristics: Option<String>,
    pub gplink: Option<String>,
    pub gpo_options: Option<i64>,
    pub linked_gpos: Vec<GpoLink>,
}

/// A trust to another domain.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdTrust {
    pub base: AdBase,
    /// Target domain DNS name (upper-case).
    pub name: String,
    pub flat_name: Option<String>,
    pub target_domain_sid: Option<String>,
    pub direction: i64,
    pub trust_type: i64,
    pub attributes: i64,
    /// `Inbound`, `Outbound`, `Bidirectional` or `Disabled`.
    pub direction_name: String,
    /// `ParentChild`, `Forest`, `External`, `Unknown`.
    pub type_name: String,
    pub is_transitive: bool,
    pub sid_filtering_enabled: bool,
    /// The trust stays inside the forest (does not cross a forest boundary).
    pub intra_forest: bool,
    pub created: Option<i64>,
}

impl AdTrust {
    /// Classify direction, type and filtering from the raw trust attributes.
    pub fn classify(&mut self) {
        self.direction_name = match self.direction {
            TRUST_DIRECTION_INBOUND => "Inbound",
            TRUST_DIRECTION_OUTBOUND => "Outbound",
            TRUST_DIRECTION_BIDIRECTIONAL => "Bidirectional",
            _ => "Disabled",
        }
        .to_string();
        let attrs = self.attributes;
        // Same decision tree as the BloodHound.py / RustHound collectors.
        let (type_name, transitive, filtering, intra_forest) =
            if attrs & TRUST_ATTRIBUTE_WITHIN_FOREST != 0 {
                (
                    "ParentChild",
                    true,
                    attrs & TRUST_ATTRIBUTE_QUARANTINED_DOMAIN != 0,
                    true,
                )
            } else if attrs & TRUST_ATTRIBUTE_FOREST_TRANSITIVE != 0 {
                ("Forest", true, true, false)
            } else if attrs
                & (TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL | TRUST_ATTRIBUTE_CROSS_ORGANIZATION)
                != 0
            {
                ("External", false, true, false)
            } else {
                (
                    "Unknown",
                    attrs & TRUST_ATTRIBUTE_NON_TRANSITIVE == 0,
                    true,
                    false,
                )
            };
        self.type_name = type_name.to_string();
        self.is_transitive = transitive;
        self.sid_filtering_enabled = filtering;
        self.intra_forest = intra_forest;
    }

    /// Unconstrained delegation of Kerberos tickets is possible over this
    /// trust (forest trust to a forest below the 2012 R2 functional level,
    /// without `TRUST_ATTRIBUTE_NO_TGT_DELEGATION`).
    pub fn tgt_delegation_enabled(&self, forest_functional_level: Option<i64>) -> Option<bool> {
        if self.type_name != "Forest" || !self.is_transitive {
            return None;
        }
        if self.attributes & TRUST_ATTRIBUTE_NO_TGT_DELEGATION != 0 {
            return Some(false);
        }
        // Without the partner forest's functional level the setting cannot be
        // determined; only report it when it is known.
        forest_functional_level.map(|level| level < FOREST_FUNCTIONAL_LEVEL_2012R2_OR_HIGHER)
    }
}

/// An enterprise certificate authority.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdCa {
    #[serde(flatten)]
    pub base: AdBase,
    /// Name of the CA as published by the CA object (`cn`).
    pub ca_name: String,
    pub dns_host_name: Option<String>,
    /// DNs of the certificate templates the CA is configured to issue.
    pub certificate_templates: Vec<String>,
    /// The CA object was not marked `CN=NTAuthCertificates`-disabled and
    /// carries a certificate.
    pub flags: Option<i64>,
}

/// A certificate template with the properties the ESC rules need.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdTemplate {
    #[serde(flatten)]
    pub base: AdBase,
    pub display_name: Option<String>,
    pub schema_version: Option<i64>,
    pub certificate_name_flag: Option<i64>,
    pub enrollment_flag: Option<i64>,
    pub private_key_flag: Option<i64>,
    /// `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`: the certificate authority takes
    /// the subject from the request.
    pub enrollee_supplies_subject: bool,
    pub requires_manager_approval: bool,
    pub no_security_extension: bool,
    /// `msPKI-RA-Signature`: number of signatures required.
    pub authorized_signatures_required: Option<i64>,
    /// `msPKI-RA-Application-Policy` OIDs.
    pub application_policies: Vec<String>,
    /// `pKIExtendedKeyUsage` OIDs.
    pub ekus: Vec<String>,
    pub eku_names: Vec<String>,
    /// `msPKI-Certificate-Policy` OIDs, resolved to their display names.
    pub issuance_policies: Vec<String>,
    /// Groups linked to the template's issuance policies through
    /// `msDS-OIDToGroupLink` (ESC13): certificate holders gain membership.
    pub issuance_policy_groups: Vec<String>,
    /// Principals holding the Enroll / AutoEnroll extended right.
    pub enrollment_rights: Vec<EnrollmentRight>,
    /// Issued by at least one enterprise CA.
    pub enabled: bool,
    pub issuing_cas: Vec<String>,
}

impl AdTemplate {
    /// No EKU list, or the explicit "Any Purpose" OID: the certificate is not
    /// restricted to a purpose.
    pub fn any_purpose(&self) -> bool {
        self.ekus.is_empty() || self.ekus.iter().any(|eku| eku.trim() == "2.5.29.37.0")
    }

    /// The certificate can authenticate a client (AD certificate
    /// authentication, PKINIT or smart-card logon).
    pub fn client_authentication(&self) -> bool {
        self.any_purpose()
            || self.ekus.iter().any(|eku| {
                matches!(
                    eku_name(eku),
                    "Client Authentication" | "Smart Card Logon" | "PKINIT Client Authentication"
                )
            })
    }

    /// The certificate can act as an enrollment agent (ESC3). Only the
    /// explicit Certificate Request Agent EKU counts, as in Certipy and
    /// Locksmith; an unrestricted template is reported once, as ESC2.
    pub fn enrollment_agent(&self) -> bool {
        self.ekus
            .iter()
            .any(|eku| eku_name(eku) == "Certificate Request Agent")
    }
}

/// A principal holding an enrollment right on a template.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct EnrollmentRight {
    pub principal_sid: String,
    pub principal_name: String,
    /// `Enroll` or `AutoEnroll`.
    pub right: String,
}

/// A `foreignSecurityPrincipal` object: a SID from a trusted domain.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdForeignPrincipal {
    pub distinguished_name: String,
    pub sid: String,
}

/// A single SPN-to-account mapping.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct SpnEntry {
    pub spn: String,
    pub account: String,
    pub account_sid: String,
    /// `User` or `Computer`.
    pub account_type: String,
}

/// Map key for a schema object name: lower-case without dashes, so that
/// `msDS-KeyCredentialLink`, `ms-ds-key-credential-link` and the schema
/// object's common name all resolve to the same entry.
pub fn schema_key(name: &str) -> String {
    name.to_ascii_lowercase().replace(['-', '_'], "")
}

/// Schema and extended-right GUID maps read from the configuration NC.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SchemaMap {
    /// `schemaIDGUID` (lower-case) of attributes → `lDAPDisplayName` as stored.
    pub attribute_guids: BTreeMap<String, String>,
    /// Attribute name ([`schema_key`] form) → GUID (lower-case).
    pub attribute_by_name: BTreeMap<String, String>,
    /// `schemaIDGUID` of classes → class name as stored.
    pub class_guids: BTreeMap<String, String>,
    /// Class name ([`schema_key`] form) → GUID (lower-case).
    pub class_by_name: BTreeMap<String, String>,
    /// Extended right `rightsGuid` (lower-case) → display name.
    pub extended_rights: BTreeMap<String, String>,
    /// Whether the maps were actually loaded from the target.
    pub loaded: bool,
}

impl SchemaMap {
    /// GUID string (lower-case) of a named attribute, if the schema has it.
    pub fn attribute_guid(&self, display_name: &str) -> Option<&str> {
        self.attribute_by_name
            .get(&schema_key(display_name))
            .map(String::as_str)
    }

    /// Class name for an ACE `InheritedObjectType` GUID.
    pub fn class_name(&self, guid: &str) -> Option<&str> {
        self.class_guids
            .get(&normalize_guid(guid))
            .map(String::as_str)
    }

    /// Whether an ACE restricted to class GUID `guid` applies to an object
    /// with the class chain `object_classes`: true when the GUID is the
    /// `schemaIDGUID` of any class the object belongs to (a sub-class inherits
    /// ACEs scoped to its parent classes), or when the schema was not loaded.
    pub fn ace_applies_to_class(&self, guid: &str, object_classes: &[String]) -> bool {
        let Some(name) = self.class_name(guid) else {
            // Unknown GUID: without schema information the restriction cannot
            // be evaluated; treat it as applying, like collectors without a
            // schema map do.
            return !self.loaded;
        };
        let key = schema_key(name);
        object_classes.iter().any(|c| schema_key(c) == key)
    }

    /// True when the ACE `ObjectType` GUID is the attribute's `schemaIDGUID`.
    pub fn is_attribute(&self, guid: &str, display_name: &str) -> bool {
        self.attribute_guid(display_name)
            .is_some_and(|g| g == normalize_guid(guid))
    }
}

/// Extended-key-usage OID → well-known name. Only the EKUs that matter for
/// client authentication, request-agent and "any purpose" decisions.
pub fn eku_name(oid: &str) -> &'static str {
    match oid.trim() {
        "1.3.6.1.4.1.311.10.3.12" => "Document Signing",
        "1.3.6.1.5.5.7.3.3" => "Code Signing",
        "1.3.6.1.5.5.7.3.4" => "Secure Email",
        "1.3.6.1.5.5.7.3.1" => "Server Authentication",
        "1.3.6.1.5.5.7.3.2" => "Client Authentication",
        "1.3.6.1.4.1.311.20.2.2" => "Smart Card Logon",
        "1.3.6.1.5.2.3.4" => "PKINIT Client Authentication",
        "1.3.6.1.4.1.311.20.2.1" => "Certificate Request Agent",
        "2.5.29.37.0" => "Any Purpose",
        "1.3.6.1.4.1.5734.1.1" => "GNU Privacy Guard",
        "1.3.6.1.5.5.8.2.2" => "IP security IKE intermediate",
        "1.3.6.1.5.5.7.3.8" => "Timestamping",
        "1.3.6.1.4.1.311.10.3.4" => "Microsoft Certificate Trust List Signing",
        _ => "",
    }
}

/// The complete normalised collection snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AdSnapshot {
    pub domain: String,
    pub base_dn: String,
    pub domain_sid: Option<String>,
    pub forest: Option<String>,
    pub collected_at: String,
    pub schema: SchemaMap,
    pub users: Vec<AdUser>,
    pub groups: Vec<AdGroup>,
    pub computers: Vec<AdComputer>,
    pub ous: Vec<AdOu>,
    pub gpos: Vec<AdGpo>,
    pub containers: Vec<AdContainer>,
    pub domains: Vec<AdDomain>,
    pub trusts: Vec<AdTrust>,
    pub cas: Vec<AdCa>,
    pub templates: Vec<AdTemplate>,
    pub foreign_principals: Vec<AdForeignPrincipal>,
    /// SPN index: SPN string -> account.
    pub spn_index: Vec<SpnEntry>,
    /// Derived lookups, rebuilt from the collections with
    /// [`SnapshotIndex::build`].
    #[serde(skip)]
    pub index: SnapshotIndex,
}

/// Lookups over a snapshot: identifiers, DNs and containment.
#[derive(Debug, Clone, Default)]
pub struct SnapshotIndex {
    /// Lower-cased DN → (identifier, object type).
    pub by_dn: BTreeMap<String, TypedRef>,
    /// SID or GUID → object type.
    pub by_identifier: BTreeMap<String, &'static str>,
    /// Foreign principal SID → DN.
    pub foreign_sids: BTreeMap<String, String>,
    /// Group SID → DNs of its members (from `member` plus `primaryGroupID`).
    pub group_members: BTreeMap<String, Vec<String>>,
    /// Trust target domain SID prefix → domain DNS name.
    pub trust_domains: BTreeMap<String, String>,
}

impl SnapshotIndex {
    /// Resolve a DN to its identifier and type.
    pub fn by_dn(&self, dn: &str) -> Option<&TypedRef> {
        self.by_dn.get(&dn.trim().to_ascii_lowercase())
    }

    /// Resolve a SID or GUID to its object type.
    pub fn object_type(&self, identifier: &str) -> Option<&'static str> {
        self.by_identifier.get(identifier).copied()
    }
}

impl AdSnapshot {
    /// True when nothing was collected.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
            && self.groups.is_empty()
            && self.computers.is_empty()
            && self.ous.is_empty()
            && self.gpos.is_empty()
            && self.containers.is_empty()
            && self.domains.is_empty()
            && self.trusts.is_empty()
            && self.cas.is_empty()
            && self.templates.is_empty()
    }

    /// Total number of collected objects.
    pub fn object_count(&self) -> usize {
        self.users.len()
            + self.groups.len()
            + self.computers.len()
            + self.ous.len()
            + self.gpos.len()
            + self.containers.len()
            + self.domains.len()
            + self.trusts.len()
            + self.cas.len()
            + self.templates.len()
    }

    /// Display name of a principal for reports: account name when collected,
    /// otherwise the well-known name or the SID itself.
    pub fn principal_display_name(&self, sid: &str) -> String {
        let known = match sid
            .rsplit_once('-')
            .and_then(|(_, rid)| rid.parse::<u32>().ok())
        {
            Some(rid) if sid_in_domain(sid, self.domain_sid.as_deref().unwrap_or("")) => {
                well_known_rid_name(rid).map(String::from)
            }
            _ => None,
        };
        if let Some(name) = known {
            return name;
        }
        if let Some(name) = builtin_sid_name(sid) {
            return name.to_string();
        }
        let by_sid = |base: &AdBase| base.object_identifier == sid;
        for user in &self.users {
            if by_sid(&user.base) {
                return format!("{}@{}", user.sam_account_name, self.domain);
            }
        }
        for group in &self.groups {
            if by_sid(&group.base) {
                return format!("{}@{}", group.sam_account_name, self.domain);
            }
        }
        for computer in &self.computers {
            if by_sid(&computer.base) {
                return format!("{}@{}", computer.sam_account_name, self.domain);
            }
        }
        sid.to_string()
    }
}

/// Parse `gPLink` into structured links.
///
/// Format: `[LDAP://cn={GUID},...;options][LDAP://...;options]`, where option
/// bit 1 disables the link and bit 2 enforces it.
pub fn parse_gplink(raw: &str) -> Vec<GpoLink> {
    let mut links = Vec::new();
    for part in raw.split(']') {
        let part = part.trim_start_matches('[').trim();
        if part.is_empty() {
            continue;
        }
        // part looks like "LDAP://dn;options"
        let body = part
            .strip_prefix("LDAP://")
            .or_else(|| part.strip_prefix("ldap://"))
            .unwrap_or(part);
        let body = body.trim_start_matches('/');
        let (dn, opts) = match body.rsplit_once(';') {
            Some((d, o)) => (d, o),
            None => (body, "0"),
        };
        let options: i64 = opts.trim().parse().unwrap_or(0);
        let guid = dn
            .split_once('{')
            .and_then(|(_, rest)| rest.split_once('}'))
            .map(|(g, _)| g.to_ascii_uppercase())
            .unwrap_or_default();
        links.push(GpoLink {
            guid,
            distinguished_name: dn.to_string(),
            options,
            enabled: options & GPLINK_DISABLED == 0,
            enforced: options & GPLINK_ENFORCED != 0,
        });
    }
    links
}

/// The parent DN of a DN (everything after the first unescaped comma).
pub fn parent_dn(dn: &str) -> Option<String> {
    let mut escaped = false;
    for (i, c) in dn.char_indices() {
        match c {
            '\\' => escaped = !escaped,
            ',' if !escaped => {
                let rest = dn[i + 1..].trim();
                if rest.is_empty() {
                    return None;
                }
                return Some(rest.to_string());
            }
            _ => escaped = false,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid_bytes(subs: &[u32]) -> Vec<u8> {
        let mut b = vec![0x01, subs.len() as u8, 0, 0, 0, 0, 0, 5];
        for s in subs {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    #[test]
    fn sid_conversion_standard() {
        let b = sid_bytes(&[21, 3623811015, 3361044348, 1013]);
        assert_eq!(
            sid_to_string(&b).unwrap(),
            "S-1-5-21-3623811015-3361044348-1013"
        );
    }

    #[test]
    fn sid_conversion_rejects_malformed() {
        assert!(sid_to_string(&[0x01, 0x01]).is_none());
        assert!(sid_to_string(&[0x02, 0x01, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0]).is_none());
        // Claims a sub-authority count larger than any real SID.
        assert!(sid_to_string(&[0x01, 0xFF, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn guid_conversion() {
        let bytes: Vec<u8> = (0x00..=0x0f).rev().collect();
        assert_eq!(bytes.len(), 16);
        assert_eq!(
            guid_to_string(&bytes).unwrap(),
            "0c0d0e0f-0a0b-0809-0706-050403020100"
        );
        assert_eq!(
            guid_to_string_upper(&bytes).unwrap(),
            "0C0D0E0F-0A0B-0809-0706-050403020100"
        );
        assert!(guid_to_string(&[0u8; 15]).is_none());
    }

    #[test]
    fn guid_normalization() {
        assert_eq!(
            normalize_guid("{0C0D0E0F-0A0B-0809-0706-050403020100}"),
            "0c0d0e0f-0a0b-0809-0706-050403020100"
        );
        assert_eq!(
            normalize_guid("0c0d0e0f0a0b08090706050403020100"),
            "0c0d0e0f-0a0b-0809-0706-050403020100"
        );
        assert_eq!(normalize_guid("not-a-guid"), "not-a-guid");
    }

    #[test]
    fn timestamp_zero_and_specials_are_none() {
        assert!(filetime_to_unix(None).is_none());
        assert!(filetime_to_unix(Some("0".into())).is_none());
        assert!(filetime_to_unix(Some("9223372036854775807".into())).is_none());
        assert!(filetime_to_unix(Some("garbage".into())).is_none());
        assert!(filetime_value_to_unix(-5).is_none());
    }

    #[test]
    fn timestamp_known_value() {
        // FILETIME 116444736000000000 == 1970-01-01T00:00:00Z exactly.
        assert_eq!(filetime_to_unix(Some("116444736000000000".into())), Some(0));
        // FILETIME 132215846000000000 = 2019-12-23T16:36:40Z
        assert_eq!(
            filetime_to_unix(Some("132215846000000000".into())),
            Some(1577111000)
        );
    }

    #[test]
    fn directory_times_are_generalized_time() {
        // What a domain controller returns for whenCreated / whenChanged.
        assert_eq!(
            ad_time_to_unix(Some("20190401120000.0Z".into())),
            Some(1554120000)
        );
        assert_eq!(
            ad_time_to_unix(Some("20160401120000.000Z".into())),
            Some(1459512000)
        );
        assert_eq!(
            ad_time_to_unix(Some("20251201101530Z".into())),
            Some(1764584130)
        );
        // A zone offset is honoured; a missing one means UTC.
        assert_eq!(
            ad_time_to_unix(Some("20190401140000.0+0200".into())),
            Some(1554120000)
        );
        assert_eq!(
            ad_time_to_unix(Some("20190401140000.0-02:00".into())),
            Some(1554120000 + 4 * 3600)
        );
        assert_eq!(
            ad_time_to_unix(Some("20190401120000.0".into())),
            Some(1554120000)
        );
        // ISO 8601 (other directories) and FILETIME integers still work.
        assert_eq!(
            ad_time_to_unix(Some("2019-04-01T12:00:00+00:00".into())),
            Some(1554120000)
        );
        assert_eq!(
            ad_time_to_unix(Some("132215846000000000".into())),
            Some(1577111000)
        );
        // Nothing usable.
        assert_eq!(ad_time_to_unix(None), None);
        assert_eq!(ad_time_to_unix(Some("".into())), None);
        assert_eq!(ad_time_to_unix(Some("not a time".into())), None);
        assert_eq!(ad_time_to_unix(Some("9223372036854775807".into())), None);
        assert_eq!(
            ad_time_to_unix(Some("20191301120000.0Z".into())),
            None,
            "no 13th month"
        );
    }

    #[test]
    fn duration_string_passes_through_and_skips_never() {
        assert_eq!(
            duration_string(Some("-6000000000".into())).as_deref(),
            Some("-6000000000")
        );
        assert!(duration_string(Some("0".into())).is_none());
        assert!(duration_string(Some("9223372036854775807".into())).is_none());
        assert!(duration_string(None).is_none());
    }

    #[test]
    fn well_known_rids() {
        assert_eq!(well_known_rid_name(512), Some("Domain Admins"));
        assert_eq!(well_known_rid_name(519), Some("Enterprise Admins"));
        assert_eq!(well_known_rid_name(999), None);
    }

    #[test]
    fn builtin_sids() {
        assert_eq!(
            builtin_sid_name("S-1-5-32-544"),
            Some("BUILTIN\\Administrators")
        );
        assert_eq!(builtin_sid_name("S-1-5-11"), Some("Authenticated Users"));
        assert_eq!(builtin_sid_name("S-1-2-3"), None);
    }

    #[test]
    fn sid_helpers() {
        assert_eq!(sid_rid("S-1-5-21-1-2-3-1105"), Some(1105));
        let domain = "S-1-5-21-1-2-3";
        assert!(sid_in_domain("S-1-5-21-1-2-3-1105", domain));
        assert!(!sid_in_domain("S-1-5-21-1-2-31-1105", domain));
        assert!(!sid_in_domain("S-1-5-32-544", domain));
    }

    #[test]
    fn high_value_groups() {
        let domain = "S-1-5-21-1-2-3";
        assert!(is_high_value_group("S-1-5-21-1-2-3-512", Some(domain)));
        assert!(is_high_value_group("S-1-5-21-1-2-3-519", Some(domain)));
        assert!(!is_high_value_group("S-1-5-21-1-2-3-513", Some(domain)));
        assert!(is_high_value_group("S-1-5-32-544", Some(domain)));
        assert!(is_high_value_group("S-1-5-32-551", None));
        assert!(!is_high_value_group("S-1-5-32-545", None));
    }

    #[test]
    fn principal_type_fallbacks() {
        let domain = "S-1-5-21-1-2-3";
        assert_eq!(
            principal_type_for_sid("S-1-5-21-1-2-3-513", Some(domain)),
            "Group"
        );
        assert_eq!(
            principal_type_for_sid("S-1-5-21-1-2-3-1105", Some(domain)),
            "User"
        );
        assert_eq!(
            principal_type_for_sid("S-1-5-32-544", Some(domain)),
            "Group"
        );
        assert_eq!(principal_type_for_sid("S-1-5-11", Some(domain)), "Group");
        assert_eq!(principal_type_for_sid("S-1-5-18", Some(domain)), "User");
        assert_eq!(principal_type_for_sid("S-1-5-9", None), "User");
        assert_eq!(principal_type_for_sid("S-1-5-21-9-9-9-512", None), "Group");
    }

    #[test]
    fn gplink_parsing() {
        let raw = "[LDAP://cn={6AC1786C-016F-11D2-945F-00C04fB984F9},CN=Policies,CN=System,DC=example,DC=corp;0]\
                   [LDAP://cn={0E4F9B12-2A2B-4A9B-96B2-1E4F9B1A2B3C},CN=Policies,CN=System,DC=example,DC=corp;2]\
                   [LDAP://cn={11111111-2222-3333-4444-555555555555},CN=Policies,CN=System,DC=example,DC=corp;3]";
        let links = parse_gplink(raw);
        assert_eq!(links.len(), 3);
        assert!(links[0].enabled && !links[0].enforced);
        assert_eq!(links[0].guid, "6AC1786C-016F-11D2-945F-00C04FB984F9");
        // Bit 2 is "enforced", bit 1 is "disabled": the old decoder swapped them.
        assert!(links[1].enabled && links[1].enforced);
        assert!(!links[2].enabled && links[2].enforced);
    }

    #[test]
    fn gplink_empty_string() {
        assert!(parse_gplink("").is_empty());
        assert!(parse_gplink("[]").is_empty());
        assert!(parse_gplink(" ").is_empty());
    }

    #[test]
    fn parent_dn_handles_escaped_commas() {
        assert_eq!(
            parent_dn("CN=Doe\\, John,OU=People,DC=x,DC=y").as_deref(),
            Some("OU=People,DC=x,DC=y")
        );
        assert_eq!(parent_dn("DC=x,DC=y").as_deref(), Some("DC=y"));
        assert!(parent_dn("DC=y").is_none());
    }

    #[test]
    fn trust_classification_matches_bloodhound() {
        let mut t = AdTrust {
            direction: TRUST_DIRECTION_BIDIRECTIONAL,
            attributes: TRUST_ATTRIBUTE_WITHIN_FOREST,
            ..Default::default()
        };
        t.classify();
        assert_eq!(t.type_name, "ParentChild");
        assert!(t.is_transitive && !t.sid_filtering_enabled && t.intra_forest);

        t.attributes = TRUST_ATTRIBUTE_WITHIN_FOREST | TRUST_ATTRIBUTE_QUARANTINED_DOMAIN;
        t.classify();
        assert!(t.sid_filtering_enabled);

        t.attributes = TRUST_ATTRIBUTE_FOREST_TRANSITIVE;
        t.direction = TRUST_DIRECTION_INBOUND;
        t.classify();
        assert_eq!(t.type_name, "Forest");
        assert_eq!(t.direction_name, "Inbound");
        assert!(t.is_transitive && t.sid_filtering_enabled && !t.intra_forest);

        t.attributes = TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL;
        t.classify();
        assert_eq!(t.type_name, "External");
        assert!(!t.is_transitive && t.sid_filtering_enabled);

        t.attributes = 0;
        t.direction = 0;
        t.classify();
        assert_eq!(t.type_name, "Unknown");
        assert!(t.is_transitive);
        assert_eq!(t.direction_name, "Disabled");
    }

    #[test]
    fn tgt_delegation_only_for_unfiltered_forest_trusts() {
        let mut t = AdTrust {
            attributes: TRUST_ATTRIBUTE_FOREST_TRANSITIVE,
            ..Default::default()
        };
        t.classify();
        assert_eq!(t.tgt_delegation_enabled(Some(5)), Some(true));
        assert_eq!(t.tgt_delegation_enabled(Some(6)), Some(false));
        assert_eq!(t.tgt_delegation_enabled(None), None);
        t.attributes |= TRUST_ATTRIBUTE_NO_TGT_DELEGATION;
        assert_eq!(t.tgt_delegation_enabled(Some(5)), Some(false));
    }

    #[test]
    fn uac_flag_names_cover_bits() {
        let names =
            uac_flag_names(UAC_ACCOUNTDISABLE | UAC_DONT_EXPIRE_PASSWORD | 0xFFFF_0000_0000);
        assert_eq!(names, vec!["ACCOUNTDISABLE", "DONT_EXPIRE_PASSWORD"]);
    }

    #[test]
    fn schema_map_lookups() {
        let mut schema = SchemaMap::default();
        schema
            .class_guids
            .insert("bf967aba-0de6-11d0-a285-00aa003049e2".into(), "User".into());
        schema.extended_rights.insert(
            "00299570-246d-11d0-a768-00aa006e0529".into(),
            "Reset Password".into(),
        );
        // Extended rights are keyed by their normalised GUID.
        assert_eq!(
            normalize_guid("00299570-246D-11D0-A768-00AA006E0529"),
            "00299570-246d-11d0-a768-00aa006e0529"
        );
        assert_eq!(
            schema
                .extended_rights
                .get(&normalize_guid("00299570-246D-11D0-A768-00AA006E0529"))
                .map(String::as_str),
            Some("Reset Password")
        );
        assert!(schema.attribute_guid("nope").is_none());
        // Unknown GUIDs apply when no schema was loaded, never when it was.
        assert!(
            schema.ace_applies_to_class("00000000-0000-0000-0000-000000000001", &["user".into()])
        );
        schema.loaded = true;
        assert!(
            !schema.ace_applies_to_class("00000000-0000-0000-0000-000000000001", &["user".into()])
        );
        // A sub-class inherits ACEs scoped to its parent class.
        let classes = [
            "top".to_string(),
            "person".to_string(),
            "organizationalPerson".to_string(),
            "user".to_string(),
        ];
        assert!(schema.ace_applies_to_class("BF967ABA-0DE6-11D0-A285-00AA003049E2", &classes));
        assert!(
            !schema.ace_applies_to_class("BF967ABA-0DE6-11D0-A285-00AA003049E2", &["group".into()])
        );
    }

    #[test]
    fn schema_key_normalizes_names() {
        assert_eq!(
            schema_key("msDS-KeyCredentialLink"),
            "msdskeycredentiallink"
        );
        assert_eq!(
            schema_key("ms-ds-key-credential-link"),
            "msdskeycredentiallink"
        );
        assert_eq!(schema_key("Organizational-Unit"), "organizationalunit");
    }

    #[test]
    fn eku_names() {
        assert_eq!(
            eku_name("1.3.6.1.4.1.311.20.2.1"),
            "Certificate Request Agent"
        );
        assert_eq!(eku_name("2.5.29.37.0"), "Any Purpose");
        assert_eq!(eku_name("1.9.9.9"), "");
    }

    #[test]
    fn snapshot_helpers() {
        let mut snap = AdSnapshot {
            domain: "LAB.CORP".into(),
            domain_sid: Some("S-1-5-21-1-2-3".into()),
            ..Default::default()
        };
        snap.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1105".into(),
                object_type: "User".into(),
                ..Default::default()
            },
            sam_account_name: "jdoe".into(),
            ..Default::default()
        });
        assert_eq!(
            snap.principal_display_name("S-1-5-21-1-2-3-1105"),
            "jdoe@LAB.CORP"
        );
        assert_eq!(
            snap.principal_display_name("S-1-5-21-1-2-3-512"),
            "Domain Admins"
        );
        assert_eq!(
            snap.principal_display_name("S-1-5-32-544"),
            "BUILTIN\\Administrators"
        );
        assert_eq!(
            snap.principal_display_name("S-1-5-21-9-9-9-1"),
            "S-1-5-21-9-9-9-1"
        );
        assert_eq!(snap.object_count(), 1);
        // The identifier index is rebuilt by `finalize`.
        assert!(snap.index.by_identifier.is_empty());
        crate::objects::finalize(&mut snap);
        assert_eq!(
            snap.index.by_identifier.get("S-1-5-21-1-2-3-1105"),
            Some(&"User")
        );
    }

    #[test]
    fn model_roundtrips_through_json() {
        let mut snap = AdSnapshot::default();
        snap.groups.push(AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-513".into(),
                contained_by: Some(TypedRef::new("S-1-5-21-1-2-3", "Domain")),
                ..Default::default()
            },
            sam_account_name: "Domain Users".into(),
            ..Default::default()
        });
        snap.index
            .by_identifier
            .insert("S-1-5-21-1-2-3-513".into(), "Group");
        let text = serde_json::to_string(&snap).unwrap();
        assert!(
            !text.contains("\"index\""),
            "derived lookups are not persisted: {text}"
        );
        let back: AdSnapshot = serde_json::from_str(&text).unwrap();
        assert_eq!(
            back.groups[0].base.contained_by,
            snap.groups[0].base.contained_by
        );
        assert_eq!(back.groups[0].sam_account_name, "Domain Users");
    }

    #[test]
    fn partial_json_deserializes_with_defaults() {
        // An older or hand-made export must still load.
        let back: AdSnapshot = serde_json::from_str(r#"{"domain":"X","users":[{}]}"#).unwrap();
        assert_eq!(back.users.len(), 1);
        assert_eq!(back.domain, "X");
    }
}
