//! Builders for the mock directory: names, identifiers, entries and
//! security descriptors.
//!
//! No account, SID or GUID here is real.
//!
//! ```
//! // A descriptor granting full control over a group to one account:
//! let sd = descriptor(&domain_sid(rid::DOMAIN_ADMINS), &domain_sid(rid::DOMAIN_ADMINS), false,
//!     &[Ace::allow(FULL, user_sid(4))]);
//! ```
#![allow(dead_code)]

// ━━ Names ━━

pub const DOMAIN: &str = "lab.corp";
pub const NETBIOS: &str = "LAB";
pub const BASE_DN: &str = "DC=lab,DC=corp";
pub const CONFIG_DN: &str = "CN=Configuration,DC=lab,DC=corp";
pub const SCHEMA_DN: &str = "CN=Schema,CN=Configuration,DC=lab,DC=corp";
pub const DOMAIN_SID: &str = "S-1-5-21-1-2-3";
/// SID of the child domain `CHILD.LAB.CORP`.
pub const CHILD_SID: &str = "S-1-5-21-9-9-9";
pub const CHILD_DOMAIN: &str = "CHILD.LAB.CORP";

pub const USERS_DN: &str = "CN=Users,DC=lab,DC=corp";
pub const BUILTIN_DN: &str = "CN=Builtin,DC=lab,DC=corp";
pub const SYSTEM_DN: &str = "CN=System,DC=lab,DC=corp";
pub const POLICIES_DN: &str = "CN=Policies,CN=System,DC=lab,DC=corp";
pub const FSP_DN: &str = "CN=ForeignSecurityPrincipals,DC=lab,DC=corp";
pub const DC_OU_DN: &str = "OU=Domain Controllers,DC=lab,DC=corp";
pub const SERVERS_OU_DN: &str = "OU=Servers,DC=lab,DC=corp";
pub const WORKSTATIONS_OU_DN: &str = "OU=Workstations,DC=lab,DC=corp";
pub const FLEET_OU_DN: &str = "OU=Fleet,OU=Workstations,DC=lab,DC=corp";
pub const SERVICE_OU_DN: &str = "OU=Service Accounts,DC=lab,DC=corp";
pub const ADMIN_OU_DN: &str = "OU=Admin,DC=lab,DC=corp";

// Well-known SIDs.
pub const SYSTEM_SID: &str = "S-1-5-18";
pub const SELF_SID: &str = "S-1-5-10";
pub const EVERYONE: &str = "S-1-1-0";
pub const AUTHENTICATED_USERS: &str = "S-1-5-11";
pub const ENTERPRISE_DCS: &str = "S-1-5-9";
pub const BUILTIN_ADMINS: &str = "S-1-5-32-544";
pub const BUILTIN_ACCOUNT_OPERATORS: &str = "S-1-5-32-548";
pub const BUILTIN_SERVER_OPERATORS: &str = "S-1-5-32-549";
pub const BUILTIN_BACKUP_OPERATORS: &str = "S-1-5-32-551";
pub const BUILTIN_USERS: &str = "S-1-5-32-545";
pub const PRE_WIN2K_ACCESS: &str = "S-1-5-32-554";

/// RIDs of the accounts and groups that matter beyond the generic range.
pub mod rid {
    pub const ADMINISTRATOR: u32 = 500;
    pub const KRBTGT: u32 = 502;
    pub const DOMAIN_ADMINS: u32 = 512;
    pub const DOMAIN_USERS: u32 = 513;
    pub const DOMAIN_COMPUTERS: u32 = 515;
    pub const DOMAIN_CONTROLLERS: u32 = 516;
    pub const SCHEMA_ADMINS: u32 = 518;
    pub const ENTERPRISE_ADMINS: u32 = 519;
    pub const GPO_CREATORS: u32 = 520;
    pub const DENIED_RODC: u32 = 572;
    pub const DC01: u32 = 1000;
    pub const WEB01: u32 = 1004;
    pub const SQL01: u32 = 1005;
    pub const APP01: u32 = 1006;
    pub const WKS10: u32 = 1010;
    pub const SVC_SQL: u32 = 2000;
    pub const HELPDESK: u32 = 2001;
    pub const SQL_ADMINS: u32 = 2002;
    pub const IT_OPS: u32 = 2003;
    pub const GMSA_SQL: u32 = 2010;
    pub const SVC_BACKUP: u32 = 2011;
    pub const NO_PREAUTH: u32 = 2012;
    pub const SVC_CIFS: u32 = 2013;
    pub const HDESK1: u32 = 2014;
    pub const OPS_ADMIN: u32 = 2015;
    pub const CONTRACTOR: u32 = 2016;
    pub const OLD_ADMIN: u32 = 2017;
    pub const SVC_WEB: u32 = 2018;
}

/// SID of a principal in the lab domain.
pub fn domain_sid(rid: u32) -> String {
    format!("{DOMAIN_SID}-{rid}")
}

/// The generic accounts `user0` .. `user249`: RIDs 1100-1349.
pub const GENERIC_USERS: usize = 250;

pub fn user_rid(index: usize) -> u32 {
    1100 + index as u32
}

pub fn user_sid(index: usize) -> String {
    domain_sid(user_rid(index))
}

pub fn user_name(index: usize) -> String {
    format!("user{index}")
}

pub fn user_dn(index: usize) -> String {
    format!("CN=user{index},{USERS_DN}")
}

// ━━ Times ━━

/// `2019-04-01T12:00:00Z`, as AD returns `whenCreated` (GeneralizedTime).
pub const CREATED: &str = "20190401120000.0Z";
pub const CREATED_UNIX: i64 = 1_554_120_000;
/// `2025-06-15T10:30:00Z`.
pub const CHANGED: &str = "20250615103000.0Z";
pub const CHANGED_UNIX: i64 = 1_749_983_400;
/// `2016-04-01T12:00:00Z`: the domain and its built-in accounts.
pub const DOMAIN_CREATED: &str = "20160401120000.0Z";
pub const DOMAIN_CREATED_UNIX: i64 = 1_459_512_000;

/// Seconds between the FILETIME epoch (1601) and the Unix epoch.
const FILETIME_EPOCH_DIFF: i64 = 11_644_473_600;

/// A Unix timestamp as the FILETIME string AD uses for logon times.
pub fn filetime(unix: i64) -> String {
    ((unix + FILETIME_EPOCH_DIFF) * 10_000_000).to_string()
}

/// Now minus `days`, in Unix seconds.
pub fn days_ago(days: i64) -> i64 {
    chrono::Utc::now().timestamp() - days * 86_400
}

// ━━ Identifiers ━━

/// SID in its binary form, e.g. `sid("S-1-5-21-1-2-3-512")`.
pub fn sid(text: &str) -> Vec<u8> {
    let mut parts = text.split('-');
    assert_eq!(parts.next(), Some("S"), "a SID starts with S-");
    let revision: u8 = parts.next().unwrap().parse().unwrap();
    let authority: u64 = parts.next().unwrap().parse().unwrap();
    let subauthorities: Vec<u32> = parts.map(|s| s.parse().unwrap()).collect();
    let mut out = vec![revision, subauthorities.len() as u8];
    out.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub in subauthorities {
        out.extend_from_slice(&sub.to_le_bytes());
    }
    out
}

/// GUID in its binary form: the first three fields are little-endian, as
/// AD stores `objectGUID` and `schemaIDGUID`.
pub fn guid(text: &str) -> [u8; 16] {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_digit(16).unwrap() as u8)
        .collect();
    assert_eq!(digits.len(), 32, "a GUID has 32 hex digits: {text}");
    let bytes: Vec<u8> = digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect();
    [
        bytes[3], bytes[2], bytes[1], bytes[0], bytes[5], bytes[4], bytes[7], bytes[6], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]
}

/// A reproducible GUID for the n-th object of a kind, numbered `serial`.
pub fn synthetic_guid(kind: u32, serial: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&kind.to_le_bytes());
    out[4..8].copy_from_slice(&serial.to_le_bytes());
    out[8..12].copy_from_slice(&[0x10, 0x00, 0x80, 0x00]);
    out
}

/// A reproducible GUID for an object identified by a text key such as its
/// distinguished name.
///
/// Both halves of the key's FNV-1a hash go into the GUID, so two keys of
/// the same length still get different GUIDs.
pub fn text_guid(kind: u32, key: &str) -> [u8; 16] {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.bytes().map(|b| b.to_ascii_lowercase()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&kind.to_le_bytes());
    out[4..8].copy_from_slice(&(hash as u32).to_le_bytes());
    out[8..12].copy_from_slice(&((hash >> 32) as u32).to_le_bytes());
    out
}

// ━━ Entries ━━

/// One directory entry: attribute name → raw values.
#[derive(Clone, Debug)]
pub struct DirEntry {
    pub dn: String,
    pub attrs: Vec<(&'static str, Vec<Vec<u8>>)>,
}

impl DirEntry {
    pub fn new(dn: &str) -> Self {
        Self {
            dn: dn.to_string(),
            attrs: Vec::new(),
        }
    }

    /// String values.
    pub fn text(mut self, name: &'static str, values: &[&str]) -> Self {
        self.attrs
            .push((name, values.iter().map(|v| v.as_bytes().to_vec()).collect()));
        self
    }

    /// Binary values (SIDs, GUIDs, security descriptors, certificates).
    pub fn raw(mut self, name: &'static str, values: Vec<Vec<u8>>) -> Self {
        self.attrs.push((name, values));
        self
    }

    /// `objectClass` values.
    pub fn classes(self, names: &[&str]) -> Self {
        self.text("objectClass", names)
    }

    /// Values of an attribute, by name (case-insensitive).
    pub fn attr(&self, name: &str) -> Option<&Vec<Vec<u8>>> {
        self.attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// First value of an attribute as lower-case text.
    pub fn text_value(&self, name: &str) -> Option<String> {
        Some(String::from_utf8_lossy(self.attr(name)?.first()?).to_ascii_lowercase())
    }
}

// ━━ Security descriptors ━━

pub const ALLOWED: u8 = 0x00;
pub const DENIED: u8 = 0x01;
pub const ALLOWED_OBJECT: u8 = 0x05;
pub const DENIED_OBJECT: u8 = 0x06;
/// ACE applies to child objects only.
pub const INHERIT_ONLY: u8 = 0x08;
/// ACE was inherited from a parent container.
pub const INHERITED: u8 = 0x10;
pub const OBJECT_INHERIT: u8 = 0x01;
pub const CONTAINER_INHERIT: u8 = 0x02;

/// Access masks as AD stores them in `nTSecurityDescriptor`, where the
/// generic bits are already mapped.
pub const FULL: u32 = 0x000F_01FF;
pub const GENERIC_WRITE: u32 = 0x0002_0028;
pub const READ: u32 = 0x0002_0094;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const DS_SELF: u32 = 0x0000_0008;
pub const DS_READ_PROP: u32 = 0x0000_0010;
pub const DS_WRITE_PROP: u32 = 0x0000_0020;
pub const DS_CONTROL_ACCESS: u32 = 0x0000_0100;

/// One access-control entry.
#[derive(Clone, Debug)]
pub struct Ace {
    pub ace_type: u8,
    pub flags: u8,
    pub mask: u32,
    /// GUID of an extended right, attribute or property set.
    pub object_type: Option<&'static str>,
    /// GUID of the object class an inherited ACE applies to.
    pub inherited_object_type: Option<&'static str>,
    pub trustee: String,
}

impl Ace {
    /// An allow ACE on the object as a whole.
    pub fn allow(mask: u32, trustee: impl Into<String>) -> Self {
        Self {
            ace_type: ALLOWED,
            flags: 0,
            mask,
            object_type: None,
            inherited_object_type: None,
            trustee: trustee.into(),
        }
    }

    /// An allow ACE restricted to an extended right, attribute or property
    /// set by GUID.
    pub fn allow_on(mask: u32, object_type: &'static str, trustee: impl Into<String>) -> Self {
        Self {
            ace_type: ALLOWED_OBJECT,
            object_type: Some(object_type),
            ..Self::allow(mask, trustee)
        }
    }

    /// A deny ACE restricted to a right or property by GUID.
    pub fn deny_on(mask: u32, object_type: &'static str, trustee: impl Into<String>) -> Self {
        Self {
            ace_type: DENIED_OBJECT,
            object_type: Some(object_type),
            ..Self::allow(mask, trustee)
        }
    }

    /// A deny ACE on the object as a whole.
    pub fn deny(mask: u32, trustee: impl Into<String>) -> Self {
        Self {
            ace_type: DENIED,
            ..Self::allow(mask, trustee)
        }
    }

    /// The ACE was inherited from a parent.
    pub fn inherited(mut self) -> Self {
        self.flags |= INHERITED;
        self
    }

    /// The ACE applies to child objects only.
    pub fn inherit_only(mut self) -> Self {
        self.flags |= INHERIT_ONLY;
        self
    }

    /// Child objects and containers inherit the ACE.
    pub fn inheritable(mut self) -> Self {
        self.flags |= OBJECT_INHERIT | CONTAINER_INHERIT;
        self
    }

    /// Restrict an inherited ACE to objects of a class (by class GUID).
    pub fn applying_to(mut self, class_guid: &'static str) -> Self {
        self.ace_type = ALLOWED_OBJECT;
        self.inherited_object_type = Some(class_guid);
        self
    }
}

/// Build a self-relative security descriptor: owner, group and DACL.
pub fn descriptor(owner: &str, group: &str, protected: bool, aces: &[Ace]) -> Vec<u8> {
    let owner = sid(owner);
    let group = sid(group);
    let mut encoded = Vec::with_capacity(aces.len());
    for ace in aces {
        let mut body = ace.mask.to_le_bytes().to_vec();
        if matches!(ace.ace_type, ALLOWED_OBJECT | DENIED_OBJECT) {
            let mut flags = 0u32;
            let mut guids = Vec::new();
            if let Some(value) = ace.object_type {
                flags |= 0x1;
                guids.extend_from_slice(&guid(value));
            }
            if let Some(value) = ace.inherited_object_type {
                flags |= 0x2;
                guids.extend_from_slice(&guid(value));
            }
            body.extend_from_slice(&flags.to_le_bytes());
            body.extend(guids);
        }
        body.extend_from_slice(&sid(&ace.trustee));
        encoded.push((ace.ace_type, ace.flags, body));
    }
    let acl_size = 8 + encoded
        .iter()
        .map(|(_, _, body)| 4 + body.len())
        .sum::<usize>();
    let owner_at = 20;
    let group_at = owner_at + owner.len();
    let dacl_at = group_at + group.len();
    // Control: DACL present, auto-inherited, self-relative, and optionally
    // "DACL protected".
    let control: u16 = 0x8004 | 0x0400 | if protected { 0x1000 } else { 0 };
    let mut out = Vec::with_capacity(dacl_at + acl_size);
    out.extend_from_slice(&[1, 0]);
    out.extend_from_slice(&control.to_le_bytes());
    for offset in [owner_at, group_at, 0, dacl_at] {
        out.extend_from_slice(&(offset as u32).to_le_bytes());
    }
    out.extend(owner);
    out.extend(group);
    // ACL header: revision 2, sbz1, size, ACE count, sbz2.
    out.extend_from_slice(&[2, 0]);
    out.extend_from_slice(&(acl_size as u16).to_le_bytes());
    out.extend_from_slice(&(encoded.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    for (ace_type, flags, body) in encoded {
        out.extend_from_slice(&[ace_type, flags]);
        out.extend_from_slice(&((4 + body.len()) as u16).to_le_bytes());
        out.extend(body);
    }
    out
}
