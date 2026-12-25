//! Access-control analysis.
//!
//! Parses the binary `nTSecurityDescriptor` that LDAP returns and resolves the
//! control relationships BloodHound models (`GenericAll`, `WriteDacl`,
//! `AddMember`, ...). The decision tree follows the BloodHound.py collector,
//! with two deliberate corrections: an inherited ACE restricted to a class is
//! matched against the object's whole class chain (a sub-class inherits ACEs
//! scoped to its parents), and the "DACL protected" state is read from its
//! own control bit (`SE_DACL_PROTECTED`).
//!
//! This module only reads descriptors; it never constructs or modifies one.

use crate::objects::model::{
    normalize_guid, principal_type_for_sid, sid_rid, Ace, AdBase, AdSnapshot, SchemaMap,
};

// ━━ [MS-DTYP] constants ━━

pub const ACE_ACCESS_ALLOWED: u8 = 0x00;
pub const ACE_ACCESS_DENIED: u8 = 0x01;
pub const ACE_ACCESS_ALLOWED_OBJECT: u8 = 0x05;
pub const ACE_ACCESS_DENIED_OBJECT: u8 = 0x06;

/// ACE applies to children only, not to the object itself.
pub const ACE_INHERIT_ONLY: u8 = 0x08;
/// ACE was inherited from a parent container.
pub const ACE_INHERITED: u8 = 0x10;

/// Object ACE carries an `ObjectType` GUID.
pub const ACE_OBJECT_TYPE_PRESENT: u32 = 0x1;
/// Object ACE carries an `InheritedObjectType` GUID.
pub const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x2;

/// `SE_DACL_PROTECTED` (MS-DTYP): inherited ACEs do not apply to this object.
pub const SD_DACL_PROTECTED: u16 = 0x1000;
/// `SE_DACL_PRESENT`.
pub const SD_DACL_PRESENT: u16 = 0x0004;

// Access-mask values as AD stores them (generic bits are already mapped).
// GENERIC_READ (0x00020094) and GENERIC_EXECUTE (0x00020004) yield no
// relationship: read access alone grants no control, as in BloodHound.
pub const GENERIC_WRITE: u32 = 0x0002_0028;
pub const GENERIC_ALL: u32 = 0x000F_01FF;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const DS_SELF: u32 = 0x0000_0008;
pub const DS_READ_PROP: u32 = 0x0000_0010;
pub const DS_WRITE_PROP: u32 = 0x0000_0020;
pub const DS_CONTROL_ACCESS: u32 = 0x0000_0100;

// ━━ Extended-right and property GUIDs ━━

pub const RIGHT_GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
pub const RIGHT_GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
pub const RIGHT_GET_CHANGES_IN_FILTERED_SET: &str = "89e95b76-444d-4c62-991a-0facbeda640c";
pub const RIGHT_WRITE_MEMBER: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
pub const RIGHT_USER_FORCE_CHANGE_PASSWORD: &str = "00299570-246d-11d0-a768-00aa006e0529";
pub const RIGHT_ALLOWED_TO_ACT: &str = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79";
pub const RIGHT_USER_ACCOUNT_RESTRICTIONS_SET: &str = "4c164200-20c0-11d0-a768-00aa006e0529";
pub const RIGHT_WRITE_GP_LINK: &str = "f30e3bbe-9ff0-11d1-b603-0000f80367c1";

/// Attributes whose read is reported as a LAPS-password read.
const LAPS_ATTRIBUTES: &[&str] = &[
    "msMcs-AdmPwd",
    "msLAPS-Password",
    "msLAPS-EncryptedPassword",
];

/// Extended right "Enroll" on a certificate template.
pub const RIGHT_ENROLL: &str = crate::objects::EXTENDED_RIGHT_ENROLL;
/// Extended right "Auto-enrollment" on a certificate template.
pub const RIGHT_AUTO_ENROLL: &str = crate::objects::EXTENDED_RIGHT_AUTO_ENROLL;

/// SIDs that are placeholders rather than real principals and never produce
/// relationships: Creator Owner, SYSTEM and SELF.
const IGNORED_SIDS: &[&str] = &["S-1-3-0", "S-1-5-18", "S-1-5-10"];

// ━━ Parsed descriptor ━━

/// One ACE of a discretionary or system ACL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawAce {
    pub ace_type: u8,
    pub ace_flags: u8,
    pub mask: u32,
    /// `ObjectType` GUID (lower-case); present only when the flag is set.
    pub object_type: Option<String>,
    /// `InheritedObjectType` GUID (lower-case); present only when the flag is set.
    pub inherited_object_type: Option<String>,
    pub trustee_sid: String,
}

impl RawAce {
    fn has(&self, bit: u32) -> bool {
        self.mask & bit == bit
    }

    fn object_type_is(&self, guid: &str) -> bool {
        self.object_type.as_deref() == Some(guid)
    }

    /// Right to write a specific property: the write-property bit and either
    /// the matching GUID or no GUID at all (all properties).
    fn can_write_property(&self, guid: &str) -> bool {
        self.has(DS_WRITE_PROP) && (self.object_type.is_none() || self.object_type_is(guid))
    }

    /// Right to a specific extended right: the control-access bit and either
    /// the matching GUID or no GUID (all extended rights).
    fn has_extended_right(&self, guid: &str) -> bool {
        self.has(DS_CONTROL_ACCESS) && (self.object_type.is_none() || self.object_type_is(guid))
    }
}

/// A parsed self-relative security descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityDescriptor {
    pub control: u16,
    pub owner_sid: Option<String>,
    pub group_sid: Option<String>,
    pub dacl: Vec<RawAce>,
    pub sacl: Vec<RawAce>,
    pub has_dacl: bool,
}

fn u16_at(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(off)?, *bytes.get(off + 1)?]))
}

fn u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *bytes.get(off)?,
        *bytes.get(off + 1)?,
        *bytes.get(off + 2)?,
        *bytes.get(off + 3)?,
    ]))
}

fn guid_at(bytes: &[u8], off: usize) -> Option<String> {
    crate::objects::model::guid_to_string(bytes.get(off..off + 16)?)
}

fn read_sid(bytes: &[u8], off: usize) -> Option<String> {
    crate::objects::model::sid_to_string(bytes.get(off..)?)
}

/// Read an ACL: revision u8, sbz1 u8, size u16, ace_count u16, sbz2 u16, ACEs.
fn read_acl(bytes: &[u8], off: usize) -> Option<Vec<RawAce>> {
    let count = u16_at(bytes, off + 4)? as usize;
    let mut pos = off + 8;
    let mut aces = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let ace_type = *bytes.get(pos)?;
        let ace_flags = *bytes.get(pos + 1)?;
        let ace_size = u16_at(bytes, pos + 2)? as usize;
        if ace_size < 8 {
            return None;
        }
        let body = bytes.get(pos + 4..pos + ace_size)?;
        let mask = u32_at(body, 0)?;
        // ACCESS_ALLOWED_OBJECT_ACE: mask, flags, [ObjectType], [InheritedObjectType], SID.
        // Every field is 4-byte aligned, so the SID starts right after the GUIDs.
        let (object_type, inherited_object_type, sid_at) = if matches!(
            ace_type,
            ACE_ACCESS_ALLOWED_OBJECT | ACE_ACCESS_DENIED_OBJECT
        ) {
            let flags = u32_at(body, 4)?;
            let mut cursor = 8;
            let mut object_type = None;
            if flags & ACE_OBJECT_TYPE_PRESENT != 0 {
                object_type = Some(normalize_guid(&guid_at(body, cursor)?));
                cursor += 16;
            }
            let mut inherited_object_type = None;
            if flags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0 {
                inherited_object_type = Some(normalize_guid(&guid_at(body, cursor)?));
                cursor += 16;
            }
            (object_type, inherited_object_type, cursor)
        } else {
            (None, None, 4)
        };
        aces.push(RawAce {
            ace_type,
            ace_flags,
            mask,
            object_type,
            inherited_object_type,
            trustee_sid: read_sid(body, sid_at)?,
        });
        pos += ace_size;
    }
    Some(aces)
}

/// Parse a self-relative security descriptor.
///
/// Layout: revision u8, sbz1 u8, control u16, then u32 offsets from the start
/// of the descriptor to the owner SID, group SID, SACL and DACL (0 = absent).
pub fn parse_security_descriptor(bytes: &[u8]) -> Option<SecurityDescriptor> {
    if bytes.len() < 20 || bytes[0] != 1 {
        return None;
    }
    let control = u16_at(bytes, 2)?;
    let owner = u32_at(bytes, 4)? as usize;
    let group = u32_at(bytes, 8)? as usize;
    let sacl = u32_at(bytes, 12)? as usize;
    let dacl = u32_at(bytes, 16)? as usize;
    let mut sd = SecurityDescriptor {
        control,
        owner_sid: None,
        group_sid: None,
        dacl: Vec::new(),
        sacl: Vec::new(),
        has_dacl: false,
    };
    if owner != 0 {
        sd.owner_sid = Some(read_sid(bytes, owner)?);
    }
    if group != 0 {
        sd.group_sid = Some(read_sid(bytes, group)?);
    }
    if sacl != 0 {
        sd.sacl = read_acl(bytes, sacl)?;
    }
    // A DACL is only present when the control bit says so and the offset is set.
    if dacl != 0 && control & SD_DACL_PRESENT != 0 {
        sd.dacl = read_acl(bytes, dacl)?;
        sd.has_dacl = true;
    }
    Some(sd)
}

/// True when the descriptor's DACL is protected from inheritance.
pub fn is_dacl_protected(sd: &SecurityDescriptor) -> bool {
    sd.control & SD_DACL_PROTECTED != 0
}

/// Trustees of "allow" ACEs on the object itself (not inherit-only ACEs).
/// Used for `msDS-AllowedToActOnBehalfOfOtherIdentity` and
/// `msDS-GroupMSAMembership`, which are descriptors naming principals.
pub fn allowed_trustees(sd: &SecurityDescriptor) -> Vec<String> {
    sd.dacl
        .iter()
        .filter(|ace| {
            matches!(ace.ace_type, ACE_ACCESS_ALLOWED | ACE_ACCESS_ALLOWED_OBJECT)
                && (ace.ace_flags & ACE_INHERIT_ONLY == 0)
        })
        .map(|ace| ace.trustee_sid.clone())
        .collect()
}

// ━━ Relationships ━━

/// The kind of object a descriptor belongs to. Drives which rights are
/// reported, exactly as in the BloodHound collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryType {
    User,
    Group,
    Computer,
    Domain,
    Ou,
    Gpo,
    Container,
    CertTemplate,
}

/// One resolved control relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relation {
    pub right_name: &'static str,
    pub principal_sid: String,
    pub is_inherited: bool,
}

fn is_ignored(sid: &str) -> bool {
    IGNORED_SIDS.contains(&sid)
}

/// The owner when it is a real principal (Creator Owner and SYSTEM are not).
pub fn owner_principal(sd: &SecurityDescriptor) -> Option<String> {
    sd.owner_sid.clone().filter(|sid| !is_ignored(sid))
}

fn ends_with_rid(sid: &str, rid: u32) -> bool {
    sid_rid(sid) == Some(rid)
}

/// Resolve the control relationships a descriptor grants on an object of
/// `kind` with the class chain `classes`.
pub fn resolve_relations(
    kind: EntryType,
    classes: &[String],
    sd: &SecurityDescriptor,
    schema: &SchemaMap,
    has_laps: bool,
) -> Vec<Relation> {
    let mut out = Vec::new();
    let applies = |guid: &str| schema.ace_applies_to_class(guid, classes);
    let is_attr = |guid: &str, name: &str| schema.is_attribute(guid, name);

    for ace in &sd.dacl {
        if !matches!(ace.ace_type, ACE_ACCESS_ALLOWED_OBJECT | ACE_ACCESS_ALLOWED) {
            continue;
        }
        if is_ignored(&ace.trustee_sid) {
            continue;
        }
        let inherited = ace.ace_flags & ACE_INHERITED != 0;
        if !inherited && ace.ace_flags & ACE_INHERIT_ONLY != 0 {
            // Set on this object but meant for children only.
            continue;
        }
        let object_type = ace.object_type.as_deref().map(normalize_guid);
        let object_type = object_type.as_deref();

        if ace.ace_type == ACE_ACCESS_ALLOWED_OBJECT {
            if inherited {
                if let Some(guid) = &ace.inherited_object_type {
                    if !applies(guid) {
                        continue;
                    }
                }
            }
            let mut push = |right: &'static str| {
                out.push(Relation {
                    right_name: right,
                    principal_sid: ace.trustee_sid.clone(),
                    is_inherited: inherited,
                });
            };

            // Generic rights first; an object-type restriction that does not
            // apply to this object rules out the whole ACE.
            if ace.has(GENERIC_ALL)
                || ace.has(WRITE_DAC)
                || ace.has(WRITE_OWNER)
                || ace.has(GENERIC_WRITE)
            {
                if let Some(guid) = object_type {
                    if !applies(guid) {
                        // A generic right scoped to a property other than the
                        // object's class is not a generic right on the object.
                        // Full control on a LAPS password property is the one
                        // case worth reporting: it is a password read.
                        let laps_read = kind == EntryType::Computer
                            && has_laps
                            && ace.has(GENERIC_ALL)
                            && LAPS_ATTRIBUTES.iter().any(|attr| is_attr(guid, attr));
                        if laps_read {
                            push("ReadLAPSPassword");
                        }
                        continue;
                    }
                }
                if ace.has(GENERIC_ALL) {
                    // Includes every other right.
                    push("GenericAll");
                    continue;
                }
                if ace.has(GENERIC_WRITE) {
                    push("GenericWrite");
                    // Domain and computer objects may also carry the
                    // specific rights checked below.
                    if !matches!(kind, EntryType::Domain | EntryType::Computer) {
                        continue;
                    }
                }
                if ace.has(WRITE_DAC) {
                    push("WriteDacl");
                }
                if ace.has(WRITE_OWNER) {
                    push("WriteOwner");
                }
            }

            // Property writes. The right to write every property is a write
            // relationship on the object; on a certificate template that is
            // what ESC4 is about.
            if ace.has(DS_WRITE_PROP) {
                if matches!(
                    kind,
                    EntryType::User
                        | EntryType::Group
                        | EntryType::Computer
                        | EntryType::Gpo
                        | EntryType::Ou
                        | EntryType::CertTemplate
                ) && object_type.is_none()
                {
                    push("GenericWrite");
                }
                if kind == EntryType::Group && ace.can_write_property(RIGHT_WRITE_MEMBER) {
                    push("AddMember");
                }
                if kind == EntryType::Computer && ace.can_write_property(RIGHT_ALLOWED_TO_ACT) {
                    push("AddAllowedToAct");
                }
                // Account restrictions on Domain Admins are not reported.
                if matches!(kind, EntryType::Computer | EntryType::User)
                    && ace.can_write_property(RIGHT_USER_ACCOUNT_RESTRICTIONS_SET)
                    && !ends_with_rid(&ace.trustee_sid, 512)
                {
                    push("WriteAccountRestrictions");
                }
                if kind == EntryType::Ou && ace.can_write_property(RIGHT_WRITE_GP_LINK) {
                    push("WriteGPLink");
                }
                if let Some(guid) = object_type {
                    if matches!(kind, EntryType::User | EntryType::Computer) {
                        if is_attr(guid, "msDS-KeyCredentialLink") {
                            push("AddKeyCredentialLink");
                        }
                        if is_attr(guid, "servicePrincipalName") {
                            push("WriteSPN");
                        }
                    }
                }
            } else if ace.has(DS_SELF)
                && kind == EntryType::Group
                && ace.object_type_is(RIGHT_WRITE_MEMBER)
            {
                push("AddSelf");
            }

            // Property reads (LAPS).
            let laps_read = kind == EntryType::Computer
                && has_laps
                && object_type
                    .is_some_and(|guid| LAPS_ATTRIBUTES.iter().any(|attr| is_attr(guid, attr)));
            if ace.has(DS_READ_PROP) && ace.has(DS_CONTROL_ACCESS) && laps_read {
                push("ReadLAPSPassword");
            }

            // Extended rights.
            if ace.has(DS_CONTROL_ACCESS) {
                if object_type.is_none()
                    && matches!(
                        kind,
                        EntryType::User | EntryType::Domain | EntryType::Computer
                    )
                {
                    push("AllExtendedRights");
                }
                if kind == EntryType::Domain {
                    if ace.has_extended_right(RIGHT_GET_CHANGES) {
                        push("GetChanges");
                    }
                    if ace.has_extended_right(RIGHT_GET_CHANGES_ALL) {
                        push("GetChangesAll");
                    }
                    if ace.has_extended_right(RIGHT_GET_CHANGES_IN_FILTERED_SET) {
                        push("GetChangesInFilteredSet");
                    }
                }
                if matches!(kind, EntryType::User | EntryType::Computer)
                    && ace.has_extended_right(RIGHT_USER_FORCE_CHANGE_PASSWORD)
                {
                    push("ForceChangePassword");
                }
            }
        } else {
            let mut push = |right: &'static str| {
                out.push(Relation {
                    right_name: right,
                    principal_sid: ace.trustee_sid.clone(),
                    is_inherited: inherited,
                });
            };
            if ace.has(GENERIC_ALL) {
                // Includes every other right.
                push("GenericAll");
                continue;
            }
            // The generic-write mask holds the right to write every property,
            // on objects of every kind; the bare property-write bit counts
            // for the kinds it is reported for.
            let writes_properties = matches!(
                kind,
                EntryType::User
                    | EntryType::Group
                    | EntryType::Computer
                    | EntryType::Gpo
                    | EntryType::Ou
                    | EntryType::CertTemplate
            );
            if ace.has(GENERIC_WRITE) || (ace.has(DS_WRITE_PROP) && writes_properties) {
                push("GenericWrite");
            }
            if ace.has(WRITE_OWNER) {
                push("WriteOwner");
            }
            if ace.has(DS_CONTROL_ACCESS) && matches!(kind, EntryType::User | EntryType::Domain) {
                push("AllExtendedRights");
            }
            if ace.has(DS_CONTROL_ACCESS)
                && kind == EntryType::Computer
                && ace.trustee_sid != "S-1-5-32-544"
                && !ends_with_rid(&ace.trustee_sid, 512)
            {
                push("AllExtendedRights");
            }
            if ace.has(WRITE_DAC) {
                push("WriteDacl");
            }
            if ace.has(DS_SELF)
                && kind == EntryType::Group
                && ace.trustee_sid != "S-1-5-32-544"
                && !ends_with_rid(&ace.trustee_sid, 512)
                && !ends_with_rid(&ace.trustee_sid, 519)
            {
                push("AddSelf");
            }
        }
    }
    out
}

/// Principals holding the Enroll / Auto-enroll extended right on a
/// certificate template, as `(SID, right)`.
pub fn enrollment_rights(sd: &SecurityDescriptor) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for ace in &sd.dacl {
        if !matches!(ace.ace_type, ACE_ACCESS_ALLOWED_OBJECT | ACE_ACCESS_ALLOWED)
            || is_ignored(&ace.trustee_sid)
            || ace.ace_flags & ACE_INHERIT_ONLY != 0
            || !ace.has(DS_CONTROL_ACCESS)
        {
            continue;
        }
        match ace.object_type.as_deref() {
            // No GUID: every extended right, including enrollment.
            None => out.push((ace.trustee_sid.clone(), "Enroll".to_string())),
            Some(guid) => {
                if normalize_guid(guid) == RIGHT_ENROLL {
                    out.push((ace.trustee_sid.clone(), "Enroll".to_string()));
                } else if normalize_guid(guid) == RIGHT_AUTO_ENROLL {
                    out.push((ace.trustee_sid.clone(), "AutoEnroll".to_string()));
                }
            }
        }
    }
    out
}

// ━━ Whole-snapshot analysis ━━

/// Result of analysing every collected security descriptor.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AnalysisSummary {
    /// Descriptors parsed.
    pub descriptors: usize,
    /// DNs whose descriptor could not be parsed.
    pub unparsable: Vec<String>,
    /// Relationships resolved, including ownership.
    pub relationships: usize,
    /// Number of objects with a protected DACL.
    pub protected: usize,
    /// Deny ACEs seen. They are parsed but not evaluated (as in
    /// BloodHound.py): a deny ACE can neutralise an allow relationship.
    pub denied: usize,
}

/// Parse the descriptor of one object and store ownership and relationships
/// on it. Returns enrollment rights when `kind` is a certificate template.
fn resolve_object(
    base: &mut AdBase,
    kind: EntryType,
    has_laps: bool,
    schema: &SchemaMap,
    type_of: &impl Fn(&str) -> String,
    summary: &mut AnalysisSummary,
) -> Vec<(String, String)> {
    let Some(bytes) = base.security_descriptor.take() else {
        return Vec::new();
    };
    let Some(sd) = parse_security_descriptor(&bytes) else {
        summary.unparsable.push(base.distinguished_name.clone());
        return Vec::new();
    };
    summary.descriptors += 1;
    summary.denied += sd
        .dacl
        .iter()
        .filter(|ace| matches!(ace.ace_type, ACE_ACCESS_DENIED | ACE_ACCESS_DENIED_OBJECT))
        .count();
    base.has_security_descriptor = true;
    base.is_acl_protected = is_dacl_protected(&sd);
    summary.protected += usize::from(base.is_acl_protected);
    base.owner_sid = sd.owner_sid.clone();
    base.aces.clear();
    if let Some(owner) = owner_principal(&sd) {
        base.aces.push(Ace {
            principal_type: type_of(&owner),
            principal_sid: owner,
            right_name: "Owns".to_string(),
            is_inherited: false,
        });
    }
    for rel in resolve_relations(kind, &base.object_classes, &sd, schema, has_laps) {
        base.aces.push(Ace {
            principal_type: type_of(&rel.principal_sid),
            principal_sid: rel.principal_sid,
            right_name: rel.right_name.to_string(),
            is_inherited: rel.is_inherited,
        });
    }
    summary.relationships += base.aces.len();
    if kind == EntryType::CertTemplate {
        enrollment_rights(&sd)
    } else {
        Vec::new()
    }
}

/// Resolve ownership and access-control relationships for every object in the
/// snapshot that carries a security descriptor. Needs
/// [`crate::objects::finalize`] to have run (for principal types).
pub fn analyze(snapshot: &mut AdSnapshot) -> AnalysisSummary {
    let schema = std::mem::take(&mut snapshot.schema);
    let index = std::mem::take(&mut snapshot.index);
    let domain_sid = snapshot.domain_sid.clone();
    let type_of = |sid: &str| -> String {
        index
            .object_type(sid)
            .map(str::to_string)
            .unwrap_or_else(|| principal_type_for_sid(sid, domain_sid.as_deref()).to_string())
    };
    let mut summary = AnalysisSummary::default();
    for user in &mut snapshot.users {
        resolve_object(
            &mut user.base,
            EntryType::User,
            false,
            &schema,
            &type_of,
            &mut summary,
        );
        // Who can read a managed service account's password.
        for reader in &user.gmsa_readers {
            user.base.aces.push(Ace {
                principal_type: type_of(&reader.object_identifier),
                principal_sid: reader.object_identifier.clone(),
                right_name: "ReadGMSAPassword".to_string(),
                is_inherited: false,
            });
            summary.relationships += 1;
        }
    }
    for group in &mut snapshot.groups {
        resolve_object(
            &mut group.base,
            EntryType::Group,
            false,
            &schema,
            &type_of,
            &mut summary,
        );
    }
    for computer in &mut snapshot.computers {
        let laps = computer.has_laps;
        resolve_object(
            &mut computer.base,
            EntryType::Computer,
            laps,
            &schema,
            &type_of,
            &mut summary,
        );
    }
    for ou in &mut snapshot.ous {
        resolve_object(
            &mut ou.base,
            EntryType::Ou,
            false,
            &schema,
            &type_of,
            &mut summary,
        );
    }
    for gpo in &mut snapshot.gpos {
        resolve_object(
            &mut gpo.base,
            EntryType::Gpo,
            false,
            &schema,
            &type_of,
            &mut summary,
        );
    }
    for container in &mut snapshot.containers {
        resolve_object(
            &mut container.base,
            EntryType::Container,
            false,
            &schema,
            &type_of,
            &mut summary,
        );
    }
    for domain in &mut snapshot.domains {
        resolve_object(
            &mut domain.base,
            EntryType::Domain,
            false,
            &schema,
            &type_of,
            &mut summary,
        );
    }
    for ca in &mut snapshot.cas {
        resolve_object(
            &mut ca.base,
            EntryType::Container,
            false,
            &schema,
            &type_of,
            &mut summary,
        );
    }
    // Templates: resolve, then name the principals (the naming pass reads the
    // whole snapshot, so it runs after the mutable pass).
    let mut template_rights = Vec::new();
    for template in &mut snapshot.templates {
        template_rights.push(resolve_object(
            &mut template.base,
            EntryType::CertTemplate,
            false,
            &schema,
            &type_of,
            &mut summary,
        ));
    }
    let named: Vec<Vec<crate::objects::model::EnrollmentRight>> = template_rights
        .into_iter()
        .map(|rights| {
            rights
                .into_iter()
                .map(|(sid, right)| crate::objects::model::EnrollmentRight {
                    principal_name: snapshot.principal_display_name(&sid),
                    principal_sid: sid,
                    right,
                })
                .collect()
        })
        .collect();
    for (template, rights) in std::iter::zip(&mut snapshot.templates, named) {
        template.enrollment_rights = rights;
    }
    snapshot.schema = schema;
    snapshot.index = index;
    summary
}

// ━━ BloodHound identifier helpers ━━

/// BloodHound namespaces SIDs that do not belong to the collected domain with
/// the name of the domain they belong to (`TESTLAB.LOCAL-S-1-5-32-544`).
/// Well-known SIDs use the collected domain; SIDs from trusted domains use
/// the trust partner's name when it is known; unknown foreign SIDs stay bare.
pub fn bloodhound_sid(
    sid: &str,
    domain: &str,
    domain_sid: Option<&str>,
    trust_domains: &std::collections::BTreeMap<String, String>,
) -> String {
    match domain_sid {
        Some(own) => {
            let own = own.trim_end_matches('-');
            if sid == own || sid.starts_with(&format!("{}-", own)) {
                return sid.to_string();
            }
            if let Some((prefix, _)) = sid.rsplit_once('-') {
                if let Some(name) = trust_domains.get(prefix) {
                    return format!("{}-{}", name, sid);
                }
            }
            format!("{}-{}", domain, sid)
        }
        // Without a domain SID nothing can be said about the namespace.
        None => sid.to_string(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Control bits of a descriptor that do not mean "protected".
    const SD_DACL_AUTO_INHERITED: u16 = 0x0400;
    const SD_SACL_PRESENT: u16 = 0x0010;
    const SD_SACL_AUTO_INHERITED: u16 = 0x0800;
    const SE_SELF_RELATIVE: u16 = 0x8000;

    /// Serialize a SID string to its binary form.
    pub(crate) fn sid_bytes(sid: &str) -> Vec<u8> {
        let parts: Vec<&str> = sid.split('-').collect();
        assert!(parts.len() >= 3 && parts[0] == "S" && parts[1] == "1");
        let authority: u64 = parts[2].parse().unwrap();
        let mut b = vec![1u8, (parts.len() - 3) as u8];
        b.extend_from_slice(&authority.to_be_bytes()[2..]);
        for sub in &parts[3..] {
            b.extend_from_slice(&sub.parse::<u32>().unwrap().to_le_bytes());
        }
        b
    }

    fn guid_bytes(guid: &str) -> [u8; 16] {
        let hex: String = guid.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let v: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut out = [0u8; 16];
        // data1, data2 and data3 are stored little-endian.
        out[0..4].copy_from_slice(&[v[3], v[2], v[1], v[0]]);
        out[4..6].copy_from_slice(&[v[5], v[4]]);
        out[6..8].copy_from_slice(&[v[7], v[6]]);
        out[8..16].copy_from_slice(&v[8..16]);
        out
    }

    /// A raw access entry for [`build_sd`]:
    /// (type, flags, mask, trustee, object GUID, inherited object GUID).
    type RawAce<'a> = (u8, u8, u32, &'a str, Option<&'a str>, Option<&'a str>);

    /// Build a self-relative security descriptor for tests.
    pub(crate) fn build_sd(owner: &str, aces: &[RawAce]) -> Vec<u8> {
        let mut dacl = Vec::new();
        for (ace_type, flags, mask, trustee, object, inherited) in aces {
            let mut ace = vec![*ace_type, *flags, 0, 0];
            ace.extend_from_slice(&mask.to_le_bytes());
            if matches!(
                *ace_type,
                ACE_ACCESS_ALLOWED_OBJECT | ACE_ACCESS_DENIED_OBJECT
            ) {
                let mut object_flags = 0u32;
                if object.is_some() {
                    object_flags |= ACE_OBJECT_TYPE_PRESENT;
                }
                if inherited.is_some() {
                    object_flags |= ACE_INHERITED_OBJECT_TYPE_PRESENT;
                }
                ace.extend_from_slice(&object_flags.to_le_bytes());
                if let Some(g) = object {
                    ace.extend_from_slice(&guid_bytes(g));
                }
                if let Some(g) = inherited {
                    ace.extend_from_slice(&guid_bytes(g));
                }
            }
            ace.extend_from_slice(&sid_bytes(trustee));
            let size = (ace.len()) as u16;
            ace[2..4].copy_from_slice(&size.to_le_bytes());
            dacl.extend(ace);
        }
        let acl_size = (8 + dacl.len()) as u16;
        let mut acl = vec![2, 0, 0, 0, aces.len() as u8, 0, 0, 0];
        acl[2..4].copy_from_slice(&acl_size.to_le_bytes());
        acl.extend(dacl);

        let owner = sid_bytes(owner);
        let mut out = vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        // SE_DACL_PRESENT | SE_DACL_AUTO_INHERITED | SE_SELF_RELATIVE: the
        // control word of an ordinary, unprotected object.
        let control: u16 = SD_DACL_PRESENT | SD_DACL_AUTO_INHERITED | SE_SELF_RELATIVE;
        out[2..4].copy_from_slice(&control.to_le_bytes());
        let owner_off = 20u32;
        let dacl_off = (20 + owner.len()) as u32;
        out[4..8].copy_from_slice(&owner_off.to_le_bytes());
        out[16..20].copy_from_slice(&dacl_off.to_le_bytes());
        out.extend(owner);
        out.extend(acl);
        out
    }

    fn schema() -> SchemaMap {
        let mut s = SchemaMap {
            loaded: true,
            ..Default::default()
        };
        s.class_by_name.insert("user".into(), USER_CLASS.into());
        s.class_guids.insert(USER_CLASS.into(), "User".into());
        s.class_guids
            .insert(COMPUTER_CLASS.into(), "Computer".into());
        s.attribute_by_name
            .insert("msdskeycredentiallink".into(), KEY_CRED.into());
        s.attribute_by_name
            .insert("msmcsadmpwd".into(), LAPS_ATTR.into());
        s.attribute_by_name
            .insert("mslapspassword".into(), LAPS2_ATTR.into());
        s
    }

    const USER_CLASS: &str = "bf967aba-0de6-11d0-a285-00aa003049e2";
    const COMPUTER_CLASS: &str = "bf967a86-0de6-11d0-a285-00aa003049e2";
    const KEY_CRED: &str = "5d4a4b7f-8f2a-4b9f-9d3e-3f7b6a2c1e0f";
    const LAPS_ATTR: &str = "00000000-0000-0000-0000-000000000001";
    const LAPS2_ATTR: &str = "00000000-0000-0000-0000-000000000002";
    const DA: &str = "S-1-5-21-1-2-3-512";
    const USER: &str = "S-1-5-21-1-2-3-1105";
    const EA: &str = "S-1-5-21-9-9-9-519";

    fn user_classes() -> Vec<String> {
        ["top", "person", "organizationalPerson", "user"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    fn rights(
        sd: &SecurityDescriptor,
        kind: EntryType,
        classes: &[String],
        laps: bool,
    ) -> Vec<String> {
        resolve_relations(kind, classes, sd, &schema(), laps)
            .into_iter()
            .map(|r| format!("{}:{}:{}", r.principal_sid, r.right_name, r.is_inherited))
            .collect()
    }

    #[test]
    fn parse_sd_owner_and_single_ace() {
        let bytes = build_sd(DA, &[(0x00, 0x00, 0x00020028, USER, None, None)]);
        let sd = parse_security_descriptor(&bytes).unwrap();
        assert_eq!(sd.owner_sid.as_deref(), Some(DA));
        assert!(sd.has_dacl);
        assert_eq!(sd.dacl.len(), 1);
        assert_eq!(sd.dacl[0].trustee_sid, USER);
        assert_eq!(sd.dacl[0].mask, 0x00020028);
        assert_eq!(sd.dacl[0].ace_type, ACE_ACCESS_ALLOWED);
        assert!(!is_dacl_protected(&sd));
    }

    #[test]
    fn parse_object_ace_with_both_guids() {
        // ACCESS_ALLOWED_OBJECT_ACE: ObjectType + InheritedObjectType, so the
        // SID must be read after both GUIDs (the old parser guessed its offset).
        let bytes = build_sd(
            DA,
            &[(0x05, 0x00, 0x20, USER, Some(KEY_CRED), Some(USER_CLASS))],
        );
        let sd = parse_security_descriptor(&bytes).unwrap();
        assert_eq!(sd.dacl[0].trustee_sid, USER);
        assert_eq!(sd.dacl[0].object_type.as_deref(), Some(KEY_CRED));
        assert_eq!(
            sd.dacl[0].inherited_object_type.as_deref(),
            Some(USER_CLASS)
        );
    }

    #[test]
    fn parse_object_ace_with_one_guid() {
        let bytes = build_sd(DA, &[(0x05, 0x10, 0x100, EA, None, Some(USER_CLASS))]);
        let sd = parse_security_descriptor(&bytes).unwrap();
        assert_eq!(sd.dacl[0].trustee_sid, EA);
        assert!(sd.dacl[0].object_type.is_none());
        assert_eq!(sd.dacl[0].ace_flags & ACE_INHERITED, ACE_INHERITED);
    }

    #[test]
    fn parse_sd_multiple_aces_with_flags() {
        let bytes = build_sd(
            DA,
            &[
                (0x00, 0x10, 0x000F01FF, EA, None, None),
                (0x05, 0x00, 0x20, DA, Some(KEY_CRED), None),
                (0x01, 0x00, 0x20, USER, None, None),
            ],
        );
        let sd = parse_security_descriptor(&bytes).unwrap();
        assert_eq!(sd.dacl.len(), 3);
        assert_eq!(sd.dacl[0].ace_flags, ACE_INHERITED);
        assert_eq!(sd.dacl[2].ace_type, ACE_ACCESS_DENIED);
    }

    #[test]
    fn parse_sd_short_input_rejected() {
        let bytes = build_sd(DA, &[(0x00, 0x00, GENERIC_ALL, USER, None, None)]);
        for len in [0, 5, 19, 20, 24, bytes.len() - 1] {
            assert!(
                parse_security_descriptor(&bytes[..len]).is_none(),
                "len {}",
                len
            );
        }
        // Wrong revision.
        let mut bad = bytes.clone();
        bad[0] = 2;
        assert!(parse_security_descriptor(&bad).is_none());
        // DACL offset pointing past the end.
        let mut bad = bytes.clone();
        bad[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_security_descriptor(&bad).is_none());
        // ACE size smaller than its own header (the first ACE starts 8 bytes
        // after the ACL, its size field is at offset 2 of the ACE).
        let mut bad = bytes.clone();
        let acl = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        bad[acl + 10..acl + 12].copy_from_slice(&1u16.to_le_bytes());
        assert!(parse_security_descriptor(&bad).is_none());
        // An ACE count larger than the ACEs present.
        let mut bad = bytes.clone();
        let acl = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        bad[acl + 4] = 9;
        assert!(parse_security_descriptor(&bad).is_none());
    }

    #[test]
    fn protected_dacl_flag() {
        let bytes = build_sd(DA, &[]);
        let mut protected = bytes.clone();
        let control = u16::from_le_bytes([protected[2], protected[3]]) | SD_DACL_PROTECTED;
        protected[2..4].copy_from_slice(&control.to_le_bytes());
        assert!(is_dacl_protected(
            &parse_security_descriptor(&protected).unwrap()
        ));
        // DACL auto-inherited (0x0400), set on nearly every ordinary
        // object, is *not* protection.
        let plain = parse_security_descriptor(&bytes).unwrap();
        assert!(plain.control & SD_DACL_AUTO_INHERITED != 0);
        assert!(!is_dacl_protected(&plain));
        // A typical domain controller answer: self-relative, both ACLs
        // present and auto-inherited, nothing protected.
        let typical = build_sd(DA, &[]);
        let control = SD_DACL_PRESENT
            | SD_SACL_PRESENT
            | SD_DACL_AUTO_INHERITED
            | SD_SACL_AUTO_INHERITED
            | SE_SELF_RELATIVE;
        let typical = {
            let mut typical = typical;
            typical[2..4].copy_from_slice(&control.to_le_bytes());
            typical
        };
        assert!(!is_dacl_protected(
            &parse_security_descriptor(&typical).unwrap()
        ));
    }

    #[test]
    fn allowed_trustees_skips_inherit_only_and_denies() {
        let bytes = build_sd(
            DA,
            &[
                (0x00, 0x00, 0x100, USER, None, None),
                (0x00, 0x08, 0x100, DA, None, None),
                (0x01, 0x00, 0x100, EA, None, None),
            ],
        );
        let sd = parse_security_descriptor(&bytes).unwrap();
        assert_eq!(allowed_trustees(&sd), vec![USER.to_string()]);
    }

    #[test]
    fn generic_all_and_generic_write_on_plain_ace() {
        let classes = user_classes();
        let sd =
            parse_security_descriptor(&build_sd(DA, &[(0x00, 0x00, GENERIC_ALL, EA, None, None)]))
                .unwrap();
        assert_eq!(
            rights(&sd, EntryType::User, &classes, false),
            vec![format!("{}:GenericAll:false", EA)]
        );
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x00, 0x10, GENERIC_WRITE, EA, None, None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::User, &classes, false),
            vec![format!("{}:GenericWrite:true", EA)]
        );
    }

    #[test]
    fn write_dacl_and_write_owner_reported_together() {
        let classes = user_classes();
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x00, 0x00, WRITE_DAC | WRITE_OWNER, EA, None, None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::User, &classes, false),
            vec![
                format!("{}:WriteOwner:false", EA),
                format!("{}:WriteDacl:false", EA)
            ]
        );
    }

    #[test]
    fn inherit_only_ace_is_skipped_but_inherited_one_counts() {
        let classes = user_classes();
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x00, ACE_INHERIT_ONLY, GENERIC_ALL, EA, None, None)],
        ))
        .unwrap();
        assert!(rights(&sd, EntryType::User, &classes, false).is_empty());
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x00,
                ACE_INHERIT_ONLY | ACE_INHERITED,
                GENERIC_ALL,
                EA,
                None,
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::User, &classes, false),
            vec![format!("{}:GenericAll:true", EA)]
        );
    }

    #[test]
    fn inherited_ace_scoped_to_another_class_does_not_apply() {
        let classes = user_classes();
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                ACE_INHERITED,
                GENERIC_ALL,
                EA,
                None,
                Some(COMPUTER_CLASS),
            )],
        ))
        .unwrap();
        assert!(rights(&sd, EntryType::User, &classes, false).is_empty());
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x05, ACE_INHERITED, GENERIC_ALL, EA, None, Some(USER_CLASS))],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::User, &classes, false),
            vec![format!("{}:GenericAll:true", EA)]
        );
    }

    #[test]
    fn add_member_on_group_and_add_self() {
        let classes = vec!["top".to_string(), "group".to_string()];
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_WRITE_PROP,
                USER,
                Some(RIGHT_WRITE_MEMBER),
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Group, &classes, false),
            vec![format!("{}:AddMember:false", USER)]
        );
        // Self-membership: DS_SELF on the member property. On an object ACE
        // this is reported for Domain Admins too (BloodHound.py does the same).
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x05, 0x00, DS_SELF, USER, Some(RIGHT_WRITE_MEMBER), None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Group, &classes, false),
            vec![format!("{}:AddSelf:false", USER)]
        );
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x05, 0x00, DS_SELF, DA, Some(RIGHT_WRITE_MEMBER), None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Group, &classes, false),
            vec![format!("{}:AddSelf:false", DA)]
        );
        // Write-property on the member property with no GUID covers all properties.
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x05, 0x00, DS_WRITE_PROP, USER, None, None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Group, &classes, false),
            vec![
                format!("{}:GenericWrite:false", USER),
                format!("{}:AddMember:false", USER)
            ]
        );
    }

    #[test]
    fn domain_replication_rights() {
        let classes = vec![
            "top".to_string(),
            "domain".to_string(),
            "domainDNS".to_string(),
        ];
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_CONTROL_ACCESS,
                EA,
                Some(RIGHT_GET_CHANGES),
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Domain, &classes, false),
            vec![format!("{}:GetChanges:false", EA)]
        );
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_CONTROL_ACCESS,
                EA,
                Some(RIGHT_GET_CHANGES_ALL),
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Domain, &classes, false),
            vec![format!("{}:GetChangesAll:false", EA)]
        );
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_CONTROL_ACCESS,
                EA,
                Some(RIGHT_GET_CHANGES_IN_FILTERED_SET),
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Domain, &classes, false),
            vec![format!("{}:GetChangesInFilteredSet:false", EA)]
        );
        // Control access without a GUID is every extended right.
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x05, 0x00, DS_CONTROL_ACCESS, EA, None, None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Domain, &classes, false),
            vec![
                format!("{}:AllExtendedRights:false", EA),
                format!("{}:GetChanges:false", EA),
                format!("{}:GetChangesAll:false", EA),
                format!("{}:GetChangesInFilteredSet:false", EA),
            ]
        );
    }

    #[test]
    fn user_force_change_password_and_key_credential_link() {
        let classes = user_classes();
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_CONTROL_ACCESS,
                USER,
                Some(RIGHT_USER_FORCE_CHANGE_PASSWORD),
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::User, &classes, false),
            vec![format!("{}:ForceChangePassword:false", USER)]
        );
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x05, 0x00, DS_WRITE_PROP, USER, Some(KEY_CRED), None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::User, &classes, false),
            vec![format!("{}:AddKeyCredentialLink:false", USER)]
        );
    }

    #[test]
    fn computer_rights() {
        let classes = [
            "top".to_string(),
            "person".to_string(),
            "organizationalPerson".to_string(),
            "user".to_string(),
            "computer".to_string(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_WRITE_PROP,
                USER,
                Some(RIGHT_ALLOWED_TO_ACT),
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Computer, &classes, false),
            vec![format!("{}:AddAllowedToAct:false", USER)]
        );
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_WRITE_PROP,
                USER,
                Some(RIGHT_USER_ACCOUNT_RESTRICTIONS_SET),
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Computer, &classes, false),
            vec![format!("{}:WriteAccountRestrictions:false", USER)]
        );
        // Not reported when Domain Admins hold it.
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_WRITE_PROP,
                DA,
                Some(RIGHT_USER_ACCOUNT_RESTRICTIONS_SET),
                None,
            )],
        ))
        .unwrap();
        assert!(rights(&sd, EntryType::Computer, &classes, false).is_empty());
        // Plain-ACE extended rights: skipped for Administrators and Domain Admins.
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x00, 0x00, DS_CONTROL_ACCESS, "S-1-5-32-544", None, None)],
        ))
        .unwrap();
        assert!(rights(&sd, EntryType::Computer, &classes, false).is_empty());
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x00, 0x00, DS_CONTROL_ACCESS, USER, None, None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Computer, &classes, false),
            vec![format!("{}:AllExtendedRights:false", USER)]
        );
    }

    #[test]
    fn laps_reads_only_when_laps_is_present() {
        let classes = ["top".to_string(), "computer".to_string()].to_vec();
        let bytes = build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_READ_PROP | DS_CONTROL_ACCESS,
                USER,
                Some(LAPS_ATTR),
                None,
            )],
        );
        let sd = parse_security_descriptor(&bytes).unwrap();
        assert!(rights(&sd, EntryType::Computer, &classes, false).is_empty());
        assert_eq!(
            rights(&sd, EntryType::Computer, &classes, true),
            vec![format!("{}:ReadLAPSPassword:false", USER)]
        );
        // Full control on the LAPS attribute is reported as a LAPS read too.
        let bytes = build_sd(
            DA,
            &[(0x05, 0x00, GENERIC_ALL, USER, Some(LAPS_ATTR), None)],
        );
        let sd = parse_security_descriptor(&bytes).unwrap();
        assert_eq!(
            rights(&sd, EntryType::Computer, &classes, true),
            vec![format!("{}:ReadLAPSPassword:false", USER)]
        );
    }

    #[test]
    fn ignored_trustees_produce_nothing() {
        let classes = user_classes();
        for sid in IGNORED_SIDS {
            let sd = parse_security_descriptor(&build_sd(
                DA,
                &[(0x00, 0x00, GENERIC_ALL, sid, None, None)],
            ))
            .unwrap();
            assert!(
                rights(&sd, EntryType::User, &classes, false).is_empty(),
                "{}",
                sid
            );
        }
        // Creator Owner as the SD owner is not an "Owns" relationship.
        let sd = parse_security_descriptor(&build_sd("S-1-3-0", &[])).unwrap();
        assert!(owner_principal(&sd).is_none());
    }

    #[test]
    fn ou_write_gp_link() {
        let classes = vec!["top".to_string(), "organizationalUnit".to_string()];
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(
                0x05,
                0x00,
                DS_WRITE_PROP,
                USER,
                Some(RIGHT_WRITE_GP_LINK),
                None,
            )],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Ou, &classes, false),
            vec![format!("{}:WriteGPLink:false", USER)]
        );
    }

    #[test]
    fn container_generic_write_via_object_ace_and_plain_rights() {
        let classes = vec!["top".to_string(), "container".to_string()];
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x05, 0x00, GENERIC_WRITE, USER, None, None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Container, &classes, false),
            vec![format!("{}:GenericWrite:false", USER)]
        );
        // The property-write branch does not add GenericWrite for containers.
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x05, 0x00, DS_WRITE_PROP, USER, None, None)],
        ))
        .unwrap();
        assert!(rights(&sd, EntryType::Container, &classes, false).is_empty());
        let sd =
            parse_security_descriptor(&build_sd(DA, &[(0x00, 0x00, WRITE_DAC, USER, None, None)]))
                .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Container, &classes, false),
            vec![format!("{}:WriteDacl:false", USER)]
        );
        // A plain access-allowed entry with the generic-write mask is a write
        // relationship too, whatever the kind of object.
        let sd = parse_security_descriptor(&build_sd(
            DA,
            &[(0x00, 0x00, GENERIC_WRITE, USER, None, None)],
        ))
        .unwrap();
        assert_eq!(
            rights(&sd, EntryType::Container, &classes, false),
            vec![format!("{}:GenericWrite:false", USER)]
        );
        for kind in [EntryType::Domain, EntryType::CertTemplate] {
            let sd = parse_security_descriptor(&build_sd(
                DA,
                &[(0x00, 0x00, GENERIC_WRITE, USER, None, None)],
            ))
            .unwrap();
            assert_eq!(
                rights(&sd, kind, &classes, false),
                vec![format!("{}:GenericWrite:false", USER)],
                "{kind:?}"
            );
        }
    }

    #[test]
    fn template_write_access_is_a_write_relationship() {
        // Whoever may write every property of a certificate template can turn
        // it into a vulnerable one (ESC4), with either kind of access entry.
        let classes = vec!["top".to_string(), "pKICertificateTemplate".to_string()];
        for (ace_type, mask) in [
            (0x05, DS_WRITE_PROP),
            (0x05, GENERIC_WRITE),
            (0x00, GENERIC_WRITE),
        ] {
            let sd = parse_security_descriptor(&build_sd(
                DA,
                &[(ace_type, 0x00, mask, USER, None, None)],
            ))
            .unwrap();
            assert_eq!(
                rights(&sd, EntryType::CertTemplate, &classes, false),
                vec![format!("{}:GenericWrite:false", USER)]
            );
        }
    }

    #[test]
    fn template_enrollment_rights() {
        let bytes = build_sd(
            DA,
            &[
                (
                    0x05,
                    0x00,
                    DS_CONTROL_ACCESS,
                    "S-1-5-11",
                    Some(RIGHT_ENROLL),
                    None,
                ),
                (
                    0x05,
                    0x00,
                    DS_CONTROL_ACCESS,
                    USER,
                    Some(RIGHT_AUTO_ENROLL),
                    None,
                ),
                (0x05, 0x00, DS_CONTROL_ACCESS, DA, None, None),
                (0x05, 0x08, DS_CONTROL_ACCESS, EA, Some(RIGHT_ENROLL), None),
            ],
        );
        let sd = parse_security_descriptor(&bytes).unwrap();
        let mut rights = enrollment_rights(&sd);
        rights.sort();
        assert_eq!(
            rights,
            vec![
                // Sorted by SID: RID 1105 sorts before RID 512.
                ("S-1-5-11".to_string(), "Enroll".to_string()),
                (USER.to_string(), "AutoEnroll".to_string()),
                (DA.to_string(), "Enroll".to_string()),
            ]
        );
    }

    #[test]
    fn analyze_fills_ownership_and_edges() {
        let mut snap = AdSnapshot {
            domain: "LAB.CORP".into(),
            domain_sid: Some("S-1-5-21-1-2-3".into()),
            schema: schema(),
            ..Default::default()
        };
        snap.users.push(crate::objects::model::AdUser {
            base: AdBase {
                object_identifier: USER.into(),
                object_classes: user_classes(),
                security_descriptor: Some(build_sd(
                    DA,
                    &[
                        (0x00, 0x00, GENERIC_WRITE, EA, None, None),
                        (
                            0x05,
                            0x00,
                            DS_CONTROL_ACCESS,
                            DA,
                            Some(RIGHT_USER_FORCE_CHANGE_PASSWORD),
                            None,
                        ),
                        (0x00, 0x00, 0xFF, "S-1-5-18", None, None),
                    ],
                )),
                ..Default::default()
            },
            sam_account_name: "jdoe".into(),
            ..Default::default()
        });
        snap.users.push(crate::objects::model::AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1106".into(),
                security_descriptor: Some(vec![1, 2, 3]),
                ..Default::default()
            },
            ..Default::default()
        });
        snap.templates.push(crate::objects::model::AdTemplate {
            base: AdBase {
                object_identifier: "AAAA".into(),
                security_descriptor: Some(build_sd(
                    DA,
                    &[(
                        0x05,
                        0x00,
                        DS_CONTROL_ACCESS,
                        "S-1-5-11",
                        Some(RIGHT_ENROLL),
                        None,
                    )],
                )),
                ..Default::default()
            },
            ..Default::default()
        });
        crate::objects::finalize(&mut snap);
        let summary = analyze(&mut snap);
        assert_eq!(summary.descriptors, 2);
        assert_eq!(summary.unparsable, vec!["".to_string()]);
        let user = &snap.users[0];
        assert_eq!(user.base.owner_sid.as_deref(), Some(DA));
        assert!(!user.base.is_acl_protected);
        assert!(
            user.base.security_descriptor.is_none(),
            "descriptor is released"
        );
        let edges: Vec<String> = user
            .base
            .aces
            .iter()
            .map(|a| {
                format!(
                    "{}:{}:{}:{}",
                    a.principal_sid, a.principal_type, a.right_name, a.is_inherited
                )
            })
            .collect();
        assert_eq!(
            edges,
            vec![
                format!("{}:Group:Owns:false", DA),
                // RID 519 is a well-known group RID; the principal itself is not in the snapshot.
                format!("{}:Group:GenericWrite:false", EA),
                format!("{}:Group:ForceChangePassword:false", DA),
            ]
        );
        assert_eq!(snap.templates[0].enrollment_rights.len(), 1);
        assert_eq!(snap.templates[0].enrollment_rights[0].right, "Enroll");
        assert_eq!(snap.users[1].base.aces.len(), 0);
        assert!(!snap.users[1].base.has_security_descriptor);
    }

    #[test]
    fn analyze_marks_protected_dacl() {
        let mut snap = AdSnapshot::default();
        let mut bytes = build_sd(DA, &[(0x00, 0x00, GENERIC_ALL, EA, None, None)]);
        let control = u16::from_le_bytes([bytes[2], bytes[3]]) | SD_DACL_PROTECTED;
        bytes[2..4].copy_from_slice(&control.to_le_bytes());
        snap.groups.push(crate::objects::model::AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-513".into(),
                security_descriptor: Some(bytes),
                ..Default::default()
            },
            ..Default::default()
        });
        let summary = analyze(&mut snap);
        assert_eq!(summary.protected, 1);
        assert!(snap.groups[0].base.is_acl_protected);
    }

    #[test]
    fn bloodhound_sid_namespaces_foreign_and_well_known_sids() {
        let own = "S-1-5-21-1-2-3";
        let mut trusts = std::collections::BTreeMap::new();
        trusts.insert("S-1-5-21-9-9-9".to_string(), "OTHER.CORP".to_string());
        assert_eq!(
            bloodhound_sid("S-1-5-21-1-2-3-1105", "LAB.CORP", Some(own), &trusts),
            "S-1-5-21-1-2-3-1105"
        );
        assert_eq!(
            bloodhound_sid("S-1-5-21-1-2-3", "LAB.CORP", Some(own), &trusts),
            "S-1-5-21-1-2-3"
        );
        assert_eq!(
            bloodhound_sid("S-1-5-32-544", "LAB.CORP", Some(own), &trusts),
            "LAB.CORP-S-1-5-32-544"
        );
        assert_eq!(
            bloodhound_sid("S-1-5-21-9-9-9-1105", "LAB.CORP", Some(own), &trusts),
            "OTHER.CORP-S-1-5-21-9-9-9-1105"
        );
        assert_eq!(
            bloodhound_sid("S-1-5-21-7-7-7-5", "LAB.CORP", Some(own), &trusts),
            "LAB.CORP-S-1-5-21-7-7-7-5"
        );
        assert_eq!(
            bloodhound_sid("S-1-5-32-544", "LAB.CORP", None, &trusts),
            "S-1-5-32-544"
        );
    }

    #[test]
    fn sid_and_guid_roundtrip() {
        assert_eq!(read_sid(&sid_bytes(DA), 0).as_deref(), Some(DA));
        assert_eq!(guid_at(&guid_bytes(KEY_CRED), 0).as_deref(), Some(KEY_CRED));
        assert!(read_sid(&[1, 5, 0, 0], 0).is_none());
        assert!(guid_at(&[0u8; 10], 0).is_none());
    }
}
