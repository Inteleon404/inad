//! The BloodHound Community Edition data model, as far as inAD produces it.
//!
//! One file per object type, each `{"data": [...], "meta": {...}}`, with the
//! PascalCase keys of the official collectors. [`KEYS_PER_TYPE`] lists the
//! top-level keys CE decodes for each file type and [`KNOWN_EDGE_NAMES`] the
//! control relationships CE has edge kinds for; both are asserted by the
//! transform's `validate` and by tests. Nothing here is invented: a record
//! carries only fields the CE data model defines.

use serde::Serialize;
use serde_json::Value;

/// JSON format version BloodHound CE ingests.
pub const BH_FORMAT_VERSION: u32 = 6;

/// Top-level keys every CE node record can carry.
pub(super) const BASE_KEYS: &[&str] = &[
    "ObjectIdentifier",
    "Properties",
    "Aces",
    "IsDeleted",
    "IsACLProtected",
    "ContainedBy",
];

/// Top-level keys the CE data model decodes per file type
/// (`packages/go/ein/incoming_models.go`). inAD emits a subset of these.
pub const KEYS_PER_TYPE: &[(&str, &[&str])] = &[
    (
        "users",
        &[
            "ObjectIdentifier",
            "Properties",
            "Aces",
            "IsDeleted",
            "IsACLProtected",
            "ContainedBy",
            "AllowedToDelegate",
            "PrimaryGroupSID",
            "HasSIDHistory",
            "DomainSID",
            "UnconstrainedDelegation",
            "SpnTargets",
        ],
    ),
    (
        "groups",
        &[
            "ObjectIdentifier",
            "Properties",
            "Aces",
            "IsDeleted",
            "IsACLProtected",
            "ContainedBy",
            "Members",
            "HasSIDHistory",
        ],
    ),
    (
        "computers",
        &[
            "ObjectIdentifier",
            "Properties",
            "Aces",
            "IsDeleted",
            "IsACLProtected",
            "ContainedBy",
            "PrimaryGroupSID",
            "AllowedToDelegate",
            "AllowedToAct",
            "DumpSMSAPassword",
            "Sessions",
            "PrivilegedSessions",
            "RegistrySessions",
            "LocalGroups",
            "UserRights",
            "DCRegistryData",
            "Status",
            "HasSIDHistory",
            "IsDC",
            "DomainSID",
            "UnconstrainedDelegation",
            "SmbInfo",
            "IsWebClientRunning",
            "NTLMRegistryData",
        ],
    ),
    (
        "domains",
        &[
            "ObjectIdentifier",
            "Properties",
            "Aces",
            "IsDeleted",
            "IsACLProtected",
            "ContainedBy",
            "ChildObjects",
            "Trusts",
            "Links",
            "GPOChanges",
            "InheritanceHashes",
        ],
    ),
    (
        "ous",
        &[
            "ObjectIdentifier",
            "Properties",
            "Aces",
            "IsDeleted",
            "IsACLProtected",
            "ContainedBy",
            "ChildObjects",
            "Links",
            "GPOChanges",
            "InheritanceHashes",
        ],
    ),
    (
        "containers",
        &[
            "ObjectIdentifier",
            "Properties",
            "Aces",
            "IsDeleted",
            "IsACLProtected",
            "ContainedBy",
            "ChildObjects",
            "InheritanceHashes",
        ],
    ),
    ("gpos", BASE_KEYS),
    ("certtemplates", BASE_KEYS),
    (
        "enterprisecas",
        &[
            "ObjectIdentifier",
            "Properties",
            "Aces",
            "IsDeleted",
            "IsACLProtected",
            "ContainedBy",
            "CARegistryData",
            "EnabledCertTemplates",
            "HostingComputer",
            "DomainSID",
            "HttpEnrollmentEndpoints",
        ],
    ),
];

/// Control relationships the ACL engine resolves, all of which CE has an
/// edge kind for. Anything else must not be written as an `Aces` entry.
pub const KNOWN_EDGE_NAMES: &[&str] = &[
    "Owns",
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "AddMember",
    "AddSelf",
    "AddAllowedToAct",
    "WriteAccountRestrictions",
    "WriteGPLink",
    "AddKeyCredentialLink",
    "WriteSPN",
    "ReadLAPSPassword",
    "ReadGMSAPassword",
    "AllExtendedRights",
    "GetChanges",
    "GetChangesAll",
    "GetChangesInFilteredSet",
    "ForceChangePassword",
];

// Every key below is spelled exactly as BloodHound CE's Go structs name it
// (`packages/go/ein/incoming_models.go`), confirmed against the CE v6
// fixtures: `IsACLProtected`, `PrincipalSID`, `PrimaryGroupSID`,
// `HasSIDHistory`, `TGTDelegationEnabled`, `GUID`. Spelling is not
// delegated to a rename rule so that it cannot drift.

/// A reference to another node, as CE decodes it.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TypedPrincipal {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "ObjectType")]
    pub object_type: &'static str,
}

/// One control relationship.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct BhAce {
    #[serde(rename = "PrincipalSID")]
    pub principal_sid: String,
    #[serde(rename = "PrincipalType")]
    pub principal_type: &'static str,
    #[serde(rename = "RightName")]
    pub right_name: String,
    #[serde(rename = "IsInherited")]
    pub is_inherited: bool,
}

/// Fields every node record carries.
#[derive(Serialize)]
pub(super) struct IngestBase {
    #[serde(rename = "ObjectIdentifier")]
    pub(super) object_identifier: String,
    #[serde(rename = "Properties")]
    pub(super) properties: Value,
    #[serde(rename = "Aces")]
    pub(super) aces: Vec<BhAce>,
    #[serde(rename = "IsDeleted")]
    pub(super) is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub(super) is_acl_protected: bool,
    #[serde(rename = "ContainedBy", skip_serializing_if = "Option::is_none")]
    pub(super) contained_by: Option<TypedPrincipal>,
}

#[derive(Serialize)]
pub(super) struct BhUser {
    #[serde(flatten)]
    pub(super) base: IngestBase,
    #[serde(rename = "AllowedToDelegate")]
    pub(super) allowed_to_delegate: Vec<TypedPrincipal>,
    // Omitted when it could not be computed: CE's model has no empty value.
    #[serde(rename = "PrimaryGroupSID", skip_serializing_if = "Option::is_none")]
    pub(super) primary_group_sid: Option<String>,
    #[serde(rename = "HasSIDHistory")]
    pub(super) has_sid_history: Vec<TypedPrincipal>,
}

#[derive(Serialize)]
pub(super) struct BhGroup {
    #[serde(flatten)]
    pub(super) base: IngestBase,
    #[serde(rename = "Members")]
    pub(super) members: Vec<TypedPrincipal>,
    #[serde(rename = "HasSIDHistory")]
    pub(super) has_sid_history: Vec<TypedPrincipal>,
}

#[derive(Serialize)]
pub(super) struct BhComputer {
    #[serde(flatten)]
    pub(super) base: IngestBase,
    #[serde(rename = "AllowedToDelegate")]
    pub(super) allowed_to_delegate: Vec<TypedPrincipal>,
    #[serde(rename = "AllowedToAct")]
    pub(super) allowed_to_act: Vec<TypedPrincipal>,
    #[serde(rename = "PrimaryGroupSID", skip_serializing_if = "Option::is_none")]
    pub(super) primary_group_sid: Option<String>,
    #[serde(rename = "HasSIDHistory")]
    pub(super) has_sid_history: Vec<TypedPrincipal>,
}

#[derive(Serialize)]
pub(super) struct BhGpLink {
    #[serde(rename = "GUID")]
    pub(super) guid: String,
    #[serde(rename = "IsEnforced")]
    pub(super) is_enforced: bool,
}

#[derive(Serialize)]
pub(super) struct BhTrust {
    #[serde(rename = "TargetDomainSid")]
    pub(super) target_domain_sid: String,
    #[serde(rename = "TargetDomainName")]
    pub(super) target_domain_name: String,
    #[serde(rename = "IsTransitive")]
    pub(super) is_transitive: bool,
    #[serde(rename = "SidFilteringEnabled")]
    pub(super) sid_filtering_enabled: bool,
    #[serde(rename = "TGTDelegationEnabled")]
    pub(super) tgt_delegation_enabled: bool,
    #[serde(rename = "TrustDirection")]
    pub(super) trust_direction: String,
    #[serde(rename = "TrustType")]
    pub(super) trust_type: String,
    #[serde(rename = "TrustAttributes")]
    pub(super) trust_attributes: i64,
}

#[derive(Serialize)]
pub(super) struct BhDomain {
    #[serde(flatten)]
    pub(super) base: IngestBase,
    #[serde(rename = "ChildObjects")]
    pub(super) child_objects: Vec<TypedPrincipal>,
    #[serde(rename = "Trusts")]
    pub(super) trusts: Vec<BhTrust>,
    #[serde(rename = "Links")]
    pub(super) links: Vec<BhGpLink>,
}

#[derive(Serialize)]
pub(super) struct BhOu {
    #[serde(flatten)]
    pub(super) base: IngestBase,
    #[serde(rename = "ChildObjects")]
    pub(super) child_objects: Vec<TypedPrincipal>,
    #[serde(rename = "Links")]
    pub(super) links: Vec<BhGpLink>,
}

#[derive(Serialize)]
pub(super) struct BhContainer {
    #[serde(flatten)]
    pub(super) base: IngestBase,
    #[serde(rename = "ChildObjects")]
    pub(super) child_objects: Vec<TypedPrincipal>,
}

#[derive(Serialize)]
pub(super) struct BhCa {
    #[serde(flatten)]
    pub(super) base: IngestBase,
    #[serde(rename = "EnabledCertTemplates")]
    pub(super) enabled_cert_templates: Vec<TypedPrincipal>,
    /// The computer hosting the authority, by SID: BloodHound CE links its
    /// `HostsCAService` edge to the computer with this identifier. Left out
    /// when no collected computer matches.
    #[serde(rename = "HostingComputer", skip_serializing_if = "Option::is_none")]
    pub(super) hosting_computer: Option<String>,
    #[serde(rename = "DomainSID")]
    pub(super) domain_sid: String,
}

#[derive(Serialize)]
pub(super) struct BhFile<T> {
    pub(super) data: Vec<T>,
    pub(super) meta: BhMeta,
}

#[derive(Serialize)]
pub(super) struct BhMeta {
    pub(super) methods: u32,
    #[serde(rename = "type")]
    pub(super) kind: &'static str,
    pub(super) count: usize,
    pub(super) version: u32,
}
