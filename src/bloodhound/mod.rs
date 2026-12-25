//! BloodHound Community Edition JSON export (format version 6).
//!
//! One file per object type, each `{"data": [...], "meta": {...}}`, with the
//! PascalCase keys and the SID namespacing of the official collectors. Only
//! fields that the CE data model defines are emitted: [`KEYS_PER_TYPE`] lists
//! the top-level keys CE decodes for each file type and
//! [`KNOWN_EDGE_NAMES`] the control relationships CE has edge kinds for;
//! both are asserted by [`validate`] and by tests.
//!
//! The exporter reads a normalised snapshot and never touches the network.
//! Nothing is invented: an object without a resolvable identifier, or a
//! relationship without a resolvable target, is left out and counted in the
//! returned warnings.

use crate::acl::bloodhound_sid;
use crate::objects::model::*;
use crate::objects::template_name;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};

/// JSON format version BloodHound CE ingests.
pub const BH_FORMAT_VERSION: u32 = 6;

/// Top-level keys every CE node record can carry.
const BASE_KEYS: &[&str] = &[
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
struct IngestBase {
    #[serde(rename = "ObjectIdentifier")]
    object_identifier: String,
    #[serde(rename = "Properties")]
    properties: Value,
    #[serde(rename = "Aces")]
    aces: Vec<BhAce>,
    #[serde(rename = "IsDeleted")]
    is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    is_acl_protected: bool,
    #[serde(rename = "ContainedBy", skip_serializing_if = "Option::is_none")]
    contained_by: Option<TypedPrincipal>,
}

#[derive(Serialize)]
struct BhUser {
    #[serde(flatten)]
    base: IngestBase,
    #[serde(rename = "AllowedToDelegate")]
    allowed_to_delegate: Vec<TypedPrincipal>,
    // Omitted when it could not be computed: CE's model has no empty value.
    #[serde(rename = "PrimaryGroupSID", skip_serializing_if = "Option::is_none")]
    primary_group_sid: Option<String>,
    #[serde(rename = "HasSIDHistory")]
    has_sid_history: Vec<TypedPrincipal>,
}

#[derive(Serialize)]
struct BhGroup {
    #[serde(flatten)]
    base: IngestBase,
    #[serde(rename = "Members")]
    members: Vec<TypedPrincipal>,
    #[serde(rename = "HasSIDHistory")]
    has_sid_history: Vec<TypedPrincipal>,
}

#[derive(Serialize)]
struct BhComputer {
    #[serde(flatten)]
    base: IngestBase,
    #[serde(rename = "AllowedToDelegate")]
    allowed_to_delegate: Vec<TypedPrincipal>,
    #[serde(rename = "AllowedToAct")]
    allowed_to_act: Vec<TypedPrincipal>,
    #[serde(rename = "PrimaryGroupSID", skip_serializing_if = "Option::is_none")]
    primary_group_sid: Option<String>,
    #[serde(rename = "HasSIDHistory")]
    has_sid_history: Vec<TypedPrincipal>,
}

#[derive(Serialize)]
struct BhGpLink {
    #[serde(rename = "GUID")]
    guid: String,
    #[serde(rename = "IsEnforced")]
    is_enforced: bool,
}

#[derive(Serialize)]
struct BhTrust {
    #[serde(rename = "TargetDomainSid")]
    target_domain_sid: String,
    #[serde(rename = "TargetDomainName")]
    target_domain_name: String,
    #[serde(rename = "IsTransitive")]
    is_transitive: bool,
    #[serde(rename = "SidFilteringEnabled")]
    sid_filtering_enabled: bool,
    #[serde(rename = "TGTDelegationEnabled")]
    tgt_delegation_enabled: bool,
    #[serde(rename = "TrustDirection")]
    trust_direction: String,
    #[serde(rename = "TrustType")]
    trust_type: String,
    #[serde(rename = "TrustAttributes")]
    trust_attributes: i64,
}

#[derive(Serialize)]
struct BhDomain {
    #[serde(flatten)]
    base: IngestBase,
    #[serde(rename = "ChildObjects")]
    child_objects: Vec<TypedPrincipal>,
    #[serde(rename = "Trusts")]
    trusts: Vec<BhTrust>,
    #[serde(rename = "Links")]
    links: Vec<BhGpLink>,
}

#[derive(Serialize)]
struct BhOu {
    #[serde(flatten)]
    base: IngestBase,
    #[serde(rename = "ChildObjects")]
    child_objects: Vec<TypedPrincipal>,
    #[serde(rename = "Links")]
    links: Vec<BhGpLink>,
}

#[derive(Serialize)]
struct BhContainer {
    #[serde(flatten)]
    base: IngestBase,
    #[serde(rename = "ChildObjects")]
    child_objects: Vec<TypedPrincipal>,
}

#[derive(Serialize)]
struct BhCa {
    #[serde(flatten)]
    base: IngestBase,
    #[serde(rename = "EnabledCertTemplates")]
    enabled_cert_templates: Vec<TypedPrincipal>,
    /// The computer hosting the authority, by SID: BloodHound CE links its
    /// `HostsCAService` edge to the computer with this identifier. Left out
    /// when no collected computer matches.
    #[serde(rename = "HostingComputer", skip_serializing_if = "Option::is_none")]
    hosting_computer: Option<String>,
    #[serde(rename = "DomainSID")]
    domain_sid: String,
}

/// The SID of the computer an authority runs on, found by its DNS host
/// name (or by the account name when the computer carries no host name).
fn hosting_computer(snapshot: &AdSnapshot, host: Option<&str>) -> Option<String> {
    let host = host.map(str::trim).filter(|h| !h.is_empty())?;
    let by_host_name = snapshot.computers.iter().find(|c| {
        c.dns_host_name
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(host))
    });
    let by_account_name = || {
        // `DC01.lab.corp` is hosted by the account `DC01$`.
        let label = host.split('.').next().unwrap_or(host);
        let mut matches = snapshot.computers.iter().filter(|c| {
            c.dns_host_name.as_deref().is_none_or(str::is_empty)
                && c.sam_account_name
                    .trim_end_matches('$')
                    .eq_ignore_ascii_case(label)
        });
        let first = matches.next()?;
        // One name, one computer: an ambiguous short name names nobody.
        matches.next().is_none().then_some(first)
    };
    by_host_name
        .or_else(by_account_name)
        .map(|c| c.base.object_identifier.clone())
}

#[derive(Serialize)]
struct BhFile<T> {
    data: Vec<T>,
    meta: BhMeta,
}

#[derive(Serialize)]
struct BhMeta {
    methods: u32,
    #[serde(rename = "type")]
    kind: &'static str,
    count: usize,
    version: u32,
}

/// One generated file.
#[derive(Debug, Clone)]
pub struct ExportedFile {
    /// File name inside `bloodhound/` (for example `users.json`).
    pub name: String,
    pub kind: &'static str,
    pub objects: usize,
    pub bytes: Vec<u8>,
}

/// The exported files plus everything that could not be represented.
#[derive(Debug, Clone, Default)]
pub struct BloodhoundExport {
    pub files: Vec<ExportedFile>,
    pub warnings: Vec<String>,
}

/// Object kinds the exporter can write; each maps to one file type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Domain,
    Users,
    Groups,
    Computers,
    Ous,
    Containers,
    Gpos,
    Cas,
    Templates,
}

impl Kind {
    /// The CE file type and file name.
    pub fn file_type(self) -> &'static str {
        match self {
            Kind::Domain => "domains",
            Kind::Users => "users",
            Kind::Groups => "groups",
            Kind::Computers => "computers",
            Kind::Ous => "ous",
            Kind::Containers => "containers",
            Kind::Gpos => "gpos",
            Kind::Cas => "enterprisecas",
            Kind::Templates => "certtemplates",
        }
    }
}

/// Lookup context shared by the per-type builders.
struct Ctx<'a> {
    snapshot: &'a AdSnapshot,
    domain: String,
    domain_sid: Option<String>,
    /// Lower-cased SPN or host name → computer.
    spn_hosts: HashMap<String, TypedRef>,
    /// Parent identifier → direct children.
    children: BTreeMap<String, Vec<TypedRef>>,
    warnings: std::cell::RefCell<Vec<String>>,
}

impl<'a> Ctx<'a> {
    fn new(snapshot: &'a AdSnapshot) -> Self {
        let mut spn_hosts = HashMap::new();
        for computer in &snapshot.computers {
            let r = TypedRef::new(&computer.base.object_identifier, "Computer");
            if let Some(host) = &computer.dns_host_name {
                spn_hosts.insert(host.to_ascii_lowercase(), r.clone());
            }
            for spn in &computer.spns {
                spn_hosts.insert(spn.to_ascii_lowercase(), r.clone());
            }
        }
        let mut children: BTreeMap<String, Vec<TypedRef>> = BTreeMap::new();
        let mut add = |base: &AdBase| {
            if let Some(parent) = &base.contained_by {
                children
                    .entry(parent.object_identifier.clone())
                    .or_default()
                    .push(TypedRef::new(&base.object_identifier, &base.object_type));
            }
        };
        for o in &snapshot.users {
            add(&o.base);
        }
        for o in &snapshot.groups {
            add(&o.base);
        }
        for o in &snapshot.computers {
            add(&o.base);
        }
        for o in &snapshot.ous {
            add(&o.base);
        }
        for o in &snapshot.gpos {
            add(&o.base);
        }
        for o in &snapshot.containers {
            add(&o.base);
        }
        for o in &snapshot.cas {
            add(&o.base);
        }
        for o in &snapshot.templates {
            add(&o.base);
        }
        Self {
            snapshot,
            domain: snapshot.domain.to_ascii_uppercase(),
            domain_sid: snapshot.domain_sid.clone(),
            spn_hosts,
            children,
            warnings: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// The SID in CE's namespaced form.
    fn sid(&self, sid: &str) -> String {
        bloodhound_sid(
            sid,
            &self.domain,
            self.domain_sid.as_deref(),
            &self.snapshot.index.trust_domains,
        )
    }

    fn kind_of(&self, sid: &str) -> &'static str {
        self.snapshot
            .index
            .object_type(sid)
            .unwrap_or_else(|| principal_type_for_sid(sid, self.domain_sid.as_deref()))
    }

    /// A reference whose type was already resolved by the collectors.
    /// Only SIDs live in a domain namespace; GUIDs (OUs, GPOs, containers)
    /// are used as they are.
    fn is_sid(identifier: &str) -> bool {
        identifier.starts_with("S-1-")
    }

    fn typed(&self, r: &TypedRef) -> TypedPrincipal {
        TypedPrincipal {
            object_identifier: if Self::is_sid(&r.object_identifier) {
                self.sid(&r.object_identifier)
            } else {
                r.object_identifier.clone()
            },
            object_type: self.kind_of(&r.object_identifier),
        }
    }

    /// A group member or child given by DN.
    fn by_dn(&self, dn: &str) -> Option<TypedPrincipal> {
        if let Some(r) = self.snapshot.index.by_dn(dn) {
            return Some(self.typed(r));
        }
        // Foreign security principals are named by their SID in the DN
        // (`CN=S-1-5-21-...,CN=ForeignSecurityPrincipals,...`).
        let lower = dn.to_ascii_lowercase();
        let (cn, rest) = lower.split_once(',')?;
        if !rest.starts_with("cn=foreignsecurityprincipals,") {
            return None;
        }
        let sid = cn.strip_prefix("cn=")?;
        if !sid.starts_with("s-1-") {
            return None;
        }
        Some(TypedPrincipal {
            object_identifier: self.sid(&sid.to_ascii_uppercase()),
            object_type: "ForeignPrincipal",
        })
    }

    /// CE keeps members it cannot resolve by DN with a `DN=` identifier.
    fn member(&self, dn: &str) -> Option<TypedPrincipal> {
        self.by_dn(dn).or_else(|| {
            if dn.trim().is_empty() {
                None
            } else {
                Some(TypedPrincipal {
                    object_identifier: format!("DN={}", dn),
                    object_type: "ForeignPrincipal",
                })
            }
        })
    }

    /// The computer an SPN belongs to (delegation targets).
    fn computer_for_spn(&self, spn: &str) -> Option<TypedPrincipal> {
        let lower = spn.to_ascii_lowercase();
        if let Some(r) = self.spn_hosts.get(&lower) {
            return Some(self.typed(r));
        }
        let host = lower.split_once('/')?.1;
        let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
        let host = host.trim_end_matches('.');
        let host_with_domain = if host.contains('.') {
            None
        } else {
            Some(format!("{}.{}", host, self.domain.to_ascii_lowercase()))
        };
        self.spn_hosts
            .get(host)
            .or_else(|| {
                host_with_domain
                    .as_deref()
                    .and_then(|h| self.spn_hosts.get(h))
            })
            .map(|r| self.typed(r))
    }

    fn aces(&self, base: &AdBase) -> Vec<BhAce> {
        let mut out = Vec::new();
        for ace in &base.aces {
            if !KNOWN_EDGE_NAMES.contains(&ace.right_name.as_str()) {
                self.warn(format!(
                    "{} {}: unsupported relationship '{}' not exported",
                    base.object_type, base.name, ace.right_name
                ));
                continue;
            }
            if ace.principal_sid.is_empty() {
                self.warn(format!(
                    "{} {}: relationship without a principal",
                    base.object_type, base.name
                ));
                continue;
            }
            out.push(BhAce {
                principal_sid: self.sid(&ace.principal_sid),
                principal_type: self.kind_of(&ace.principal_sid),
                right_name: ace.right_name.clone(),
                is_inherited: ace.is_inherited,
            });
        }
        out
    }

    fn child_objects(&self, base: &AdBase) -> Vec<TypedPrincipal> {
        self.children
            .get(&base.object_identifier)
            .map(|list| list.iter().map(|r| self.typed(r)).collect())
            .unwrap_or_default()
    }

    fn links(&self, links: &[GpoLink], owner: &AdBase) -> Vec<BhGpLink> {
        links
            .iter()
            .filter_map(|link| {
                if link.guid.len() != 36 {
                    self.warn(format!(
                        "{} {}: GPO link without a GUID",
                        owner.object_type, owner.name
                    ));
                    None
                } else {
                    Some(BhGpLink {
                        guid: link.guid.clone(),
                        is_enforced: link.enforced,
                    })
                }
            })
            .collect()
    }

    /// Record something that could not be represented in the CE model.
    fn warn(&self, message: String) {
        self.warnings.borrow_mut().push(message);
    }

    fn base(&self, base: &AdBase, properties: Map<String, Value>) -> IngestBase {
        IngestBase {
            object_identifier: if base.object_type == "Domain" {
                self.sid(&base.object_identifier)
            } else {
                base.object_identifier.clone()
            },
            properties: Value::Object(properties),
            aces: self.aces(base),
            is_deleted: base.is_deleted,
            is_acl_protected: base.is_acl_protected,
            contained_by: base.contained_by.as_ref().map(|r| self.typed(r)),
        }
    }

    fn name(&self, sam: &str) -> String {
        format!(
            "{}@{}",
            sam.trim_end_matches('$').to_ascii_uppercase(),
            self.domain
        )
    }
}

/// Sorted and without repeats: several SPNs of one host name one computer.
fn unique(list: Vec<TypedPrincipal>) -> Vec<TypedPrincipal> {
    let mut list = list;
    list.sort();
    list.dedup();
    list
}

fn put(map: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    map.insert(key.to_string(), value.into());
}

fn put_opt(map: &mut Map<String, Value>, key: &str, value: Option<impl Into<Value>>) {
    if let Some(v) = value {
        map.insert(key.to_string(), v.into());
    }
}

fn user_properties(u: &AdUser, domain: &str) -> Map<String, Value> {
    let mut p = Map::new();
    put(&mut p, "domain", domain);
    put(
        &mut p,
        "name",
        format!("{}@{}", u.sam_account_name.to_ascii_uppercase(), domain),
    );
    put(
        &mut p,
        "distinguishedname",
        u.base.distinguished_name.as_str(),
    );
    put_opt(&mut p, "description", u.base.description.clone());
    put_opt(&mut p, "whencreated", u.base.when_created);
    put(&mut p, "sensitive", u.not_delegated);
    put(&mut p, "dontreqpreauth", u.dont_require_preauth);
    put(&mut p, "passwordnotreqd", u.password_not_required);
    put(
        &mut p,
        "unconstraineddelegation",
        u.unconstrained_delegation,
    );
    put(&mut p, "pwdneverexpires", u.password_never_expires);
    put(&mut p, "enabled", u.enabled);
    put(&mut p, "trustedtoauth", u.trusted_to_auth);
    put_opt(&mut p, "lastlogon", u.last_logon);
    put_opt(&mut p, "lastlogontimestamp", u.last_logon_timestamp);
    put_opt(&mut p, "pwdlastset", u.pwd_last_set);
    put(&mut p, "serviceprincipalnames", u.spns.clone());
    put(&mut p, "hasspn", u.is_kerberoastable());
    put(&mut p, "admincount", u.admin_count);
    put(&mut p, "sidhistory", u.sid_history.clone());
    put_opt(&mut p, "email", u.email.clone());
    put_opt(&mut p, "displayname", u.display_name.clone());
    if u.high_value {
        put(&mut p, "highvalue", true);
    }
    p
}

fn computer_properties(c: &AdComputer, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    put(&mut p, "domain", ctx.domain.as_str());
    put(&mut p, "name", ctx.name(&c.sam_account_name));
    put(
        &mut p,
        "distinguishedname",
        c.base.distinguished_name.as_str(),
    );
    put_opt(&mut p, "dnshostname", c.dns_host_name.clone());
    put_opt(&mut p, "operatingsystem", c.operating_system.clone());
    put_opt(
        &mut p,
        "operatingsystemversion",
        c.operating_system_version.clone(),
    );
    put(&mut p, "enabled", c.enabled);
    put(
        &mut p,
        "unconstraineddelegation",
        c.unconstrained_delegation,
    );
    put_opt(&mut p, "pwdlastset", c.pwd_last_set);
    put_opt(&mut p, "lastlogontimestamp", c.last_logon_timestamp);
    put(&mut p, "isdc", c.is_dc);
    if c.is_read_only_dc {
        put(&mut p, "isreadonlydc", true);
    }
    put(&mut p, "haslaps", c.has_laps);
    if c.high_value {
        put(&mut p, "highvalue", true);
    }
    put_opt(&mut p, "whencreated", c.base.when_created);
    put_opt(&mut p, "description", c.base.description.clone());
    if !c.spns.is_empty() {
        put(&mut p, "serviceprincipalnames", c.spns.clone());
    }
    p
}

fn domain_properties(d: &AdDomain, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    put(&mut p, "domain", ctx.domain.as_str());
    put(&mut p, "name", ctx.domain.as_str());
    put(
        &mut p,
        "distinguishedname",
        d.base.distinguished_name.as_str(),
    );
    put_opt(&mut p, "domainsid", ctx.domain_sid.clone());
    put(&mut p, "collected", true);
    put_opt(&mut p, "whencreated", d.base.when_created);
    put_opt(
        &mut p,
        "functionallevel",
        d.domain_functional_level_name.clone(),
    );
    put_opt(&mut p, "minpwdlength", d.min_password_length);
    put_opt(&mut p, "pwdproperties", d.password_properties);
    put_opt(&mut p, "pwdhistorylength", d.password_history_length);
    put_opt(&mut p, "lockoutthreshold", d.lockout_threshold);
    put_opt(&mut p, "machineaccountquota", d.machine_account_quota);
    put_opt(&mut p, "lockoutduration", d.lockout_duration.clone());
    put_opt(
        &mut p,
        "lockoutobservationwindow",
        d.lockout_observation_window.clone(),
    );
    put_opt(&mut p, "netbios", d.netbios_name.clone());
    p
}

fn build(ctx: &Ctx, kind: Kind) -> Option<(Vec<u8>, usize)> {
    let s = ctx.snapshot;
    let (bytes, count) = match kind {
        Kind::Domain => {
            let items: Vec<BhDomain> = s
                .domains
                .iter()
                .map(|d| {
                    let mut trusts = Vec::new();
                    for t in &s.trusts {
                        match &t.target_domain_sid {
                            Some(sid) if !sid.is_empty() => trusts.push(BhTrust {
                                target_domain_sid: sid.clone(),
                                target_domain_name: t.name.clone(),
                                is_transitive: t.is_transitive,
                                sid_filtering_enabled: t.sid_filtering_enabled,
                                tgt_delegation_enabled: t
                                    .tgt_delegation_enabled(d.forest_functional_level)
                                    .unwrap_or(false),
                                trust_direction: t.direction_name.clone(),
                                trust_type: t.type_name.clone(),
                                trust_attributes: t.attributes,
                            }),
                            _ => ctx.warn(format!(
                                "trust to '{}' has no target SID and is not exported",
                                t.name
                            )),
                        }
                    }
                    BhDomain {
                        base: ctx.base(&d.base, domain_properties(d, ctx)),
                        child_objects: ctx.child_objects(&d.base),
                        trusts,
                        links: ctx.links(&d.linked_gpos, &d.base),
                    }
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
        Kind::Users => {
            let items: Vec<BhUser> = s
                .users
                .iter()
                .map(|u| BhUser {
                    base: ctx.base(&u.base, user_properties(u, &ctx.domain)),
                    allowed_to_delegate: unique(
                        u.allowed_to_delegate_to
                            .iter()
                            .filter_map(|spn| ctx.computer_for_spn(spn))
                            .collect(),
                    ),
                    primary_group_sid: u.primary_group_sid.as_deref().map(|sid| ctx.sid(sid)),
                    has_sid_history: u
                        .sid_history
                        .iter()
                        .map(|sid| TypedPrincipal {
                            object_identifier: ctx.sid(sid),
                            object_type: if s.index.object_type(sid).is_some() {
                                ctx.kind_of(sid)
                            } else {
                                "ForeignPrincipal"
                            },
                        })
                        .collect(),
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
        Kind::Groups => {
            let items: Vec<BhGroup> = s
                .groups
                .iter()
                .map(|g| {
                    let members: Vec<TypedPrincipal> = s
                        .index
                        .group_members
                        .get(&g.base.object_identifier)
                        .map(|dns| dns.iter().filter_map(|dn| ctx.member(dn)).collect())
                        .unwrap_or_default();
                    BhGroup {
                        base: ctx.base(&g.base, {
                            let mut p = Map::new();
                            put(&mut p, "domain", ctx.domain.as_str());
                            put(
                                &mut p,
                                "name",
                                format!(
                                    "{}@{}",
                                    g.sam_account_name.to_ascii_uppercase(),
                                    ctx.domain
                                ),
                            );
                            put(
                                &mut p,
                                "distinguishedname",
                                g.base.distinguished_name.as_str(),
                            );
                            put_opt(&mut p, "description", g.base.description.clone());
                            put_opt(&mut p, "whencreated", g.base.when_created);
                            put(&mut p, "admincount", g.admin_count);
                            if g.high_value {
                                put(&mut p, "highvalue", true);
                            }
                            p
                        }),
                        members,
                        has_sid_history: g
                            .sid_history
                            .iter()
                            .map(|sid| TypedPrincipal {
                                object_identifier: ctx.sid(sid),
                                object_type: if s.index.object_type(sid).is_some() {
                                    ctx.kind_of(sid)
                                } else {
                                    "ForeignPrincipal"
                                },
                            })
                            .collect(),
                    }
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
        Kind::Computers => {
            let items: Vec<BhComputer> = s
                .computers
                .iter()
                .map(|c| BhComputer {
                    base: ctx.base(&c.base, computer_properties(c, ctx)),
                    allowed_to_delegate: unique(
                        c.allowed_to_delegate_to
                            .iter()
                            .filter_map(|spn| ctx.computer_for_spn(spn))
                            .collect(),
                    ),
                    allowed_to_act: c.allowed_to_act.iter().map(|r| ctx.typed(r)).collect(),
                    primary_group_sid: c.primary_group_sid.as_deref().map(|sid| ctx.sid(sid)),
                    has_sid_history: c
                        .sid_history
                        .iter()
                        .map(|sid| TypedPrincipal {
                            object_identifier: ctx.sid(sid),
                            object_type: if s.index.object_type(sid).is_some() {
                                ctx.kind_of(sid)
                            } else {
                                "ForeignPrincipal"
                            },
                        })
                        .collect(),
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
        Kind::Ous => {
            let items: Vec<BhOu> = s
                .ous
                .iter()
                .map(|o| BhOu {
                    base: ctx.base(&o.base, {
                        let mut p = Map::new();
                        put(&mut p, "domain", ctx.domain.as_str());
                        put(
                            &mut p,
                            "name",
                            format!("{}@{}", o.base.name.to_ascii_uppercase(), ctx.domain),
                        );
                        put(
                            &mut p,
                            "distinguishedname",
                            o.base.distinguished_name.as_str(),
                        );
                        put_opt(&mut p, "description", o.base.description.clone());
                        put_opt(&mut p, "whencreated", o.base.when_created);
                        put(&mut p, "blocksinheritance", o.blocks_inheritance);
                        p
                    }),
                    child_objects: ctx.child_objects(&o.base),
                    links: ctx.links(&o.linked_gpos, &o.base),
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
        Kind::Containers => {
            let items: Vec<BhContainer> = s
                .containers
                .iter()
                .map(|c| BhContainer {
                    base: ctx.base(&c.base, {
                        let mut p = Map::new();
                        put(&mut p, "domain", ctx.domain.as_str());
                        put(
                            &mut p,
                            "name",
                            format!("{}@{}", c.base.name.to_ascii_uppercase(), ctx.domain),
                        );
                        put(
                            &mut p,
                            "distinguishedname",
                            c.base.distinguished_name.as_str(),
                        );
                        put_opt(&mut p, "whencreated", c.base.when_created);
                        p
                    }),
                    child_objects: ctx.child_objects(&c.base),
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
        Kind::Gpos => {
            let items: Vec<IngestBase> = s
                .gpos
                .iter()
                .map(|g| {
                    let mut p = Map::new();
                    put(&mut p, "name", g.display_name.as_str());
                    put(&mut p, "domain", ctx.domain.as_str());
                    put(
                        &mut p,
                        "distinguishedname",
                        g.base.distinguished_name.as_str(),
                    );
                    put_opt(&mut p, "gpcfilesyspath", g.gpc_file_sys_path.clone());
                    put_opt(&mut p, "whencreated", g.base.when_created);
                    put_opt(&mut p, "description", g.base.description.clone());
                    ctx.base(&g.base, p)
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
        Kind::Cas => {
            // Template keys (lower-cased common name, and DN) → index into
            // `s.templates`. The CA lists templates by common name; a DN is
            // accepted too.
            let mut template_by_name: HashMap<String, usize> = HashMap::new();
            for (i, template) in s.templates.iter().enumerate() {
                template_by_name.insert(template_name(&template.base.name).to_ascii_lowercase(), i);
                template_by_name.insert(
                    template_name(&template.base.distinguished_name).to_ascii_lowercase(),
                    i,
                );
            }
            let items: Vec<BhCa> = s
                .cas
                .iter()
                .map(|ca| {
                    let templates: Vec<TypedPrincipal> = ca
                        .certificate_templates
                        .iter()
                        .filter_map(|value| {
                            // The CA lists templates by common name.
                            let key = template_name(value).to_ascii_lowercase();
                            template_by_name.get(&key).map(|&i| TypedPrincipal {
                                object_identifier: s.templates[i].base.object_identifier.clone(),
                                object_type: "CertTemplate",
                            })
                        })
                        .collect();
                    let mut p = Map::new();
                    put(&mut p, "name", ca.ca_name.as_str());
                    put(&mut p, "domain", ctx.domain.as_str());
                    put(
                        &mut p,
                        "distinguishedname",
                        ca.base.distinguished_name.as_str(),
                    );
                    put_opt(&mut p, "dnshostname", ca.dns_host_name.clone());
                    put_opt(&mut p, "whencreated", ca.base.when_created);
                    BhCa {
                        base: ctx.base(&ca.base, p),
                        enabled_cert_templates: templates,
                        hosting_computer: hosting_computer(s, ca.dns_host_name.as_deref()),
                        domain_sid: ctx.domain_sid.clone().unwrap_or_default(),
                    }
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
        Kind::Templates => {
            let items: Vec<IngestBase> = s
                .templates
                .iter()
                .map(|t| {
                    let mut p = Map::new();
                    put(&mut p, "name", t.base.name.as_str());
                    put(&mut p, "domain", ctx.domain.as_str());
                    put(
                        &mut p,
                        "distinguishedname",
                        t.base.distinguished_name.as_str(),
                    );
                    put_opt(&mut p, "displayname", t.display_name.clone());
                    put_opt(&mut p, "description", t.base.description.clone());
                    put_opt(&mut p, "whencreated", t.base.when_created);
                    put_opt(&mut p, "schema_version", t.schema_version);
                    put_opt(&mut p, "certificate_name_flag", t.certificate_name_flag);
                    put_opt(&mut p, "enrollment_flag", t.enrollment_flag);
                    put_opt(&mut p, "private_key_flag", t.private_key_flag);
                    put_opt(
                        &mut p,
                        "authorized_signatures_required",
                        t.authorized_signatures_required,
                    );
                    put(
                        &mut p,
                        "enrollee_supplies_subject",
                        t.enrollee_supplies_subject,
                    );
                    put(
                        &mut p,
                        "requires_manager_approval",
                        t.requires_manager_approval,
                    );
                    put(&mut p, "no_security_extension", t.no_security_extension);
                    put(&mut p, "ekus", t.eku_names.clone());
                    put(&mut p, "enabled", t.enabled);
                    put(&mut p, "issuing_cas", t.issuing_cas.clone());
                    ctx.base(&t.base, p)
                })
                .collect();
            {
                let count = items.len();
                (to_bytes(items, kind.file_type()), count)
            }
        }
    };
    Some((bytes, count))
}

fn to_bytes<T: Serialize>(items: Vec<T>, file_type: &'static str) -> Vec<u8> {
    let count = items.len();
    let file = BhFile {
        data: items,
        meta: BhMeta {
            methods: 0,
            kind: file_type,
            count,
            version: BH_FORMAT_VERSION,
        },
    };
    // Serialization of these plain structures cannot fail; fall back to an
    // empty document rather than panicking if it ever does.
    serde_json::to_vec(&file).unwrap_or_else(|_| {
        format!(
            r#"{{"data":[],"meta":{{"methods":0,"type":"{}","count":0,"version":{}}}}}"#,
            file_type, BH_FORMAT_VERSION
        )
        .into_bytes()
    })
}

/// Export the given object kinds. A file is produced for every kind in
/// `kinds` (a kind that is not listed produced no file, and no file is
/// invented for data that was never collected).
pub fn export(snapshot: &AdSnapshot, kinds: &[Kind]) -> BloodhoundExport {
    let ctx = Ctx::new(snapshot);
    let mut out = BloodhoundExport::default();
    for kind in kinds {
        if let Some((bytes, count)) = build(&ctx, *kind) {
            out.files.push(ExportedFile {
                name: format!("{}.json", kind.file_type()),
                kind: kind.file_type(),
                objects: count,
                bytes,
            });
        }
    }
    out.warnings.extend(ctx.warnings.into_inner());
    if !out.files.iter().any(|f| f.kind == "domains") {
        out.warnings.push(
            "no domain object was exported; BloodHound CE needs domains.json to place the other objects"
                .to_string(),
        );
    }
    out
}

/// Structural check of the exported files against the CE data model.
/// Returns every problem found; an empty list means the files are
/// well-formed for the parts inAD produces.
pub fn validate(export: &BloodhoundExport) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for file in &export.files {
        let allowed = KEYS_PER_TYPE
            .iter()
            .find(|(kind, _)| *kind == file.kind)
            .map(|(_, keys)| *keys)
            .unwrap_or(&[]);
        let doc: Value = match serde_json::from_slice(&file.bytes) {
            Ok(doc) => doc,
            Err(e) => {
                problems.push(format!("{}: not valid JSON ({})", file.name, e));
                continue;
            }
        };
        let meta = doc.get("meta");
        let version = meta.and_then(|m| m.get("version")).and_then(Value::as_u64);
        if version != Some(u64::from(BH_FORMAT_VERSION)) {
            problems.push(format!(
                "{}: meta.version is {:?}, expected {}",
                file.name, version, BH_FORMAT_VERSION
            ));
        }
        if meta.and_then(|m| m.get("type")).and_then(Value::as_str) != Some(file.kind) {
            problems.push(format!(
                "{}: meta.type does not match the file type",
                file.name
            ));
        }
        let Some(data) = doc.get("data").and_then(Value::as_array) else {
            problems.push(format!("{}: data is not an array", file.name));
            continue;
        };
        if data.len() != file.objects {
            problems.push(format!("{}: meta.count/objects mismatch", file.name));
        }
        for (index, item) in data.iter().enumerate() {
            let where_ = format!("{}[{}]", file.name, index);
            let Some(obj) = item.as_object() else {
                problems.push(format!("{}: item is not an object", where_));
                continue;
            };
            for key in obj.keys() {
                if !allowed.contains(&key.as_str()) {
                    problems.push(format!(
                        "{}: key '{}' is not part of the CE data model",
                        where_, key
                    ));
                }
            }
            let id = obj
                .get("ObjectIdentifier")
                .and_then(Value::as_str)
                .unwrap_or("");
            if id.is_empty() {
                problems.push(format!("{}: empty ObjectIdentifier", where_));
            }
            if !seen.insert(format!("{}:{}", file.kind, id)) {
                problems.push(format!("{}: duplicate ObjectIdentifier '{}'", where_, id));
            }
            if !obj.get("Properties").is_some_and(Value::is_object) {
                problems.push(format!("{}: Properties is not an object", where_));
            }
            for ace in obj
                .get("Aces")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                let sid = ace
                    .get("PrincipalSID")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let right = ace.get("RightName").and_then(Value::as_str).unwrap_or("");
                if sid.is_empty() {
                    problems.push(format!("{}: ACE without PrincipalSID", where_));
                }
                if !KNOWN_EDGE_NAMES.contains(&right) {
                    problems.push(format!(
                        "{}: ACE right '{}' is not a CE edge kind",
                        where_, right
                    ));
                }
                if ace
                    .get("PrincipalType")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                {
                    problems.push(format!("{}: ACE without PrincipalType", where_));
                }
            }
            for key in ["ContainedBy", "PrimaryGroupSID"] {
                let value = obj.get(key);
                if let Some(Value::String(s)) = value {
                    if s.is_empty() {
                        problems.push(format!("{}: empty {}", where_, key));
                    }
                } else if let Some(Value::Object(r)) = value {
                    if r.get("ObjectIdentifier")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty()
                    {
                        problems.push(format!("{}: empty {}", where_, key));
                    }
                }
            }
            for key in [
                "AllowedToDelegate",
                "AllowedToAct",
                "HasSIDHistory",
                "Members",
                "ChildObjects",
                "EnabledCertTemplates",
            ] {
                for r in obj
                    .get(key)
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                {
                    let id = r
                        .get("ObjectIdentifier")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let t = r.get("ObjectType").and_then(Value::as_str).unwrap_or("");
                    if id.is_empty() || t.is_empty() {
                        problems.push(format!("{}: empty reference in {}", where_, key));
                    }
                }
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::finalize;
    use crate::objects::model::Ace;
    use serde_json::json;

    const DOMAIN_SID: &str = "S-1-5-21-1-2-3";

    /// A small domain: one OU in a container, a user, a computer, a group
    /// with explicit and primary-group members, a GPO link and a trust.
    fn snapshot() -> AdSnapshot {
        let mut s = AdSnapshot {
            domain: "lab.corp".into(),
            base_dn: "DC=lab,DC=corp".into(),
            domain_sid: Some(DOMAIN_SID.into()),
            ..Default::default()
        };
        s.domains.push(AdDomain {
            base: AdBase {
                object_identifier: DOMAIN_SID.into(),
                object_type: "Domain".into(),
                distinguished_name: "DC=lab,DC=corp".into(),
                when_created: Some(1568630533),
                aces: vec![Ace {
                    principal_sid: "S-1-5-21-1-2-3-519".into(),
                    principal_type: "Group".into(),
                    right_name: "GetChanges".into(),
                    is_inherited: false,
                }],
                ..Default::default()
            },
            name: "LAB.CORP".into(),
            domain_functional_level_name: Some("2016".into()),
            min_password_length: Some(7),
            password_properties: Some(1),
            password_history_length: Some(24),
            lockout_threshold: Some(10),
            machine_account_quota: Some(10),
            lockout_duration: Some("-6000000000".into()),
            ..Default::default()
        });
        s.containers.push(AdContainer {
            base: AdBase {
                object_identifier: "AAAABBBB-CCCC-DDDD-EEEE-FFFF00001111".into(),
                object_type: "Container".into(),
                distinguished_name: "CN=Users,DC=lab,DC=corp".into(),
                contained_by: Some(TypedRef::new(DOMAIN_SID, "Domain")),
                ..Default::default()
            },
        });
        s.ous.push(AdOu {
            base: AdBase {
                object_identifier: "BBBBCCCC-DDDD-EEEE-FFFF-000011112222".into(),
                object_type: "OU".into(),
                distinguished_name: "OU=Servers,DC=lab,DC=corp".into(),
                name: "Servers".into(),
                contained_by: Some(TypedRef::new(DOMAIN_SID, "Domain")),
                ..Default::default()
            },
            linked_gpos: vec![GpoLink {
                guid: "6AC1786C-016F-11D2-945F-00C04FB984F9".into(),
                distinguished_name:
                    "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=corp"
                        .into(),
                options: 2,
                enabled: true,
                enforced: true,
            }],
            ..Default::default()
        });
        s.gpos.push(AdGpo {
            base: AdBase {
                object_identifier: "6AC1786C-016F-11D2-945F-00C04FB984F9".into(),
                object_type: "GPO".into(),
                distinguished_name:
                    "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=corp"
                        .into(),
                ..Default::default()
            },
            display_name: "Server Baseline".into(),
            ..Default::default()
        });
        s.groups.push(AdGroup {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-513".into(),
                object_type: "Group".into(),
                distinguished_name: "CN=Domain Users,CN=Users,DC=lab,DC=corp".into(),
                contained_by: Some(TypedRef::new(
                    "AAAABBBB-CCCC-DDDD-EEEE-FFFF00001111",
                    "Container",
                )),
                aces: vec![Ace {
                    principal_sid: "S-1-5-21-1-2-3-512".into(),
                    principal_type: "Group".into(),
                    right_name: "Owns".into(),
                    is_inherited: false,
                }],
                is_acl_protected: true,
                ..Default::default()
            },
            sam_account_name: "Domain Users".into(),
            members: vec![
                "CN=svc,OU=Servers,DC=lab,DC=corp".to_string(),
                "CN=S-1-5-21-9-9-9-1105,CN=ForeignSecurityPrincipals,DC=lab,DC=corp".to_string(),
                "CN=Ghost,CN=Nowhere,DC=lab,DC=corp".to_string(),
            ],
            ..Default::default()
        });
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1105".into(),
                object_type: "User".into(),
                distinguished_name: "CN=jdoe,OU=Servers,DC=lab,DC=corp".into(),
                aces: vec![Ace {
                    principal_sid: "S-1-5-32-544".into(),
                    principal_type: "Group".into(),
                    right_name: "GenericAll".into(),
                    is_inherited: false,
                }],
                ..Default::default()
            },
            sam_account_name: "jdoe".into(),
            enabled: true,
            primary_group_id: Some(513),
            allowed_to_delegate_to: vec![
                "cifs/web01.lab.corp".to_string(),
                "cifs/missing.lab.corp".to_string(),
            ],
            sid_history: vec!["S-1-5-21-9-9-9-1105".to_string()],
            ..Default::default()
        });
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1150".into(),
                object_type: "User".into(),
                distinguished_name: "CN=svc,OU=Servers,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            sam_account_name: "svc".into(),
            enabled: true,
            spns: vec!["MSSQLSvc/db01.lab.corp".to_string()],
            is_gmsa: true,
            gmsa_readers: vec![TypedRef::new("S-1-5-21-1-2-3-1105", "User")],
            ..Default::default()
        });
        s.computers.push(AdComputer {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1108".into(),
                object_type: "Computer".into(),
                distinguished_name: "CN=WEB01,CN=Computers,DC=lab,DC=corp".into(),
                contained_by: Some(TypedRef::new(DOMAIN_SID, "Domain")),
                ..Default::default()
            },
            sam_account_name: "WEB01$".into(),
            dns_host_name: Some("web01.lab.corp".into()),
            enabled: true,
            primary_group_id: Some(515),
            allowed_to_act: vec![TypedRef::new("S-1-5-21-1-2-3-1105", "User")],
            ..Default::default()
        });
        s.trusts.push(AdTrust {
            name: "CHILD.LAB.CORP".into(),
            target_domain_sid: Some("S-1-5-21-9-9-9".into()),
            direction_name: "Bidirectional".into(),
            type_name: "ParentChild".into(),
            is_transitive: true,
            attributes: 32,
            ..Default::default()
        });
        s.templates.push(AdTemplate {
            base: AdBase {
                object_identifier: "CCCCDDDD-EEEE-FFFF-0000-111122223333".into(),
                object_type: "CertTemplate".into(),
                name: "User".into(),
                distinguished_name:
                    "CN=User,CN=Certificate Templates,CN=Configuration,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            ..Default::default()
        });
        s.cas.push(AdCa {
            base: AdBase {
                object_identifier: "DDDDEEEE-FFFF-0000-1111-222233334444".into(),
                object_type: "EnterpriseCA".into(),
                distinguished_name:
                    "CN=LAB-CA,CN=Enrollment Services,CN=Configuration,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            ca_name: "LAB-CA".into(),
            dns_host_name: Some("ca01.lab.corp".into()),
            // As a domain controller lists them: by common name.
            certificate_templates: vec!["User".into()],
            ..Default::default()
        });
        finalize(&mut s);
        s
    }

    fn file<'e>(export: &'e BloodhoundExport, kind: &str) -> &'e ExportedFile {
        export
            .files
            .iter()
            .find(|f| f.kind == kind)
            .unwrap_or_else(|| panic!("no {}", kind))
    }

    fn data(file: &ExportedFile) -> Vec<Value> {
        let doc: Value = serde_json::from_slice(&file.bytes).unwrap();
        doc["data"].as_array().unwrap().clone()
    }

    #[test]
    fn every_file_is_well_formed_for_the_ce_model() {
        let export = export(
            &snapshot(),
            &[
                Kind::Domain,
                Kind::Users,
                Kind::Groups,
                Kind::Computers,
                Kind::Ous,
                Kind::Containers,
                Kind::Gpos,
                Kind::Cas,
                Kind::Templates,
            ],
        );
        assert_eq!(export.files.len(), 9);
        assert_eq!(validate(&export), Vec::<String>::new());
    }

    #[test]
    fn only_requested_kinds_produce_files() {
        let export = export(&snapshot(), &[Kind::Users]);
        assert_eq!(export.files.len(), 1);
        assert_eq!(export.files[0].name, "users.json");
        assert!(export.warnings.iter().any(|w| w.contains("domains.json")));
    }

    #[test]
    fn meta_is_version_six_with_matching_type() {
        let export = export(&snapshot(), &[Kind::Groups]);
        let doc: Value = serde_json::from_slice(&file(&export, "groups").bytes).unwrap();
        assert_eq!(doc["meta"]["version"], 6);
        assert_eq!(doc["meta"]["type"], "groups");
        assert_eq!(doc["meta"]["count"], 1);
        assert_eq!(doc["meta"]["methods"], 0);
    }

    #[test]
    fn user_record_matches_ce_shape() {
        let export = export(&snapshot(), &[Kind::Users]);
        let users = data(file(&export, "users"));
        let jdoe = users
            .iter()
            .find(|u| u["ObjectIdentifier"] == "S-1-5-21-1-2-3-1105")
            .unwrap();
        assert_eq!(jdoe["Properties"]["name"], "JDOE@LAB.CORP");
        assert_eq!(jdoe["Properties"]["domain"], "LAB.CORP");
        assert_eq!(jdoe["Properties"]["enabled"], true);
        assert_eq!(jdoe["Properties"]["hasspn"], false);
        assert_eq!(jdoe["Properties"]["serviceprincipalnames"], json!([]));
        assert_eq!(jdoe["PrimaryGroupSID"], "S-1-5-21-1-2-3-513");
        assert_eq!(
            jdoe["AllowedToDelegate"],
            json!([{"ObjectIdentifier": "S-1-5-21-1-2-3-1108", "ObjectType": "Computer"}])
        );
        // The SID belongs to a domain inAD has a trust record for.
        assert_eq!(
            jdoe["HasSIDHistory"],
            json!([{"ObjectIdentifier": "CHILD.LAB.CORP-S-1-5-21-9-9-9-1105", "ObjectType": "ForeignPrincipal"}])
        );
        // Well-known SIDs are namespaced with the collected domain.
        assert_eq!(
            jdoe["Aces"],
            json!([{"PrincipalSID": "LAB.CORP-S-1-5-32-544", "PrincipalType": "Group", "RightName": "GenericAll", "IsInherited": false}])
        );
        assert_eq!(
            jdoe["ContainedBy"],
            json!({"ObjectIdentifier": "BBBBCCCC-DDDD-EEEE-FFFF-000011112222", "ObjectType": "OU"})
        );
        assert_eq!(jdoe["IsACLProtected"], false);
        assert_eq!(jdoe["IsDeleted"], false);
        let svc = users
            .iter()
            .find(|u| u["ObjectIdentifier"] == "S-1-5-21-1-2-3-1150")
            .unwrap();
        assert_eq!(svc["Properties"]["hasspn"], true);
        assert_eq!(
            svc["Properties"]["serviceprincipalnames"],
            json!(["MSSQLSvc/db01.lab.corp"])
        );
    }

    #[test]
    fn group_members_are_typed_principals() {
        let export = export(&snapshot(), &[Kind::Groups]);
        let group = &data(file(&export, "groups"))[0];
        assert_eq!(
            group["Members"],
            json!([
                {"ObjectIdentifier": "S-1-5-21-1-2-3-1150", "ObjectType": "User"},
                {"ObjectIdentifier": "CHILD.LAB.CORP-S-1-5-21-9-9-9-1105", "ObjectType": "ForeignPrincipal"},
                {"ObjectIdentifier": "DN=CN=Ghost,CN=Nowhere,DC=lab,DC=corp", "ObjectType": "ForeignPrincipal"},
                // jdoe belongs through primaryGroupID only.
                {"ObjectIdentifier": "S-1-5-21-1-2-3-1105", "ObjectType": "User"},
            ])
        );
        assert_eq!(group["IsACLProtected"], true);
        assert_eq!(
            group["Aces"],
            json!([{"PrincipalSID": "S-1-5-21-1-2-3-512", "PrincipalType": "Group", "RightName": "Owns", "IsInherited": false}])
        );
        assert_eq!(group["Properties"]["name"], "DOMAIN USERS@LAB.CORP");
        assert!(group.get("AllowedToDelegate").is_none());
    }

    #[test]
    fn primary_group_members_without_explicit_membership_are_included() {
        // jdoe has primaryGroupID 513 but is not in the group's `member`.
        let export = export(&snapshot(), &[Kind::Groups]);
        let members = data(file(&export, "groups"))[0]["Members"]
            .as_array()
            .unwrap()
            .clone();
        assert!(members
            .iter()
            .any(|m| m["ObjectIdentifier"] == "S-1-5-21-1-2-3-1105"));
    }

    #[test]
    fn domain_record_has_policy_trusts_and_children() {
        let export = export(&snapshot(), &[Kind::Domain]);
        let domain = &data(file(&export, "domains"))[0];
        assert_eq!(domain["ObjectIdentifier"], DOMAIN_SID);
        let props = &domain["Properties"];
        assert_eq!(props["minpwdlength"], 7);
        assert_eq!(props["pwdhistorylength"], 24);
        assert_eq!(props["functionallevel"], "2016");
        assert_eq!(props["lockoutduration"], "-6000000000");
        assert_eq!(props["collected"], true);
        assert_eq!(
            domain["Trusts"],
            json!([{
                "TargetDomainSid": "S-1-5-21-9-9-9",
                "TargetDomainName": "CHILD.LAB.CORP",
                "IsTransitive": true,
                "SidFilteringEnabled": false,
                "TGTDelegationEnabled": false,
                "TrustDirection": "Bidirectional",
                "TrustType": "ParentChild",
                "TrustAttributes": 32,
            }])
        );
        let children = domain["ChildObjects"].as_array().unwrap();
        // Only objects directly below the naming context are the domain's
        // children; the computer sits in the OU and is a child of that.
        let child: Vec<(&str, &str)> = children
            .iter()
            .map(|c| {
                (
                    c["ObjectIdentifier"].as_str().unwrap_or(""),
                    c["ObjectType"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(child.len(), 2, "{child:?}");
        assert!(
            child.contains(&("AAAABBBB-CCCC-DDDD-EEEE-FFFF00001111", "Container")),
            "{child:?}"
        );
        assert!(
            child.contains(&("BBBBCCCC-DDDD-EEEE-FFFF-000011112222", "OU")),
            "{child:?}"
        );
        assert!(!child.iter().any(|(id, _)| *id == "S-1-5-21-1-2-3-1108"));
    }

    #[test]
    fn ou_links_use_guid_and_enforced() {
        let export = export(&snapshot(), &[Kind::Ous]);
        let ou = &data(file(&export, "ous"))[0];
        assert_eq!(
            ou["Links"],
            json!([{"GUID": "6AC1786C-016F-11D2-945F-00C04FB984F9", "IsEnforced": true}])
        );
        assert_eq!(ou["Properties"]["blocksinheritance"], false);
        assert_eq!(ou["ChildObjects"].as_array().unwrap().len(), 2);
        assert_eq!(ou["Properties"]["name"], "SERVERS@LAB.CORP");
    }

    #[test]
    fn computer_record_has_delegation_fields() {
        let export = export(&snapshot(), &[Kind::Computers]);
        let c = &data(file(&export, "computers"))[0];
        assert_eq!(c["Properties"]["name"], "WEB01@LAB.CORP");
        assert_eq!(c["PrimaryGroupSID"], "S-1-5-21-1-2-3-515");
        assert_eq!(
            c["AllowedToAct"],
            json!([{"ObjectIdentifier": "S-1-5-21-1-2-3-1105", "ObjectType": "User"}])
        );
        assert_eq!(c["Properties"]["isdc"], false);
        assert_eq!(c["Properties"]["haslaps"], false);
    }

    #[test]
    fn certificate_authority_lists_templates_and_host() {
        let export = export(&snapshot(), &[Kind::Cas, Kind::Templates]);
        let ca = &data(file(&export, "enterprisecas"))[0];
        assert_eq!(ca["DomainSID"], DOMAIN_SID);
        // No computer in the snapshot has the CA's host name: nothing is
        // named, rather than a value CE cannot link.
        assert!(ca.get("HostingComputer").is_none(), "{ca}");
        assert_eq!(
            ca["EnabledCertTemplates"],
            json!([{"ObjectIdentifier": "CCCCDDDD-EEEE-FFFF-0000-111122223333", "ObjectType": "CertTemplate"}])
        );
        let template = &data(file(&export, "certtemplates"))[0];
        assert_eq!(
            template["ObjectIdentifier"],
            "CCCCDDDD-EEEE-FFFF-0000-111122223333"
        );
        assert_eq!(template["Properties"]["enabled"], false);
    }

    #[test]
    fn ca_hosting_computer_is_resolved_by_host_name() {
        let mut s = snapshot();
        s.computers.push(AdComputer {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1200".into(),
                object_type: "Computer".into(),
                distinguished_name: "CN=CA01,CN=Computers,DC=lab,DC=corp".into(),
                ..Default::default()
            },
            sam_account_name: "CA01$".into(),
            dns_host_name: Some("CA01.lab.corp".into()),
            ..Default::default()
        });
        let export = export(&s, &[Kind::Cas]);
        // The SID, not the distinguished name: CE links the edge to this.
        assert_eq!(
            data(file(&export, "enterprisecas"))[0]["HostingComputer"],
            "S-1-5-21-1-2-3-1200"
        );
    }

    #[test]
    fn ca_hosting_computer_follows_the_authoritys_host_name() {
        let mut s = snapshot();
        s.computers[0].dns_host_name = Some("ca01.lab.corp".into());
        s.cas[0].dns_host_name = Some("CA01.LAB.CORP".into());
        assert_eq!(
            hosting_computer(&s, s.cas[0].dns_host_name.as_deref()),
            Some(s.computers[0].base.object_identifier.clone())
        );
        // Without the attribute, the account name decides.
        s.computers[0].dns_host_name = None;
        s.computers[0].sam_account_name = "CA01$".into();
        assert_eq!(
            hosting_computer(&s, Some("ca01.lab.corp")),
            Some(s.computers[0].base.object_identifier.clone())
        );
        // Two computers with the same short name name nobody.
        let twin = AdComputer {
            base: AdBase {
                object_identifier: "S-1-5-21-9-9-9-1200".into(),
                ..Default::default()
            },
            sam_account_name: "CA01$".into(),
            ..Default::default()
        };
        s.computers.push(twin);
        assert_eq!(hosting_computer(&s, Some("ca01.lab.corp")), None);
        // Nothing collected matches: the key is left out, so that CE does
        // not invent a computer.
        let export = export(&s, &[Kind::Cas]);
        let record = &data(file(&export, "enterprisecas"))[0];
        assert!(record.get("HostingComputer").is_none(), "{record}");
    }

    #[test]
    fn trusts_without_target_sid_are_not_exported() {
        let mut s = snapshot();
        s.trusts[0].target_domain_sid = None;
        let export = export(&s, &[Kind::Domain]);
        assert_eq!(data(file(&export, "domains"))[0]["Trusts"], json!([]));
    }

    #[test]
    fn unknown_relationships_are_dropped_before_validation() {
        let mut s = snapshot();
        s.users[0].base.aces.push(Ace {
            principal_sid: "S-1-5-21-1-2-3-512".into(),
            principal_type: "Group".into(),
            right_name: "SomeMadeUpRight".into(),
            is_inherited: false,
        });
        let export = export(&s, &[Kind::Users]);
        // The exporter refuses to write a relationship CE has no kind for.
        assert!(validate(&export).is_empty());
        let jdoe = data(file(&export, "users"))
            .into_iter()
            .find(|u| u["ObjectIdentifier"] == "S-1-5-21-1-2-3-1105")
            .unwrap();
        assert_eq!(jdoe["Aces"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn validate_reports_structural_problems() {
        let mut bad = export(&snapshot(), &[Kind::Users]);
        bad.files[0].bytes = br#"{"data":[{"ObjectIdentifier":"","Properties":{},"Aces":[{"PrincipalSID":"","RightName":"Nope"}],"InventedKey":1}],"meta":{"type":"users","count":1,"version":5}}"#.to_vec();
        let problems = validate(&bad);
        let joined = problems.join("\n");
        assert!(joined.contains("meta.version"), "{}", joined);
        assert!(joined.contains("InventedKey"), "{}", joined);
        assert!(joined.contains("empty ObjectIdentifier"), "{}", joined);
        assert!(joined.contains("ACE without PrincipalSID"), "{}", joined);
        assert!(joined.contains("not a CE edge kind"), "{}", joined);
        let mut dup = export(&snapshot(), &[Kind::Users]);
        let original = dup.files[0].bytes.clone();
        dup.files.push(ExportedFile {
            name: "users_2.json".into(),
            kind: "users",
            objects: 2,
            bytes: original,
        });
        assert!(validate(&dup)
            .iter()
            .any(|p| p.contains("duplicate ObjectIdentifier")));
        let mut garbage = export(&snapshot(), &[Kind::Gpos]);
        garbage.files[0].bytes = b"{not json".to_vec();
        assert!(validate(&garbage)
            .iter()
            .any(|p| p.contains("not valid JSON")));
    }

    #[test]
    fn exported_key_sets_stay_within_the_ce_model() {
        // Every key any builder emits must be one CE decodes.
        let export = export(
            &snapshot(),
            &[
                Kind::Domain,
                Kind::Users,
                Kind::Groups,
                Kind::Computers,
                Kind::Ous,
                Kind::Containers,
                Kind::Gpos,
                Kind::Cas,
                Kind::Templates,
            ],
        );
        for file in &export.files {
            let (_, keys) = KEYS_PER_TYPE.iter().find(|(k, _)| *k == file.kind).unwrap();
            for item in data(file) {
                for key in item.as_object().unwrap().keys() {
                    assert!(keys.contains(&key.as_str()), "{}: {}", file.name, key);
                }
            }
        }
    }

    #[test]
    fn empty_snapshot_exports_empty_but_valid_files() {
        let export = export(&AdSnapshot::default(), &[Kind::Users, Kind::Domain]);
        assert_eq!(validate(&export), Vec::<String>::new());
        assert_eq!(file(&export, "users").objects, 0);
    }
}
