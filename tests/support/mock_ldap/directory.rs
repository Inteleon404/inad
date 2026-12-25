//! The mock directory itself: the domain object, its containers,
//! organizational units, group policy objects, trusts and foreign security
//! principals, assembled with the accounts and the configuration into one
//! [`directory`].
#![allow(dead_code)]

use super::accounts;
use super::builders::*;
use super::configuration::*;

/// Object GUIDs of the group policy objects, as they appear in `gPLink`.
pub const GPO_DEFAULT_DOMAIN: &str = "31B2F340-016D-11D2-945F-00C04FB984F9";
pub const GPO_DEFAULT_DC: &str = "6AC1786C-016F-11D2-945F-00C04FB984F9";
pub const GPO_BASELINE_SERVERS: &str = "A2C1B3D4-1234-4ABC-9DEF-00112233AABB";
pub const GPO_APP_LOCKDOWN: &str = "B7D2E3F4-5678-4DEF-8ABC-00AABBCCDDEE";
pub const GPO_WORKSTATION_HARDENING: &str = "C3D4E5F6-9ABC-4DEF-8012-3456789ABCDE";

pub const OU_COUNT: usize = 6;
pub const GPO_COUNT: usize = 5;
/// Domain-level containers, plus the containers of the configuration
/// naming context (which a subtree search from the domain base reaches).
pub const CONTAINER_COUNT: usize = 9 + 9;
pub const TRUST_COUNT: usize = 3;
pub const FOREIGN_PRINCIPAL_COUNT: usize = 3;

pub fn gpo_dn(guid_text: &str) -> String {
    format!("CN={{{guid_text}}},{POLICIES_DN}")
}

/// A `gPLink` value: one link to a group policy object, with its options
/// (bit 1 disables the link, bit 2 enforces it).
pub fn gpo_link(guid_text: &str, options: i64) -> String {
    format!("[LDAP://{};{options}]", gpo_dn(guid_text))
}

// ━━ rootDSE and the domain ━━

/// What a domain controller answers for the rootDSE.
pub fn rootdse_entry() -> DirEntry {
    DirEntry::new("")
        .text("configurationNamingContext", &[CONFIG_DN])
        .text("defaultNamingContext", &[BASE_DN])
        .text("domainControllerFunctionality", &["6"])
        .text("domainFunctionality", &["7"])
        .text("dnsHostName", &["DC01.lab.corp"])
        .text("forestFunctionality", &["7"])
        .text("isGlobalCatalogReady", &["TRUE"])
        .text(
            "ldapServiceName",
            &["lab.corp:dc01$@LAB.CORP"],
        )
        .text(
            "namingContexts",
            &[
                SCHEMA_DN,
                CONFIG_DN,
                BASE_DN,
                "DC=DomainDnsZones,DC=lab,DC=corp",
                "DC=ForestDnsZones,DC=lab,DC=corp",
            ],
        )
        .text("rootDomainNamingContext", &[BASE_DN])
        .text(
            "serverName",
            &["CN=NTDS Settings,CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=lab,DC=corp"],
        )
        .text("subschemaSubentry", &["CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=corp"])
        .text(
            "supportedControl",
            &[
                "1.2.840.113556.1.4.319",
                "1.2.840.113556.1.4.805",
                "1.2.840.113556.1.4.1781",
                "1.2.840.113556.1.4.473",
                "1.2.840.113556.1.4.1948",
            ],
        )
        .text(
            "supportedSASLMechanisms",
            &["GSSAPI", "GSS-SPNEGO", "EXTERNAL"],
        )
        .text("vendorName", &["Microsoft"])
        .text("vendorVersion", &["Windows Server 2019 Datacenter"])
}

/// The domain object with its password policy and descriptor. One
/// misconfiguration: `ops_admin` may replicate everything from the domain
/// (the two rights a domain controller sync needs).
fn domain_entry() -> DirEntry {
    let ops_admin = domain_sid(rid::OPS_ADMIN);
    let descriptor = descriptor(
        &domain_sid(rid::DOMAIN_ADMINS),
        &domain_sid(rid::DOMAIN_ADMINS),
        false,
        &[
            Ace::allow(FULL, SYSTEM_SID),
            Ace::allow(FULL, domain_sid(rid::DOMAIN_ADMINS)),
            Ace::allow(FULL, BUILTIN_ADMINS),
            Ace::allow(READ, EVERYONE),
            Ace::allow(READ, AUTHENTICATED_USERS),
            Ace::allow_on(DS_CONTROL_ACCESS, RIGHT_GET_CHANGES, ENTERPRISE_DCS),
            Ace::allow_on(DS_CONTROL_ACCESS, RIGHT_GET_CHANGES_ALL, ENTERPRISE_DCS),
            Ace::allow_on(
                DS_CONTROL_ACCESS,
                RIGHT_GET_CHANGES_FILTERED,
                ENTERPRISE_DCS,
            ),
            Ace::allow_on(DS_CONTROL_ACCESS, RIGHT_GET_CHANGES, PRE_WIN2K_ACCESS),
            Ace::allow_on(DS_CONTROL_ACCESS, RIGHT_GET_CHANGES, &ops_admin),
            Ace::allow_on(DS_CONTROL_ACCESS, RIGHT_GET_CHANGES_ALL, &ops_admin),
        ],
    );
    DirEntry::new(BASE_DN)
        .classes(&["top", "domain", "domainDNS"])
        .text("distinguishedName", &[BASE_DN])
        .text("dc", &["lab"])
        .text("name", &["lab"])
        .text("description", &["Millennium Corp lab domain"])
        .raw("objectSid", vec![sid(DOMAIN_SID)])
        .raw(
            "objectGUID",
            vec![guid("3ac7d0f2-8b4e-4b1f-9d5a-6f1f3b0a1c11").to_vec()],
        )
        .text("whenCreated", &[DOMAIN_CREATED])
        .text("whenChanged", &[CHANGED])
        .text("msDS-Behavior-Version", &["7"])
        .text("minPwdLength", &["7"])
        .text("pwdHistoryLength", &["24"])
        // 1: complexity, 4: no clear-text change; 16 (reversible) is not set.
        .text("pwdProperties", &["5"])
        .text("maxPwdAge", &["-3628800000000000"])
        .text("minPwdAge", &["-864000000000"])
        .text("lockoutThreshold", &["0"])
        .text("lockoutDuration", &["-18000000000"])
        .text("lockoutObservationWindow", &["-18000000000"])
        .text("ms-DS-MachineAccountQuota", &["10"])
        .text("dsHeuristics", &["{0000002}"])
        .text("gPLink", &[&gpo_link(GPO_DEFAULT_DOMAIN, 0)])
        .text("gPOptions", &["0"])
        .raw("nTSecurityDescriptor", vec![descriptor])
}

// ━━ Containers and organizational units ━━

fn container(dn: &str, name: &str, description: &str) -> DirEntry {
    DirEntry::new(dn)
        .classes(&["top", "container"])
        .text("cn", &[name])
        .text("name", &[name])
        .text("distinguishedName", &[dn])
        .text("description", &[description])
        .raw("objectGUID", vec![text_guid(0x434f_4e44, dn).to_vec()])
        .text("whenCreated", &[DOMAIN_CREATED])
        .text("whenChanged", &[CHANGED])
}

/// An organizational unit.
fn ou(
    dn: &str,
    name: &str,
    description: &str,
    gplink: Option<String>,
    gpo_options: Option<&str>,
    aces: Vec<Ace>,
) -> DirEntry {
    let mut entry = DirEntry::new(dn)
        .classes(&["top", "organizationalUnit"])
        .text("ou", &[name])
        .text("name", &[name])
        .text("distinguishedName", &[dn])
        .text("description", &[description])
        .raw("objectGUID", vec![text_guid(0x4f55_2020, dn).to_vec()])
        .text("whenCreated", &[DOMAIN_CREATED])
        .text("whenChanged", &[CHANGED]);
    if let Some(link) = gplink {
        entry = entry.text("gPLink", &[&link]);
    }
    if let Some(options) = gpo_options {
        entry = entry.text("gPOptions", &[options]);
    }
    let mut base = vec![
        Ace::allow(FULL, SYSTEM_SID),
        Ace::allow(FULL, domain_sid(rid::DOMAIN_ADMINS)),
        Ace::allow(READ, EVERYONE),
        Ace::allow(READ, AUTHENTICATED_USERS),
    ];
    base.extend(aces);
    entry.raw(
        "nTSecurityDescriptor",
        vec![descriptor(
            &domain_sid(rid::DOMAIN_ADMINS),
            &domain_sid(rid::DOMAIN_ADMINS),
            false,
            &base,
        )],
    )
}

fn containers() -> Vec<DirEntry> {
    vec![
        DirEntry::new(BUILTIN_DN)
            .classes(&["top", "builtinDomain"])
            .text("cn", &["Builtin"])
            .text("name", &["Builtin"])
            .text("distinguishedName", &[BUILTIN_DN])
            .raw("objectSid", vec![sid("S-1-5-32")])
            .raw(
                "objectGUID",
                vec![guid("b1a2c3d4-5e6f-4a7b-9c8d-0e1f2a3b4c05").to_vec()],
            )
            .text("whenCreated", &[DOMAIN_CREATED])
            .text("whenChanged", &[CHANGED]),
        container(
            USERS_DN,
            "Users",
            "Default container for upgraded user accounts",
        ),
        container(
            "CN=Computers,DC=lab,DC=corp",
            "Computers",
            "Default container for upgraded computer accounts",
        ),
        container(SYSTEM_DN, "System", ""),
        container(POLICIES_DN, "Policies", ""),
        container(FSP_DN, "ForeignSecurityPrincipals", ""),
        container(
            "CN=AdminSDHolder,CN=System,DC=lab,DC=corp",
            "AdminSDHolder",
            "",
        ),
        container(
            "CN=Program Data,CN=System,DC=lab,DC=corp",
            "Program Data",
            "",
        ),
        DirEntry::new("CN=LostAndFound,CN=System,DC=lab,DC=corp")
            .classes(&["top", "lostAndFound"])
            .text("cn", &["LostAndFound"])
            .text("name", &["LostAndFound"])
            .text(
                "distinguishedName",
                &["CN=LostAndFound,CN=System,DC=lab,DC=corp"],
            )
            .raw(
                "objectGUID",
                vec![guid("c2b3d4e5-6f7a-4b8c-9d0e-1f2a3b4c5d06").to_vec()],
            )
            .text("whenCreated", &[DOMAIN_CREATED])
            .text("whenChanged", &[CHANGED]),
    ]
}

fn ous() -> Vec<DirEntry> {
    // Inherited by every computer under OU=Servers.
    let delegated = vec![
        Ace::allow(FULL, domain_sid(rid::HDESK1))
            .inheritable()
            .inherit_only()
            .applying_to(CLASS_COMPUTER),
        // Scoped to group objects: must not reach the computers.
        Ace::allow(FULL, user_sid(20))
            .inheritable()
            .inherit_only()
            .applying_to(CLASS_GROUP),
        // Scoped to user objects: reaches computers, which are users in the
        // schema (objectClass lists both).
        Ace::allow(GENERIC_WRITE, user_sid(19))
            .inheritable()
            .inherit_only()
            .applying_to(CLASS_USER),
        // user12 may link group policies to the unit.
        Ace::allow_on(DS_WRITE_PROP, RIGHT_WRITE_GP_LINK, user_sid(12)),
    ];
    vec![
        ou(
            DC_OU_DN,
            "Domain Controllers",
            "Default container for domain controllers",
            Some(gpo_link(GPO_DEFAULT_DC, 0)),
            Some("0"),
            vec![],
        ),
        ou(
            SERVERS_OU_DN,
            "Servers",
            "Member servers",
            Some(gpo_link(GPO_BASELINE_SERVERS, 2)),
            Some("0"),
            delegated,
        ),
        ou(
            WORKSTATIONS_OU_DN,
            "Workstations",
            "Staff workstations",
            Some(format!(
                "{}{}",
                gpo_link(GPO_APP_LOCKDOWN, 1),
                gpo_link(GPO_WORKSTATION_HARDENING, 0)
            )),
            Some("0"),
            vec![],
        ),
        ou(
            FLEET_OU_DN,
            "Fleet",
            "Shared workstations",
            None,
            None,
            vec![],
        ),
        ou(
            SERVICE_OU_DN,
            "Service Accounts",
            "Accounts under change control",
            None,
            None,
            vec![],
        ),
        ou(
            ADMIN_OU_DN,
            "Admin",
            "Administrative accounts; inheritance is blocked here",
            None,
            Some("1"),
            vec![],
        ),
    ]
}

// ━━ Group policy objects ━━

fn gpo(guid_text: &str, display: &str, flags: &str, aces: Vec<Ace>) -> DirEntry {
    let dn = gpo_dn(guid_text);
    let mut base = vec![
        Ace::allow(FULL, SYSTEM_SID),
        Ace::allow(FULL, domain_sid(rid::DOMAIN_ADMINS)),
        Ace::allow(READ, EVERYONE),
        Ace::allow(READ, AUTHENTICATED_USERS),
        Ace::allow(GENERIC_WRITE, domain_sid(rid::GPO_CREATORS)),
    ];
    base.extend(aces);
    DirEntry::new(&dn)
        .classes(&["top", "container", "groupPolicyContainer"])
        .text("cn", &[&format!("{{{guid_text}}}")])
        .text("name", &[&format!("{{{guid_text}}}")])
        .text("displayName", &[display])
        .text("distinguishedName", &[&dn])
        .text(
            "gPCFileSysPath",
            &[&format!(
                "\\\\lab.corp\\SYSVOL\\lab.corp\\Policies\\{{{guid_text}}}"
            )],
        )
        .text("flags", &[flags])
        .text("versionNumber", &["131074"])
        .text(
            "gPCMachineExtensionNames",
            &["[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"],
        )
        .raw("objectGUID", vec![guid(guid_text).to_vec()])
        .text("whenCreated", &[DOMAIN_CREATED])
        .text("whenChanged", &[CHANGED])
        .raw(
            "nTSecurityDescriptor",
            vec![descriptor(
                &domain_sid(rid::DOMAIN_ADMINS),
                &domain_sid(rid::DOMAIN_ADMINS),
                false,
                &base,
            )],
        )
}

fn gpos() -> Vec<DirEntry> {
    vec![
        gpo(GPO_DEFAULT_DOMAIN, "Default Domain Policy", "0", vec![]),
        gpo(
            GPO_DEFAULT_DC,
            "Default Domain Controllers Policy",
            "0",
            vec![],
        ),
        // user14 may edit this policy, which is enforced on every server.
        gpo(
            GPO_BASELINE_SERVERS,
            "Baseline Servers",
            "0",
            vec![Ace::allow(GENERIC_WRITE, user_sid(14))],
        ),
        gpo(GPO_APP_LOCKDOWN, "App Lockdown", "2", vec![]),
        gpo(
            GPO_WORKSTATION_HARDENING,
            "Workstation Hardening",
            "0",
            vec![],
        ),
    ]
}

// ━━ Trusts and foreign principals ━━

/// The trust objects under `CN=System`: a child domain in the forest, a
/// forest trust, and an inbound external trust to a down-level domain.
fn trusts() -> Vec<DirEntry> {
    let trust =
        |name: &str, flat: &str, target: &str, direction: &str, kind: &str, attributes: &str| {
            let dn = format!("CN={name},{SYSTEM_DN}");
            DirEntry::new(&dn)
                .classes(&["top", "leaf", "trustedDomain"])
                .text("cn", &[name])
                .text("name", &[name])
                .text("distinguishedName", &[&dn])
                .text("flatName", &[flat])
                .raw("securityIdentifier", vec![sid(target)])
                .text("trustDirection", &[direction])
                .text("trustType", &[kind])
                .text("trustAttributes", &[attributes])
                .text("trustPartner", &[&format!("{flat}.LAB.CORP")])
                .raw("objectGUID", vec![text_guid(0x5452_5553, &dn).to_vec()])
                .text("whenCreated", &[DOMAIN_CREATED])
                .text("whenChanged", &[CHANGED])
        };
    vec![
        // 3: bidirectional; 2: uplevel (Windows 2000+); 32: within the forest.
        trust("CHILD", "CHILD", CHILD_SID, "3", "2", "32"),
        // 8: forest transitive; 2048: no TGT delegation.
        trust(
            "FABRIKAM",
            "FABRIKAM",
            "S-1-5-21-77-77-77",
            "3",
            "2",
            "2056",
        ),
        // 1: inbound; 1: downlevel; 4: quarantined (SID-filtered).
        trust("OLDNET", "OLDNET", "S-1-5-21-55-55-55", "1", "1", "4"),
    ]
}

/// `CN=S-1-5-11,...` style objects for principals of other domains and
/// well-known ones.
fn foreign_principals() -> Vec<DirEntry> {
    let one = |sid_text: &str| {
        let dn = format!("CN={sid_text},{FSP_DN}");
        DirEntry::new(&dn)
            .classes(&["top", "leaf", "foreignSecurityPrincipal"])
            .text("cn", &[sid_text])
            .text("name", &[sid_text])
            .text("distinguishedName", &[&dn])
            .raw("objectSid", vec![sid(sid_text)])
            .raw(
                "objectGUID",
                vec![text_guid(0x4653_5000, sid_text).to_vec()],
            )
            .text("whenCreated", &[DOMAIN_CREATED])
            .text("whenChanged", &[CHANGED])
    };
    vec![
        one("S-1-5-11"), // Authenticated Users
        one("S-1-5-4"),  // Interactive
        one(&format!("{CHILD_SID}-1105")),
    ]
}

/// The complete directory, rootDSE first.
pub fn directory() -> Vec<DirEntry> {
    let mut out = vec![rootdse_entry(), domain_entry()];
    out.extend(containers());
    out.extend(ous());
    out.extend(gpos());
    out.extend(accounts::groups());
    out.extend(accounts::users());
    out.extend(accounts::computers());
    out.extend(trusts());
    out.extend(foreign_principals());
    out.extend(super::configuration::configuration_entries());
    out
}
