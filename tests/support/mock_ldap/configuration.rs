//! The configuration naming context of the mock directory: schema,
//! extended rights, certificate services, partitions and their containers.
#![allow(dead_code)]

use super::builders::*;

// ━━ Schema GUIDs ━━

/// `schemaIDGUID` of attributes the access-control engine resolves.
pub const ATTR_MEMBER: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
pub const ATTR_SPN: &str = "f3a64788-5306-11d1-a9c5-0000f80367c1";
pub const ATTR_KEY_CREDENTIAL_LINK: &str = "5b47d60f-6090-40b2-9f37-2a4de88f3063";
pub const ATTR_ALLOWED_TO_ACT: &str = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79";
pub const ATTR_GPLINK: &str = "f30e3bbf-9ff0-11d1-b603-0000f80367c1";
/// `msLAPS-Password` and `msMcs-AdmPwd` (the legacy LAPS attribute).
pub const ATTR_LAPS_PASSWORD: &str = "c9577b85-12a1-4c1e-8e3c-ae5b41c9b9f1";
pub const ATTR_LEGACY_LAPS_PASSWORD: &str = "b8a9d0c7-6e5f-4a4b-9b3c-2d1e0f9a8b7c";
pub const ATTR_LAPS_ENCRYPTED_PASSWORD: &str = "9d9c7b6a-5f4e-4d3c-b2a1-0f1e2d3c4b5a";

/// `schemaIDGUID` of object classes.
pub const CLASS_USER: &str = "bf967aba-0de6-11d0-a285-00aa003049e2";
pub const CLASS_COMPUTER: &str = "bf967a86-0de6-11d0-a285-00aa003049e2";
pub const CLASS_GROUP: &str = "bf967a9c-0de6-11d0-a285-00aa003049e2";
pub const CLASS_ORGANIZATIONAL_UNIT: &str = "bf967aa5-0de6-11d0-a285-00aa003049e2";
pub const CLASS_CONTAINER: &str = "bf967a8b-0de6-11d0-a285-00aa003049e2";
pub const CLASS_GMSA: &str = "7b8b558a-93a5-4af7-adca-c023ecef3dbc";

// ━━ Extended rights and validated writes ━━

pub const RIGHT_CHANGE_PASSWORD: &str = "ab721a53-1e2f-11d0-9819-00aa0040529b";
pub const RIGHT_FORCE_CHANGE_PASSWORD: &str = "00299570-246d-11d0-a768-00aa006e0529";
pub const RIGHT_GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
pub const RIGHT_GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
pub const RIGHT_GET_CHANGES_FILTERED: &str = "89e95b76-444d-4c62-991a-0facbeda640c";
pub const RIGHT_ENROLL: &str = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
pub const RIGHT_AUTO_ENROLL: &str = "a05b8cc2-17ba-4768-8912-d489b1c7c2c4";
pub const RIGHT_SELF_MEMBERSHIP: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
pub const RIGHT_WRITE_GP_LINK: &str = "f30e3bbe-9ff0-11d1-b603-0000f80367c1";
pub const RIGHT_VALIDATED_DNS_HOST: &str = "72e39547-7b18-11d1-adef-00c04fd8d5cd";
pub const RIGHT_VALIDATED_SPN: &str = "f3a64788-5306-11d1-a9c5-0000f80367c1";

// ━━ Container DNs of the configuration ━━

pub const EXTENDED_RIGHTS_DN: &str = "CN=Extended-Rights,CN=Configuration,DC=lab,DC=corp";
pub const PARTITIONS_DN: &str = "CN=Partitions,CN=Configuration,DC=lab,DC=corp";
pub const SERVICES_DN: &str = "CN=Services,CN=Configuration,DC=lab,DC=corp";
pub const PKS_DN: &str = "CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=corp";
pub const ENROLLMENT_SERVICES_DN: &str =
    "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=corp";
pub const TEMPLATES_DN: &str =
    "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=corp";
pub const OID_DN: &str =
    "CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=corp";

/// Name of the enterprise certificate authority.
pub const CA_NAME: &str = "LAB-CA";
/// Templates the certificate authority is configured to issue.
pub const CA_TEMPLATES: &[&str] = &[
    "User",
    "Machine",
    "Corp Web Server",
    "Corp Legacy",
    "Corp Enroll Agent",
    "Corp High Assurance",
    "Corp Code Signing",
];
/// `msPKI-Certificate-Name-Flag` of the ordinary templates: the subject is
/// the common name, the alternative name the UPN ([MS-CRTD] 2.28).
const NAME_FROM_DIRECTORY: &str = "1107296256";

fn container(dn: &str, name: &str) -> DirEntry {
    DirEntry::new(dn)
        .classes(&["top", "container"])
        .text("cn", &[name])
        .text("name", &[name])
        .text("distinguishedName", &[dn])
        .raw("objectGUID", vec![text_guid(0x434f_4e46, dn).to_vec()])
        .text("whenCreated", &[DOMAIN_CREATED])
        .text("whenChanged", &[CHANGED])
}

// ━━ Schema ━━

fn attribute_schema(common_name: &str, ldap_name: &str, schema_guid: &str) -> DirEntry {
    let dn = format!("CN={common_name},{SCHEMA_DN}");
    DirEntry::new(&dn)
        .classes(&["top", "attributeSchema"])
        .text("cn", &[common_name])
        .text("name", &[common_name])
        .text("distinguishedName", &[&dn])
        .text("lDAPDisplayName", &[ldap_name])
        .raw("schemaIDGUID", vec![guid(schema_guid).to_vec()])
        .text("whenCreated", &[DOMAIN_CREATED])
}

fn class_schema(
    common_name: &str,
    ldap_name: &str,
    schema_guid: &str,
    subclass_of: &str,
) -> DirEntry {
    let dn = format!("CN={common_name},{SCHEMA_DN}");
    DirEntry::new(&dn)
        .classes(&["top", "classSchema"])
        .text("cn", &[common_name])
        .text("name", &[common_name])
        .text("distinguishedName", &[&dn])
        .text("lDAPDisplayName", &[ldap_name])
        .text("subClassOf", &[subclass_of])
        .raw("schemaIDGUID", vec![guid(schema_guid).to_vec()])
        .text("whenCreated", &[DOMAIN_CREATED])
}

fn extended_right(common_name: &str, display: &str, rights_guid: &str) -> DirEntry {
    let dn = format!("CN={common_name},{EXTENDED_RIGHTS_DN}");
    DirEntry::new(&dn)
        .classes(&["top", "controlAccessRight"])
        .text("cn", &[common_name])
        .text("name", &[common_name])
        .text("distinguishedName", &[&dn])
        .text("displayName", &[display])
        .text("rightsGuid", &[rights_guid])
        .text("whenCreated", &[DOMAIN_CREATED])
}

// ━━ Certificate services ━━

fn template_dn(name: &str) -> String {
    format!("CN={name},{TEMPLATES_DN}")
}

/// A certificate template. `text` holds the template's own flags.
fn template(
    name: &str,
    display: &str,
    schema_version: &str,
    ekus: &[&str],
    aces: &[Ace],
    text: &[(&'static str, &[&str])],
) -> DirEntry {
    let dn = template_dn(name);
    let mut entry = DirEntry::new(&dn)
        .classes(&["top", "pKICertificateTemplate"])
        .text("cn", &[name])
        .text("name", &[name])
        .text("distinguishedName", &[&dn])
        .text("displayName", &[display])
        .raw("objectGUID", vec![text_guid(0x5445_4d50, &dn).to_vec()])
        .text("msPKI-Template-Schema-Version", &[schema_version])
        .text("whenCreated", &[DOMAIN_CREATED])
        .text("whenChanged", &[CHANGED])
        .text("revision", &["100"]);
    if !ekus.is_empty() {
        entry = entry.text("pKIExtendedKeyUsage", ekus);
    }
    for (attribute, values) in text {
        entry = entry.text(attribute, values);
    }
    let owner = "S-1-5-32-544";
    let group = domain_sid(rid::ENTERPRISE_ADMINS);
    entry.raw(
        "nTSecurityDescriptor",
        vec![descriptor(owner, &group, false, aces)],
    )
}

fn oid(common_name: &str, display: &str, oid: &str, group_link: Option<&str>) -> DirEntry {
    let dn = format!("CN={common_name},{OID_DN}");
    let mut entry = DirEntry::new(&dn)
        .classes(&["top", "msPKI-Enterprise-Oid"])
        .text("cn", &[common_name])
        .text("name", &[common_name])
        .text("distinguishedName", &[&dn])
        .text("displayName", &[display])
        .text("msPKI-Cert-Template-OID", &[oid])
        .raw("objectGUID", vec![text_guid(0x4f49_4431, &dn).to_vec()])
        .text("whenCreated", &[DOMAIN_CREATED]);
    if let Some(link) = group_link {
        entry = entry.text("msDS-OIDToGroupLink", &[link]);
    }
    entry
}

/// OID of the issuance policy "High Assurance", linked to the Helpdesk group.
pub const HIGH_ASSURANCE_POLICY_OID: &str = "1.3.6.1.4.1.311.21.42";

// ━━ Partitions ━━

fn cross_ref(cn: &str, naming_context: &str, dns_root: &str, netbios: Option<&str>) -> DirEntry {
    let dn = format!("CN={cn},{PARTITIONS_DN}");
    let mut entry = DirEntry::new(&dn)
        .classes(&["top", "crossRef"])
        .text("cn", &[cn])
        .text("name", &[cn])
        .text("distinguishedName", &[&dn])
        .text("nCName", &[naming_context])
        .text("dnsRoot", &[dns_root])
        .raw("objectGUID", vec![text_guid(0x4352_4f53, &dn).to_vec()])
        .text("whenCreated", &[DOMAIN_CREATED]);
    if let Some(netbios) = netbios {
        entry = entry.text("nETBIOSName", &[netbios]);
    }
    entry
}

/// Every entry of the configuration naming context.
pub fn configuration_entries() -> Vec<DirEntry> {
    let mut out = vec![
        DirEntry::new(CONFIG_DN)
            .classes(&["top", "configuration"])
            .text("distinguishedName", &[CONFIG_DN])
            .raw(
                "objectGUID",
                vec![guid("0f0e0d0c-0b0a-4908-8706-050403020100").to_vec()],
            )
            .text("whenCreated", &[DOMAIN_CREATED]),
        DirEntry::new(SCHEMA_DN)
            .classes(&["top", "dMD"])
            .text("distinguishedName", &[SCHEMA_DN])
            .raw(
                "objectGUID",
                vec![guid("2a3b4c5d-6e7f-4809-8a0b-1c2d3e4f5061").to_vec()],
            )
            .text("whenCreated", &[DOMAIN_CREATED]),
        container("CN=Sites,CN=Configuration,DC=lab,DC=corp", "Sites"),
        container(SERVICES_DN, "Services"),
        container(
            "CN=Windows NT,CN=Configuration,DC=lab,DC=corp",
            "Windows NT",
        ),
        container(PARTITIONS_DN, "Partitions"),
        container(EXTENDED_RIGHTS_DN, "Extended-Rights"),
        container(PKS_DN, "Public Key Services"),
        container(ENROLLMENT_SERVICES_DN, "Enrollment Services"),
        container(TEMPLATES_DN, "Certificate Templates"),
        container(OID_DN, "OID"),
    ];

    // Schema: the attributes and classes access-control entries refer to.
    out.extend([
        attribute_schema("Member", "member", ATTR_MEMBER),
        attribute_schema("Service-Principal-Name", "servicePrincipalName", ATTR_SPN),
        attribute_schema(
            "ms-DS-Key-Credential-Link",
            "msDS-KeyCredentialLink",
            ATTR_KEY_CREDENTIAL_LINK,
        ),
        attribute_schema(
            "ms-DS-Allowed-To-Act-On-Behalf-Of-Other-Identity",
            "msDS-AllowedToActOnBehalfOfOtherIdentity",
            ATTR_ALLOWED_TO_ACT,
        ),
        attribute_schema("GP-Link", "gPLink", ATTR_GPLINK),
        attribute_schema("ms-LAPS-Password", "msLAPS-Password", ATTR_LAPS_PASSWORD),
        attribute_schema(
            "ms-LAPS-EncryptedPassword",
            "msLAPS-EncryptedPassword",
            ATTR_LAPS_ENCRYPTED_PASSWORD,
        ),
        attribute_schema("ms-Mcs-AdmPwd", "msMcs-AdmPwd", ATTR_LEGACY_LAPS_PASSWORD),
        attribute_schema(
            "ms-DS-Group-MSA-Membership",
            "msDS-GroupMSAMembership",
            "206351d0-79c9-4cba-aa78-1dddc7e0f76c",
        ),
        attribute_schema(
            "Distinguished-Name",
            "distinguishedName",
            "0070c027-0e3a-4a3c-b2a1-0d1c3f4b5a6e",
        ),
    ]);
    out.extend([
        class_schema(
            "Person",
            "person",
            "bf967a7a-0de6-11d0-a285-00aa003049e2",
            "top",
        ),
        class_schema(
            "Organizational-Person",
            "organizationalPerson",
            "bf967a83-0de6-11d0-a285-00aa003049e2",
            "person",
        ),
        class_schema("User", "user", CLASS_USER, "organizationalPerson"),
        class_schema("Computer", "computer", CLASS_COMPUTER, "user"),
        class_schema("Group", "group", CLASS_GROUP, "top"),
        class_schema(
            "Organizational-Unit",
            "organizationalUnit",
            CLASS_ORGANIZATIONAL_UNIT,
            "top",
        ),
        class_schema("Container", "container", CLASS_CONTAINER, "top"),
        class_schema(
            "msDS-Group-Managed-Service-Account",
            "msDS-GroupManagedServiceAccount",
            CLASS_GMSA,
            "msDS-ManagedServiceAccount",
        ),
        class_schema(
            "msDS-Managed-Service-Account",
            "msDS-ManagedServiceAccount",
            "ce206244-5827-4a86-ba1c-1c0c386c10b7",
            "user",
        ),
        class_schema(
            "Domain",
            "domain",
            "bf967a7b-0de6-11d0-a285-00aa003049e2",
            "top",
        ),
        class_schema(
            "Domain-DNS",
            "domainDNS",
            "19195a5a-6da0-11d0-afd3-00c04fd930c9",
            "domain",
        ),
        class_schema(
            "Builtin-Domain",
            "builtinDomain",
            "bf967a7f-0de6-11d0-a285-00aa003049e2",
            "domain",
        ),
        class_schema(
            "Group-Policy-Container",
            "groupPolicyContainer",
            "fadf2239-12a1-4b2f-9c3c-8f0d1c4b5e6f",
            "container",
        ),
        class_schema(
            "Foreign-Security-Principal",
            "foreignSecurityPrincipal",
            "5cb41ed1-0e4c-11d0-a1b6-0000f80367c1",
            "top",
        ),
        class_schema(
            "Trusted-Domain",
            "trustedDomain",
            "5cb41ed2-0e4c-11d0-a1b6-0000f80367c1",
            "top",
        ),
        class_schema(
            "Lost-And-Found",
            "lostAndFound",
            "5cb41ed3-0e4c-11d0-a1b6-0000f80367c1",
            "top",
        ),
    ]);

    // Extended rights.
    out.extend([
        extended_right("Change-Password", "Change Password", RIGHT_CHANGE_PASSWORD),
        extended_right(
            "User-Force-Change-Password",
            "Reset Password",
            RIGHT_FORCE_CHANGE_PASSWORD,
        ),
        extended_right(
            "Replicating-Directory-Changes",
            "Replicating Directory Changes",
            RIGHT_GET_CHANGES,
        ),
        extended_right(
            "Replicating-Directory-Changes-All",
            "Replicating Directory Changes All",
            RIGHT_GET_CHANGES_ALL,
        ),
        extended_right(
            "Replicating-Directory-Changes-In-Filtered-Set",
            "Replicating Directory Changes In Filtered Set",
            RIGHT_GET_CHANGES_FILTERED,
        ),
        extended_right("Enroll", "Enroll", RIGHT_ENROLL),
        extended_right("Auto-Enrollment", "Auto-enrollment", RIGHT_AUTO_ENROLL),
        extended_right(
            "Self-Membership",
            "Add/Remove self as member",
            RIGHT_SELF_MEMBERSHIP,
        ),
        extended_right(
            "Apply-Group-Policy",
            "Apply group policy",
            "edacfd8f-ffb3-11d1-b41d-00a0c968f939",
        ),
    ]);

    // Partitions: the NetBIOS name of this domain, and cross references
    // without one.
    out.extend([
        cross_ref(
            "6654b2a2-3d4e-4f50-9a8b-7c6d5e4f3a2b",
            BASE_DN,
            "lab.corp",
            Some(NETBIOS),
        ),
        cross_ref(
            "a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
            "DC=child,DC=lab,DC=corp",
            "child.lab.corp",
            Some("CHILD"),
        ),
        cross_ref("Enterprise", CONFIG_DN, "lab.corp", None),
        cross_ref(
            "ForestDnsZones",
            "DC=ForestDnsZones,DC=lab,DC=corp",
            "ForestDnsZones.lab.corp",
            None,
        ),
        cross_ref(
            "DomainDnsZones",
            "DC=DomainDnsZones,DC=lab,DC=corp",
            "DomainDnsZones.lab.corp",
            None,
        ),
    ]);

    // Certificate services.
    let ca_dn = format!("CN={CA_NAME},{ENROLLMENT_SERVICES_DN}");
    out.push(
        DirEntry::new(&ca_dn)
            .classes(&["top", "pKIEnrollmentService"])
            .text("cn", &[CA_NAME])
            .text("name", &[CA_NAME])
            .text("distinguishedName", &[&ca_dn])
            .text("dNSHostName", &["DC01.lab.corp"])
            .text("certificateTemplates", CA_TEMPLATES)
            .raw(
                "objectGUID",
                vec![guid("1f2e3d4c-5b6a-4978-8765-6a7b8c9d0e1f").to_vec()],
            )
            .text("flags", &["0"])
            .text("whenCreated", &[DOMAIN_CREATED])
            .text("whenChanged", &[CHANGED])
            // ESC5: the IT Ops group, which does not administer the domain,
            // may rewrite the certificate authority object.
            .raw(
                "nTSecurityDescriptor",
                vec![descriptor(
                    BUILTIN_ADMINS,
                    &domain_sid(rid::ENTERPRISE_ADMINS),
                    true,
                    &[
                        Ace::allow(READ, AUTHENTICATED_USERS),
                        Ace::allow(GENERIC_WRITE, domain_sid(rid::IT_OPS)),
                    ],
                )],
            ),
    );
    let enroll = |who: String| Ace::allow_on(DS_CONTROL_ACCESS, RIGHT_ENROLL, who);
    let auto_enroll = |who: String| Ace::allow_on(DS_CONTROL_ACCESS, RIGHT_AUTO_ENROLL, who);
    let everyone_can_read = Ace::allow(READ, AUTHENTICATED_USERS);
    let ordinary = [
        ("msPKI-Certificate-Name-Flag", &[NAME_FROM_DIRECTORY][..]),
        ("msPKI-Enrollment-Flag", &["297"][..]),
        ("msPKI-RA-Signature", &["0"][..]),
        ("msPKI-Private-Key-Flag", &["16"][..]),
    ];
    // Extended key usages: client, server and secure e-mail authentication,
    // code signing, and the certificate request agent.
    const CLIENT: &str = "1.3.6.1.5.5.7.3.2";
    const SERVER: &str = "1.3.6.1.5.5.7.3.1";
    const EMAIL: &str = "1.3.6.1.5.5.7.3.4";
    const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
    const REQUEST_AGENT: &str = "1.3.6.1.4.1.311.20.2.1";
    out.extend([
        template(
            "User",
            "User",
            "3",
            &[CLIENT, EMAIL],
            &[
                everyone_can_read.clone(),
                enroll(AUTHENTICATED_USERS.to_string()),
            ],
            &ordinary,
        ),
        template(
            "Machine",
            "Computer",
            "3",
            &[CLIENT, SERVER],
            &[
                everyone_can_read.clone(),
                enroll(domain_sid(rid::DOMAIN_COMPUTERS)),
                auto_enroll(domain_sid(rid::DOMAIN_COMPUTERS)),
                enroll(domain_sid(rid::DOMAIN_CONTROLLERS)),
            ],
            &[
                // DNS name as common name and as alternative name.
                ("msPKI-Certificate-Name-Flag", &["406847488"][..]),
                ("msPKI-Enrollment-Flag", &["1168"][..]),
                ("msPKI-RA-Signature", &["0"][..]),
                ("msPKI-Private-Key-Flag", &["16"][..]),
            ],
        ),
        // ESC1: the enrollee names the subject (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT),
        // any authenticated user may enrol, and the certificate also
        // authenticates clients. ESC4: user18 may rewrite the template.
        template(
            "Corp Web Server",
            "Corp Web Server",
            "3",
            &[CLIENT, SERVER],
            &[
                everyone_can_read.clone(),
                enroll(AUTHENTICATED_USERS.to_string()),
                Ace::allow(GENERIC_WRITE, user_sid(18)),
            ],
            &[
                ("msPKI-Certificate-Name-Flag", &["1"][..]),
                ("msPKI-Enrollment-Flag", &["0"][..]),
                ("msPKI-RA-Signature", &["0"][..]),
                ("msPKI-Private-Key-Flag", &["16"][..]),
            ],
        ),
        // ESC2: a schema version 1 template without any key-usage
        // restriction, which Domain Users may enrol.
        template(
            "Corp Legacy",
            "Corp Legacy",
            "1",
            &[],
            &[
                everyone_can_read.clone(),
                enroll(domain_sid(rid::DOMAIN_USERS)),
            ],
            &[
                ("msPKI-Certificate-Name-Flag", &["0"][..]),
                ("msPKI-Enrollment-Flag", &["0"][..]),
                ("msPKI-RA-Signature", &["0"][..]),
            ],
        ),
        // ESC3: an enrolment agent template the Helpdesk group may use.
        template(
            "Corp Enroll Agent",
            "Corp Enroll Agent",
            "3",
            &[REQUEST_AGENT],
            &[everyone_can_read.clone(), enroll(domain_sid(rid::HELPDESK))],
            &ordinary,
        ),
        // ESC9: schema version 4, CT_FLAG_NO_SECURITY_EXTENSION (0x80000),
        // client authentication, but not issued by any CA.
        template(
            "Corp Scoped",
            "Corp Scoped",
            "4",
            &[CLIENT],
            &[
                everyone_can_read.clone(),
                enroll(AUTHENTICATED_USERS.to_string()),
            ],
            &[
                ("msPKI-Certificate-Name-Flag", &[NAME_FROM_DIRECTORY][..]),
                ("msPKI-Enrollment-Flag", &["524288"][..]),
                ("msPKI-RA-Signature", &["0"][..]),
            ],
        ),
        // An issuance policy linked to a group (ESC13), with approval and a
        // signature required.
        template(
            "Corp High Assurance",
            "Corp High Assurance",
            "3",
            &[CLIENT],
            &[
                everyone_can_read.clone(),
                enroll(domain_sid(rid::DOMAIN_USERS)),
            ],
            &[
                ("msPKI-Certificate-Name-Flag", &[NAME_FROM_DIRECTORY][..]),
                ("msPKI-Enrollment-Flag", &["2"][..]),
                ("msPKI-RA-Signature", &["1"][..]),
                ("msPKI-Certificate-Policy", &[HIGH_ASSURANCE_POLICY_OID]),
            ],
        ),
        // ESC15 (CVE-2024-49019): a schema version 1 template whose
        // enrollee names the subject. It does not authenticate clients.
        template(
            "Corp Code Signing",
            "Corp Code Signing",
            "1",
            &[CODE_SIGNING],
            &[
                everyone_can_read.clone(),
                enroll(domain_sid(rid::DOMAIN_USERS)),
            ],
            &[
                ("msPKI-Certificate-Name-Flag", &["1"][..]),
                ("msPKI-Enrollment-Flag", &["0"][..]),
                ("msPKI-RA-Signature", &["0"][..]),
            ],
        ),
    ]);
    out.extend([
        oid(
            "High Assurance",
            "High Assurance",
            HIGH_ASSURANCE_POLICY_OID,
            Some(format!("CN=Helpdesk,{USERS_DN}").as_str()),
        ),
        oid(
            "148f387a-4c3d-4eb4-b0e2-2c9d1e2b0d4e",
            "User",
            "1.3.6.1.4.1.311.21.8.10422021.11677738.7725956.5436702.5996664",
            None,
        ),
        oid(
            "148f387a-4c3d-4eb4-b0e2-2c9d1e2b0d4f",
            "Machine",
            "1.3.6.1.4.1.311.21.8.6066744.6670982.5214737.2613974.10003409",
            None,
        ),
        oid(
            "148f387a-4c3d-4eb4-b0e2-2c9d1e2b0d50",
            "Corp Web Server",
            "1.3.6.1.4.1.311.21.8.7044117.6574902.6199437.1379786.12570920",
            None,
        ),
    ]);
    out
}
