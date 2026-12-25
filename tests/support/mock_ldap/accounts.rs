//! Accounts of the mock directory: users, groups and computers.
#![allow(dead_code)]

use super::builders::*;
use super::configuration::*;

pub const USER_CLASSES: &[&str] = &["top", "person", "organizationalPerson", "user"];
const COMPUTER_CLASSES: &[&str] = &["top", "person", "organizationalPerson", "user", "computer"];
const GMSA_CLASSES: &[&str] = &[
    "top",
    "person",
    "organizationalPerson",
    "user",
    "msDS-ManagedServiceAccount",
    "msDS-GroupManagedServiceAccount",
];

/// Group types as the signed values AD returns.
pub const GLOBAL_SECURITY: i64 = -2_147_483_646;
pub const UNIVERSAL_SECURITY: i64 = -2_147_483_640;
pub const LOCAL_SECURITY: i64 = -2_147_483_644;
pub const BUILTIN_SECURITY: i64 = -2_147_483_643;

/// `sAMAccountType` values.
pub const SAM_NORMAL_USER: i64 = 805_306_368;
pub const SAM_WORKSTATION: i64 = 805_306_369;
pub const SAM_SERVER: i64 = 805_306_370;
pub const SAM_GROUP: i64 = 268_435_456;
pub const SAM_ALIAS: i64 = 536_870_912;
pub const SAM_SERVICE_ACCOUNT: i64 = 2048;

pub const ADMINISTRATOR_DN: &str = "CN=Administrator,CN=Users,DC=lab,DC=corp";

pub fn group_dn(name: &str) -> String {
    format!("CN={name},{USERS_DN}")
}

pub fn builtin_group_dn(name: &str) -> String {
    format!("CN={name},{BUILTIN_DN}")
}

pub fn computer_dn(name: &str, parent: &str) -> String {
    format!("CN={name},{parent}")
}

/// Total number of user accounts in the directory.
pub const USER_COUNT: usize = GENERIC_USERS + 12;
/// Total number of groups.
pub const GROUP_COUNT: usize = 17;
/// Total number of computers.
pub const COMPUTER_COUNT: usize = 5;

// ━━ Common parts ━━

#[allow(clippy::too_many_arguments)]
fn principal(
    dn: &str,
    account: &str,
    rid: u32,
    classes: &[&str],
    uac: i64,
    account_type: i64,
    primary_group: u32,
    object_guid: [u8; 16],
    created: &str,
) -> DirEntry {
    DirEntry::new(dn)
        .classes(classes)
        .text("distinguishedName", &[dn])
        .raw("objectSid", vec![sid(&domain_sid(rid))])
        .raw("objectGUID", vec![object_guid.to_vec()])
        .text("sAMAccountName", &[account])
        .text("userAccountControl", &[&uac.to_string()])
        .text("sAMAccountType", &[&account_type.to_string()])
        .text("primaryGroupID", &[&primary_group.to_string()])
        .text("whenCreated", &[created])
        .text("whenChanged", &[CHANGED])
}

fn base_aces() -> Vec<Ace> {
    vec![
        Ace::allow(FULL, SYSTEM_SID),
        Ace::allow(FULL, domain_sid(rid::DOMAIN_ADMINS)),
        Ace::allow(FULL, BUILTIN_ADMINS),
        Ace::allow(READ, EVERYONE),
        Ace::allow(READ, AUTHENTICATED_USERS),
    ]
}

/// Default descriptor of a user account, plus `extra` entries.
fn user_descriptor(extra: &[Ace], protected: bool) -> Vec<u8> {
    let mut aces = base_aces();
    // Change the own password: a validated write held by SELF.
    aces.push(Ace::allow_on(
        DS_SELF | DS_WRITE_PROP | DS_CONTROL_ACCESS,
        RIGHT_CHANGE_PASSWORD,
        SELF_SID,
    ));
    aces.extend(extra.iter().cloned());
    descriptor(
        &domain_sid(rid::DOMAIN_ADMINS),
        &domain_sid(rid::DOMAIN_USERS),
        protected,
        &aces,
    )
}

/// Descriptor of an account AdminSDHolder protects (`adminCount` set).
fn admin_descriptor(extra: &[Ace]) -> Vec<u8> {
    let mut aces = base_aces();
    aces.push(Ace::allow_on(
        DS_SELF | DS_WRITE_PROP | DS_CONTROL_ACCESS,
        RIGHT_CHANGE_PASSWORD,
        SELF_SID,
    ));
    aces.extend(extra.iter().cloned());
    descriptor(
        &domain_sid(rid::DOMAIN_ADMINS),
        &domain_sid(rid::DOMAIN_ADMINS),
        true,
        &aces,
    )
}

fn group_descriptor(extra: &[Ace]) -> Vec<u8> {
    let mut aces = base_aces();
    aces.push(Ace::allow_on(DS_SELF, RIGHT_SELF_MEMBERSHIP, SELF_SID));
    aces.extend(extra.iter().cloned());
    descriptor(
        &domain_sid(rid::DOMAIN_ADMINS),
        &domain_sid(rid::DOMAIN_ADMINS),
        false,
        &aces,
    )
}

fn computer_descriptor(computer: &str, extra: &[Ace]) -> Vec<u8> {
    let mut aces = base_aces();
    aces.push(Ace::allow_on(
        DS_WRITE_PROP,
        RIGHT_VALIDATED_DNS_HOST,
        computer,
    ));
    aces.push(Ace::allow_on(DS_WRITE_PROP, RIGHT_VALIDATED_SPN, computer));
    aces.extend(extra.iter().cloned());
    descriptor(
        &domain_sid(rid::DOMAIN_ADMINS),
        &domain_sid(rid::DOMAIN_ADMINS),
        false,
        &aces,
    )
}

// ━━ Users ━━

/// The generic accounts `user0` .. `user249` in `CN=Users`. Every 11th
/// account (from 11) is disabled and every 7th (from 7) never expires; a
/// few carry one exposure each.
fn generic_user(index: usize) -> DirEntry {
    let mut uac: i64 = 0x200; // NORMAL_ACCOUNT
    if index > 0 && index % 11 == 0 {
        uac |= 0x2; // ACCOUNTDISABLE
    }
    if index > 0 && index % 7 == 0 {
        uac |= 0x1_0000; // DONT_EXPIRE_PASSWORD
    }
    match index {
        // user5: no Kerberos pre-authentication (AS-REP roasting).
        5 => uac |= 0x40_0000,
        // user8: trusted for unconstrained delegation.
        8 => uac |= 0x8_0000,
        // user13: DES keys only (the flag and the encryption types agree).
        13 => uac |= 0x20_0000,
        _ => {}
    }
    let name = user_name(index);
    let mut entry = principal(
        &user_dn(index),
        &name,
        user_rid(index),
        USER_CLASSES,
        uac,
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_4155, index as u32),
        CREATED,
    )
    .text("displayName", &[&format!("User {}", index)])
    .text("mail", &[&format!("{name}@lab.corp")])
    .text("title", &[&format!("Title {}", index % 9)])
    .text("department", &[&format!("Department {}", index % 12)])
    .text("lastLogon", &[&filetime(days_ago((index % 45) as i64))])
    .text(
        "lastLogonTimestamp",
        &[&filetime(days_ago((index % 90) as i64))],
    )
    .text("pwdLastSet", &[&filetime(days_ago((index % 60) as i64))])
    .text("accountExpires", &["9223372036854775807"])
    .text("msDS-SupportedEncryptionTypes", &["24"]);
    let mut extra: Vec<Ace> = Vec::new();
    let mut protected = false;
    match index {
        // A service account whose key is RC4 only.
        3 => {
            entry = entry
                .text("servicePrincipalName", &["HTTP/web.lab.corp", "HTTP/web"])
                .text("msDS-SupportedEncryptionTypes", &["4"])
                .text("description", &["Legacy intranet application pool"]);
        }
        13 => {
            entry = entry.text("msDS-SupportedEncryptionTypes", &["1"]);
        }
        // user1 has full control over user2.
        2 => extra.push(Ace::allow(FULL, user_sid(1))),
        // Deny entries are read but not evaluated.
        9 => {
            extra.push(Ace::deny_on(
                DS_CONTROL_ACCESS,
                RIGHT_FORCE_CHANGE_PASSWORD,
                user_sid(4),
            ));
            extra.push(Ace::deny(DS_WRITE_PROP, user_sid(5)));
        }
        // user7 may rewrite user10's SPNs and attach a key credential.
        10 => {
            entry = entry.text("servicePrincipalName", &["MSSQL/legacy.lab.corp"]);
            extra.push(Ace::allow_on(DS_WRITE_PROP, ATTR_SPN, user_sid(7)));
            extra.push(Ace::allow_on(
                DS_WRITE_PROP,
                ATTR_KEY_CREDENTIAL_LINK,
                user_sid(7),
            ));
        }
        // Descriptor protected from inheritance.
        15 => protected = true,
        // An inherit-only ACE on a leaf does not apply to the leaf itself.
        16 => extra.push(Ace::allow(FULL, user_sid(17)).inherit_only()),
        // Member of the built-in Backup Operators.
        21 => entry = entry.text("memberOf", &[&builtin_group_dn("Backup Operators")]),
        _ => {}
    }
    entry.raw(
        "nTSecurityDescriptor",
        vec![user_descriptor(&extra, protected)],
    )
}

/// A named account in `OU=Service Accounts`.
fn service_dn(name: &str) -> String {
    format!("CN={name},{SERVICE_OU_DN}")
}

/// The accounts that are not part of the generic range.
fn named_users() -> Vec<DirEntry> {
    let da = group_dn("Domain Admins");
    let du = group_dn("Domain Users");
    let ea = group_dn("Enterprise Admins");
    let sa = group_dn("Schema Admins");
    let gpo = group_dn("Group Policy Creator Owners");
    let it_ops = group_dn("IT Ops");
    let sql_admins = group_dn("SQL Admins");
    let account_operators = builtin_group_dn("Account Operators");
    let never = "9223372036854775807";
    let aes = "24";

    let administrator = principal(
        ADMINISTRATOR_DN,
        "Administrator",
        rid::ADMINISTRATOR,
        USER_CLASSES,
        0x1_0200, // NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        guid("a3d1c2b4-5e6f-4a7b-9c8d-1a2b3c4d5e01"),
        DOMAIN_CREATED,
    )
    .text("displayName", &["Administrator"])
    .text(
        "description",
        &["Built-in account for administering the computer/domain"],
    )
    .text("adminCount", &["1"])
    .text("memberOf", &[&du, &da, &ea, &sa, &gpo])
    .text("lastLogon", &[&filetime(days_ago(1))])
    .text("lastLogonTimestamp", &[&filetime(days_ago(1))])
    .text("pwdLastSet", &[&filetime(days_ago(20))])
    .text("accountExpires", &[never])
    .text("msDS-SupportedEncryptionTypes", &[aes])
    .raw("nTSecurityDescriptor", vec![admin_descriptor(&[])]);

    let krbtgt = principal(
        &format!("CN=krbtgt,{USERS_DN}"),
        "krbtgt",
        rid::KRBTGT,
        USER_CLASSES,
        0x1_0202, // NORMAL_ACCOUNT | ACCOUNTDISABLE | DONT_EXPIRE_PASSWORD
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::KRBTGT),
        DOMAIN_CREATED,
    )
    .text("description", &["Key Distribution Center Service Account"])
    .text("adminCount", &["1"])
    .text("memberOf", &[&du])
    .text("servicePrincipalName", &["kadmin/changepw"])
    .text("msDS-SupportedEncryptionTypes", &[aes])
    .raw("nTSecurityDescriptor", vec![admin_descriptor(&[])]);

    let svc_sql = principal(
        &service_dn("svc_sql"),
        "svc_sql",
        rid::SVC_SQL,
        USER_CLASSES,
        0x1_0220, // NORMAL_ACCOUNT | PASSWD_NOTREQD | DONT_EXPIRE_PASSWORD
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::SVC_SQL),
        DOMAIN_CREATED,
    )
    .text("displayName", &["SQL Server service"])
    .text("description", &["Service account of SQL01"])
    .text("memberOf", &[&sql_admins])
    .text(
        "servicePrincipalName",
        &["MSSQLSvc/SQL01.lab.corp:1433", "MSSQLSvc/SQL01.lab.corp"],
    )
    .text("lastLogon", &[&filetime(days_ago(0))])
    .text("lastLogonTimestamp", &[&filetime(days_ago(0))])
    .text("pwdLastSet", &[&filetime(days_ago(700))])
    .text("accountExpires", &[never])
    .text("msDS-SupportedEncryptionTypes", &[aes])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    let gmsa_membership = descriptor(
        SYSTEM_SID,
        SYSTEM_SID,
        false,
        &[
            Ace::allow(DS_CONTROL_ACCESS, domain_sid(rid::WEB01)),
            Ace::allow(DS_CONTROL_ACCESS, domain_sid(rid::SVC_SQL)),
        ],
    );
    let gmsa_sql = principal(
        &service_dn("gmsa_sql"),
        "gmsa_sql$",
        rid::GMSA_SQL,
        GMSA_CLASSES,
        0x1000, // WORKSTATION_TRUST_ACCOUNT
        SAM_SERVICE_ACCOUNT,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::GMSA_SQL),
        DOMAIN_CREATED,
    )
    .text("displayName", &["gmsa_sql"])
    .text(
        "description",
        &["Group managed service account for the web farm"],
    )
    .text("userAccountControl", &["4096"])
    .text("msDS-SupportedEncryptionTypes", &[aes])
    .text("lastLogon", &[&filetime(days_ago(0))])
    .text("pwdLastSet", &[&filetime(days_ago(10))])
    .raw("msDS-GroupMSAMembership", vec![gmsa_membership])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    let svc_backup = principal(
        &service_dn("svc_backup"),
        "svc_backup",
        rid::SVC_BACKUP,
        USER_CLASSES,
        0x1_090_200, // NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD | TRUSTED_FOR_DELEGATION | TRUSTED_TO_AUTH_FOR_DELEGATION
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::SVC_BACKUP),
        DOMAIN_CREATED,
    )
    .text("displayName", &["Backup service"])
    .text("description", &["Runs the nightly backup agent"])
    .text(
        "msDS-AllowedToDelegateTo",
        &["cifs/web01.lab.corp", "cifs/WEB01", "cifs/sql01.lab.corp"],
    )
    .text("pwdLastSet", &[&filetime(days_ago(300))])
    .text("accountExpires", &[never])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    // Constrained delegation without protocol transition: only Kerberos
    // tickets the service itself obtained can be forwarded.
    let svc_web = principal(
        &service_dn("svc_web"),
        "svc_web",
        rid::SVC_WEB,
        USER_CLASSES,
        0x8_0200, // NORMAL_ACCOUNT | TRUSTED_FOR_DELEGATION
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::SVC_WEB),
        DOMAIN_CREATED,
    )
    .text("displayName", &["Web front end"])
    .text("description", &["Serves the intranet site"])
    .text("servicePrincipalName", &["HTTP/web.lab.corp"])
    .text("msDS-AllowedToDelegateTo", &["http/app01.lab.corp"])
    .text("msDS-SupportedEncryptionTypes", &[aes])
    .text("pwdLastSet", &[&filetime(days_ago(200))])
    .text("accountExpires", &[never])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    let no_preauth = principal(
        &service_dn("no_preauth"),
        "no_preauth",
        rid::NO_PREAUTH,
        USER_CLASSES,
        0x40_0200, // NORMAL_ACCOUNT | DONT_REQ_PREAUTH
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::NO_PREAUTH),
        DOMAIN_CREATED,
    )
    .text("displayName", &["Legacy POSIX client"])
    .text("pwdLastSet", &[&filetime(days_ago(900))])
    .text("accountExpires", &[never])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    let svc_cifs = principal(
        &service_dn("svc_cifs"),
        "svc_cifs",
        rid::SVC_CIFS,
        USER_CLASSES,
        0x8_0200, // NORMAL_ACCOUNT | TRUSTED_FOR_DELEGATION
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::SVC_CIFS),
        DOMAIN_CREATED,
    )
    .text("displayName", &["File sync service"])
    .text("servicePrincipalName", &["CIFS/files.lab.corp"])
    .raw("sIDHistory", vec![sid(&format!("{CHILD_SID}-1105"))])
    .text("pwdLastSet", &[&filetime(days_ago(120))])
    .text("accountExpires", &[never])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    let hdesk1 = principal(
        &format!("CN=hdesk1,{USERS_DN}"),
        "hdesk1",
        rid::HDESK1,
        USER_CLASSES,
        0x200,
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::HDESK1),
        CREATED,
    )
    .text("displayName", &["Helpdesk operator"])
    .text("title", &["First line support"])
    .text("department", &["IT"])
    .text("memberOf", &[&it_ops])
    .text("lastLogonTimestamp", &[&filetime(days_ago(3))])
    .text("pwdLastSet", &[&filetime(days_ago(35))])
    .text("accountExpires", &[never])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    let ops_admin = principal(
        &format!("CN=ops_admin,{USERS_DN}"),
        "ops_admin",
        rid::OPS_ADMIN,
        USER_CLASSES,
        0x200,
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::OPS_ADMIN),
        CREATED,
    )
    .text("displayName", &["Operations administrator"])
    .text("memberOf", &[&account_operators])
    .text("lastLogonTimestamp", &[&filetime(days_ago(12))])
    .text("pwdLastSet", &[&filetime(days_ago(50))])
    .text("accountExpires", &[never])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    let contractor = principal(
        &format!("CN=contractor,{USERS_DN}"),
        "contractor",
        rid::CONTRACTOR,
        USER_CLASSES,
        0x202, // NORMAL_ACCOUNT | ACCOUNTDISABLE
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::CONTRACTOR),
        CREATED,
    )
    .text("displayName", &["External contractor"])
    .text("description", &["Contract ended; account kept by mistake"])
    .text("lastLogonTimestamp", &[&filetime(days_ago(500))])
    .text("pwdLastSet", &[&filetime(days_ago(800))])
    .text("accountExpires", &[never])
    .raw("nTSecurityDescriptor", vec![user_descriptor(&[], false)]);

    // A domain administrator nobody has used for over a year, whose
    // password the Helpdesk group may reset.
    let old_admin = principal(
        &format!("CN=old_admin,{ADMIN_OU_DN}"),
        "old_admin",
        rid::OLD_ADMIN,
        USER_CLASSES,
        0x1_0200, // NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD
        SAM_NORMAL_USER,
        rid::DOMAIN_USERS,
        synthetic_guid(0x5553_454e, rid::OLD_ADMIN),
        DOMAIN_CREATED,
    )
    .text("displayName", &["Legacy administrator"])
    .text("description", &["Migration administrator (2018)"])
    .text("adminCount", &["1"])
    .text("memberOf", &[&da])
    .text("lastLogonTimestamp", &[&filetime(days_ago(400))])
    .text("pwdLastSet", &[&filetime(days_ago(1500))])
    .text("accountExpires", &[never])
    .raw(
        "nTSecurityDescriptor",
        vec![admin_descriptor(&[Ace::allow_on(
            DS_CONTROL_ACCESS,
            RIGHT_FORCE_CHANGE_PASSWORD,
            domain_sid(rid::HELPDESK),
        )])],
    );

    vec![
        administrator,
        krbtgt,
        svc_sql,
        gmsa_sql,
        svc_backup,
        svc_web,
        no_preauth,
        svc_cifs,
        hdesk1,
        ops_admin,
        contractor,
        old_admin,
    ]
}

pub fn users() -> Vec<DirEntry> {
    let mut out: Vec<DirEntry> = (0..GENERIC_USERS).map(generic_user).collect();
    out.extend(named_users());
    out
}

// ━━ Groups ━━

#[allow(clippy::too_many_arguments)]
fn group(
    dn: &str,
    account: &str,
    sid_text: &str,
    account_type: i64,
    group_type: i64,
    members: &[String],
    member_of: &[String],
    admin_count: bool,
    extra: Vec<Ace>,
) -> DirEntry {
    // The RID makes every group's GUID distinct without a table.
    let serial = sid_text
        .rsplit('-')
        .next()
        .and_then(|rid| rid.parse().ok())
        .unwrap_or(0);
    let mut entry = DirEntry::new(dn)
        .classes(&["top", "group"])
        .text("distinguishedName", &[dn])
        .text("name", &[account])
        .text("sAMAccountName", &[account])
        .text("sAMAccountType", &[&account_type.to_string()])
        .text("groupType", &[&group_type.to_string()])
        .raw("objectSid", vec![sid(sid_text)])
        .raw(
            "objectGUID",
            vec![synthetic_guid(0x4752_4f55, serial).to_vec()],
        )
        .text("whenCreated", &[DOMAIN_CREATED])
        .text("whenChanged", &[CHANGED]);
    if !members.is_empty() {
        let names: Vec<&str> = members.iter().map(String::as_str).collect();
        entry = entry.text("member", &names);
    }
    if !member_of.is_empty() {
        let names: Vec<&str> = member_of.iter().map(String::as_str).collect();
        entry = entry.text("memberOf", &names);
    }
    if admin_count {
        entry = entry.text("adminCount", &["1"]);
    }
    entry.raw("nTSecurityDescriptor", vec![group_descriptor(&extra)])
}

pub fn groups() -> Vec<DirEntry> {
    let s = |values: &[&str]| {
        values
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<String>>()
    };
    let administrator = s(&[ADMINISTRATOR_DN]);
    let domain_admins = group_dn("Domain Admins");
    let enterprise_admins = group_dn("Enterprise Admins");
    vec![
        group(
            &group_dn("Domain Users"),
            "Domain Users",
            &domain_sid(rid::DOMAIN_USERS),
            SAM_GROUP,
            GLOBAL_SECURITY,
            // No explicit members: every account has Domain Users as its
            // primary group.
            &[],
            &[],
            false,
            vec![],
        ),
        group(
            &domain_admins,
            "Domain Admins",
            &domain_sid(rid::DOMAIN_ADMINS),
            SAM_GROUP,
            GLOBAL_SECURITY,
            &s(&[ADMINISTRATOR_DN, "CN=old_admin,OU=Admin,DC=lab,DC=corp"]),
            &[builtin_group_dn("Administrators")],
            true,
            vec![],
        ),
        group(
            &group_dn("Domain Computers"),
            "Domain Computers",
            &domain_sid(rid::DOMAIN_COMPUTERS),
            SAM_GROUP,
            GLOBAL_SECURITY,
            &s(&[
                &computer_dn("WEB01", SERVERS_OU_DN),
                &computer_dn("SQL01", SERVERS_OU_DN),
                &computer_dn("APP01", SERVERS_OU_DN),
                &computer_dn("WKS10", FLEET_OU_DN),
            ]),
            &[],
            false,
            vec![],
        ),
        group(
            &format!("CN=Domain Controllers,{DC_OU_DN}"),
            "Domain Controllers",
            &domain_sid(rid::DOMAIN_CONTROLLERS),
            SAM_GROUP,
            GLOBAL_SECURITY,
            &s(&[&computer_dn("DC01", DC_OU_DN)]),
            &[],
            true,
            vec![],
        ),
        group(
            &enterprise_admins,
            "Enterprise Admins",
            &domain_sid(rid::ENTERPRISE_ADMINS),
            SAM_GROUP,
            UNIVERSAL_SECURITY,
            &administrator,
            &[builtin_group_dn("Administrators")],
            true,
            vec![],
        ),
        group(
            &group_dn("Schema Admins"),
            "Schema Admins",
            &domain_sid(rid::SCHEMA_ADMINS),
            SAM_GROUP,
            UNIVERSAL_SECURITY,
            &administrator,
            &[],
            true,
            vec![],
        ),
        group(
            &group_dn("Group Policy Creator Owners"),
            "Group Policy Creator Owners",
            &domain_sid(rid::GPO_CREATORS),
            SAM_GROUP,
            GLOBAL_SECURITY,
            &administrator,
            &[],
            false,
            vec![],
        ),
        group(
            &group_dn("Denied RODC Password Replication Group"),
            "Denied RODC Password Replication Group",
            &domain_sid(rid::DENIED_RODC),
            SAM_GROUP,
            GLOBAL_SECURITY,
            &s(&[
                "CN=krbtgt,CN=Users,DC=lab,DC=corp",
                &domain_admins,
                &enterprise_admins,
                &format!("CN=Domain Controllers,{DC_OU_DN}"),
            ]),
            &[],
            false,
            vec![],
        ),
        // Helpdesk: user4 may rewrite its descriptor, user6 may add members.
        group(
            &group_dn("Helpdesk"),
            "Helpdesk",
            &domain_sid(rid::HELPDESK),
            SAM_GROUP,
            GLOBAL_SECURITY,
            &s(&[
                "CN=user0,CN=Users,DC=lab,DC=corp",
                "CN=user1,CN=Users,DC=lab,DC=corp",
                "CN=user2,CN=Users,DC=lab,DC=corp",
                "CN=IT Ops,CN=Users,DC=lab,DC=corp",
            ]),
            &[],
            false,
            vec![
                Ace::allow(WRITE_DAC, user_sid(4)),
                Ace::allow_on(DS_WRITE_PROP, ATTR_MEMBER, user_sid(6)),
            ],
        ),
        group(
            &group_dn("IT Ops"),
            "IT Ops",
            &domain_sid(rid::IT_OPS),
            SAM_GROUP,
            GLOBAL_SECURITY,
            &s(&["CN=hdesk1,CN=Users,DC=lab,DC=corp"]),
            &[group_dn("Helpdesk")],
            false,
            vec![],
        ),
        // A domain-local group with a principal from the child domain.
        group(
            &group_dn("SQL Admins"),
            "SQL Admins",
            &domain_sid(rid::SQL_ADMINS),
            SAM_ALIAS,
            LOCAL_SECURITY,
            &s(&[
                "CN=svc_sql,OU=Service Accounts,DC=lab,DC=corp",
                "CN=S-1-5-21-9-9-9-1105,CN=ForeignSecurityPrincipals,DC=lab,DC=corp",
            ]),
            &[],
            false,
            vec![],
        ),
        group(
            &builtin_group_dn("Administrators"),
            "Administrators",
            BUILTIN_ADMINS,
            SAM_ALIAS,
            BUILTIN_SECURITY,
            &s(&[ADMINISTRATOR_DN, &domain_admins, &enterprise_admins]),
            &[],
            false,
            vec![],
        ),
        group(
            &builtin_group_dn("Account Operators"),
            "Account Operators",
            BUILTIN_ACCOUNT_OPERATORS,
            SAM_ALIAS,
            BUILTIN_SECURITY,
            &s(&["CN=ops_admin,CN=Users,DC=lab,DC=corp"]),
            &[],
            false,
            vec![],
        ),
        group(
            &builtin_group_dn("Server Operators"),
            "Server Operators",
            BUILTIN_SERVER_OPERATORS,
            SAM_ALIAS,
            BUILTIN_SECURITY,
            &[],
            &[],
            false,
            vec![],
        ),
        group(
            &builtin_group_dn("Backup Operators"),
            "Backup Operators",
            BUILTIN_BACKUP_OPERATORS,
            SAM_ALIAS,
            BUILTIN_SECURITY,
            &s(&["CN=user21,CN=Users,DC=lab,DC=corp"]),
            &[],
            false,
            vec![],
        ),
        group(
            &builtin_group_dn("Pre-Windows 2000 Compatible Access"),
            "Pre-Windows 2000 Compatible Access",
            PRE_WIN2K_ACCESS,
            SAM_ALIAS,
            BUILTIN_SECURITY,
            &[],
            &[],
            false,
            vec![],
        ),
        // Built-in Users holds well-known principals, which live in the
        // directory as foreign security principals.
        group(
            &builtin_group_dn("Users"),
            "Users",
            BUILTIN_USERS,
            SAM_ALIAS,
            BUILTIN_SECURITY,
            &s(&[
                "CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=lab,DC=corp",
                "CN=S-1-5-4,CN=ForeignSecurityPrincipals,DC=lab,DC=corp",
            ]),
            &[],
            false,
            vec![],
        ),
    ]
}

// ━━ Computers ━━

/// The entries inherited from `OU=Servers`: hdesk1 holds full control
/// over the computer objects in it; an entry scoped to groups does not
/// reach computers; one scoped to users does, because `computer` is a
/// subclass of `user` and every computer lists `user` in its `objectClass`.
fn servers_inherited() -> Vec<Ace> {
    vec![
        Ace::allow(FULL, domain_sid(rid::HDESK1))
            .inherited()
            .applying_to(CLASS_COMPUTER),
        // Scoped to groups: no computer is a group.
        Ace::allow(FULL, user_sid(20))
            .inherited()
            .applying_to(CLASS_GROUP),
        // Scoped to users: reaches computers, which are users in the schema.
        Ace::allow(GENERIC_WRITE, user_sid(19))
            .inherited()
            .applying_to(CLASS_USER),
    ]
}

/// One machine account.
fn computer(
    name: &str,
    parent: &str,
    rid: u32,
    uac: i64,
    member_of: &[String],
    extra: Vec<(&'static str, Vec<Vec<u8>>)>,
    aces: Vec<Ace>,
) -> DirEntry {
    let dn = computer_dn(name, parent);
    let server = uac & 0x2000 != 0;
    let mut entry = principal(
        &dn,
        &format!("{name}$"),
        rid,
        COMPUTER_CLASSES,
        uac,
        if server { SAM_SERVER } else { SAM_WORKSTATION },
        if server {
            rid::DOMAIN_CONTROLLERS
        } else {
            rid::DOMAIN_COMPUTERS
        },
        synthetic_guid(0x434f_4d50, rid),
        DOMAIN_CREATED,
    )
    .text("dNSHostName", &[&format!("{name}.lab.corp")])
    .text(
        "operatingSystem",
        &[if server {
            "Windows Server 2019 Datacenter"
        } else {
            "Windows 10 Enterprise"
        }],
    )
    .text(
        "operatingSystemVersion",
        &[if server {
            "10.0 (17763)"
        } else {
            "10.0 (19045)"
        }],
    )
    .text("lastLogon", &[&filetime(days_ago(0))])
    .text("lastLogonTimestamp", &[&filetime(days_ago(1))])
    .text("pwdLastSet", &[&filetime(days_ago(30))])
    .text("msDS-SupportedEncryptionTypes", &["24"]);
    if !member_of.is_empty() {
        let names: Vec<&str> = member_of.iter().map(String::as_str).collect();
        entry = entry.text("memberOf", &names);
    }
    for (attribute, values) in extra {
        entry = entry.raw(attribute, values);
    }
    entry.raw(
        "nTSecurityDescriptor",
        vec![computer_descriptor(&domain_sid(rid), &aces)],
    )
}

pub fn computers() -> Vec<DirEntry> {
    let dc_spns: Vec<&str> = vec![
        "kadmin/changepw",
        "kadmin/changepw.LAB.CORP",
        "ldap/DC01",
        "ldap/DC01.lab.corp",
        "ldap/DC01.lab.corp/LAB.CORP",
        "ldap/DC01/LAB.CORP",
        "GC/DC01.lab.corp/LAB.CORP",
        "RestrictedKrbHost/DC01.lab.corp",
        "RestrictedKrbHost/DC01",
        "rpc/DC01.lab.corp",
        "HOST/DC01.lab.corp",
        "HOST/DC01",
        "cifs/DC01.lab.corp",
        "cifs/DC01",
        "SMTP/DC01.lab.corp",
        "DNS/DC01.lab.corp",
        "NtfrsService/DC01.lab.corp",
        "Dfsr-12F9A9C2-F315-11D9-A768-8196DE0A0BFD/DC01.lab.corp",
    ];
    // The domain controller: trusted for unconstrained delegation, as
    // every domain controller is.
    let dc = DirEntry::new(&computer_dn("DC01", DC_OU_DN))
        .classes(COMPUTER_CLASSES)
        .text("distinguishedName", &[&computer_dn("DC01", DC_OU_DN)])
        .raw("objectSid", vec![sid(&domain_sid(rid::DC01))])
        .raw(
            "objectGUID",
            vec![guid("1a2b3c4d-5e6f-4a7b-9c8d-9e0f1a2b3c01").to_vec()],
        )
        .text("sAMAccountName", &["DC01$"])
        .text("userAccountControl", &["532480"]) // SERVER_TRUST_ACCOUNT | TRUSTED_FOR_DELEGATION
        .text("sAMAccountType", &[&SAM_SERVER.to_string()])
        .text("primaryGroupID", &["516"])
        .text("adminCount", &["1"])
        .text("whenCreated", &[DOMAIN_CREATED])
        .text("whenChanged", &[CHANGED])
        .text("memberOf", &[&format!("CN=Domain Controllers,{DC_OU_DN}")])
        .text("dNSHostName", &["DC01.lab.corp"])
        .text("operatingSystem", &["Windows Server 2019 Datacenter"])
        .text("operatingSystemVersion", &["10.0 (17763)"])
        .text("lastLogon", &[&filetime(days_ago(0))])
        .text("lastLogonTimestamp", &[&filetime(days_ago(0))])
        .text("pwdLastSet", &[&filetime(days_ago(60))])
        .text("msDS-SupportedEncryptionTypes", &["24"])
        .text("servicePrincipalName", &dc_spns)
        .raw("nTSecurityDescriptor", vec![admin_descriptor(&[])]);
    vec![
        dc,
        // LAPS (Windows LAPS, encrypted attribute) and two principals that
        // may read the password.
        computer(
            "WEB01",
            SERVERS_OU_DN,
            rid::WEB01,
            0x1000, // WORKSTATION_TRUST_ACCOUNT
            &[group_dn("Domain Computers")],
            vec![(
                "msLAPS-EncryptedPassword",
                vec![vec![
                    0x01, 0x7b, 0x22, 0x6e, 0x75, 0x6d, 0xfe, 0xff, 0x00, 0x80, 0x22, 0x3a, 0x31,
                    0x7d,
                ]],
            )],
            {
                let mut aces = servers_inherited();
                aces.push(Ace::allow_on(
                    FULL,
                    ATTR_LAPS_ENCRYPTED_PASSWORD,
                    user_sid(12),
                ));
                aces
            },
        ),
        // Legacy LAPS; WEB01 may act in SQL01's name (resource-based
        // constrained delegation).
        computer(
            "SQL01",
            SERVERS_OU_DN,
            rid::SQL01,
            0x1000,
            &[group_dn("Domain Computers")],
            vec![
                ("msMcs-AdmPwd", vec![b"n0t-a-real-laps-p4ss".to_vec()]),
                (
                    "msDS-AllowedToActOnBehalfOfOtherIdentity",
                    vec![descriptor(
                        SYSTEM_SID,
                        SYSTEM_SID,
                        false,
                        &[Ace::allow(FULL, domain_sid(rid::WEB01))],
                    )],
                ),
            ],
            {
                let mut aces = servers_inherited();
                aces.push(Ace::allow_on(
                    DS_READ_PROP | DS_CONTROL_ACCESS,
                    ATTR_LEGACY_LAPS_PASSWORD,
                    user_sid(11),
                ));
                aces
            },
        ),
        computer(
            "APP01",
            SERVERS_OU_DN,
            rid::APP01,
            0x8_1000, // WORKSTATION_TRUST_ACCOUNT | TRUSTED_FOR_DELEGATION
            &[group_dn("Domain Computers")],
            vec![],
            servers_inherited(),
        ),
        computer(
            "WKS10",
            FLEET_OU_DN,
            rid::WKS10,
            0x1002, // WORKSTATION_TRUST_ACCOUNT | ACCOUNTDISABLE
            &[group_dn("Domain Computers")],
            vec![],
            vec![],
        ),
    ]
}
