//! Tests of the LDAP engine and the collectors against the mock directory
//! (`tests/support/mock_ldap.rs`): a real TCP server speaking LDAP, backed by
//! a small fake domain with binary SIDs, security descriptors, a schema,
//! certificate services and trusts.
//!
//! Classification: **Mocked** (no Active Directory involved).

use super::*;
use crate::credential::{Credential, Secret};
use crate::objects::Collector;
use std::net::TcpListener;
use std::sync::Arc;

#[path = "../../tests/support/mock_ldap.rs"]
mod server;
use server::*;

/// The LDAP error inside an engine error.
fn ldap_error(error: crate::error::InadError) -> LdapError {
    match error {
        crate::error::InadError::Ldap(inner) => inner,
        other => panic!("not an LDAP error: {other}"),
    }
}

/// A usable credential: `operator@lab.corp` with a password.
fn credential() -> Credential {
    Credential {
        username: Some("operator@lab.corp".to_string()),
        password: Secret::new("S3cret-password"),
        ..Default::default()
    }
}

/// A plaintext connection to `mock`, pages of 100, one operation timeout of 5s.
fn plain_plan(mock: &Arc<Mock>) -> ConnectPlan {
    let mut target = LdapTarget::new("127.0.0.1", Transport::Plain, Some(start(mock.clone())));
    target.addresses = vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    target.op_timeout = Duration::from_secs(5);
    target.page_size = 100;
    ConnectPlan {
        target,
        allow_plain: true,
    }
}

/// A bound session with pages of 100.
fn session(mock: &Arc<Mock>) -> LdapEngine {
    let (result, _) =
        LdapEngine::connect_traced(&plain_plan(mock), "lab.corp", &credential(), None);
    result.expect("the mock accepts the bind")
}

// ━━ Connection stages ━━

#[test]
fn bind_read_rootdse_and_page_through_the_users() {
    let mock = Mock::new();
    let (result, trace) =
        LdapEngine::connect_traced(&plain_plan(&mock), "lab.corp", &credential(), None);
    let mut engine = result.expect("the mock accepts the bind");
    assert_eq!(engine.base_dn, "DC=lab,DC=corp");
    assert_eq!(engine.config_dn, "CN=Configuration,DC=lab,DC=corp");
    assert_eq!(engine.bind_dn.to_ascii_lowercase(), "operator@lab.corp");
    assert!(!engine.anonymous);
    assert_eq!(
        engine.root_dse.functional_level_name().as_deref(),
        Some("2016")
    );
    // Every stage of the connection succeeded.
    assert!(matches!(trace.tcp, Some(Ok(()))));
    assert!(
        matches!(&trace.bind, Some(Ok(name)) if name.eq_ignore_ascii_case("operator@lab.corp"))
    );
    assert!(matches!(&trace.rootdse, Some(Ok(base)) if base == "DC=lab,DC=corp"));
    assert!(trace.resolved.iter().any(|a| a == "127.0.0.1"));

    let users = Collector::new(&mut engine).users().unwrap();
    assert_eq!(users.len(), USER_COUNT);
    assert_eq!(users[0].sam_account_name, "user0");
    assert_eq!(users[0].base.object_identifier, "S-1-5-21-1-2-3-1100");
    assert!(users[0].enabled);
    // The server's time strings and identifiers are understood.
    assert_eq!(users[0].base.when_created, Some(CREATED_UNIX));
    assert_eq!(users[0].base.when_changed, Some(CHANGED_UNIX));

    let seen = mock.seen();
    assert_eq!(
        seen.bind_password.as_deref(),
        Some("S3cret-password"),
        "plain is allowed here"
    );
    // Three pages of 100, 100, 62: the client follows the cookies the
    // server names and stops when the last answer carries an empty one.
    let users_searches: Vec<_> = seen
        .searches
        .iter()
        .filter(|(_, _, attrs, _, _)| attrs.iter().any(|a| a == "userAccountControl"))
        .collect();
    assert_eq!(users_searches.len(), 3);
    assert_eq!(users_searches[0].3, 100);
    assert_eq!(
        users_searches
            .iter()
            .map(|s| s.4.as_str())
            .collect::<Vec<_>>(),
        vec!["", "p2", "p3"]
    );
    assert_eq!(users_searches[0].1, 2, "subtree scope");
    assert_eq!(users_searches[0].0, "DC=lab,DC=corp");
}

#[test]
fn bind_failure_is_reported_as_authentication_with_the_server_reason() {
    let mock = Mock::with(|mock| mock.bind_code = Some(49));
    let (result, trace) =
        LdapEngine::connect_traced(&plain_plan(&mock), "lab.corp", &credential(), None);
    let error = result.expect_err("the bind is refused");
    assert!(matches!(error, LdapError::Bind { .. }), "{error}");
    assert_eq!(error.stage(), "authentication");
    assert!(error.to_string().contains("49"), "{error}");
    assert!(matches!(trace.bind, Some(Err(_))));
    // TCP and the LDAP handshake happened; only the bind failed.
    assert!(matches!(trace.tcp, Some(Ok(()))));
}

#[test]
fn insufficient_access_is_reported_with_its_code() {
    let mock = Mock::with(|mock| mock.fail_search = Some(("userAccountControl", 50)));
    let mut engine = session(&mock);
    let error = ldap_error(Collector::new(&mut engine).users().expect_err("refused"));
    assert!(
        matches!(error, LdapError::Operation { code: 50, .. }),
        "{error}"
    );
    assert_eq!(error.stage(), "permissions");
    assert!(error.hint().contains("read"), "{}", error.hint());
}

#[test]
fn refused_tcp_connection_is_reported_as_tcp_stage() {
    // Bind a listener, read its port, close it: nothing listens there.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let mut target = LdapTarget::new("127.0.0.1", Transport::Plain, Some(port));
    target.addresses = vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    target.retries = 0;
    let (result, trace) = LdapEngine::connect_traced(
        &ConnectPlan {
            target,
            allow_plain: true,
        },
        "lab.corp",
        &credential(),
        None,
    );
    let error = result.expect_err("nothing listens");
    assert!(matches!(error, LdapError::Tcp { .. }), "{error}");
    assert_eq!(error.stage(), "tcp-connect");
    assert!(matches!(trace.tcp, Some(Err(_))));
    assert!(
        trace.bind.is_none(),
        "no bind is attempted without a connection"
    );
}

#[test]
fn starttls_refused_is_reported_as_tls_stage_and_sends_no_password() {
    let mock = Mock::new();
    let mut target = LdapTarget::new("127.0.0.1", Transport::StartTls, Some(start(mock.clone())));
    target.addresses = vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    target.op_timeout = Duration::from_secs(5);
    let (result, trace) = LdapEngine::connect_traced(
        &ConnectPlan {
            target,
            allow_plain: false,
        },
        "lab.corp",
        &credential(),
        None,
    );
    let error = result.expect_err("StartTLS is not offered");
    assert!(matches!(error, LdapError::Tls { .. }), "{error}");
    assert_eq!(error.stage(), "tls");
    assert!(error.hint().contains("--use-ldaps"), "{}", error.hint());
    assert!(matches!(trace.tls, Some(Err(_))));
    // The password is never put on the wire without encryption.
    let seen = mock.seen();
    assert!(seen.bind_password.is_none(), "no bind reached the server");
    assert!(trace.bind.is_none());
}

#[test]
fn unresolvable_name_is_reported_as_dns_stage() {
    let mut target = LdapTarget::new("dc01.does-not-exist.invalid", Transport::StartTls, None);
    target.connect_timeout = Duration::from_secs(3);
    target.retries = 0;
    let (result, trace) = LdapEngine::connect_traced(
        &ConnectPlan {
            target,
            allow_plain: false,
        },
        "lab.corp",
        &credential(),
        None,
    );
    let error = result.expect_err("the name does not exist");
    assert!(matches!(error, LdapError::Dns { .. }), "{error}");
    assert_eq!(error.stage(), "dns-resolution");
    assert!(error.hint().contains("--dc-ip"), "{}", error.hint());
    assert!(trace.resolved.is_empty());
    assert!(trace.tcp.is_none());
}

#[test]
fn anonymous_bind_sends_no_credentials() {
    let mock = Mock::new();
    let cred = Credential {
        no_pass: true,
        ..Default::default()
    };
    let engine = LdapEngine::connect_traced(&plain_plan(&mock), "lab.corp", &cred, None)
        .0
        .unwrap();
    assert!(engine.anonymous);
    assert!(engine.bind_dn.is_empty());
    let seen = mock.seen();
    assert!(seen.bind_password.is_none());
}

#[test]
fn missing_credentials_do_not_open_a_connection() {
    let mock = Mock::new();
    let port = start(mock.clone());
    let mut target = LdapTarget::new("127.0.0.1", Transport::Plain, Some(port));
    target.addresses = vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    let (result, _) = LdapEngine::connect_traced(
        &ConnectPlan {
            target,
            allow_plain: true,
        },
        "lab.corp",
        &Credential::default(),
        None,
    );
    let error = result.expect_err("a username is required");
    assert!(matches!(error, LdapError::Bind { .. }), "{error}");
    let seen = mock.seen();
    assert!(seen.bind_password.is_none() && seen.bind_name.is_none());
}

#[test]
fn password_is_never_sent_over_an_unapproved_plaintext_connection() {
    let mock = Mock::new();
    let port = start(mock.clone());
    let mut target = LdapTarget::new("127.0.0.1", Transport::Plain, Some(port));
    target.addresses = vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    let (result, trace) = LdapEngine::connect_traced(
        &ConnectPlan {
            target,
            allow_plain: false,
        },
        "lab.corp",
        &credential(),
        None,
    );
    let error = result.expect_err("refused before connecting");
    assert!(matches!(error, LdapError::Tls { .. }), "{error}");
    assert!(trace.tcp.is_none(), "nothing is sent at all");
    let seen = mock.seen();
    assert!(seen.bind_name.is_none());
}

#[test]
fn search_references_are_counted_not_followed() {
    let mock = Mock::with(|mock| mock.refer = true);
    let mut engine = session(&mock);
    let domain = Collector::new(&mut engine).domain().unwrap();
    assert_eq!(domain.name.to_ascii_uppercase(), "LAB.CORP");
    assert!(engine.referrals_seen >= 1, "references are recorded");
}

#[test]
fn a_server_that_never_answers_is_reported_as_timeout() {
    let mock = Mock::with(|mock| mock.stall_first_search = true);
    let mut plan = plain_plan(&mock);
    plan.target.op_timeout = Duration::from_secs(1);
    let started = std::time::Instant::now();
    let (result, _) = LdapEngine::connect_traced(&plan, "lab.corp", &credential(), None);
    let error = result.expect_err("the rootDSE search is never answered");
    assert!(matches!(error, LdapError::Timeout { .. }), "{error}");
    assert_eq!(error.stage(), "timeout");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "gives up at the operation timeout"
    );
}

#[test]
fn ber_roundtrip() {
    let value = sequence(&[
        integer(7),
        text("DC=lab,DC=corp"),
        constructed(CONTEXT, 0, &[text("x")]),
    ]);
    let (parsed, used) = Ber::decode(&value).unwrap();
    assert_eq!(used, value.len());
    assert_eq!(parsed.class, UNIVERSAL);
    assert_eq!(parsed.id, 16);
    assert_eq!(parsed.child(0).unwrap().as_int(), Some(7));
    assert_eq!(
        parsed.child(1).unwrap().as_text().as_deref(),
        Some("DC=lab,DC=corp")
    );
    assert_eq!(parsed.child(2).unwrap().class, CONTEXT);
    // Long forms: a 300-byte value needs the two-byte length form.
    let long = primitive(UNIVERSAL, 4, &vec![0x41; 300]);
    let (parsed, used) = Ber::decode(&long).unwrap();
    assert_eq!(used, long.len());
    assert_eq!(parsed.bytes().unwrap().len(), 300);
    // Truncated input is not an error, just incomplete.
    assert!(Ber::decode(&long[..long.len() - 1]).is_none());
    // Integer encoding: shortest two's-complement form.
    assert_eq!(integer_bytes(0), vec![0]);
    assert_eq!(integer_bytes(127), vec![127]);
    assert_eq!(integer_bytes(128), vec![0, 128]);
    assert_eq!(integer_bytes(-1), vec![255]);
    assert_eq!(integer_bytes(-2147483646), vec![0x80, 0, 0, 2]);
}

// ━━ The mock directory ━━

/// Parse an LDAP filter string (the forms the collectors use) into a tree.
fn ldap_filter(text: &str) -> Ber {
    let (node, rest) = parse_filter(text.as_bytes());
    assert!(rest.is_empty(), "trailing input in filter {text}");
    node
}

/// A `SET OF Filter`: the and/or lists, closed by the first byte that is not `(`.
fn parse_set(rest: &[u8], class: u8, id: u8) -> (Ber, &[u8]) {
    let mut children = Vec::new();
    let mut rest = rest;
    while rest[0] == b'(' {
        let (child, after) = parse_filter(rest);
        children.push(child);
        rest = after;
    }
    assert_eq!(rest[0], b')', "the list closes with )");
    (
        Ber {
            class,
            id,
            content: Content::Constructed(children),
        },
        &rest[1..],
    )
}

/// The text of an assertion up to its `)`.
fn parse_close(rest: &[u8]) -> (String, &[u8]) {
    let end = rest
        .iter()
        .position(|&b| b == b')')
        .expect("the filter closes");
    (
        String::from_utf8_lossy(&rest[..end]).to_string(),
        &rest[end + 1..],
    )
}

fn parse_filter(input: &[u8]) -> (Ber, &[u8]) {
    let node = |class: u8, id: u8, children: Vec<Ber>| Ber {
        class,
        id,
        content: Content::Constructed(children),
    };
    let leaf = |class: u8, id: u8, bytes: &[u8]| Ber {
        class,
        id,
        content: Content::Primitive(bytes.to_vec()),
    };
    assert_eq!(input[0], b'(', "a filter starts with (");
    let rest = &input[1..];
    match rest[0] {
        b'&' => parse_set(&rest[1..], CONTEXT, 0),
        b'|' => parse_set(&rest[1..], CONTEXT, 1),
        b'!' => {
            let (inner, after) = parse_filter(&rest[1..]);
            assert_eq!(after[0], b')', "the negation closes with )");
            (node(CONTEXT, 2, vec![inner]), &after[1..])
        }
        _ => {
            let (text, after) = parse_close(rest);
            if let Some((name, extensible)) = text.split_once(':') {
                let (rule, value) = extensible.split_once(":=").expect("rule:=value");
                (
                    node(
                        CONTEXT,
                        9,
                        vec![
                            leaf(CONTEXT, 1, rule.as_bytes()),
                            leaf(CONTEXT, 2, name.as_bytes()),
                            leaf(CONTEXT, 3, value.as_bytes()),
                        ],
                    ),
                    after,
                )
            } else {
                let (name, value) = text.split_once('=').expect("name=value");
                let parts: Vec<&str> = value.split('*').collect();
                let parsed = if parts == ["", ""] {
                    // presence
                    leaf(CONTEXT, 7, name.as_bytes())
                } else if parts.len() == 1 {
                    // equalityMatch
                    node(
                        CONTEXT,
                        3,
                        vec![
                            leaf(UNIVERSAL, 4, name.as_bytes()),
                            leaf(UNIVERSAL, 4, value.as_bytes()),
                        ],
                    )
                } else {
                    // substrings: initial [0], any [1], final [2]
                    let last = parts.len() - 1;
                    let mut pieces = Vec::new();
                    for (position, piece) in parts.iter().enumerate() {
                        if piece.is_empty() {
                            continue;
                        }
                        let id = match position {
                            0 => 0,
                            p if p == last => 2,
                            _ => 1,
                        };
                        pieces.push(leaf(CONTEXT, id, piece.as_bytes()));
                    }
                    node(
                        CONTEXT,
                        4,
                        vec![
                            leaf(UNIVERSAL, 4, name.as_bytes()),
                            node(UNIVERSAL, 16, pieces),
                        ],
                    )
                };
                (parsed, after)
            }
        }
    }
}

#[test]
fn mock_directory_evaluates_scopes_and_filters() {
    let d = directory();
    let f = ldap_filter;
    // Everything below the domain, the configuration naming context included.
    assert_eq!(search(&d, BASE_DN, 2, None, &[], false).len(), d.len() - 1);
    // Base scope, and one level of CN=Users: 10 groups and 255 accounts.
    assert_eq!(search(&d, BASE_DN, 0, None, &[], false).len(), 1);
    assert_eq!(search(&d, USERS_DN, 1, None, &[], false).len(), 265);
    assert_eq!(search(&d, FLEET_OU_DN, 1, None, &[], false).len(), 1);
    // The collectors' filters, evaluated as a directory would.
    let users = search(
        &d,
        BASE_DN,
        2,
        Some(&f(
            "(&(|(sAMAccountType=805306368)(sAMAccountType=2048))(!(objectClass=computer)))",
        )),
        &[],
        false,
    );
    assert_eq!(users.len(), USER_COUNT);
    assert_eq!(
        search(
            &d,
            BASE_DN,
            2,
            Some(&f(
                "(|(sAMAccountType=805306369)(sAMAccountType=805306370))"
            )),
            &[],
            false
        )
        .len(),
        COMPUTER_COUNT
    );
    assert_eq!(
        search(
            &d,
            BASE_DN,
            2,
            Some(&f(
                "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648))"
            )),
            &[],
            false
        )
        .len(),
        GROUP_COUNT
    );
    // `person` matches users and computers through the class chain.
    assert_eq!(
        search(&d, BASE_DN, 2, Some(&f("(objectClass=person)")), &[], false).len(),
        USER_COUNT + COMPUTER_COUNT
    );
    assert_eq!(
        search(
            &d,
            BASE_DN,
            2,
            Some(&f("(objectClass=doesNotExist)")),
            &[],
            false
        )
        .len(),
        0
    );
    // Substrings, case-insensitivity, presence, NOT.
    assert_eq!(
        search(
            &d,
            BASE_DN,
            2,
            Some(&f("(sAMAccountName=user1*)")),
            &[],
            false
        )
        .len(),
        111
    );
    assert_eq!(
        search(&d, CONFIG_DN, 2, Some(&f("(cn=lab-ca)")), &[], false).len(),
        1
    );
    // Three of the six units and the domain link a policy.
    assert_eq!(
        search(&d, BASE_DN, 2, Some(&f("(gPLink=*)")), &[], false).len(),
        4
    );
    // Accounts and machines, minus the excluded one.
    assert_eq!(
        search(
            &d,
            BASE_DN,
            2,
            Some(&f("(&(objectClass=user)(!(sAMAccountName=user0)))")),
            &[],
            false
        )
        .len(),
        USER_COUNT + COMPUTER_COUNT - 1
    );
    assert_eq!(
        search(
            &d,
            BASE_DN,
            2,
            Some(&f(
                "(&(objectClass=user)(sAMAccountName=user0)(sAMAccountName=user1))"
            )),
            &[],
            false
        )
        .len(),
        0
    );
    // The Partitions container holds the NetBIOS name of this domain only.
    assert_eq!(
        search(
            &d,
            PARTITIONS_DN,
            2,
            Some(&f(
                "(&(objectClass=crossRef)(nETBIOSName=*)(nCName=DC=lab,DC=corp))"
            )),
            &[],
            false
        )
        .len(),
        1
    );
    // LAPS is detected by the presence of the attribute, never by reading it.
    assert_eq!(
        search(
            &d,
            BASE_DN,
            2,
            Some(&f(
                "(&(|(sAMAccountType=805306369)(sAMAccountType=805306370))(msMcs-AdmPwd=*))"
            )),
            &[],
            false
        )
        .len(),
        1
    );
    // Only the attributes a client asks for are returned.
    let entry = search(
        &d,
        BASE_DN,
        2,
        Some(&f("(sAMAccountName=svc_sql)")),
        &["distinguishedName".to_string()],
        false,
    )
    .remove(0);
    let contains = |needle: &[u8]| entry.windows(needle.len()).any(|w| w == needle);
    assert!(contains(b"distinguishedName"));
    assert!(!contains(b"objectSid"), "not requested: not returned");
    assert!(!contains(b"unicodePwd"));
}

// ━━ Collectors over the mock directory ━━

/// Everything the directory has, collected over one session the way a run
/// collects it.
fn collect_everything(mock: &Arc<Mock>) -> crate::objects::model::AdSnapshot {
    use crate::objects::model::AdSnapshot;
    let mut engine = session(mock);
    let base_dn = engine.base_dn.clone();
    let mut collector = Collector::new(&mut engine);
    let mut snapshot = AdSnapshot {
        domain: "lab.corp".to_string(),
        base_dn,
        ..Default::default()
    };
    snapshot.schema = collector.schema().unwrap();
    snapshot.domains.push(collector.domain().unwrap());
    snapshot.users = collector.users().unwrap();
    snapshot.groups = collector.groups().unwrap();
    snapshot.foreign_principals = collector.foreign_principals().unwrap();
    snapshot.computers = collector.computers().unwrap();
    let laps = collector.laps_enabled_computers().unwrap();
    crate::objects::apply_laps(&mut snapshot, &laps);
    snapshot.trusts = collector.trusts().unwrap();
    snapshot.ous = collector.ous().unwrap();
    snapshot.gpos = collector.gpos().unwrap();
    snapshot.containers = collector.containers().unwrap();
    snapshot.cas = collector.cas().unwrap();
    snapshot.templates = collector.templates().unwrap();
    crate::objects::apply_enabled_templates(&mut snapshot.cas, &mut snapshot.templates);
    crate::objects::finalize(&mut snapshot);
    snapshot
}

/// The GUID of a container of the mock directory.
fn container_guid(dn: &str) -> String {
    crate::objects::model::guid_to_string_upper(&text_guid(0x434f_4e44, dn)).expect("a GUID")
}

/// The GUID of an organizational unit of the mock directory.
fn ou_guid(dn: &str) -> String {
    crate::objects::model::guid_to_string_upper(&text_guid(0x4f55_2020, dn)).expect("a GUID")
}

#[test]
fn collection_reads_the_whole_directory() {
    use crate::objects::model::TypedRef;
    let mock = Mock::new();
    let mut engine = session(&mock);
    assert_eq!(
        Collector::new(&mut engine)
            .netbios_name()
            .unwrap()
            .as_deref(),
        Some("LAB")
    );
    let s = collect_everything(&mock);
    let counts = (
        s.users.len(),
        s.groups.len(),
        s.computers.len(),
        s.ous.len(),
        s.gpos.len(),
        s.containers.len(),
        s.trusts.len(),
        s.cas.len(),
        s.templates.len(),
        s.foreign_principals.len(),
    );
    assert_eq!(counts, (262, 17, 5, 6, 5, 18, 3, 1, 8, 3));
    assert_eq!(s.domain_sid.as_deref(), Some(DOMAIN_SID));

    // Schema and extended rights.
    assert!(s.schema.loaded);
    assert_eq!(s.schema.attribute_guids.len(), 10);
    assert_eq!(s.schema.class_guids.len(), 16);
    assert_eq!(s.schema.extended_rights.len(), 9);
    assert_eq!(
        s.schema.attribute_guid("msds-keycredentiallink"),
        Some(ATTR_KEY_CREDENTIAL_LINK)
    );
    assert_eq!(s.schema.class_name(CLASS_COMPUTER), Some("computer"));

    // The domain and its password policy.
    let d = &s.domains[0];
    assert_eq!(d.name, "LAB.CORP");
    assert_eq!(d.base.object_identifier, DOMAIN_SID);
    assert_eq!(d.base.when_created, Some(DOMAIN_CREATED_UNIX));
    assert_eq!(d.forest_name.as_deref(), Some("LAB.CORP"));
    assert_eq!(d.domain_functional_level_name.as_deref(), Some("2016"));
    assert_eq!(d.forest_functional_level_name.as_deref(), Some("2016"));
    assert_eq!(d.min_password_length, Some(7));
    assert_eq!(d.password_history_length, Some(24));
    assert_eq!(d.lockout_threshold, Some(0));
    assert_eq!(d.password_properties, Some(5));
    assert_eq!(d.complexity_enabled, Some(true));
    assert!(!d.reversible_encryption);
    assert_eq!(d.machine_account_quota, Some(10));
    assert_eq!(d.max_pwd_age.as_deref(), Some("-3628800000000000"));
    assert_eq!(d.lockout_duration.as_deref(), Some("-18000000000"));
    assert_eq!(d.linked_gpos.len(), 1);
    assert_eq!(d.linked_gpos[0].guid, GPO_DEFAULT_DOMAIN);
    assert_eq!(d.ds_heuristics.as_deref(), Some("{0000002}"));

    // Accounts.
    let user = |name: &str| {
        s.users
            .iter()
            .find(|u| u.sam_account_name == name)
            .unwrap_or_else(|| panic!("no user {name}"))
    };
    let user0 = user("user0");
    assert_eq!(user0.display_name.as_deref(), Some("User 0"));
    assert_eq!(user0.email.as_deref(), Some("user0@lab.corp"));
    assert_eq!(user0.title.as_deref(), Some("Title 0"));
    assert_eq!(user0.department.as_deref(), Some("Department 0"));
    assert_eq!(
        user0.primary_group_sid.as_deref(),
        Some("S-1-5-21-1-2-3-513")
    );
    assert_eq!(user0.base.when_created, Some(CREATED_UNIX));
    assert!(
        user0.last_logon_timestamp.is_some()
            && user0.pwd_last_set.is_some()
            && user0.last_logon.is_some()
    );
    assert_eq!(user0.account_expires, None, "never");
    assert_eq!(
        user0.base.contained_by,
        Some(TypedRef::new(container_guid(USERS_DN), "Container"))
    );
    assert_eq!(user("user3").spns, vec!["HTTP/web.lab.corp", "HTTP/web"]);
    assert!(user("user3").is_kerberoastable());
    assert_eq!(user("user3").supported_encryption_types, Some(4));
    assert!(user("user5").is_asreproastable());
    assert!(user("user8").unconstrained_delegation);
    assert!(!user("user11").enabled);
    assert!(user("user14").password_never_expires);
    assert!(user("user13").use_des_key_only);
    assert_eq!(
        user("user21").member_of,
        vec![builtin_group_dn("Backup Operators")]
    );
    let administrator = user("Administrator");
    assert_eq!(administrator.user_account_control, Some(0x1_0200));
    assert!(administrator.admin_count && administrator.high_value);
    assert_eq!(administrator.member_of.len(), 5);
    assert_eq!(administrator.base.when_created, Some(DOMAIN_CREATED_UNIX));
    assert_eq!(
        administrator.base.description.as_deref(),
        Some("Built-in account for administering the computer/domain")
    );
    let gmsa = user("gmsa_sql$");
    assert!(gmsa.is_gmsa && gmsa.is_service_account);
    assert_eq!(gmsa.account_type, Some(SAM_SERVICE_ACCOUNT));
    let mut readers: Vec<String> = gmsa
        .gmsa_readers
        .iter()
        .map(|r| format!("{}/{}", r.object_identifier, r.object_type))
        .collect();
    readers.sort();
    assert_eq!(
        readers,
        vec![
            format!("{}/Computer", domain_sid(rid::WEB01)),
            format!("{}/User", domain_sid(rid::SVC_SQL))
        ]
    );
    let svc_backup = user("svc_backup");
    assert!(svc_backup.trusted_to_auth);
    assert_eq!(svc_backup.allowed_to_delegate_to.len(), 3);
    assert_eq!(user("svc_cifs").sid_history, vec!["S-1-5-21-9-9-9-1105"]);
    assert_eq!(user("hdesk1").member_of, vec![group_dn("IT Ops")]);
    assert_eq!(user("old_admin").member_of, vec![group_dn("Domain Admins")]);
    assert!(!user("contractor").enabled);

    // Groups and membership (explicit plus primary group).
    let group = |name: &str| {
        s.groups
            .iter()
            .find(|g| g.sam_account_name == name)
            .unwrap_or_else(|| panic!("no group {name}"))
    };
    assert_eq!(group("Helpdesk").scope.as_deref(), Some("Global"));
    assert_eq!(
        group("Enterprise Admins").scope.as_deref(),
        Some("Universal")
    );
    assert_eq!(group("SQL Admins").scope.as_deref(), Some("DomainLocal"));
    assert_eq!(group("Administrators").scope.as_deref(), Some("Builtin"));
    assert_eq!(
        group("Administrators").base.object_identifier,
        BUILTIN_ADMINS
    );
    assert_eq!(group("Helpdesk").members.len(), 4);
    assert_eq!(s.index.group_members[&domain_sid(rid::HELPDESK)].len(), 4);
    // Domain Users has no explicit members; every account's primary group does it.
    assert_eq!(group("Domain Users").members.len(), 0);
    assert_eq!(
        s.index.group_members[&domain_sid(rid::DOMAIN_USERS)].len(),
        USER_COUNT
    );
    assert_eq!(
        s.index
            .group_members
            .get(BUILTIN_BACKUP_OPERATORS)
            .map(Vec::len),
        Some(1)
    );
    let child = s
        .index
        .by_dn(&format!("CN=S-1-5-21-9-9-9-1105,{FSP_DN}").to_ascii_lowercase())
        .expect("foreign principal by DN");
    assert_eq!(
        *child,
        TypedRef::new("S-1-5-21-9-9-9-1105", "ForeignPrincipal")
    );
    assert_eq!(
        s.index.trust_domains.get(CHILD_SID).map(String::as_str),
        Some("CHILD")
    );

    // Computers.
    let computer = |name: &str| {
        s.computers
            .iter()
            .find(|c| c.sam_account_name == format!("{name}$"))
            .unwrap_or_else(|| panic!("no computer {name}"))
    };
    let dc01 = computer("DC01");
    assert!(dc01.is_dc && !dc01.is_read_only_dc);
    assert!(dc01.unconstrained_delegation);
    assert_eq!(
        dc01.operating_system_version.as_deref(),
        Some("10.0 (17763)")
    );
    assert_eq!(dc01.dns_host_name.as_deref(), Some("DC01.lab.corp"));
    assert_eq!(dc01.spns.len(), 18);
    assert_eq!(
        dc01.base.object_guid.as_deref(),
        Some("1A2B3C4D-5E6F-4A7B-9C8D-9E0F1A2B3C01")
    );
    let web01 = computer("WEB01");
    assert!(web01.has_laps && !web01.is_dc);
    assert_eq!(
        web01.base.contained_by,
        Some(TypedRef::new(ou_guid(SERVERS_OU_DN), "OU"))
    );
    assert!(web01.last_logon_timestamp.is_some());
    assert_eq!(
        computer("SQL01").allowed_to_act,
        vec![TypedRef::new(domain_sid(rid::WEB01), "Computer")]
    );
    assert!(computer("APP01").unconstrained_delegation);
    assert!(!computer("WKS10").enabled);
    assert_eq!(
        computer("WKS10").base.contained_by,
        Some(TypedRef::new(ou_guid(FLEET_OU_DN), "OU"))
    );
    assert_eq!(
        s.spn_index.iter().filter(|e| e.account == "DC01$").count(),
        18
    );
    assert_eq!(
        s.spn_index
            .iter()
            .filter(|e| e.account == "svc_sql")
            .count(),
        2
    );

    // Organizational units and group policy objects.
    let ou = |name: &str| {
        s.ous
            .iter()
            .find(|o| o.base.name == name)
            .unwrap_or_else(|| panic!("no OU {name}"))
    };
    let servers = ou("Servers");
    assert_eq!(servers.linked_gpos.len(), 1);
    assert_eq!(servers.linked_gpos[0].guid, GPO_BASELINE_SERVERS);
    assert!(servers.linked_gpos[0].enabled && servers.linked_gpos[0].enforced);
    let workstations = ou("Workstations");
    assert_eq!(workstations.linked_gpos.len(), 2);
    assert!(
        !workstations.linked_gpos[0].enabled,
        "the first link is disabled"
    );
    assert!(workstations.linked_gpos[1].enabled);
    assert!(ou("Admin").blocks_inheritance);
    assert!(!servers.blocks_inheritance);
    assert_eq!(
        servers.base.contained_by,
        Some(TypedRef::new(DOMAIN_SID, "Domain"))
    );
    let gpo = |display: &str| {
        s.gpos
            .iter()
            .find(|g| g.display_name == display)
            .expect("GPO")
    };
    assert_eq!(
        gpo("Baseline Servers").base.object_identifier,
        GPO_BASELINE_SERVERS
    );
    assert_eq!(gpo("Baseline Servers").status.as_deref(), Some("Enabled"));
    assert_eq!(
        gpo("App Lockdown").status.as_deref(),
        Some("Computer settings disabled")
    );
    assert!(gpo("Default Domain Policy")
        .gpc_file_sys_path
        .as_deref()
        .unwrap()
        .contains(GPO_DEFAULT_DOMAIN));
    assert_eq!(
        gpo("Baseline Servers").base.contained_by,
        Some(TypedRef::new(container_guid(POLICIES_DN), "Container"))
    );

    // Containers: structural objects are identified by GUID.
    let names: Vec<&str> = s.containers.iter().map(|c| c.base.name.as_str()).collect();
    for name in [
        "Users",
        "Builtin",
        "System",
        "Services",
        "Certificate Templates",
        "LostAndFound",
    ] {
        assert!(names.contains(&name), "{name} missing from {names:?}");
    }
    assert!(s
        .containers
        .iter()
        .all(|c| c.base.object_identifier.len() == 36 && c.base.object_guid.is_some()));

    // Trusts.
    let trust = |name: &str| s.trusts.iter().find(|t| t.name == name).expect("trust");
    let child_trust = trust("CHILD");
    assert_eq!(child_trust.type_name, "ParentChild");
    assert!(
        child_trust.intra_forest && child_trust.is_transitive && !child_trust.sid_filtering_enabled
    );
    assert_eq!(child_trust.direction_name, "Bidirectional");
    assert_eq!(child_trust.target_domain_sid.as_deref(), Some(CHILD_SID));
    assert_eq!(child_trust.created, Some(DOMAIN_CREATED_UNIX));
    assert_eq!(child_trust.flat_name.as_deref(), Some("CHILD"));
    let forest = trust("FABRIKAM");
    assert_eq!(forest.type_name, "Forest");
    assert_eq!(forest.tgt_delegation_enabled(Some(7)), Some(false));
    assert!(forest.sid_filtering_enabled);
    let external = trust("OLDNET");
    assert_eq!(external.direction_name, "Inbound");
    assert!(!external.intra_forest && external.sid_filtering_enabled);

    // Certificate services. Enrollment rights come from the descriptors,
    // which the access-control analysis resolves.
    let mut s = s;
    crate::acl::analyze(&mut s);
    let ca = &s.cas[0];
    assert_eq!(ca.ca_name, CA_NAME);
    assert_eq!(ca.dns_host_name.as_deref(), Some("DC01.lab.corp"));
    assert_eq!(ca.certificate_templates.len(), CA_TEMPLATES.len());
    assert_eq!(ca.base.object_type, "EnterpriseCA");
    assert_eq!(ca.base.when_created, Some(DOMAIN_CREATED_UNIX));
    let template = |cn: &str| {
        s.templates
            .iter()
            .find(|t| t.base.name == cn)
            .expect("template")
    };
    let web = template("Corp Web Server");
    assert!(web.enrollee_supplies_subject && web.enabled);
    assert_eq!(web.issuing_cas, vec![CA_NAME.to_string()]);
    assert!(web.eku_names.contains(&"Server Authentication".to_string()));
    assert!(web
        .enrollment_rights
        .iter()
        .any(|r| r.principal_sid == AUTHENTICATED_USERS && r.right == "Enroll"));
    let legacy = template("Corp Legacy");
    assert!(legacy.any_purpose() && legacy.ekus.is_empty());
    assert!(template("Corp Enroll Agent").enrollment_agent());
    let scoped = template("Corp Scoped");
    assert!(!scoped.enabled, "no CA issues it");
    // The alternative-name flag does not let the enrollee name the subject.
    assert!(scoped.no_security_extension && !scoped.enrollee_supplies_subject);
    let code_signing = template("Corp Code Signing");
    assert!(code_signing.enrollee_supplies_subject && !code_signing.client_authentication());
    assert!(!code_signing.requires_key_archival());
    let high = template("Corp High Assurance");
    assert!(high.requires_manager_approval && high.requires_authorized_signature());
    assert_eq!(high.issuance_policies, vec!["High Assurance".to_string()]);
    assert_eq!(high.issuance_policy_groups, vec!["Helpdesk".to_string()]);
    assert!(template("Machine").client_authentication());
    assert!(s
        .templates
        .iter()
        .all(|t| t.base.object_identifier.len() == 36));
    assert_eq!(
        s.templates.iter().filter(|t| t.enabled).count(),
        CA_TEMPLATES.len()
    );
    assert_eq!(s.templates.len(), 8);
}

#[test]
fn collected_data_round_trips_through_json() {
    // The data files in the archive are the collected objects as JSON; they
    // must load back unchanged (a duplicated field name would make them
    // unparsable).
    let mock = Mock::new();
    let mut s = collect_everything(&mock);
    crate::acl::analyze(&mut s);
    let value = serde_json::to_value(&s).expect("serializes");
    let back: crate::objects::model::AdSnapshot =
        serde_json::from_value(value.clone()).expect("parses back");
    assert_eq!(
        serde_json::to_value(&back).expect("serializes again"),
        value
    );
    assert_eq!(back.domains[0].name, "LAB.CORP");
    assert_eq!(back.cas[0].ca_name, CA_NAME);
    assert!(!back.users[0].base.aces.is_empty());
}

#[test]
fn mock_directory_has_unique_identifiers() {
    // A directory with two objects sharing a GUID would be invalid, and the
    // export would be rejected for duplicate identifiers.
    use std::collections::HashSet;
    let entries = directory();
    let mut dns = HashSet::new();
    let mut guids = HashSet::new();
    let mut sids = HashSet::new();
    for e in &entries {
        assert!(
            dns.insert(e.dn.to_ascii_uppercase()),
            "duplicate DN {}",
            e.dn
        );
        if let Some(values) = e.attr("objectGUID") {
            assert_eq!(values.len(), 1, "one objectGUID on {}", e.dn);
            assert_eq!(values[0].len(), 16, "objectGUID on {}", e.dn);
            assert!(
                guids.insert(values[0].clone()),
                "duplicate objectGUID on {}",
                e.dn
            );
        }
        if let Some(values) = e.attr("objectSid") {
            assert_eq!(values.len(), 1, "one objectSid on {}", e.dn);
            assert!(
                sids.insert(values[0].clone()),
                "duplicate objectSid on {}",
                e.dn
            );
        }
    }
    // Accounts, groups, computers, units, policies, containers, templates,
    // the authority and the trust objects all carry one.
    assert!(
        guids.len()
            >= USER_COUNT + GROUP_COUNT + COMPUTER_COUNT + OU_COUNT + GPO_COUNT + CONTAINER_COUNT
    );
    assert!(sids.len() > USER_COUNT);
}

#[test]
fn no_secret_attribute_is_ever_requested() {
    let mock = Mock::new();
    let _ = collect_everything(&mock);
    let requested = mock.requested_attributes();
    for secret in [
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
        "ntPwdHistory",
        "supplementalCredentials",
        "currentValue",
    ] {
        assert!(
            !requested.iter().any(|a| a.eq_ignore_ascii_case(secret)),
            "{secret} was requested; the directory holds it"
        );
    }
    // LAPS adoption was still established: by presence filters that ask for
    // the distinguished name only.
    let seen = mock.seen();
    let laps_searches = seen
        .searches
        .iter()
        .filter(|(_, _, attrs, _, _)| {
            attrs.len() == 1 && attrs[0].eq_ignore_ascii_case("distinguishedName")
        })
        .count();
    assert_eq!(laps_searches, 3, "one presence search per LAPS attribute");
    // Only the requested attributes came back for every search.
    assert!(seen
        .searches
        .iter()
        .all(|(_, _, attrs, _, _)| !attrs.is_empty()));
}

#[test]
fn integer_tagged_values_are_accepted() {
    // RFC-conformant servers send numbers as INTEGER, not as octet strings.
    let mock = Mock::with(|mock| mock.integer_tags = true);
    let s = collect_everything(&mock);
    let user0 = s
        .users
        .iter()
        .find(|u| u.sam_account_name == "user0")
        .unwrap();
    assert_eq!(user0.user_account_control, Some(512));
    assert_eq!(user0.account_type, Some(805_306_368));
    assert_eq!(user0.primary_group_id, Some(513));
    assert_eq!(user0.supported_encryption_types, Some(24));
    assert_eq!(s.groups[0].group_type, Some(GLOBAL_SECURITY));
    assert_eq!(s.domains[0].lockout_threshold, Some(0));
    assert_eq!(s.trusts[0].attributes, 32);
    assert_eq!(
        s.templates
            .iter()
            .find(|t| t.base.name == "Corp Scoped")
            .unwrap()
            .schema_version,
        Some(4)
    );
}

#[test]
fn unknown_laps_attribute_is_not_an_error() {
    // A directory whose schema has only the Windows LAPS attribute.
    let mock = Mock::with(|mock| mock.unknown_attrs = vec!["msMcs-AdmPwd", "msLAPS-Password"]);
    let mut engine = session(&mock);
    let laps = Collector::new(&mut engine)
        .laps_enabled_computers()
        .unwrap();
    assert_eq!(
        laps,
        vec![format!("CN=WEB01,{SERVERS_OU_DN}").to_ascii_lowercase()]
    );
}

#[test]
fn a_server_page_size_limit_is_honoured() {
    let mock = Mock::with(|mock| mock.max_page_size = Some(500));
    let mut plan = plain_plan(&mock);
    plan.target.page_size = 1000;
    let mut engine = LdapEngine::connect_traced(&plan, "lab.corp", &credential(), None)
        .0
        .unwrap();
    let users = Collector::new(&mut engine).users().unwrap();
    assert_eq!(
        users.len(),
        USER_COUNT,
        "every entry despite the refused page size"
    );
    let seen = mock.seen();
    let users_searches: Vec<i64> = seen
        .searches
        .iter()
        .filter(|(_, _, attrs, _, _)| attrs.iter().any(|a| a == "userAccountControl"))
        .map(|s| s.3)
        .collect();
    // 1000 refused (unwilling to perform); 500 holds all 262 entries.
    assert_eq!(users_searches, vec![1000, 500]);
}

#[test]
fn access_control_relationships_are_resolved_end_to_end() {
    use crate::objects::model::{Ace, AdBase};
    let mock = Mock::new();
    let mut s = collect_everything(&mock);
    let summary = crate::acl::analyze(&mut s);
    assert!(summary.unparsable.is_empty(), "{:?}", summary.unparsable);
    // Accounts, groups, computers, units, policies, eight templates, the
    // domain and the certificate authority.
    assert_eq!(
        summary.descriptors,
        USER_COUNT + 17 + 5 + 6 + 5 + 8 + 1 + 1,
        "every descriptor parses"
    );
    assert_eq!(summary.denied, 2, "deny entries are read but not evaluated");
    // Four AdminSDHolder-protected accounts, user15 and the certificate
    // authority.
    assert_eq!(summary.protected, 6);

    let has = |base: &AdBase, principal: &str, right: &str| -> Option<Ace> {
        base.aces
            .iter()
            .find(|a| a.principal_sid == principal && a.right_name == right)
            .cloned()
    };
    let user = |name: &str| s.users.iter().find(|u| u.sam_account_name == name).unwrap();
    let group = |name: &str| {
        s.groups
            .iter()
            .find(|g| g.sam_account_name == name)
            .unwrap()
    };
    let computer = |name: &str| {
        s.computers
            .iter()
            .find(|c| c.sam_account_name == format!("{name}$"))
            .unwrap()
    };

    // Full control, and a right to rewrite the descriptor of a group.
    assert!(has(&user("user2").base, &user_sid(1), "GenericAll").is_some());
    assert!(has(&group("Helpdesk").base, &user_sid(4), "WriteDacl").is_some());
    assert!(has(&group("Helpdesk").base, &user_sid(6), "AddMember").is_some());
    // A property write on one attribute.
    assert!(has(&user("user10").base, &user_sid(7), "WriteSPN").is_some());
    assert!(has(&user("user10").base, &user_sid(7), "AddKeyCredentialLink").is_some());
    assert!(has(&user("user10").base, &user_sid(7), "GenericWrite").is_none());
    // The helpdesk may reset a domain administrator's password.
    let reset = has(
        &user("old_admin").base,
        &domain_sid(rid::HELPDESK),
        "ForceChangePassword",
    )
    .unwrap();
    assert_eq!(reset.principal_type, "Group");
    // The two replication rights of a domain controller sync.
    let ops = domain_sid(rid::OPS_ADMIN);
    assert!(has(&s.domains[0].base, &ops, "GetChanges").is_some());
    assert!(has(&s.domains[0].base, &ops, "GetChangesAll").is_some());
    assert!(has(&s.domains[0].base, &ops, "GetChangesInFilteredSet").is_none());
    assert!(has(
        &s.domains[0].base,
        ENTERPRISE_DCS,
        "GetChangesInFilteredSet"
    )
    .is_some());
    assert!(has(&s.domains[0].base, PRE_WIN2K_ACCESS, "GetChanges").is_some());
    // An inherited right scoped to a class reaches the objects of that
    // class only; one scoped to groups stays away from computers.
    let inherited = has(
        &computer("WEB01").base,
        &domain_sid(rid::HDESK1),
        "GenericAll",
    )
    .unwrap();
    assert!(inherited.is_inherited);
    assert!(has(
        &computer("SQL01").base,
        &domain_sid(rid::HDESK1),
        "GenericAll"
    )
    .is_some());
    assert!(has(
        &computer("APP01").base,
        &domain_sid(rid::HDESK1),
        "GenericAll"
    )
    .is_some());
    assert!(has(
        &computer("WKS10").base,
        &domain_sid(rid::HDESK1),
        "GenericAll"
    )
    .is_none());
    assert!(has(
        &computer("DC01").base,
        &domain_sid(rid::HDESK1),
        "GenericAll"
    )
    .is_none());
    // Scoped to users: `computer` is a subclass of `user`, so it applies.
    assert!(has(&computer("WEB01").base, &user_sid(19), "GenericWrite").is_some());
    assert!(has(&computer("WEB01").base, &user_sid(19), "GenericAll").is_none());
    // The same right sits on the unit itself but is meant for children.
    assert!(has(&s.ous[1].base, &domain_sid(rid::HDESK1), "GenericAll").is_none());
    // Password read rights found through the schema.
    assert!(has(&computer("SQL01").base, &user_sid(11), "ReadLAPSPassword").is_some());
    assert!(has(&computer("WEB01").base, &user_sid(12), "ReadLAPSPassword").is_some());
    assert!(has(&computer("WEB01").base, &user_sid(11), "ReadLAPSPassword").is_none());
    assert!(has(&computer("APP01").base, &user_sid(11), "ReadLAPSPassword").is_none());
    // Group policy links and edits.
    let servers = s.ous.iter().find(|o| o.base.name == "Servers").unwrap();
    assert!(has(&servers.base, &user_sid(12), "WriteGPLink").is_some());
    let baseline = s
        .gpos
        .iter()
        .find(|g| g.display_name == "Baseline Servers")
        .unwrap();
    assert!(has(&baseline.base, &user_sid(14), "GenericWrite").is_some());
    // Deny entries, protected descriptors and inherit-only entries.
    assert!(user("user9")
        .base
        .aces
        .iter()
        .all(|a| a.principal_sid != user_sid(4)));
    assert!(user("user15").base.is_acl_protected);
    assert!(!user("user16").base.is_acl_protected);
    assert!(has(&user("user16").base, &user_sid(17), "GenericAll").is_none());
    // Ownership is a relationship when the owner is a real principal.
    assert!(has(&user("user0").base, &domain_sid(rid::DOMAIN_ADMINS), "Owns").is_some());
    // Managed service account passwords.
    let gmsa = user("gmsa_sql$");
    assert!(has(&gmsa.base, &domain_sid(rid::WEB01), "ReadGMSAPassword").is_some());
    assert!(has(&gmsa.base, &domain_sid(rid::SVC_SQL), "ReadGMSAPassword").is_some());
    // Well-known placeholders never hold rights.
    for base in s
        .users
        .iter()
        .map(|u| &u.base)
        .chain(s.groups.iter().map(|g| &g.base))
    {
        assert!(base
            .aces
            .iter()
            .all(|a| a.principal_sid != SELF_SID && a.principal_sid != SYSTEM_SID));
    }
}

// ━━ Derived output over the mock directory ━━

#[test]
fn bloodhound_export_of_the_collected_directory_is_valid() {
    use crate::bloodhound::Kind;
    let mock = Mock::new();
    let mut s = collect_everything(&mock);
    crate::acl::analyze(&mut s);
    let kinds = vec![
        Kind::Domain,
        Kind::Users,
        Kind::Groups,
        Kind::Computers,
        Kind::Ous,
        Kind::Containers,
        Kind::Gpos,
        Kind::Cas,
        Kind::Templates,
    ];
    let export = crate::bloodhound::export(&s, &kinds);
    assert!(export.warnings.is_empty(), "{:#?}", export.warnings);
    let problems = crate::bloodhound::validate(&export);
    assert!(problems.is_empty(), "{problems:#?}");
    assert_eq!(export.files.len(), 9);

    let file = |name: &str| -> serde_json::Value {
        let file = export
            .files
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("no {name}"));
        let value: serde_json::Value = serde_json::from_slice(&file.bytes).expect("valid JSON");
        assert_eq!(value["meta"]["version"], 6);
        assert_eq!(
            value["meta"]["count"],
            value["data"].as_array().unwrap().len()
        );
        assert_eq!(file.objects, value["data"].as_array().unwrap().len());
        value
    };
    let record = |value: &serde_json::Value, name: &str| -> serde_json::Value {
        value["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["Properties"]["name"] == name)
            .unwrap_or_else(|| panic!("no record for {name}"))
            .clone()
    };
    let has_ace = |record: &serde_json::Value, sid: &str, right: &str, inherited: bool| {
        record["Aces"].as_array().unwrap().iter().any(|a| {
            a["PrincipalSID"] == sid && a["RightName"] == right && a["IsInherited"] == inherited
        })
    };
    let member = |record: &serde_json::Value, id: &str, kind: &str| {
        record["Members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["ObjectIdentifier"] == id && m["ObjectType"] == kind)
    };

    // Users.
    let users = file("users.json");
    assert_eq!(users["meta"]["count"], USER_COUNT);
    assert_eq!(users["meta"]["type"], "users");
    let user0 = record(&users, "USER0@LAB.CORP");
    assert_eq!(user0["ObjectIdentifier"], "S-1-5-21-1-2-3-1100");
    assert_eq!(user0["Properties"]["whencreated"], CREATED_UNIX);
    assert_eq!(user0["Properties"]["domain"], "LAB.CORP");
    assert_eq!(user0["Properties"]["hasspn"], false);
    assert_eq!(user0["PrimaryGroupSID"], "S-1-5-21-1-2-3-513");
    assert_eq!(
        user0["ContainedBy"]["ObjectIdentifier"],
        container_guid(USERS_DN)
    );
    assert_eq!(user0["ContainedBy"]["ObjectType"], "Container");
    assert!(has_ace(
        &record(&users, "USER2@LAB.CORP"),
        &user_sid(1),
        "GenericAll",
        false
    ));
    assert!(has_ace(
        &record(&users, "USER10@LAB.CORP"),
        &user_sid(7),
        "WriteSPN",
        false
    ));
    let old_admin = record(&users, "OLD_ADMIN@LAB.CORP");
    assert!(has_ace(
        &old_admin,
        &domain_sid(rid::HELPDESK),
        "ForceChangePassword",
        false
    ));
    assert_eq!(old_admin["IsACLProtected"], true);
    assert_eq!(old_admin["Properties"]["highvalue"], true);
    assert_eq!(old_admin["Properties"]["admincount"], true);
    // An ordinary account is not "protected": the auto-inherited bit is
    // not the protected bit.
    assert_eq!(record(&users, "USER1@LAB.CORP")["IsACLProtected"], false);
    assert_eq!(record(&users, "USER15@LAB.CORP")["IsACLProtected"], true);
    assert_eq!(
        record(&users, "SVC_CIFS@LAB.CORP")["HasSIDHistory"],
        serde_json::json!([{"ObjectIdentifier": "CHILD-S-1-5-21-9-9-9-1105", "ObjectType": "ForeignPrincipal"}])
    );
    // Two SPNs of one host name one delegation target.
    let backup = record(&users, "SVC_BACKUP@LAB.CORP");
    let targets: Vec<&str> = backup["AllowedToDelegate"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["ObjectIdentifier"].as_str().unwrap())
        .collect();
    assert_eq!(
        targets,
        vec![
            domain_sid(rid::WEB01).as_str(),
            domain_sid(rid::SQL01).as_str()
        ]
    );
    let gmsa = record(&users, "GMSA_SQL$@LAB.CORP");
    assert!(has_ace(
        &gmsa,
        &domain_sid(rid::WEB01),
        "ReadGMSAPassword",
        false
    ));
    assert_eq!(
        record(&users, "USER3@LAB.CORP")["Properties"]["hasspn"],
        true
    );
    assert_eq!(
        record(&users, "USER5@LAB.CORP")["Properties"]["dontreqpreauth"],
        true
    );

    // Groups: members are typed principals, foreign ones namespaced.
    let groups = file("groups.json");
    assert_eq!(groups["meta"]["count"], 17);
    let helpdesk = record(&groups, "HELPDESK@LAB.CORP");
    assert_eq!(helpdesk["ObjectIdentifier"], domain_sid(rid::HELPDESK));
    assert!(member(&helpdesk, &user_sid(0), "User"));
    assert!(member(&helpdesk, &domain_sid(rid::IT_OPS), "Group"));
    assert!(has_ace(&helpdesk, &user_sid(4), "WriteDacl", false));
    assert!(has_ace(&helpdesk, &user_sid(6), "AddMember", false));
    let builtin_users = record(&groups, "USERS@LAB.CORP");
    assert!(member(
        &builtin_users,
        "LAB.CORP-S-1-5-11",
        "ForeignPrincipal"
    ));
    assert!(member(
        &builtin_users,
        "LAB.CORP-S-1-5-4",
        "ForeignPrincipal"
    ));
    let sql_admins = record(&groups, "SQL ADMINS@LAB.CORP");
    assert!(member(
        &sql_admins,
        "CHILD-S-1-5-21-9-9-9-1105",
        "ForeignPrincipal"
    ));
    assert!(member(&sql_admins, &domain_sid(rid::SVC_SQL), "User"));
    assert_eq!(
        record(&groups, "DOMAIN USERS@LAB.CORP")["Members"]
            .as_array()
            .unwrap()
            .len(),
        USER_COUNT
    );
    assert_eq!(
        record(&groups, "BACKUP OPERATORS@LAB.CORP")["ObjectIdentifier"],
        BUILTIN_BACKUP_OPERATORS
    );

    // Computers.
    let computers = file("computers.json");
    assert_eq!(computers["meta"]["count"], 5);
    let sql01 = record(&computers, "SQL01@LAB.CORP");
    assert_eq!(
        sql01["AllowedToAct"],
        serde_json::json!([{"ObjectIdentifier": domain_sid(rid::WEB01), "ObjectType": "Computer"}])
    );
    assert!(has_ace(&sql01, &user_sid(11), "ReadLAPSPassword", false));
    assert_eq!(sql01["Properties"]["haslaps"], true);
    let web01 = record(&computers, "WEB01@LAB.CORP");
    assert!(has_ace(
        &web01,
        &domain_sid(rid::HDESK1),
        "GenericAll",
        true
    ));
    assert!(web01["Aces"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["PrincipalSID"] != user_sid(20)));
    assert_eq!(
        web01["ContainedBy"]["ObjectIdentifier"],
        ou_guid(SERVERS_OU_DN)
    );
    let dc01 = record(&computers, "DC01@LAB.CORP");
    assert_eq!(dc01["Properties"]["isdc"], true);
    assert_eq!(dc01["Properties"]["unconstraineddelegation"], true);
    assert_eq!(dc01["Properties"]["highvalue"], true);
    assert!(web01["Aces"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["RightName"] != "Owns" || a["PrincipalSID"] == domain_sid(rid::DOMAIN_ADMINS)));

    // The domain: policy, trusts, links and the sync rights.
    let domains = file("domains.json");
    assert_eq!(domains["data"].as_array().unwrap().len(), 1);
    let domain = &domains["data"][0];
    assert_eq!(domain["ObjectIdentifier"], DOMAIN_SID);
    assert_eq!(domain["Properties"]["domainsid"], DOMAIN_SID);
    assert_eq!(domain["Properties"]["whencreated"], DOMAIN_CREATED_UNIX);
    assert_eq!(domain["Properties"]["minpwdlength"], 7);
    assert_eq!(domain["Properties"]["pwdproperties"], 5);
    assert_eq!(domain["Properties"]["machineaccountquota"], 10);
    assert_eq!(domain["Properties"]["lockoutthreshold"], 0);
    assert_eq!(domain["Properties"]["functionallevel"], "2016");
    assert!(has_ace(
        domain,
        &domain_sid(rid::OPS_ADMIN),
        "GetChanges",
        false
    ));
    assert!(has_ace(
        domain,
        &domain_sid(rid::OPS_ADMIN),
        "GetChangesAll",
        false
    ));
    assert_eq!(
        domain["Links"],
        serde_json::json!([{"GUID": GPO_DEFAULT_DOMAIN, "IsEnforced": false}])
    );
    let trusts: Vec<&str> = domain["Trusts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["TargetDomainName"].as_str().unwrap())
        .collect();
    assert_eq!(trusts, vec!["CHILD", "FABRIKAM", "OLDNET"]);
    let child = &domain["Trusts"][0];
    assert_eq!(child["TargetDomainSid"], CHILD_SID);
    assert_eq!(child["TrustType"], "ParentChild");
    assert_eq!(child["TrustDirection"], "Bidirectional");
    assert_eq!(child["IsTransitive"], true);
    assert_eq!(child["SidFilteringEnabled"], false);
    assert_eq!(domain["Trusts"][1]["TrustType"], "Forest");
    assert_eq!(domain["Trusts"][1]["SidFilteringEnabled"], true);
    assert_eq!(domain["Trusts"][2]["TrustDirection"], "Inbound");
    let children: Vec<&str> = domain["ChildObjects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["ObjectIdentifier"].as_str().unwrap())
        .collect();
    assert!(children.contains(&ou_guid(SERVERS_OU_DN).as_str()));

    // Organizational units.
    let ous = file("ous.json");
    assert_eq!(ous["meta"]["count"], 6);
    let servers = record(&ous, "SERVERS@LAB.CORP");
    assert_eq!(
        servers["Links"],
        serde_json::json!([{"GUID": GPO_BASELINE_SERVERS, "IsEnforced": true}])
    );
    assert!(has_ace(&servers, &user_sid(12), "WriteGPLink", false));
    assert_eq!(servers["Properties"]["blocksinheritance"], false);
    assert_eq!(
        record(&ous, "ADMIN@LAB.CORP")["Properties"]["blocksinheritance"],
        true
    );
    assert_eq!(
        record(&ous, "WORKSTATIONS@LAB.CORP")["Links"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let fleet = record(&ous, "FLEET@LAB.CORP");
    assert_eq!(
        fleet["ContainedBy"]["ObjectIdentifier"],
        ou_guid(WORKSTATIONS_OU_DN)
    );
    assert!(fleet["ChildObjects"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["ObjectIdentifier"] == domain_sid(rid::WKS10)));

    // Certificate services: the authority names its hosting computer by SID
    // and the templates it issues by object GUID.
    let cas = file("enterprisecas.json");
    assert_eq!(cas["meta"]["type"], "enterprisecas");
    assert_eq!(cas["meta"]["count"], 1);
    assert_eq!(cas["data"][0]["HostingComputer"], domain_sid(rid::DC01));
    let issued: Vec<&str> = cas["data"][0]["EnabledCertTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["ObjectIdentifier"].as_str().unwrap())
        .collect();
    assert_eq!(issued.len(), CA_TEMPLATES.len());
    let templates = file("certtemplates.json");
    assert_eq!(templates["meta"]["count"], 8);
    assert!(templates["data"].as_array().unwrap().iter().all(|t| issued
        .contains(&t["ObjectIdentifier"].as_str().unwrap())
        == (t["Properties"]["enabled"] == true)));

    // Containers: structural objects carry GUID identifiers only.
    let containers = file("containers.json");
    assert_eq!(containers["meta"]["count"], 18);
    assert!(containers["data"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["ObjectIdentifier"].as_str().unwrap().len() == 36));
    let users_container = record(&containers, "USERS@LAB.CORP");
    assert_eq!(
        users_container["ObjectIdentifier"],
        container_guid(USERS_DN)
    );
    let children: Vec<&str> = users_container["ChildObjects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["ObjectIdentifier"].as_str().unwrap())
        .collect();
    assert!(children.contains(&domain_sid(rid::ADMINISTRATOR).as_str()));
    assert!(children.contains(&domain_sid(rid::HELPDESK).as_str()));
    assert!(
        !children.contains(&domain_sid(rid::OLD_ADMIN).as_str()),
        "lives in OU=Admin"
    );
}

#[test]
fn analysis_of_the_collected_directory_finds_the_planted_exposures() {
    let mock = Mock::new();
    let mut s = collect_everything(&mock);
    crate::acl::analyze(&mut s);
    let a = crate::analysis::analyze(&s, vec![]);
    let ids: Vec<&str> = a.findings.iter().map(|f| f.id.as_str()).collect();
    for expected in [
        "AUTH-01",
        "AUTH-02",
        "AUTH-03",
        "DELEG-01",
        "DELEG-02",
        "DELEG-03",
        "DELEG-04",
        "DELEG-05",
        "PRIV-03",
        "PRIV-05",
        "POLICY-01",
        "POLICY-02",
        "POLICY-06",
    ] {
        assert!(ids.contains(&expected), "{expected} missing from {ids:?}");
    }
    // The usual policy (complexity on, no reversible encryption, history 24)
    // raises no finding.
    for absent in [
        "POLICY-03",
        "POLICY-04",
        "POLICY-05",
        "POLICY-07",
        "PRIV-01",
        "PRIV-02",
        "PRIV-04",
    ] {
        assert!(!ids.contains(&absent), "{absent} must not be reported");
    }
    let finding = |id: &str| a.findings.iter().find(|f| f.id == id).unwrap();
    let affected = |id: &str| -> Vec<String> {
        finding(id)
            .affected
            .iter()
            .map(|x| x.subject.clone())
            .collect()
    };
    let mut asrep = affected("AUTH-01");
    asrep.sort();
    assert_eq!(asrep, vec!["no_preauth", "user5"]);
    assert!(affected("AUTH-02").contains(&"user3".to_string()));
    assert!(affected("AUTH-02").contains(&"svc_sql".to_string()));
    assert!(!affected("AUTH-02").contains(&"user0".to_string()));
    assert_eq!(
        finding("AUTH-02").severity,
        "high",
        "an RC4-only service account"
    );
    let mut weak = affected("AUTH-03");
    weak.sort();
    // user3 is RC4 only and user13 DES only; svc_cifs has no encryption
    // types and a service principal name, so its service tickets use RC4.
    // The other accounts without the attribute have no service principal
    // name and are not listed.
    assert_eq!(
        weak,
        vec!["svc_cifs", "user13", "user3"],
        "{:#?}",
        a.kerberos.weak_encryption
    );
    let des = finding("AUTH-03")
        .affected
        .iter()
        .find(|x| x.subject == "user13")
        .unwrap();
    assert!(des.evidence.iter().any(|e| e.contains("DES-CBC-CRC")));
    assert!(
        !affected("AUTH-03").iter().any(|a| a == "old_admin"),
        "an administrator without the attribute"
    );
    let mut unconstrained = affected("DELEG-01");
    unconstrained.sort();
    assert_eq!(unconstrained, vec!["APP01$", "svc_cifs", "user8"]);
    assert_eq!(affected("DELEG-02"), vec!["svc_backup"]);
    assert_eq!(affected("DELEG-03"), vec!["svc_web"]);
    assert_eq!(affected("DELEG-04"), vec!["SQL01$"]);
    assert_eq!(affected("DELEG-05"), vec!["gmsa_sql$"]);
    // The built-in administrator keeps "password never expires" by default.
    let mut never = affected("PRIV-03");
    never.sort();
    assert_eq!(never, vec!["Administrator", "old_admin"]);
    assert_eq!(affected("PRIV-05"), vec!["old_admin"]);
    assert!(finding("POLICY-02").affected[0].evidence[0].contains("minPwdLength: 7"));
    // Every finding names its evidence and a recommendation.
    for f in &a.findings {
        assert!(!f.affected.is_empty(), "{}", f.id);
        assert!(
            f.affected.iter().all(|x| !x.evidence.is_empty()),
            "{}",
            f.id
        );
        assert!(!f.recommendation.is_empty(), "{}", f.id);
        assert_eq!(f.count, f.affected.len(), "{}", f.id);
    }
    // Findings are ordered by severity.
    let rank = |severity: &str| match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    };
    assert!(a
        .findings
        .windows(2)
        .all(|w| rank(&w[0].severity) <= rank(&w[1].severity)));

    // Certificate services: every rule the LDAP data can decide.
    assert_eq!(a.adcs.ca_count, 1);
    assert_eq!(a.adcs.template_count, 8);
    assert_eq!(a.adcs.enabled_template_count, 7);
    let esc = |name: &str, template: &str| {
        a.adcs
            .findings
            .iter()
            .find(|f| f.esc == name && f.template == template)
            .unwrap_or_else(|| panic!("no {name} for {template}"))
    };
    assert_eq!(
        esc("ESC1", "Corp Web Server").confidence,
        crate::adcs::Confidence::High
    );
    assert_eq!(
        esc("ESC2", "Corp Legacy").confidence,
        crate::adcs::Confidence::High
    );
    assert_eq!(
        esc("ESC3", "Corp Enroll Agent").confidence,
        crate::adcs::Confidence::High
    );
    // Not issued by a CA: reported, with low confidence.
    assert_eq!(
        esc("ESC9", "Corp Scoped").confidence,
        crate::adcs::Confidence::Low
    );
    assert!(esc("ESC13", "Corp High Assurance")
        .reason
        .contains("Helpdesk"));
    // Approval and a signature are required: not exploitable as it stands.
    assert_eq!(
        esc("ESC13", "Corp High Assurance").confidence,
        crate::adcs::Confidence::Low
    );
    assert_eq!(
        esc("ESC15", "Corp Code Signing").confidence,
        crate::adcs::Confidence::Medium
    );
    assert!(esc("ESC4", "Corp Web Server").principals[0]
        .contains(&format!("{}, GenericWrite)", user_sid(18))));
    assert!(esc("ESC5", "LAB-CA").principals[0]
        .contains(&format!("{}, GenericWrite)", domain_sid(rid::IT_OPS))));
    let classes: Vec<&str> = a.adcs.findings.iter().map(|f| f.esc.as_str()).collect();
    assert_eq!(
        classes,
        vec!["ESC1", "ESC2", "ESC3", "ESC4", "ESC5", "ESC9", "ESC13", "ESC15"]
    );
    for id in [
        "ADCS-01", "ADCS-02", "ADCS-03", "ADCS-04", "ADCS-05", "ADCS-09", "ADCS-13", "ADCS-15",
    ] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
    assert!(
        !a.adcs.findings.iter().any(|f| f.template == "Machine"),
        "a hardened template"
    );
    assert!(
        !a.adcs.findings.iter().any(|f| f.template == "User"),
        "a hardened template"
    );
    assert!(
        !a.adcs.not_assessed.is_empty(),
        "the limits of LDAP are stated"
    );
    // The evidence names the attribute values and the flags they decode to.
    let esc1 = esc("ESC1", "Corp Web Server");
    assert!(esc1
        .evidence
        .iter()
        .any(|e| e == "msPKI-Certificate-Name-Flag: 0x1 (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)"));
    assert!(esc("ESC9", "Corp Scoped")
        .evidence
        .iter()
        .any(|e| e.contains("CT_FLAG_NO_SECURITY_EXTENSION")));
    assert!(esc("ESC4", "Corp Web Server").confidence == crate::adcs::Confidence::High);

    // Attack paths. The Helpdesk group may reset the password of a domain
    // administrator nobody has used for a long time: reaching that account
    // is administrative access, so no path continues past it.
    let old_admin = domain_sid(rid::OLD_ADMIN);
    let path = |start: &str, goal: &str| {
        a.attack_paths
            .iter()
            .find(|p| p.start == start && p.goal == goal)
            .unwrap_or_else(|| panic!("no path from {start} to {goal}"))
    };
    for (start, first) in [
        (user_sid(4), "WriteDacl"),
        (user_sid(6), "AddMember"),
        (user_sid(0), "MemberOf"),
    ] {
        let p = path(&start, &old_admin);
        let kinds: Vec<&str> = p.steps.iter().map(|s| s.kind.as_str()).collect();
        assert_eq!(kinds, vec![first, "ForceChangePassword"]);
        assert_eq!(p.length, 2);
        assert_eq!(p.steps.last().unwrap().target, old_admin);
    }
    // A helpdesk operator who is also in IT Ops takes the longer route.
    let p = path(&domain_sid(rid::HDESK1), &old_admin);
    let kinds: Vec<&str> = p.steps.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, vec!["MemberOf", "MemberOf", "ForceChangePassword"]);
    assert_eq!(p.length, 3);
    // Backup Operators is a privileged target on its own.
    let p = path(&user_sid(21), BUILTIN_BACKUP_OPERATORS);
    assert_eq!(p.length, 1);
    assert_eq!(p.steps[0].kind, "MemberOf");
    // The replication rights are one DCSync edge to the domain object,
    // which is a goal on its own.
    let ops = path(&domain_sid(rid::OPS_ADMIN), DOMAIN_SID);
    assert_eq!(ops.length, 1);
    assert_eq!(ops.steps[0].kind, "DCSync");
    assert_eq!(ops.goal_name, "LAB.CORP");
    // Membership of a built-in administrative group is a path as well.
    let p = path(&domain_sid(rid::OPS_ADMIN), BUILTIN_ACCOUNT_OPERATORS);
    assert_eq!(p.steps[0].kind, "MemberOf");
    // One replication right alone is no path.
    assert!(a
        .attack_paths
        .iter()
        .all(|p| p.steps.iter().all(|s| s.kind != "GetChanges")));
    assert!(a
        .findings
        .iter()
        .any(|f| f.id == "ACL-01" && f.severity == "critical"));
    // Ordinary accounts without a relationship start no path.
    // (user9 only has deny entries, which grant nothing.)
    for plain in [user_sid(9), user_sid(30), domain_sid(rid::CONTRACTOR)] {
        assert!(a.attack_paths.iter().all(|p| p.start != plain), "{plain}");
    }
    // Every path starts at an unprivileged account and ends at a target.
    let targets = crate::graph::privileged_targets(&s);
    for p in &a.attack_paths {
        assert!(
            matches!(s.index.object_type(&p.start), Some("User" | "Computer")),
            "{p:?}"
        );
        assert!(!targets.contains(&p.start), "{p:?}");
        assert!(targets.contains(&p.goal), "{p:?}");
        assert_eq!(p.length, p.steps.len());
        // A path ends at the first privileged object it reaches.
        assert!(
            p.steps[..p.steps.len() - 1]
                .iter()
                .all(|s| !targets.contains(&s.target)),
            "{p:?}"
        );
    }
    assert_eq!(a.attack_paths.len(), 9);
}

// ━━ Transport detection ━━

/// A target for the detection: host, address and timeouts, no transport of
/// its own.
fn auto_base() -> LdapTarget {
    let mut target = LdapTarget::new("127.0.0.1", Transport::Ldaps, None);
    target.addresses = vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    target.connect_timeout = Duration::from_secs(2);
    target.op_timeout = Duration::from_secs(2);
    target.page_size = 100;
    target
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// A credential that sends nothing.
fn anonymous() -> Credential {
    Credential {
        no_pass: true,
        ..Default::default()
    }
}

#[test]
fn auto_uses_the_first_candidate_that_binds() {
    let mock = Mock::new();
    let candidates = [
        Endpoint {
            transport: Transport::Ldaps,
            port: closed_port(),
        },
        Endpoint {
            transport: Transport::Plain,
            port: start(mock.clone()),
        },
    ];
    let (result, trace) = connect_auto(&auto_base(), "lab.corp", &anonymous(), None, &candidates);
    let engine = result.expect("the mock answers the second candidate");
    assert_eq!(engine.base_dn, "DC=lab,DC=corp");
    assert_eq!(engine.transport, Transport::Plain);
    assert_eq!(trace.chosen, Some(candidates[1]));
    assert_eq!(trace.reached, trace.chosen);
    // The closed port was not connected for real, only named.
    assert_eq!(trace.attempts.len(), 1);
    assert_eq!(trace.attempts[0].endpoint, candidates[0]);
    assert_eq!(trace.attempts[0].error.stage(), "tcp-connect");
    assert!(!trace.plain_skipped);
}

#[test]
fn auto_keeps_the_password_off_plaintext_and_reports_what_it_tried() {
    let mock = Mock::new();
    let candidates = [
        Endpoint {
            transport: Transport::Ldaps,
            port: closed_port(),
        },
        // The mock offers no StartTLS.
        Endpoint {
            transport: Transport::StartTls,
            port: start(mock.clone()),
        },
        Endpoint {
            transport: Transport::Plain,
            port: start(mock.clone()),
        },
    ];
    let (result, trace) = connect_auto(&auto_base(), "lab.corp", &credential(), None, &candidates);
    let error = result.expect_err("nothing is left that may carry the password");
    assert!(
        matches!(
            error,
            LdapError::Tls {
                transport: "StartTLS",
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(error.stage(), "tls");
    // The error names the furthest failure and what the others said.
    assert!(error.to_string().contains("StartTLS"), "{error}");
    assert!(error.to_string().contains("Also tried"), "{error}");
    assert!(error.to_string().contains("was not tried"), "{error}");
    assert!(error.hint().contains("--use-ldaps"), "{}", error.hint());
    assert!(trace.plain_skipped);
    assert!(trace.chosen.is_none());
    assert_eq!(trace.reached, Some(candidates[1]));
    assert_eq!(trace.attempts.len(), 2);
    assert!(
        trace.describe().starts_with("LDAPS ("),
        "{}",
        trace.describe()
    );
    // No bind reached either server: StartTLS failed before it, and the
    // plaintext server was never connected for a session.
    assert!(mock.seen().bind_name.is_none());
    assert!(mock.seen().searches.is_empty());
}

#[test]
fn a_server_that_answered_ends_the_detection() {
    // The first server opens the session and then never answers. A rootDSE
    // timeout and a refused bind rank the same: both mean the server has
    // taken the credentials, so no second port is tried.
    let stalled = Mock::with(|mock| mock.stall_first_search = true);
    let other = Mock::new();
    let candidates = [
        Endpoint {
            transport: Transport::Plain,
            port: start(stalled),
        },
        Endpoint {
            transport: Transport::Plain,
            port: start(other.clone()),
        },
    ];
    let (result, trace) = connect_auto(&auto_base(), "lab.corp", &anonymous(), None, &candidates);
    let error = result.expect_err("the first candidate fails after the session opened");
    assert_eq!(error.stage(), "timeout");
    assert!(trace.chosen.is_none());
    assert_eq!(trace.attempts.len(), 1, "the second port was not tried");
    let seen = other.seen();
    assert!(seen.bind_name.is_none() && seen.searches.is_empty());
}

#[test]
fn auto_names_every_port_it_tried() {
    let candidates = [
        Endpoint {
            transport: Transport::Ldaps,
            port: closed_port(),
        },
        Endpoint {
            transport: Transport::Ldaps,
            port: closed_port(),
        },
        Endpoint {
            transport: Transport::StartTls,
            port: closed_port(),
        },
        Endpoint {
            transport: Transport::Plain,
            port: closed_port(),
        },
    ];
    let (result, trace) = connect_auto(&auto_base(), "lab.corp", &credential(), None, &candidates);
    let error = result.expect_err("nothing listens");
    assert!(
        matches!(error, LdapError::Tcp { attempts: 3, .. }),
        "{error}"
    );
    assert_eq!(error.stage(), "tcp-connect");
    let text = error.to_string();
    assert!(text.contains(NO_SESSION), "{text}");
    for label in ["LDAPS (", "LDAP with StartTLS (", "was not tried"] {
        assert!(text.contains(label), "{label}: {text}");
    }
    assert_eq!(trace.reached, Some(candidates[0]));
    assert!(error.hint().contains("inad doctor"), "{}", error.hint());
}
