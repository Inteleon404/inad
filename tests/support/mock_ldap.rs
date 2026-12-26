//! A mock LDAP directory for tests: a real TCP server speaking LDAP on the
//! wire (BER encoded) and answering from a small fake domain.
//!
//! It evaluates search scopes and filters the way a directory does, returns
//! only the attributes a client asked for, pages results, and misbehaves on
//! request (refused bind, failing searches, search references, a stalled
//! answer, attributes the schema does not know, a page size limit).
//!
//! Shared by the engine's unit tests and the binary's integration tests, so
//! the whole tool is exercised against the same directory without an Active
//! Directory lab.
#![allow(dead_code)]

#[path = "mock_ldap/accounts.rs"]
mod accounts;
#[path = "mock_ldap/builders.rs"]
mod builders;
#[path = "mock_ldap/configuration.rs"]
mod configuration;
#[path = "mock_ldap/directory.rs"]
mod directory;

pub use accounts::*;
pub use builders::*;
pub use configuration::*;
pub use directory::*;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ━━ BER ━━

/// One BER TLV, which is all of ASN.1 LDAP needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ber {
    /// 0 universal, 1 application, 2 context, 3 private.
    pub class: u8,
    pub id: u8,
    pub content: Content,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Primitive(Vec<u8>),
    Constructed(Vec<Ber>),
}

pub const UNIVERSAL: u8 = 0;
pub const APPLICATION: u8 = 1;
pub const CONTEXT: u8 = 2;

impl Ber {
    /// Decode one value, returning it and the number of bytes consumed.
    pub fn decode(bytes: &[u8]) -> Option<(Ber, usize)> {
        let (&first, rest) = bytes.split_first()?;
        let class = first >> 6;
        let constructed = first & 0x20 != 0;
        let id = first & 0x1f;
        // High tag numbers do not occur in LDAP.
        if id == 0x1f {
            return None;
        }
        let (&len_first, mut rest) = rest.split_first()?;
        let len = if len_first < 0x80 {
            len_first as usize
        } else {
            let count = (len_first & 0x7f) as usize;
            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }
            let mut len = 0usize;
            for &byte in &rest[..count] {
                len = (len << 8) | usize::from(byte);
            }
            rest = &rest[count..];
            len
        };
        if rest.len() < len {
            return None;
        }
        let (body, after) = rest.split_at(len);
        let content = if constructed {
            let mut children = Vec::new();
            let mut position = 0;
            while position < body.len() {
                let (child, used) = Ber::decode(&body[position..])?;
                children.push(child);
                position += used;
            }
            Content::Constructed(children)
        } else {
            Content::Primitive(body.to_vec())
        };
        Some((Ber { class, id, content }, bytes.len() - after.len()))
    }

    pub fn children(&self) -> &[Ber] {
        match &self.content {
            Content::Constructed(children) => children,
            Content::Primitive(_) => &[],
        }
    }

    pub fn child(&self, index: usize) -> Option<&Ber> {
        self.children().get(index)
    }

    pub fn bytes(&self) -> Option<&[u8]> {
        match &self.content {
            Content::Primitive(bytes) => Some(bytes),
            Content::Constructed(_) => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        let bytes = self.bytes()?;
        if bytes.is_empty() || bytes.len() > 8 {
            return None;
        }
        let mut value: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
        for &byte in bytes {
            value = (value << 8) | i64::from(byte);
        }
        Some(value)
    }

    pub fn as_text(&self) -> Option<String> {
        String::from_utf8(self.bytes()?.to_vec()).ok()
    }
}

pub fn length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let mut out = vec![0x80 | (bytes.len() - first) as u8];
        out.extend_from_slice(&bytes[first..]);
        out
    }
}

pub fn tlv(class: u8, constructed: bool, id: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![(class << 6) | (u8::from(constructed) << 5) | id];
    out.extend(length(content.len()));
    out.extend_from_slice(content);
    out
}

pub fn primitive(class: u8, id: u8, content: &[u8]) -> Vec<u8> {
    tlv(class, false, id, content)
}

pub fn constructed(class: u8, id: u8, children: &[Vec<u8>]) -> Vec<u8> {
    tlv(class, true, id, &children.concat())
}

/// An INTEGER in the shortest two's-complement form.
pub fn integer_bytes(mut value: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    loop {
        out.insert(0, (value & 0xff) as u8);
        value >>= 8;
        let done = (value == 0 && out[0] & 0x80 == 0) || (value == -1 && out[0] & 0x80 != 0);
        if done {
            return out;
        }
    }
}

pub fn integer(value: i64) -> Vec<u8> {
    primitive(UNIVERSAL, 2, &integer_bytes(value))
}

pub fn enumerated(value: u8) -> Vec<u8> {
    primitive(UNIVERSAL, 10, &[value])
}

pub fn text(value: &str) -> Vec<u8> {
    primitive(UNIVERSAL, 4, value.as_bytes())
}

pub fn octets(value: &[u8]) -> Vec<u8> {
    primitive(UNIVERSAL, 4, value)
}

pub fn sequence(children: &[Vec<u8>]) -> Vec<u8> {
    constructed(UNIVERSAL, 16, children)
}

pub fn set(children: &[Vec<u8>]) -> Vec<u8> {
    constructed(UNIVERSAL, 17, children)
}

/// An `LDAPMessage`.
pub fn message(id: i64, operation: Vec<u8>, controls: Option<Vec<u8>>) -> Vec<u8> {
    let mut children = vec![integer(id), operation];
    if let Some(controls) = controls {
        children.push(controls);
    }
    sequence(&children)
}

/// A response that starts with an `LDAPResult`: the application tag itself
/// is the sequence holding result code, matched DN and diagnostic message,
/// followed by `extra`.
pub fn result_op(app_tag: u8, code: u8, diagnostic: &str, extra: &[Vec<u8>]) -> Vec<u8> {
    let mut children = vec![enumerated(code), text(""), text(diagnostic)];
    children.extend_from_slice(extra);
    constructed(APPLICATION, app_tag, &children)
}

pub const OID_PAGED_RESULTS: &str = "1.2.840.113556.1.4.319";
pub const OID_STARTTLS: &str = "1.3.6.1.4.1.1466.20037";

pub fn control(control_type: &str, value: Option<&[u8]>) -> Vec<u8> {
    let mut children = vec![text(control_type)];
    if let Some(value) = value {
        children.push(octets(value));
    }
    sequence(&children)
}

// ━━ The server's behaviour ━━

/// What the mock saw and how it should misbehave.
pub struct Mock {
    /// Bind result code; the bind succeeds when absent.
    pub bind_code: Option<u8>,
    /// Result code to answer a search with whose attribute list contains
    /// the key, instead of entries.
    pub fail_search: Option<(&'static str, u8)>,
    /// Answer every search with one search reference before the entries.
    pub refer: bool,
    /// Never answer the first search (to provoke a timeout).
    pub stall_first_search: bool,
    /// Attributes the "schema" does not know: a filter naming one of them
    /// is answered with result code 16 (no such attribute).
    pub unknown_attrs: Vec<&'static str>,
    /// Largest page size the server accepts; a bigger one is refused with
    /// result code 53 (unwilling to perform).
    pub max_page_size: Option<usize>,
    /// Send numeric attributes as INTEGER rather than OCTET STRING, as
    /// RFC-conformant servers do.
    pub integer_tags: bool,
    pub seen: Mutex<Seen>,
}

#[derive(Default)]
pub struct Seen {
    pub bind_name: Option<String>,
    pub bind_password: Option<String>,
    /// (base, scope, attribute list, page size, cookie) per search request.
    pub searches: Vec<(String, u8, Vec<String>, i64, String)>,
}

impl Mock {
    pub fn new() -> Arc<Self> {
        Self::with(|_| {})
    }

    /// A mock whose behaviour `configure` changes.
    pub fn with(configure: impl FnOnce(&mut Mock)) -> Arc<Self> {
        let mut mock = Self {
            bind_code: None,
            fail_search: None,
            refer: false,
            stall_first_search: false,
            unknown_attrs: Vec::new(),
            max_page_size: None,
            integer_tags: false,
            seen: Mutex::new(Seen::default()),
        };
        configure(&mut mock);
        Arc::new(mock)
    }

    /// What the mock has seen so far.
    pub fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap()
    }

    /// Every attribute name of every search request so far.
    pub fn requested_attributes(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .seen()
            .searches
            .iter()
            .flat_map(|(_, _, attrs, _, _)| attrs.clone())
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

// ━━ Search evaluation ━━

/// Attributes with an integer syntax.
const NUMERIC_ATTRIBUTES: &[&str] = &[
    "useraccountcontrol",
    "samaccounttype",
    "primarygroupid",
    "grouptype",
    "admincount",
    "msds-supportedencryptiontypes",
    "trustdirection",
    "trusttype",
    "trustattributes",
    "msds-behavior-version",
    "minpwdlength",
    "pwdhistorylength",
    "pwdproperties",
    "lockoutthreshold",
    "gpoptions",
    "flags",
    "mspki-template-schema-version",
    "mspki-certificate-name-flag",
    "mspki-enrollment-flag",
    "mspki-private-key-flag",
    "mspki-ra-signature",
    "domainfunctionality",
    "forestfunctionality",
    "domaincontrollerfunctionality",
];

/// Subclass → superclass, for `(objectClass=...)` to match parent classes.
const SUPERCLASSES: &[(&str, &str)] = &[
    ("organizationalPerson", "person"),
    ("user", "organizationalPerson"),
    ("computer", "user"),
    ("msDS-ManagedServiceAccount", "user"),
    (
        "msDS-GroupManagedServiceAccount",
        "msDS-ManagedServiceAccount",
    ),
    ("domain", "top"),
    ("domainDNS", "domain"),
    ("builtinDomain", "domain"),
    ("groupPolicyContainer", "container"),
];

fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_ascii_lowercase()
}

fn class_is(class: &str, wanted: &str) -> bool {
    if class.eq_ignore_ascii_case(wanted) || wanted.eq_ignore_ascii_case("top") {
        return true;
    }
    let mut current = class;
    for _ in 0..SUPERCLASSES.len() {
        let Some((_, parent)) = SUPERCLASSES
            .iter()
            .find(|(child, _)| child.eq_ignore_ascii_case(current))
        else {
            break;
        };
        if parent.eq_ignore_ascii_case(wanted) {
            return true;
        }
        current = parent;
    }
    false
}

/// Does the entry's attribute `name` hold `value`?
fn value_is(entry: &DirEntry, name: &str, value: &str) -> bool {
    if name.eq_ignore_ascii_case("objectclass") {
        return entry
            .attr("objectClass")
            .is_some_and(|classes| classes.iter().any(|c| class_is(&text_of(c), value)));
    }
    let value = value.to_ascii_lowercase();
    entry
        .attr(name)
        .is_some_and(|values| values.iter().any(|v| text_of(v) == value))
}

fn substring(entry: &DirEntry, filter: &Ber) -> bool {
    let Some(name) = filter.child(0).and_then(Ber::as_text) else {
        return false;
    };
    let Some(parts) = filter.child(1) else {
        return false;
    };
    let Some(values) = entry.attr(&name) else {
        return false;
    };
    let (mut initial, mut last, mut any) = (String::new(), String::new(), Vec::new());
    for part in parts.children() {
        let Some(value) = part.as_text() else {
            continue;
        };
        match (part.class, part.id) {
            (CONTEXT, 0) => initial = value.to_ascii_lowercase(),
            (CONTEXT, 1) => any.push(value.to_ascii_lowercase()),
            (CONTEXT, 2) => last = value.to_ascii_lowercase(),
            _ => {}
        }
    }
    values.iter().any(|v| {
        let value = text_of(v);
        if !value.starts_with(&initial) || !value.ends_with(&last) {
            return false;
        }
        let mut rest = value.as_str();
        for piece in &any {
            match rest.split_once(piece.as_str()) {
                Some((_, tail)) => rest = tail,
                None => return false,
            }
        }
        true
    })
}

fn ordering(entry: &DirEntry, filter: &Ber, less: bool) -> bool {
    let (Some(name), Some(value)) = (
        filter.child(0).and_then(Ber::as_text),
        filter.child(1).and_then(Ber::as_text),
    ) else {
        return false;
    };
    entry.attr(&name).is_some_and(|values| {
        values.iter().any(|v| {
            let actual = text_of(v);
            let order = match (actual.parse::<i64>().ok(), value.parse::<i64>().ok()) {
                (Some(a), Some(b)) => a.cmp(&b),
                _ => actual.cmp(&value.to_ascii_lowercase()),
            };
            if less {
                order != std::cmp::Ordering::Greater
            } else {
                order != std::cmp::Ordering::Less
            }
        })
    })
}

/// `MatchingRuleAssertion`: matchingRule [1], type [2], matchValue [3].
fn extensible(entry: &DirEntry, filter: &Ber) -> bool {
    let field = |id: u8| {
        filter
            .children()
            .iter()
            .find(|c| c.class == CONTEXT && c.id == id)
            .and_then(Ber::as_text)
    };
    let (Some(name), Some(value)) = (field(2), field(3)) else {
        return false;
    };
    match field(1).as_deref() {
        // Bitwise AND, the rule AD's filters use for flag attributes.
        Some("1.2.840.113556.1.4.803") => entry.attr(&name).is_some_and(|values| {
            values.iter().any(|v| {
                text_of(v)
                    .parse::<i64>()
                    .ok()
                    .zip(value.parse::<i64>().ok())
                    .is_some_and(|(actual, wanted)| actual & wanted != 0)
            })
        }),
        // Without a rule the assertion is an equality match.
        _ => value_is(entry, &name, &value),
    }
}

/// RFC 4511 §4.5.1.7: does `entry` match the filter tree?
pub fn matches(entry: &DirEntry, filter: &Ber) -> bool {
    let assertion = || -> Option<(String, String)> {
        Some((
            filter.child(0).and_then(Ber::as_text)?,
            filter.child(1).and_then(Ber::as_text)?,
        ))
    };
    match (filter.class, filter.id) {
        (CONTEXT, 0) => filter.children().iter().all(|f| matches(entry, f)),
        (CONTEXT, 1) => filter.children().iter().any(|f| matches(entry, f)),
        (CONTEXT, 2) => match filter.child(0) {
            Some(inner) => !matches(entry, inner),
            None => true,
        },
        (CONTEXT, 3) | (CONTEXT, 8) => assertion().is_some_and(|(a, v)| value_is(entry, &a, &v)),
        (CONTEXT, 4) => substring(entry, filter),
        (CONTEXT, 5) => ordering(entry, filter, false),
        (CONTEXT, 6) => ordering(entry, filter, true),
        (CONTEXT, 7) => filter
            .as_text()
            .is_some_and(|name| entry.attr(&name).is_some()),
        (CONTEXT, 9) => extensible(entry, filter),
        _ => false,
    }
}

/// Every attribute description a filter names.
fn filter_attributes(node: &Ber, out: &mut Vec<String>) {
    let first = || node.child(0).and_then(Ber::as_text);
    match (node.class, node.id) {
        (CONTEXT, 0..=2) => {
            for child in node.children() {
                filter_attributes(child, out);
            }
        }
        (CONTEXT, 7) => {
            if let Some(name) = node.as_text() {
                out.push(name);
            }
        }
        (CONTEXT, 3 | 4 | 5 | 6 | 8) => {
            if let Some(name) = first() {
                out.push(name);
            }
        }
        (CONTEXT, 9) => {
            if let Some(name) = node
                .children()
                .iter()
                .find(|c| c.class == CONTEXT && c.id == 2)
                .and_then(Ber::as_text)
            {
                out.push(name);
            }
        }
        _ => {}
    }
}

/// A DN in the form comparisons use: lower-case, no spaces after commas.
pub fn normalize_dn(dn: &str) -> String {
    dn.split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(",")
}

/// The entries a search reaches: 0 = base, 1 = one level, 2 = subtree. The
/// rootDSE is the entry with the empty DN, reachable with a base search.
pub fn in_scope(entries: &[DirEntry], base: &str, scope: u8) -> Vec<DirEntry> {
    let base = normalize_dn(base);
    entries
        .iter()
        .filter(|entry| {
            if entry.dn.is_empty() {
                return base.is_empty() && scope == 0;
            }
            let dn = normalize_dn(&entry.dn);
            match scope {
                0 => dn == base,
                1 => dn.split_once(',').is_some_and(|(_, parent)| parent == base),
                _ => dn == base || dn.ends_with(&format!(",{base}")),
            }
        })
        .cloned()
        .collect()
}

fn encode_value(value: &[u8], as_integer: bool) -> Vec<u8> {
    if as_integer {
        if let Ok(number) = std::str::from_utf8(value)
            .unwrap_or_default()
            .parse::<i64>()
        {
            return integer(number);
        }
    }
    octets(value)
}

/// The attributes of `entry` the client asked for (`*` or an empty list
/// asks for all), as `PartialAttribute` sequences.
fn project(entry: &DirEntry, wanted: &[String], integer_tags: bool) -> Vec<Vec<u8>> {
    let all = wanted.is_empty() || wanted.iter().any(|name| name == "*");
    entry
        .attrs
        .iter()
        .filter(|(name, _)| all || wanted.iter().any(|w| w.eq_ignore_ascii_case(name)))
        .map(|(name, values)| {
            let numeric =
                integer_tags && NUMERIC_ATTRIBUTES.contains(&name.to_ascii_lowercase().as_str());
            let encoded: Vec<Vec<u8>> = values.iter().map(|v| encode_value(v, numeric)).collect();
            sequence(&[text(name), set(&encoded)])
        })
        .collect()
}

/// A `SearchResultEntry`.
pub fn search_entry(dn: &str, attributes: &[Vec<u8>]) -> Vec<u8> {
    constructed(APPLICATION, 4, &[text(dn), sequence(attributes)])
}

/// Answer a search: one encoded entry per match.
pub fn search(
    entries: &[DirEntry],
    base: &str,
    scope: u8,
    filter: Option<&Ber>,
    wanted: &[String],
    integer_tags: bool,
) -> Vec<Vec<u8>> {
    in_scope(entries, base, scope)
        .iter()
        .filter(|entry| match filter {
            // The rootDSE is special-cased by every server: it matches any filter.
            Some(f) if !entry.dn.is_empty() => matches(entry, f),
            _ => true,
        })
        .map(|entry| search_entry(&entry.dn, &project(entry, wanted, integer_tags)))
        .collect()
}

// ━━ Serving ━━

/// Every `Control` in the subtree whose type is the paged-results OID.
///
/// Clients differ in nesting: the `controls [0]` wrapper may hold a
/// `SEQUENCE OF Control` or the controls directly, so the tree is walked.
pub fn paged_controls<'a>(node: &'a Ber, out: &mut Vec<&'a Ber>) {
    for child in node.children() {
        let is_control = child.class == UNIVERSAL
            && child.id == 16
            && child
                .child(0)
                .and_then(Ber::as_text)
                .is_some_and(|t| t == OID_PAGED_RESULTS);
        if is_control {
            out.push(child);
        } else {
            paged_controls(child, out);
        }
    }
}

/// The paged-results control of a request: (size, cookie).
pub fn paged_request(message: &Ber) -> Option<(i64, String)> {
    let controls = message.child(2)?;
    let mut found = Vec::new();
    paged_controls(controls, &mut found);
    // Control ::= SEQUENCE { controlType, criticality BOOLEAN OPTIONAL,
    // controlValue OCTET STRING OPTIONAL }
    let control = found.first()?;
    let value = control
        .children()
        .iter()
        .skip(1)
        .find(|part| part.class == UNIVERSAL && part.id == 4)?;
    let (parsed, _) = Ber::decode(value.bytes()?)?;
    let size = parsed.child(0)?.as_int().unwrap_or(0);
    let cookie = parsed.child(1)?.as_text().unwrap_or_default();
    Some((size, cookie))
}

/// Serve one connection until the client unbinds or disconnects.
pub fn serve(mock: &Mock, stream: &mut std::net::TcpStream) {
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        let (request, used) = loop {
            if let Some((request, used)) = Ber::decode(&buffer) {
                break (request, used);
            }
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            }
        };
        buffer.drain(..used);
        let id = request.child(0).and_then(Ber::as_int).unwrap_or(0);
        let Some(operation) = request.child(1) else {
            return;
        };
        let reply = match (operation.class, operation.id) {
            (APPLICATION, 0) => {
                // BindRequest: version, name, authentication choice.
                let name = operation
                    .child(1)
                    .and_then(Ber::as_text)
                    .unwrap_or_default();
                // Authentication choice: simple [0] is a primitive octet string.
                let password = operation.child(2).and_then(|auth| {
                    if auth.class == CONTEXT && auth.id == 0 {
                        auth.bytes()
                            .and_then(|b| String::from_utf8(b.to_vec()).ok())
                    } else {
                        auth.child(0).and_then(Ber::as_text)
                    }
                });
                let code = mock.bind_code.unwrap_or(0);
                let mut seen = mock.seen.lock().unwrap();
                seen.bind_name = Some(name);
                seen.bind_password = password;
                Some(message(id, result_op(1, code, "mock bind", &[]), None))
            }
            (APPLICATION, 2) => {
                // UnbindRequest
                let _ = stream.flush();
                return;
            }
            (APPLICATION, 23) => {
                // ExtendedRequest: the mock offers no StartTLS.
                let name = operation
                    .child(0)
                    .and_then(Ber::as_text)
                    .unwrap_or_default();
                assert_eq!(
                    name, OID_STARTTLS,
                    "only StartTLS is requested by the engine"
                );
                Some(message(
                    id,
                    result_op(24, 2, "StartTLS is not offered by the mock", &[]),
                    None,
                ))
            }
            (APPLICATION, 3) => Some(handle_search(mock, &request, operation, id)),
            _ => None,
        };
        let Some(reply) = reply else {
            return;
        };
        if stream.write_all(&reply).is_err() {
            return;
        }
    }
}

/// One search request → the bytes of its replies (entries, then the done
/// message with the paging cookie).
fn handle_search(mock: &Mock, request: &Ber, operation: &Ber, id: i64) -> Vec<u8> {
    let base = operation
        .child(0)
        .and_then(Ber::as_text)
        .unwrap_or_default();
    let scope = operation.child(1).and_then(Ber::as_int).unwrap_or(0) as u8;
    let wanted: Vec<String> = operation
        .child(7)
        .map(|list| list.children().iter().filter_map(Ber::as_text).collect())
        .unwrap_or_default();
    let filter = operation.child(6);
    let paging = paged_request(request);
    let page_size = paging.as_ref().map(|p| p.0).unwrap_or(0).max(0) as usize;
    {
        let mut seen = mock.seen.lock().unwrap();
        seen.searches.push((
            base.clone(),
            scope,
            wanted.clone(),
            paging.as_ref().map(|p| p.0).unwrap_or(0),
            paging.as_ref().map(|p| p.1.clone()).unwrap_or_default(),
        ));
        if mock.stall_first_search && seen.searches.len() == 1 {
            drop(seen);
            // Keep the connection open and say nothing for a long time.
            std::thread::sleep(Duration::from_secs(20));
            return Vec::new();
        }
    }
    let refuse =
        |code: u8, diagnostic: &str| message(id, result_op(5, code, diagnostic, &[]), None);
    if let Some((key, code)) = mock.fail_search {
        if wanted.iter().any(|a| a.eq_ignore_ascii_case(key)) {
            return refuse(code, "mock refusal");
        }
    }
    let mut named = Vec::new();
    if let Some(filter) = filter {
        filter_attributes(filter, &mut named);
    }
    if named
        .iter()
        .any(|a| mock.unknown_attrs.iter().any(|u| u.eq_ignore_ascii_case(a)))
    {
        return refuse(16, "000020B5: AtrErr: DSID-031529C4, status 0xc0070002");
    }
    if paging.is_some() && page_size > mock.max_page_size.unwrap_or(usize::MAX) {
        return refuse(
            53,
            "000020B1: SvcErr: DSID-0314043D, problem 5003 (WILL_NOT_PERFORM)",
        );
    }
    let entries = search(
        &directory(),
        &base,
        scope,
        filter,
        &wanted,
        mock.integer_tags,
    );
    // Paging: an empty cookie starts; each answer names the next page
    // ("p2", "p3", ...) and an empty cookie ends the search.
    let page = match &paging {
        Some((_, cookie)) if !cookie.is_empty() => cookie[1..].parse::<usize>().unwrap_or(0) - 1,
        _ => 0,
    };
    let offset = page * page_size;
    let end = if page_size == 0 {
        entries.len()
    } else {
        (offset + page_size).min(entries.len())
    };
    let next_cookie = if page_size > 0 && end < entries.len() {
        format!("p{}", page + 2)
    } else {
        String::new()
    };
    let mut replies = Vec::new();
    if mock.refer {
        // SearchResultReference
        replies.push(message(
            id,
            constructed(
                APPLICATION,
                19,
                &[text("ldap://other.lab.corp/DC=lab,DC=corp")],
            ),
            None,
        ));
    }
    // Each entry is its own LDAPMessage carrying the request's message id.
    replies.extend(
        entries
            .iter()
            .take(end)
            .skip(offset)
            .map(|entry| message(id, entry.clone(), None)),
    );
    let done = result_op(5, 0, "", &[]);
    // controls [0] holds the Control sequences directly.
    let controls = if paging.is_some() {
        let value = sequence(&[integer(page_size as i64), text(&next_cookie)]);
        Some(tlv(
            CONTEXT,
            true,
            0,
            &control(OID_PAGED_RESULTS, Some(&value)),
        ))
    } else {
        None
    };
    replies.push(message(id, done, controls));
    replies.concat()
}

/// Start the mock on a random local port; the server thread ends with the
/// listener.
pub fn start(mock: Arc<Mock>) -> u16 {
    start_on(mock, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind a local port for the mock")
}

/// Start the mock on one address: the port the transport detection tries,
/// for example. `Err` when the address is taken.
pub fn start_on(mock: Arc<Mock>, addr: std::net::SocketAddr) -> std::io::Result<u16> {
    let listener = TcpListener::bind(addr)?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                return;
            };
            serve(&mock, &mut stream);
        }
    });
    Ok(port)
}
