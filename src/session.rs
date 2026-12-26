//! Saved sessions.
//!
//! A session is one ZIP archive (see [`crate::archive`]). This module opens
//! such an archive again: it verifies the archive, reads the metadata and
//! rebuilds the normalised snapshot from the `data/` files, so reports can be
//! regenerated, data exported and two sessions compared without touching the
//! network.

use crate::analysis::Analysis;
use crate::archive::{self, Verification};
use crate::discovery::DiscoveryResult;
use crate::error::{InadError, Result};
use crate::objects::finalize;
use crate::objects::model::*;
use crate::output::{CollectionStatus, SessionInfo, TargetInfo};
use crate::report::Report;
use crate::rules::Finding;
use crate::storage::SessionStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Where each collection is stored inside the archive.
const SNAPSHOT_FILES: &[(&str, &str)] = &[
    ("users", "data/users.json"),
    ("groups", "data/groups.json"),
    ("computers", "data/computers.json"),
    ("ous", "data/ous.json"),
    ("gpos", "data/gpos.json"),
    ("containers", "data/containers.json"),
    ("domains", "data/domains.json"),
    ("trusts", "data/trusts.json"),
    ("cas", "data/cas.json"),
    ("templates", "data/templates.json"),
    ("foreign_principals", "data/foreign_principals.json"),
    ("spn_index", "data/spn_index.json"),
];

/// Identity fields of the collected data (`data/meta.json`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DataMeta {
    pub domain: String,
    pub base_dn: String,
    pub domain_sid: Option<String>,
    pub forest: Option<String>,
    pub collected_at: String,
}

/// Envelope of every `data/` collection file.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DataFile<T> {
    pub count: usize,
    pub data: Vec<T>,
}

impl<T> DataFile<T> {}

/// A session archive opened for reading.
#[derive(Debug, Clone)]
pub struct LoadedSession {
    pub path: PathBuf,
    pub verification: Verification,
    pub files: Vec<String>,
    pub session: SessionInfo,
    pub target: TargetInfo,
    pub collection: CollectionStatus,
    pub data_files: Vec<String>,
    pub bloodhound_files: Vec<String>,
    pub snapshot: AdSnapshot,
    /// Findings recorded when the archive was written.
    pub findings: Option<Vec<Finding>>,
}

impl LoadedSession {
    /// Whether every file in the archive matched its manifest.
    pub fn intact(&self) -> bool {
        self.verification.is_ok()
    }

    /// The KDCs recorded by discovery, for the Kerberos assessment.
    pub fn kdcs(&self) -> Vec<String> {
        archive::read_entry(&self.path, "data/discovery.json")
            .ok()
            .and_then(|b| serde_json::from_slice::<DiscoveryResult>(&b).ok())
            .map(|d| d.kdcs)
            .unwrap_or_default()
    }

    /// Re-run every analysis over the stored snapshot.
    pub fn analyze(&self) -> Analysis {
        crate::analysis::analyze(&self.snapshot, self.kdcs())
    }
}

/// Turn a session id or an archive path into an existing archive path.
pub fn resolve(target: &str) -> Result<PathBuf> {
    let path = PathBuf::from(target);
    if path.is_file() {
        return Ok(path);
    }
    let store = SessionStore::open(&SessionStore::default_path())?;
    let record = store.get(target)?;
    match &record.archive {
        Some(archive) if Path::new(archive).is_file() => Ok(PathBuf::from(archive)),
        Some(archive) => Err(InadError::InvalidInput(format!(
            "session '{}' was recorded at '{}' but that archive no longer exists",
            target, archive
        ))),
        None => Err(InadError::InvalidInput(
            match ingest_zip(record.notes.as_deref()) {
                // A collection writes the ingest ZIP by default; only
                // --full-session adds the session archive.
                Some(zip) => format!(
                    "session '{target}' wrote only the ingest ZIP ({zip}), not a session archive, \
                 so there is nothing to re-open. To get a session archive, collect again with \
                 --full-session"
                ),
                None => format!("session '{target}' has no archive: the run did not write one"),
            },
        )),
    }
}

/// The ingest ZIP a session record names, when it wrote one.
pub(crate) fn ingest_zip(notes: Option<&str>) -> Option<&str> {
    notes?
        .split("; ")
        .find_map(|note| note.strip_prefix("ingest zip: "))
}

fn read<T: serde::de::DeserializeOwned>(path: &Path, name: &str) -> Result<Option<T>> {
    match archive::read_entry(path, name) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(|e| {
            InadError::Export(format!("parse {} in {}: {}", name, path.display(), e))
        })?)),
        // An entry that is simply absent is not an error.
        Err(e) if e.to_string().to_lowercase().contains("file not found") => Ok(None),
        Err(e) => Err(e),
    }
}

/// Open and verify a session archive and rebuild its snapshot.
pub fn load(path: &Path) -> Result<LoadedSession> {
    let verification = archive::verify(path)?;
    let files = archive::list_entries(path)?;
    let session: SessionInfo = read(path, "metadata/session.json")?.ok_or_else(|| {
        InadError::Export(format!("{} has no metadata/session.json", path.display()))
    })?;
    let target: TargetInfo = read(path, "metadata/target.json")?.ok_or_else(|| {
        InadError::Export(format!("{} has no metadata/target.json", path.display()))
    })?;
    let collection: CollectionStatus =
        read(path, "metadata/collection-status.json")?.ok_or_else(|| {
            InadError::Export(format!(
                "{} has no metadata/collection-status.json",
                path.display()
            ))
        })?;
    let meta: DataMeta = read(path, "data/meta.json")?.unwrap_or_default();
    let report: Option<Report> = read(path, "reports/report.json")?;

    let mut snapshot = AdSnapshot {
        domain: meta.domain.clone(),
        base_dn: meta.base_dn.clone(),
        domain_sid: meta.domain_sid.clone(),
        forest: meta.forest.clone(),
        collected_at: meta.collected_at.clone(),
        ..Default::default()
    };
    let mut data_files = Vec::new();
    macro_rules! load_kind {
        ($field:ident, $kind:literal) => {
            if let Some(file) = read::<DataFile<_>>(
                path,
                SNAPSHOT_FILES.iter().find(|(k, _)| *k == $kind).unwrap().1,
            )? {
                data_files.push(format!("data/{}.json", $kind));
                snapshot.$field = file.data;
            }
        };
    }
    load_kind!(users, "users");
    load_kind!(groups, "groups");
    load_kind!(computers, "computers");
    load_kind!(ous, "ous");
    load_kind!(gpos, "gpos");
    load_kind!(containers, "containers");
    load_kind!(domains, "domains");
    load_kind!(trusts, "trusts");
    load_kind!(cas, "cas");
    load_kind!(templates, "templates");
    load_kind!(foreign_principals, "foreign_principals");
    load_kind!(spn_index, "spn_index");
    if let Some(schema) = read::<SchemaMap>(path, "data/schema.json")? {
        data_files.push("data/schema.json".to_string());
        snapshot.schema = schema;
    }
    if data_files.is_empty() {
        return Err(InadError::Export(format!(
            "{} contains no collected data; only its reports and logs can be read",
            path.display()
        )));
    }
    // The snapshot's domain is the collected data's; fall back to the target.
    if snapshot.domain.is_empty() {
        snapshot.domain = target.domain.clone();
    }
    finalize(&mut snapshot);

    Ok(LoadedSession {
        path: path.to_path_buf(),
        verification,
        bloodhound_files: files
            .iter()
            .filter(|f| f.starts_with("bloodhound/"))
            .cloned()
            .collect(),
        files,
        session,
        target,
        collection,
        data_files,
        snapshot,
        findings: report.map(|r| r.findings),
    })
}

/// Differences between two sessions.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SessionDiff {
    pub session_a: String,
    pub session_b: String,
    pub status_a: String,
    pub status_b: String,
    pub collected_a: String,
    pub collected_b: String,
    pub count_changes: Vec<CountChange>,
    pub findings_added: Vec<String>,
    pub findings_resolved: Vec<String>,
    pub findings_changed: Vec<FindingChange>,
}

/// A collection whose size changed.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CountChange {
    pub collection: String,
    pub before: usize,
    pub after: usize,
}

/// A finding whose number of affected objects changed.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct FindingChange {
    pub id: String,
    pub before: usize,
    pub after: usize,
}

/// Compare two sessions by object counts and findings. Only collections
/// present in both sessions are compared.
pub fn compare(a: &LoadedSession, b: &LoadedSession) -> SessionDiff {
    let counts = |s: &AdSnapshot| crate::objects::object_counts(s);
    let (ca, cb) = (counts(&a.snapshot), counts(&b.snapshot));
    let mut count_changes = Vec::new();
    for (kind, before) in &ca {
        if let Some(after) = cb.get(kind) {
            if before != after {
                count_changes.push(CountChange {
                    collection: kind.clone(),
                    before: *before,
                    after: *after,
                });
            }
        }
    }
    let finding_map = |s: &LoadedSession| -> BTreeMap<String, usize> {
        let findings = match &s.findings {
            Some(f) => f.clone(),
            None => s.analyze().findings,
        };
        findings.iter().map(|f| (f.id.clone(), f.count)).collect()
    };
    let (fa, fb) = (finding_map(a), finding_map(b));
    let mut findings_added = Vec::new();
    let mut findings_resolved = Vec::new();
    let mut findings_changed = Vec::new();
    for (id, after) in &fb {
        match fa.get(id) {
            None => findings_added.push(id.clone()),
            Some(before) if before != after => findings_changed.push(FindingChange {
                id: id.clone(),
                before: *before,
                after: *after,
            }),
            _ => {}
        }
    }
    for id in fa.keys() {
        if !fb.contains_key(id) {
            findings_resolved.push(id.clone());
        }
    }
    SessionDiff {
        session_a: a.session.session_id.clone(),
        session_b: b.session.session_id.clone(),
        status_a: a.session.status.clone(),
        status_b: b.session.status.clone(),
        collected_a: a.snapshot.collected_at.clone(),
        collected_b: b.snapshot.collected_at.clone(),
        count_changes,
        findings_added,
        findings_resolved,
        findings_changed,
    }
}

/// A borrowed view of a collection for serialization.
#[derive(Serialize)]
struct DataRef<'a, T> {
    count: usize,
    data: &'a [T],
}

impl<'a, T> DataRef<'a, T> {
    fn new(data: &'a [T]) -> Self {
        Self {
            count: data.len(),
            data,
        }
    }
}

/// Write the normalised collections into a workspace as `data/*.json`.
/// Returns the files written. A kind is only written when its module
/// succeeded (`collected`).
pub fn write_data(
    workspace: &crate::archive::Workspace,
    snapshot: &AdSnapshot,
    collected: &[&str],
) -> Result<Vec<String>> {
    let mut written = Vec::new();
    // A kind that was not collected is skipped before its data is serialized.
    macro_rules! emit {
        ($kind:literal, $file:literal, $value:expr) => {
            if collected.contains(&$kind) {
                let text = serde_json::to_string_pretty($value)
                    .map_err(|e| InadError::Export(e.to_string()))?;
                workspace.write($file, text.as_bytes())?;
                written.push($file.to_string());
            }
        };
    }
    macro_rules! collection {
        ($kind:literal, $file:literal, $field:ident) => {
            emit!($kind, $file, &DataRef::new(&snapshot.$field));
        };
    }
    collection!("users", "data/users.json", users);
    collection!("groups", "data/groups.json", groups);
    collection!("computers", "data/computers.json", computers);
    collection!("ous", "data/ous.json", ous);
    collection!("gpos", "data/gpos.json", gpos);
    collection!("containers", "data/containers.json", containers);
    collection!("domains", "data/domains.json", domains);
    collection!("trusts", "data/trusts.json", trusts);
    collection!("cas", "data/cas.json", cas);
    collection!("templates", "data/templates.json", templates);
    collection!(
        "foreign_principals",
        "data/foreign_principals.json",
        foreign_principals
    );
    collection!("spns", "data/spn_index.json", spn_index);
    emit!("schema", "data/schema.json", &snapshot.schema);
    if !written.is_empty() {
        let meta = DataMeta {
            domain: snapshot.domain.clone(),
            base_dn: snapshot.base_dn.clone(),
            domain_sid: snapshot.domain_sid.clone(),
            forest: snapshot.forest.clone(),
            collected_at: snapshot.collected_at.clone(),
        };
        workspace.write_json("data/meta.json", &meta)?;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{FailureInfo, ModuleStatus};

    /// A minimal but complete archive as the collection run writes it.
    fn build_archive(dir: &Path, name: &str, users: usize) -> PathBuf {
        let ws = archive::Workspace::new().unwrap();
        for required in archive::REQUIRED_FILES {
            ws.write(required, b"{}").unwrap();
        }
        let mut snap = AdSnapshot {
            domain: "LAB.CORP".into(),
            base_dn: "DC=lab,DC=corp".into(),
            domain_sid: Some("S-1-5-21-1-2-3".into()),
            collected_at: "2026-12-18T00:00:00+00:00".into(),
            ..Default::default()
        };
        for i in 0..users {
            snap.users.push(AdUser {
                base: AdBase {
                    object_identifier: format!("S-1-5-21-1-2-3-{}", 1100 + i),
                    object_type: "User".into(),
                    distinguished_name: format!("CN=u{},DC=lab,DC=corp", i),
                    ..Default::default()
                },
                sam_account_name: format!("u{}", i),
                ..Default::default()
            });
        }
        finalize(&mut snap);
        write_data(&ws, &snap, &["users", "schema"]).unwrap();
        ws.write(
            "metadata/session.json",
            &serde_json::to_vec(&SessionInfo {
                session_id: name.to_string(),
                status: "completed".into(),
                started_at: "2026-12-18T00:00:00+00:00".into(),
                finished_at: Some("2026-12-18T00:01:00+00:00".into()),
                inad_version: "0.1.0".into(),
                read_only: true,
                domain: "LAB.CORP".into(),
                modules: vec!["users".into()],
                exit_code: Some(0),
                notes: vec![],
            })
            .unwrap(),
        )
        .unwrap();
        ws.write(
            "metadata/target.json",
            &serde_json::to_vec(&TargetInfo {
                domain: "LAB.CORP".into(),
                base_dn: "DC=lab,DC=corp".into(),
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let mut collection = CollectionStatus {
            session_id: name.to_string(),
            started_at: "2026-12-18T00:00:00+00:00".into(),
            ..Default::default()
        };
        collection.set(ModuleStatus {
            module: "users".into(),
            status: "succeeded".into(),
            objects: Some(users),
            ..Default::default()
        });
        collection.set(ModuleStatus {
            module: "smb".into(),
            status: "failed".into(),
            error: Some(FailureInfo {
                stage: "tcp-connect".into(),
                message: "timed out".into(),
                hint: "check the firewall".into(),
            }),
            ..Default::default()
        });
        collection.refresh();
        ws.write_json("metadata/collection-status.json", &collection)
            .unwrap();
        let out = dir.join(name);
        archive::finalize(&ws, &out, name, "0.1.0").unwrap();
        out
    }

    #[test]
    fn load_rebuilds_the_snapshot_and_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = build_archive(dir.path(), "0123456789abcdef", 3);
        let loaded = load(&path).unwrap();
        assert!(loaded.intact());
        assert_eq!(loaded.snapshot.users.len(), 3);
        assert_eq!(loaded.snapshot.domain, "LAB.CORP");
        assert_eq!(
            loaded.snapshot.domain_sid.as_deref(),
            Some("S-1-5-21-1-2-3")
        );
        assert_eq!(loaded.collection.status, "partial");
        assert_eq!(
            loaded.data_files,
            vec![
                "data/users.json".to_string(),
                "data/schema.json".to_string()
            ]
        );
        assert!(
            loaded
                .snapshot
                .index
                .object_type("S-1-5-21-1-2-3-1100")
                .is_some(),
            "indexes are rebuilt"
        );
        assert!(loaded.findings.as_deref().unwrap_or(&[]).is_empty());
    }

    #[test]
    fn load_rejects_archives_without_data() {
        let dir = tempfile::tempdir().unwrap();
        let ws = archive::Workspace::new().unwrap();
        // Valid metadata, but not a single collected object.
        let session = SessionInfo {
            session_id: "empty".to_string(),
            status: "failed".to_string(),
            started_at: "2026-12-18T00:00:00+00:00".to_string(),
            finished_at: Some("2026-12-18T00:01:00+00:00".to_string()),
            inad_version: "0.1.0".to_string(),
            read_only: true,
            domain: "LAB.CORP".to_string(),
            modules: vec!["users".to_string()],
            exit_code: Some(1),
            notes: vec![],
        };
        ws.write_json("metadata/session.json", &session).unwrap();
        ws.write_json("metadata/target.json", &TargetInfo::default())
            .unwrap();
        ws.write_json(
            "metadata/collection-status.json",
            &CollectionStatus {
                session_id: "empty".to_string(),
                status: "failed".to_string(),
                started_at: "2026-12-18T00:00:00+00:00".to_string(),
                modules: vec![ModuleStatus {
                    module: "users".to_string(),
                    status: "failed".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        )
        .unwrap();
        for required in archive::REQUIRED_FILES {
            if !ws.file(required).is_some_and(|p| p.is_file()) {
                ws.write(required, b"{}").unwrap();
            }
        }
        ws.write("bloodhound/users.json", br#"{"data":[]}"#)
            .unwrap();
        let out = dir.path().join("empty.zip");
        archive::finalize(&ws, &out, "id", "0.1.0").unwrap();
        let err = load(&out).unwrap_err();
        assert!(err.to_string().contains("no collected data"), "{}", err);
    }

    #[test]
    fn compare_reports_count_and_finding_changes() {
        let dir = tempfile::tempdir().unwrap();
        let a = load(&build_archive(dir.path(), "aaaaaaaaaaaaaaaa", 3)).unwrap();
        let b = load(&build_archive(dir.path(), "bbbbbbbbbbbbbbbb", 5)).unwrap();
        let diff = compare(&a, &b);
        assert_eq!(
            diff.count_changes,
            vec![CountChange {
                collection: "users".to_string(),
                before: 3,
                after: 5
            }]
        );
        assert!(diff.findings_added.is_empty());
        assert!(diff.findings_resolved.is_empty());
        assert_eq!(diff.status_a, "completed");
        let same = compare(&a, &a);
        assert!(same.count_changes.is_empty() && same.findings_changed.is_empty());
    }

    #[test]
    fn write_data_only_writes_collected_kinds() {
        let ws = archive::Workspace::new().unwrap();
        let snap = AdSnapshot {
            domain: "X".into(),
            users: vec![AdUser::default()],
            ..Default::default()
        };
        let written = write_data(&ws, &snap, &["groups"]).unwrap();
        assert_eq!(written, vec!["data/groups.json".to_string()]);
        assert!(ws.file("data/meta.json").is_some_and(|p| p.is_file()));
        assert!(!ws.file("data/users.json").is_some_and(|p| p.is_file()));
        let text = String::from_utf8(ws.read("data/groups.json").unwrap()).unwrap();
        assert!(text.contains("\"count\": 0"));
    }

    #[test]
    fn resolve_accepts_a_path_and_reports_a_missing_archive() {
        let dir = tempfile::tempdir().unwrap();
        let path = build_archive(dir.path(), "cccccccccccccccc", 1);
        assert_eq!(resolve(path.to_str().unwrap()).unwrap(), path);
        let err = resolve("not-a-known-session-id").unwrap_err();
        assert!(
            err.to_string().contains("not found") || err.to_string().contains("no archive"),
            "{}",
            err
        );
    }
}
