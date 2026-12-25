//! Session ZIP archives: the only place inAD writes assessment output.
//!
//! A run assembles its files in a private temporary [`Workspace`] (mode
//! 0700, removed when dropped, also on failure) and [`finalize`] turns it
//! into one self-describing ZIP:
//!
//! - `manifest.json` — SHA-256 and size of every other file in the archive
//! - `metadata/session.json`, `metadata/target.json`,
//!   `metadata/collection-status.json` — what ran, against what, with which result
//! - `logs/collection.log` — the run's log
//! - `bloodhound/*.json`, `data/*.json`, `reports/report.{json,md,html}` —
//!   only what was actually produced
//!
//! [`finalize`] refuses to build an archive that lacks a required file (the
//! manifest excepted: it is written last), never
//! overwrites an existing archive, and re-opens and verifies the finished ZIP
//! (safe paths, no duplicates, every digest) before reporting success.

use crate::error::{InadError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// The manifest, the one required file that [`finalize`] writes itself.
pub const MANIFEST_FILE: &str = "manifest.json";

/// Files every archive must contain.
pub const REQUIRED_FILES: &[&str] = &[
    MANIFEST_FILE,
    "metadata/session.json",
    "metadata/target.json",
    "metadata/collection-status.json",
    "logs/collection.log",
    "reports/report.json",
    "reports/report.md",
    "reports/report.html",
];

/// Prefix of the temporary workspaces in the system temp directory.
pub const WORKSPACE_PREFIX: &str = "inad-work-";

/// One file listed in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

/// The archive manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Manifest {
    pub tool: String,
    pub version: String,
    pub session_id: String,
    pub created_at: String,
    pub file_count: usize,
    pub files: Vec<ManifestEntry>,
}

/// SHA-256 of some bytes, lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Check that `name` is a safe archive-relative path: not empty, not
/// absolute, no `..` or `.` component, no drive or backslash. Returns the
/// normalized form with `/` separators.
pub fn safe_relative(name: &str) -> Option<String> {
    if name.is_empty() || name.len() > 1024 {
        return None;
    }
    if name.starts_with('/') || name.contains('\\') || name.contains(':') || name.contains('\0') {
        return None;
    }
    let mut parts = Vec::new();
    for component in Path::new(name).components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str()?.to_string()),
            _ => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

/// A private temporary directory the archive is assembled in.
pub struct Workspace {
    dir: PathBuf,
}

impl Workspace {
    /// Create an empty workspace under the system temp directory, readable
    /// and writable by the owner only.
    pub fn new() -> Result<Self> {
        let dir =
            std::env::temp_dir().join(format!("{}{}", WORKSPACE_PREFIX, uuid::Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| InadError::Export(format!("create workspace {}: {}", dir.display(), e)))?;
        Ok(Self { dir })
    }

    /// The workspace root.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Absolute path of a file inside the workspace; `None` for unsafe names.
    pub fn file(&self, relative: &str) -> Option<PathBuf> {
        safe_relative(relative).map(|rel| self.dir.join(rel))
    }

    /// Write a file (mode 0600) at a safe relative path, creating parents.
    pub fn write(&self, relative: &str, bytes: &[u8]) -> Result<()> {
        let path = self
            .file(relative)
            .ok_or_else(|| InadError::Export(format!("unsafe archive path '{}'", relative)))?;
        self.write_at(&path, relative, bytes)
    }

    fn write_at(&self, path: &Path, relative: &str, bytes: &[u8]) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.is_dir() {
                // The workspace root is 0700; sub-directories inherit that
                // protection and are made 0700 themselves.
                fs::create_dir_all(parent).map_err(|e| {
                    InadError::Export(format!("create {}: {}", parent.display(), e))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|e| InadError::Export(format!("write {}: {}", relative, e)))?;
        file.write_all(bytes)
            .map_err(|e| InadError::Export(format!("write {}: {}", relative, e)))?;
        file.sync_all()
            .map_err(|e| InadError::Export(format!("write {}: {}", relative, e)))?;
        Ok(())
    }

    /// Serialize a value to pretty JSON and write it.
    pub fn write_json<T: Serialize>(&self, relative: &str, value: &T) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(value).map_err(|e| InadError::Export(e.to_string()))?;
        self.write(relative, &bytes)
    }

    /// Read a file from the workspace.
    pub fn read(&self, relative: &str) -> Result<Vec<u8>> {
        let path = self
            .file(relative)
            .ok_or_else(|| InadError::Export(format!("unsafe archive path '{}'", relative)))?;
        fs::read(&path).map_err(|e| InadError::Export(format!("read {}: {}", relative, e)))
    }

    /// Every file in the workspace as a sorted list of safe relative paths.
    pub fn files(&self) -> Result<Vec<String>> {
        walk(&self.dir)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        // Best effort: a workspace that cannot be removed is swept on the
        // next start (see `sweep_stale_workspaces`).
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn walk(root: &Path) -> Result<Vec<String>> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<String>) -> std::io::Result<()> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        entries.sort();
        for path in entries {
            // Workspaces never contain symlinks; refuse to follow one.
            if path.is_symlink() {
                continue;
            }
            if path.is_dir() {
                visit(root, &path, out)?;
            } else if path.is_file() {
                if let Some(rel) = path.strip_prefix(root).ok().and_then(|p| p.to_str()) {
                    if let Some(safe) = safe_relative(rel) {
                        out.push(safe);
                    }
                }
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    visit(root, root, &mut out).map_err(|e| InadError::Export(format!("list workspace: {}", e)))?;
    Ok(out)
}

/// Remove workspaces left behind by runs that were killed before they could
/// clean up (same user, older than one day). Never touches anything that
/// does not carry the inAD prefix.
pub fn sweep_stale_workspaces() -> usize {
    let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs(86_400);
    let mut removed = 0;
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(WORKSPACE_PREFIX) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != unsafe { libc::getuid() } {
                continue;
            }
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if modified < cutoff && fs::remove_dir_all(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Check the workspace against the required archive layout. Returns the
/// problems found; an empty list means the archive can be built.
pub fn layout_problems(files: &[String]) -> Vec<String> {
    let have: BTreeSet<&str> = files.iter().map(String::as_str).collect();
    let mut problems = Vec::new();
    // The manifest is written by `finalize` once the layout is complete.
    for required in REQUIRED_FILES.iter().filter(|f| **f != MANIFEST_FILE) {
        if !have.contains(required) {
            problems.push(format!("missing required file {}", required));
        }
    }
    let mut seen = BTreeSet::new();
    for file in files {
        if !seen.insert(file) {
            problems.push(format!("duplicate file {}", file));
        }
    }
    problems
}

/// Build the manifest over every workspace file except the manifest itself.
pub fn build_manifest(workspace: &Workspace, session_id: &str, version: &str) -> Result<Manifest> {
    let files = workspace.files()?;
    let mut entries = Vec::with_capacity(files.len());
    for path in files {
        if path == "manifest.json" {
            continue;
        }
        let bytes = workspace.read(&path)?;
        let size = bytes.len() as u64;
        entries.push(ManifestEntry {
            sha256: sha256_hex(&bytes),
            size,
            path,
        });
    }
    Ok(Manifest {
        tool: "inAD".to_string(),
        version: version.to_string(),
        session_id: session_id.to_string(),
        created_at: chrono::Utc::now().to_rfc3339(),
        file_count: entries.len(),
        files: entries,
    })
}

/// The result of finalizing an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveOutcome {
    pub path: PathBuf,
    /// Files in the archive, including the manifest.
    pub files: usize,
    pub bytes: u64,
    /// SHA-256 of the archive file itself.
    pub sha256: String,
}

/// Default archive name: `INAD-Session-<domain>-<first 8 chars of the id>.zip`.
pub fn archive_name(domain: &str, session_id: &str) -> String {
    let domain: String = domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "INAD-Session-{}-{}.zip",
        domain,
        session_id.chars().take(8).collect::<String>()
    )
}

/// Turn the workspace into the archive at `out_path`.
///
/// 1. the layout must satisfy [`REQUIRED_FILES`], otherwise nothing is written;
/// 2. the manifest is added and the ZIP is built next to the target;
/// 3. the finished ZIP is verified by re-reading it; a failed check removes it;
/// 4. the verified file is moved into place, never over an existing archive.
pub fn finalize(
    workspace: &Workspace,
    out_path: &Path,
    session_id: &str,
    version: &str,
) -> Result<ArchiveOutcome> {
    let files = workspace.files()?;
    let problems = layout_problems(&files);
    if !problems.is_empty() {
        return Err(InadError::Export(format!(
            "the session is incomplete, no archive was written: {}",
            problems.join("; ")
        )));
    }
    if out_path.exists() {
        return Err(InadError::Export(format!(
            "'{}' already exists; choose another name with --zip-name",
            out_path.display()
        )));
    }
    let manifest = build_manifest(workspace, session_id, version)?;
    workspace.write_json("manifest.json", &manifest)?;

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging = parent.join(format!(
        ".{}.partial-{}",
        out_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive.zip"),
        uuid::Uuid::new_v4()
    ));
    let result = (|| -> Result<ArchiveOutcome> {
        write_zip(workspace, &staging)?;
        let verified = verify(&staging)?;
        if !verified.problems.is_empty() {
            return Err(InadError::Export(format!(
                "archive verification failed: {}",
                verified.problems.join("; ")
            )));
        }
        // Publishing the verified file must never replace an existing one.
        // A hard link fails atomically when the target exists; renaming is
        // the fallback for file systems without hard links.
        let published = fs::hard_link(&staging, out_path).is_ok()
            || (!out_path.exists() && fs::rename(&staging, out_path).is_ok());
        if !published {
            return Err(InadError::Export(format!(
                "'{}' could not be created{}",
                out_path.display(),
                if out_path.exists() {
                    ": it already exists"
                } else {
                    ""
                }
            )));
        }
        Ok(ArchiveOutcome {
            path: out_path.to_path_buf(),
            files: verified.files,
            bytes: fs::metadata(out_path).map(|m| m.len()).unwrap_or(0),
            sha256: verified.archive_sha256,
        })
    })();
    let _ = fs::remove_file(&staging);
    result
}

fn zip_err(e: zip::result::ZipError) -> InadError {
    InadError::Export(format!("zip: {}", e))
}

fn write_zip(workspace: &Workspace, to: &Path) -> Result<()> {
    let file = File::create(to)
        .map_err(|e| InadError::Export(format!("create {}: {}", to.display(), e)))?;
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644);
    for path in workspace.files()? {
        let bytes = workspace.read(&path)?;
        zip.start_file(path.as_str(), options).map_err(zip_err)?;
        zip.write_all(&bytes).map_err(InadError::Io)?;
    }
    zip.finish().map_err(zip_err)?;
    Ok(())
}

/// Entry names exactly as the central directory lists them, in order.
///
/// The `zip` reader silently drops entries whose name appeared before, which
/// would hide a duplicate entry from the checks below. Returns `None` for a
/// ZIP64 archive, which inAD never writes and cannot check this way.
fn central_directory_names(bytes: &[u8]) -> Result<Option<Vec<String>>> {
    fn u16_at(bytes: &[u8], off: usize) -> Option<usize> {
        Some(u16::from_le_bytes([*bytes.get(off)?, *bytes.get(off + 1)?]) as usize)
    }
    fn u32_at(bytes: &[u8], off: usize) -> Option<usize> {
        Some(u32::from_le_bytes([
            *bytes.get(off)?,
            *bytes.get(off + 1)?,
            *bytes.get(off + 2)?,
            *bytes.get(off + 3)?,
        ]) as usize)
    }
    let tail = bytes.len().saturating_sub(22 + 65_535);
    let signature = [0x50, 0x4b, 0x05, 0x06];
    let eocd = bytes[tail..]
        .windows(4)
        .rposition(|window| window == signature)
        .map(|position| position + tail)
        .ok_or_else(|| {
            InadError::Export("not a ZIP archive: no end-of-central-directory record".to_string())
        })?;
    let count = u16_at(bytes, eocd + 10)
        .filter(|_| bytes.len() >= eocd + 22)
        .ok_or_else(|| {
            InadError::Export("truncated end-of-central-directory record".to_string())
        })?;
    let size = u32_at(bytes, eocd + 12).unwrap_or(0);
    let offset = u32_at(bytes, eocd + 16).unwrap_or(0);
    if count == 0xFFFF || size == 0xFFFF_FFFF || offset == 0xFFFF_FFFF {
        return Ok(None);
    }
    let mut names = Vec::with_capacity(count.min(100_000));
    let mut position = offset;
    for _ in 0..count {
        let header = bytes
            .get(position..position + 46)
            .ok_or_else(|| InadError::Export("truncated central directory".to_string()))?;
        if header[0..4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(InadError::Export(format!(
                "central directory entry {} has an invalid signature",
                names.len()
            )));
        }
        let name_len = u16_at(header, 28).unwrap_or(0);
        let extra_len = u16_at(header, 30).unwrap_or(0);
        let comment_len = u16_at(header, 32).unwrap_or(0);
        let start = position + 46;
        let name = bytes
            .get(start..start + name_len)
            .ok_or_else(|| InadError::Export("truncated central directory".to_string()))?;
        names.push(String::from_utf8_lossy(name).into_owned());
        position = start + name_len + extra_len + comment_len;
    }
    Ok(Some(names))
}

/// Result of verifying an archive.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Verification {
    /// Files present.
    pub files: usize,
    /// Files whose digest or size did not match the manifest.
    pub problems: Vec<String>,
    /// Required files that are absent.
    pub missing: Vec<String>,
    /// Manifest files that are not in the archive.
    pub missing_from_archive: Vec<String>,
    pub archive_sha256: String,
}

impl Verification {
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty() && self.missing.is_empty() && self.missing_from_archive.is_empty()
    }
}

/// Re-open an archive and check it: safe and unique entry names, the
/// manifest matches every other entry's size and SHA-256, required files
/// are present and every JSON file parses.
pub fn verify(path: &Path) -> Result<Verification> {
    let bytes =
        fs::read(path).map_err(|e| InadError::Export(format!("read {}: {}", path.display(), e)))?;
    let archive_sha256 = sha256_hex(&bytes);
    let mut archive =
        zip::ZipArchive::new(std::io::Cursor::new(bytes.as_slice())).map_err(zip_err)?;
    let mut report = Verification {
        files: archive.len(),
        archive_sha256,
        ..Default::default()
    };
    let mut manifest: Option<Manifest> = None;
    let mut saw_manifest = false;
    let mut names: BTreeSet<String> = BTreeSet::new();
    // Duplicate names never reach the loop below: check the directory itself.
    match central_directory_names(&bytes)? {
        Some(listed) => {
            let mut seen = BTreeSet::new();
            for name in &listed {
                if !seen.insert(name.as_str()) {
                    report.problems.push(format!("duplicate entry {name}"));
                }
            }
            if listed.len() != archive.len() {
                report.problems.push(format!(
                    "the central directory lists {} entries but {} are readable: duplicate or unreadable entries are present",
                    listed.len(),
                    archive.len()
                ));
            }
        }
        None => report
            .problems
            .push("ZIP64 archives are not supported by the duplicate check".to_string()),
    }
    let mut contents: Vec<(String, Vec<u8>)> = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(zip_err)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let Some(safe) = safe_relative(&name) else {
            report
                .problems
                .push(format!("unsafe entry name '{}'", name));
            continue;
        };
        if safe != name {
            report
                .problems
                .push(format!("non-canonical entry name '{}'", name));
        }
        if !names.insert(safe.clone()) {
            report.problems.push(format!("duplicate entry {}", safe));
            continue;
        }
        let mut data = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut data)
            .map_err(|e| InadError::Export(format!("read {} from archive: {}", safe, e)))?;
        if safe == "manifest.json" {
            // A broken manifest is a verification problem, not a reason to
            // stop: the entries are still compared against an empty one.
            saw_manifest = true;
            match serde_json::from_slice::<Manifest>(&data) {
                Ok(parsed) => manifest = Some(parsed),
                Err(e) => {
                    report
                        .problems
                        .push(format!("manifest.json is not a valid manifest: {e}"));
                }
            }
        } else if safe.ends_with(".json")
            && serde_json::from_slice::<serde::de::IgnoredAny>(&data).is_err()
        {
            report.problems.push(format!("{} is not valid JSON", safe));
        }
        contents.push((safe, data));
    }
    if !saw_manifest {
        return Err(InadError::Export(
            "archive has no manifest.json".to_string(),
        ));
    }
    let manifest = manifest.unwrap_or_default();
    for required in REQUIRED_FILES {
        if !names.contains(*required) {
            report.missing.push(required.to_string());
        }
    }
    let listed: BTreeMap<String, &ManifestEntry> =
        manifest.files.iter().map(|e| (e.path.clone(), e)).collect();
    for (name, data) in &contents {
        if name == "manifest.json" {
            continue;
        }
        match listed.get(name) {
            Some(entry) => {
                if entry.size != data.len() as u64 || entry.sha256 != sha256_hex(data) {
                    report
                        .problems
                        .push(format!("{} does not match the manifest", name));
                }
            }
            None => report
                .problems
                .push(format!("{} is not listed in the manifest", name)),
        }
    }
    for entry in &manifest.files {
        if !names.contains(&entry.path) {
            report.missing_from_archive.push(entry.path.clone());
        }
    }
    Ok(report)
}

/// Read one file from an archive after verifying its name.
pub fn read_entry(path: &Path, name: &str) -> Result<Vec<u8>> {
    let file = File::open(path)
        .map_err(|e| InadError::Export(format!("open {}: {}", path.display(), e)))?;
    let mut archive = zip::ZipArchive::new(file).map_err(zip_err)?;
    let mut entry = archive.by_name(name).map_err(zip_err)?;
    let mut data = Vec::with_capacity(entry.size() as usize);
    entry
        .read_to_end(&mut data)
        .map_err(|e| InadError::Export(format!("read {} from archive: {}", name, e)))?;
    Ok(data)
}

/// List the file entries of an archive (safe names only).
pub fn list_entries(path: &Path) -> Result<Vec<String>> {
    let file = File::open(path)
        .map_err(|e| InadError::Export(format!("open {}: {}", path.display(), e)))?;
    let archive = zip::ZipArchive::new(file).map_err(zip_err)?;
    Ok(archive
        .file_names()
        .filter(|n| !n.ends_with('/'))
        .filter_map(safe_relative)
        .collect())
}

/// Extract an archive into `dir`. Every entry name is checked, existing
/// files are never overwritten, and the archive is verified first.
pub fn extract(path: &Path, dir: &Path) -> Result<usize> {
    let verification = verify(path)?;
    if !verification.is_ok() {
        return Err(InadError::Export(format!(
            "archive {} failed verification: {}",
            path.display(),
            verification
                .problems
                .iter()
                .chain(&verification.missing)
                .chain(&verification.missing_from_archive)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    let file = File::open(path)
        .map_err(|e| InadError::Export(format!("open {}: {}", path.display(), e)))?;
    let mut archive = zip::ZipArchive::new(file).map_err(zip_err)?;
    let mut extracted = 0;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(zip_err)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let target = dir.join(
            safe_relative(&name)
                .ok_or_else(|| InadError::Export(format!("unsafe entry '{}'", name)))?,
        );
        if target.exists() {
            return Err(InadError::Export(format!(
                "'{}' already exists; extract into an empty directory",
                target.display()
            )));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(InadError::Io)?;
        }
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|e| InadError::Export(format!("create {}: {}", target.display(), e)))?;
        std::io::copy(&mut entry, &mut out).map_err(InadError::Io)?;
        extracted += 1;
    }
    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn complete_workspace(ws: &Workspace) {
        for required in REQUIRED_FILES.iter().filter(|f| **f != MANIFEST_FILE) {
            let body = if required.ends_with(".json") {
                "{}"
            } else {
                "log\n"
            };
            ws.write(required, body.as_bytes()).unwrap();
        }
        ws.write("data/users.json", br#"{"data":[]}"#).unwrap();
    }

    #[test]
    fn safe_relative_rejects_traversal_and_odd_names() {
        assert_eq!(
            safe_relative("data/users.json").as_deref(),
            Some("data/users.json")
        );
        // Inner separators are normalised; a leading `./` is not canonical and is refused.
        assert_eq!(
            safe_relative("data//users.json").as_deref(),
            Some("data/users.json")
        );
        assert!(safe_relative("./data/users.json").is_none());
        assert!(safe_relative("data/users.json/..").is_none());
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "data/../../x",
            "C:\\x",
            "a\\b",
            "a:b",
            "a\0b",
        ] {
            assert!(safe_relative(bad).is_none(), "{}", bad);
        }
    }

    #[test]
    fn workspace_is_private_and_cleaned_up() {
        let dir = tempdir().unwrap();
        let (path, mode) = {
            let ws = Workspace::new().unwrap();
            ws.write("a/b.txt", b"x").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(ws.path()).unwrap().permissions().mode() & 0o777;
                let file_mode = fs::metadata(ws.file("a/b.txt").unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o700);
                assert_eq!(file_mode, 0o600);
                (ws.path().to_path_buf(), mode)
            }
            #[cfg(not(unix))]
            {
                (ws.path().to_path_buf(), 0)
            }
        };
        assert_eq!(mode, 0o700);
        assert!(!path.exists(), "workspace is removed on drop");
        let _ = dir;
    }

    #[test]
    fn workspace_refuses_unsafe_paths() {
        let ws = Workspace::new().unwrap();
        assert!(ws.write("../escape", b"x").is_err());
        assert!(ws.write("/tmp/escape", b"x").is_err());
        assert!(ws.file("a/../b").is_none());
        assert_eq!(ws.files().unwrap(), Vec::<String>::new());
    }

    #[test]
    fn layout_problems_lists_missing_files() {
        let ws = Workspace::new().unwrap();
        let problems = layout_problems(&ws.files().unwrap());
        // The manifest is not expected yet: finalize writes it.
        assert_eq!(
            problems.len(),
            REQUIRED_FILES.len() - 1,
            "only the required files"
        );
        assert!(
            problems
                .iter()
                .all(|p| p.starts_with("missing required file")),
            "{problems:?}"
        );
        complete_workspace(&ws);
        assert!(layout_problems(&ws.files().unwrap()).is_empty());
    }

    #[test]
    fn finalize_refuses_incomplete_sessions() {
        let ws = Workspace::new().unwrap();
        ws.write("data/users.json", b"{}").unwrap();
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.zip");
        let err = finalize(&ws, &out, "id", "0.1.0").unwrap_err();
        assert!(err.to_string().contains("incomplete"), "{}", err);
        assert!(!out.exists(), "no archive is written");
    }

    #[test]
    fn archive_roundtrip_verifies() {
        let ws = Workspace::new().unwrap();
        complete_workspace(&ws);
        ws.write(
            "bloodhound/users.json",
            br#"{"data":[],"meta":{"type":"users","version":6}}"#,
        )
        .unwrap();
        ws.write("logs/collection.log", b"line one\nline two\n")
            .unwrap();
        let dir = tempdir().unwrap();
        let out = dir
            .path()
            .join(archive_name("lab.corp", "0123456789abcdef"));
        let outcome = finalize(&ws, &out, "0123456789abcdef", "0.1.0").unwrap();
        assert_eq!(outcome.path, out);
        assert_eq!(outcome.files, REQUIRED_FILES.len() + 2);
        assert_eq!(
            out.file_name().unwrap().to_str().unwrap(),
            "INAD-Session-lab_corp-01234567.zip"
        );
        let report = verify(&out).unwrap();
        assert!(report.is_ok(), "{:?}", report);
        assert_eq!(report.files, outcome.files);
        assert_eq!(report.archive_sha256, sha256_hex(&fs::read(&out).unwrap()));
        let manifest: Manifest =
            serde_json::from_slice(&read_entry(&out, "manifest.json").unwrap()).unwrap();
        assert_eq!(manifest.file_count, outcome.files - 1);
        assert!(manifest
            .files
            .iter()
            .any(|e| e.path == "logs/collection.log"
                && e.size == "line one\nline two\n".len() as u64));
        let entries = list_entries(&out).unwrap();
        assert!(entries.contains(&"metadata/session.json".to_string()));
    }

    #[test]
    fn finalize_never_overwrites() {
        let ws = Workspace::new().unwrap();
        complete_workspace(&ws);
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.zip");
        finalize(&ws, &out, "id", "0.1.0").unwrap();
        let before = fs::read(&out).unwrap();
        let err = finalize(&ws, &out, "id", "0.1.0").unwrap_err();
        assert!(err.to_string().contains("already exists"), "{}", err);
        assert_eq!(fs::read(&out).unwrap(), before);
        // No staging file is left behind.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("partial"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn tampered_archive_fails_verification() {
        let ws = Workspace::new().unwrap();
        complete_workspace(&ws);
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.zip");
        finalize(&ws, &out, "id", "0.1.0").unwrap();
        let mut file = zip::ZipArchive::new(File::open(&out).unwrap()).unwrap();
        let mut rebuilt =
            zip::ZipWriter::new(File::create(dir.path().join("rebuilt.zip")).unwrap());
        let options = zip::write::SimpleFileOptions::default();
        for index in 0..file.len() {
            let mut entry = file.by_index(index).unwrap();
            let name = entry.name().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            if name == "reports/report.md" {
                data = b"tampered".to_vec();
            }
            rebuilt.start_file(name, options).unwrap();
            rebuilt.write_all(&data).unwrap();
        }
        rebuilt.finish().unwrap();
        let report = verify(&dir.path().join("rebuilt.zip")).unwrap();
        assert!(!report.is_ok());
        assert!(report
            .problems
            .iter()
            .any(|p| p.contains("reports/report.md")));
    }

    #[test]
    fn unlisted_and_broken_json_entries_are_reported() {
        let ws = Workspace::new().unwrap();
        complete_workspace(&ws);
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.zip");
        finalize(&ws, &out, "id", "0.1.0").unwrap();
        let mut file = zip::ZipArchive::new(File::open(&out).unwrap()).unwrap();
        let mut rebuilt =
            zip::ZipWriter::new(File::create(dir.path().join("rebuilt.zip")).unwrap());
        let options = zip::write::SimpleFileOptions::default();
        for index in 0..file.len() {
            let mut entry = file.by_index(index).unwrap();
            let name = entry.name().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            if name == "data/users.json" {
                data = b"{not json".to_vec();
            }
            rebuilt.start_file(name.as_str(), options).unwrap();
            rebuilt.write_all(&data).unwrap();
        }
        // An extra file that the manifest does not know about.
        rebuilt.start_file("extra.txt", options).unwrap();
        rebuilt.write_all(b"x").unwrap();
        rebuilt.finish().unwrap();
        let report = verify(&dir.path().join("rebuilt.zip")).unwrap();
        assert!(report.problems.iter().any(|p| p.contains("not valid JSON")));
        assert!(report
            .problems
            .iter()
            .any(|p| p.contains("not listed in the manifest")));
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut table = [0u32; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc = table[((crc ^ u32::from(byte)) & 0xFF) as usize] ^ (crc >> 8);
        }
        crc ^ 0xFFFF_FFFF
    }

    /// A minimal stored ZIP built by hand, for archives the `zip` writer
    /// refuses to produce (duplicate names, unsafe names).
    fn raw_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        // 2026-01-01, 00:00:00 in MS-DOS format.
        let (date, time) = (0x5C21u16, 0u16);
        for (name, data) in entries {
            let offset = out.len() as u32;
            let size = data.len() as u32;
            let crc = crc32(data);
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            for word in [20u16, 0, 0, time, date] {
                out.extend_from_slice(&word.to_le_bytes());
            }
            for dword in [crc, size, size] {
                out.extend_from_slice(&dword.to_le_bytes());
            }
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            for word in [20u16, 20, 0, 0, time, date] {
                central.extend_from_slice(&word.to_le_bytes());
            }
            for dword in [crc, size, size] {
                central.extend_from_slice(&dword.to_le_bytes());
            }
            for word in [name.len() as u16, 0, 0, 0, 0] {
                central.extend_from_slice(&word.to_le_bytes());
            }
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let central_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        for word in [0u16, 0, entries.len() as u16, entries.len() as u16] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&central_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn raw_zip_is_read_by_the_zip_reader() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("raw.zip");
        fs::write(&path, raw_zip(&[("a.txt", b"hello"), ("d/b.json", b"{}")])).unwrap();
        let entries = list_entries(&path).unwrap();
        assert_eq!(entries, vec!["a.txt".to_string(), "d/b.json".to_string()]);
        assert_eq!(read_entry(&path, "a.txt").unwrap(), b"hello");
    }

    const MINIFEST: &[u8] = br#"{"tool":"inAD","version":"0.1.0","session_id":"x","created_at":"t","file_count":0,"files":[]}"#;

    #[test]
    fn broken_manifest_is_a_problem_not_a_crash() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("broken.zip");
        fs::write(
            &path,
            raw_zip(&[("manifest.json", b"{not json"), ("data/users.json", b"{}")]),
        )
        .unwrap();
        let report = verify(&path).unwrap();
        assert!(!report.is_ok());
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.contains("not a valid manifest")),
            "{:?}",
            report.problems
        );
        assert!(report
            .problems
            .iter()
            .any(|p| p.contains("not listed in the manifest")));
    }

    #[test]
    fn duplicate_entries_are_reported() {
        let dir = tempdir().unwrap();
        // The `zip` writer refuses duplicate names, so the archive is built by hand.
        fs::write(
            dir.path().join("dup.zip"),
            raw_zip(&[("manifest.json", MINIFEST), ("manifest.json", MINIFEST)]),
        )
        .unwrap();
        let report = verify(&dir.path().join("dup.zip")).unwrap();
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.contains("duplicate entry manifest.json")),
            "{:?}",
            report.problems
        );
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.contains("lists 2 entries but 1 are readable")),
            "{:?}",
            report.problems
        );
        assert!(!report.is_ok());
    }

    #[test]
    fn extract_refuses_to_overwrite_and_restores_files() {
        let ws = Workspace::new().unwrap();
        complete_workspace(&ws);
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.zip");
        finalize(&ws, &out, "id", "0.1.0").unwrap();
        let target = dir.path().join("extracted");
        assert_eq!(extract(&out, &target).unwrap(), REQUIRED_FILES.len() + 1);
        assert!(target.join("reports/report.html").is_file());
        let err = extract(&out, &target).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{}", err);
    }

    #[test]
    fn archive_name_sanitizes_domain() {
        assert_eq!(
            archive_name("LAB.CORP", "abcdef0123"),
            "INAD-Session-LAB_CORP-abcdef01.zip"
        );
        assert_eq!(archive_name("../evil", "x"), "INAD-Session-___evil-x.zip");
        assert_eq!(archive_name("corp", ""), "INAD-Session-corp-.zip");
    }

    #[test]
    fn sha256_format() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
