//! Where an ingest package goes.
//!
//! [`BloodHoundSink`] is the seam between producing the BloodHound CE files
//! and delivering them. `ZipSink` is the one implementation: it writes the
//! files as one ZIP for CE's *File Ingest*. A future `HttpIngestSink` will
//! upload the same files to the CE API; the callers only know the trait, so
//! neither the command line nor the pipeline changes when it arrives.
//!
//! The module depends on the error type and nothing else of inAD.

use super::transform::ExportedFile;
use crate::error::{InadError, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// What became of a delivered package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivered {
    /// Files delivered.
    pub files: usize,
    /// Size of what was written, in bytes (the ZIP itself for [`ZipSink`]).
    pub bytes: u64,
    /// SHA-256 of what was written, for the recipient to check.
    pub sha256: String,
    /// Where it went, in one line.
    pub location: String,
}

/// Delivers the files of one BloodHound export.
pub trait BloodHoundSink {
    /// Deliver `files`. An implementation never overwrites what exists and
    /// verifies what it wrote before it reports success.
    fn deliver(&self, files: &[ExportedFile]) -> Result<Delivered>;
}

/// Writes the files as one ZIP at `path`: exactly those files, at the root of
/// the archive, nothing else. This is what BloodHound CE's File Ingest takes.
#[derive(Debug, Clone)]
pub struct ZipSink {
    /// The ZIP to create. An existing file is never overwritten.
    pub path: PathBuf,
}

impl ZipSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl BloodHoundSink for ZipSink {
    fn deliver(&self, files: &[ExportedFile]) -> Result<Delivered> {
        write_ingest_zip(&self.path, files)
    }
}

fn export_err(message: impl Into<String>) -> InadError {
    InadError::Export(message.into())
}

/// A file name CE's ingest reads as it is: `<type>.json`, no directory.
fn plain_json_name(name: &str) -> bool {
    name.len() > ".json".len()
        && name.ends_with(".json")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Write the ingest-ready ZIP.
///
/// 1. the file names must be plain `<type>.json` and unique;
/// 2. the ZIP is built in a staging file next to the target;
/// 3. it is verified by re-reading it: every file, byte for byte;
/// 4. the verified file is moved into place, never over an existing one.
pub(crate) fn write_ingest_zip(path: &Path, files: &[ExportedFile]) -> Result<Delivered> {
    if files.is_empty() {
        return Err(export_err("nothing to deliver: the export holds no file"));
    }
    let mut seen = BTreeSet::new();
    for file in files {
        if !plain_json_name(&file.name) {
            return Err(export_err(format!(
                "'{}' is not a BloodHound file name such as users.json",
                file.name
            )));
        }
        if !seen.insert(file.name.as_str()) {
            return Err(export_err(format!(
                "'{}' is in the package twice",
                file.name
            )));
        }
    }
    if path.exists() {
        return Err(export_err(format!(
            "'{}' already exists; choose another name with --zip-name",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging = parent.join(format!(
        ".{}.partial-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("bloodhound.zip"),
        uuid::Uuid::new_v4()
    ));
    let result = (|| -> Result<Delivered> {
        write_zip(path, &staging, files)?;
        let sha256 = verify_zip(&staging, files)?;
        // Publishing the verified file must never replace an existing one.
        // A hard link fails atomically when the target exists; renaming is
        // the fallback for file systems without hard links.
        let published = fs::hard_link(&staging, path).is_ok()
            || (!path.exists() && fs::rename(&staging, path).is_ok());
        if !published {
            return Err(export_err(format!(
                "'{}' could not be created{}",
                path.display(),
                if path.exists() {
                    ": it already exists"
                } else {
                    ""
                }
            )));
        }
        Ok(Delivered {
            files: files.len(),
            bytes: fs::metadata(path).map(|m| m.len()).unwrap_or(0),
            sha256,
            location: path.display().to_string(),
        })
    })();
    let _ = fs::remove_file(&staging);
    result
}

fn zip_err(e: zip::result::ZipError) -> InadError {
    InadError::Export(format!("zip: {e}"))
}

fn write_zip(target: &Path, staging: &Path, files: &[ExportedFile]) -> Result<()> {
    let file = File::create(staging)
        .map_err(|e| export_err(format!("create {}: {e}", staging.display())))?;
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644);
    for exported in files {
        zip.start_file(exported.name.as_str(), options)
            .map_err(zip_err)?;
        zip.write_all(&exported.bytes)
            .map_err(|e| export_err(format!("write {}: {e}", target.display())))?;
    }
    zip.finish().map_err(zip_err)?;
    Ok(())
}

/// Re-open the ZIP and check that it holds exactly `files`, in order and
/// byte for byte. Returns the SHA-256 of the ZIP.
fn verify_zip(staging: &Path, files: &[ExportedFile]) -> Result<String> {
    let bytes =
        fs::read(staging).map_err(|e| export_err(format!("read {}: {e}", staging.display())))?;
    let mut archive =
        zip::ZipArchive::new(std::io::Cursor::new(bytes.as_slice())).map_err(zip_err)?;
    if archive.len() != files.len() {
        return Err(export_err(format!(
            "the ZIP holds {} files, {} were written",
            archive.len(),
            files.len()
        )));
    }
    for (index, exported) in files.iter().enumerate() {
        let mut entry = archive.by_index(index).map_err(zip_err)?;
        if entry.name() != exported.name || entry.is_dir() {
            return Err(export_err(format!(
                "the ZIP holds '{}' where '{}' was written",
                entry.name(),
                exported.name
            )));
        }
        let mut data = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut data)
            .map_err(|e| export_err(format!("read {} back: {e}", exported.name)))?;
        if data != exported.bytes {
            return Err(export_err(format!(
                "{} reads back different from what was written",
                exported.name
            )));
        }
    }
    Ok(hex(&Sha256::digest(&bytes)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files() -> Vec<ExportedFile> {
        vec![
            ExportedFile {
                name: "users.json".to_string(),
                kind: "users",
                objects: 1,
                bytes: br#"{"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1104"}],"meta":{"methods":0,"type":"users","count":1,"version":6}}"#.to_vec(),
            },
            ExportedFile {
                name: "groups.json".to_string(),
                kind: "groups",
                objects: 0,
                bytes: br#"{"data":[],"meta":{"methods":0,"type":"groups","count":0,"version":6}}"#.to_vec(),
            },
        ]
    }

    #[test]
    fn zip_sink_writes_exactly_the_files_at_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inAD-BloodHound-LAB_CORP-0123abcd.zip");
        let delivered = ZipSink::new(&path).deliver(&files()).unwrap();
        assert_eq!(delivered.files, 2);
        assert_eq!(delivered.location, path.display().to_string());
        assert_eq!(delivered.bytes, fs::metadata(&path).unwrap().len());
        assert_eq!(
            delivered.sha256,
            hex(&Sha256::digest(fs::read(&path).unwrap()))
        );

        let mut archive = zip::ZipArchive::new(File::open(&path).unwrap()).unwrap();
        // Only the two files: no directory, no manifest, nothing else.
        let names: Vec<String> = (0..archive.len())
            .map(|i| archive.by_index(i).unwrap().name().to_string())
            .collect();
        assert_eq!(names, ["users.json", "groups.json"]);
        let original = files();
        for (index, expected) in original.iter().enumerate() {
            let mut entry = archive.by_index(index).unwrap();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            assert_eq!(data, expected.bytes);
        }
    }

    #[test]
    fn zip_sink_through_the_trait_object() {
        // The pipeline only knows the trait.
        let dir = tempfile::tempdir().unwrap();
        let sink: Box<dyn BloodHoundSink> = Box::new(ZipSink::new(dir.path().join("a.zip")));
        assert_eq!(sink.deliver(&files()).unwrap().files, 2);
    }

    #[test]
    fn zip_sink_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.zip");
        fs::write(&path, b"earlier").unwrap();
        let err = ZipSink::new(&path).deliver(&files()).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), b"earlier");
        // No staging file is left behind.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn zip_sink_refuses_what_ingest_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let sink = ZipSink::new(dir.path().join("a.zip"));
        let err = sink.deliver(&[]).unwrap_err();
        assert!(err.to_string().contains("nothing to deliver"), "{err}");

        for (name, expected) in [
            ("../users.json", "users.json"),
            ("bloodhound/users.json", "BloodHound file name"),
            ("users.txt", "BloodHound file name"),
        ] {
            let mut bad = files();
            bad[0].name = name.to_string();
            let err = sink.deliver(&bad).unwrap_err();
            assert!(err.to_string().contains(expected), "{name}: {err}");
        }
        let mut twice = files();
        twice[1].name = twice[0].name.clone();
        let err = sink.deliver(&twice).unwrap_err();
        assert!(err.to_string().contains("twice"), "{err}");
        // Nothing was written in any of these cases.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn file_names_are_plain() {
        for good in ["users.json", "enterprisecas.json", "cert_templates-1.json"] {
            assert!(plain_json_name(good), "{good}");
        }
        for bad in [
            "users.txt",
            ".json",
            "a/b.json",
            "a\\b.json",
            "bloodhound/users.json",
            "users json",
        ] {
            assert!(!plain_json_name(bad), "{bad}");
        }
    }
}
