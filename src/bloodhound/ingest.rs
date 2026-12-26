//! Packaging: the ingest-ready ZIP for BloodHound CE's File Ingest.
//!
//! The package holds the CE JSON files of one export and nothing else: no
//! manifest, no metadata, no report. They sit at the root of the archive, so
//! the ZIP can be dropped into CE as it is.

use super::sink::{BloodHoundSink, Delivered};
use super::transform::BloodhoundExport;
use crate::error::Result;

/// The file name of an ingest ZIP:
/// `inAD-BloodHound-<domain>-<first 8 characters of the session id>.zip`.
pub fn ingest_name(domain: &str, session_id: &str) -> String {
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
        "inAD-BloodHound-{}-{}.zip",
        domain,
        session_id.chars().take(8).collect::<String>()
    )
}

/// Deliver the files of `export` through `sink`: the ones the transform
/// produced and [`super::validate`] accepted, and nothing else.
pub fn ingest(export: &BloodhoundExport, sink: &dyn BloodHoundSink) -> Result<Delivered> {
    sink.deliver(&export.files)
}

#[cfg(test)]
mod tests {
    use super::super::transform::ExportedFile;
    use super::*;

    #[test]
    fn ingest_name_follows_the_convention() {
        assert_eq!(
            ingest_name("LAB.CORP", "0123abcd-4567-89ef"),
            "inAD-BloodHound-LAB_CORP-0123abcd.zip"
        );
        assert_eq!(
            ingest_name("lab.corp", "id"),
            "inAD-BloodHound-lab_corp-id.zip"
        );
        assert_eq!(
            ingest_name("child lab/x", "0123abcd4567"),
            "inAD-BloodHound-child_lab_x-0123abcd.zip"
        );
    }

    #[test]
    fn ingest_hands_the_sink_exactly_the_exported_files() {
        /// Remembers what it was given instead of writing anything.
        struct Recorder;
        impl BloodHoundSink for Recorder {
            fn deliver(&self, files: &[ExportedFile]) -> Result<Delivered> {
                Ok(Delivered {
                    files: files.len(),
                    bytes: 0,
                    sha256: String::new(),
                    location: format!(
                        "{:?}",
                        files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>()
                    ),
                })
            }
        }
        let file = |name: &str| ExportedFile {
            name: name.to_string(),
            kind: "x",
            objects: 0,
            bytes: b"{}".to_vec(),
        };
        let export = BloodhoundExport {
            files: vec![file("users.json"), file("groups.json")],
            // A warning is reported to the operator; it is not a file.
            warnings: vec!["one object had no identifier".to_string()],
        };
        let delivered = ingest(&export, &Recorder).unwrap();
        assert_eq!(delivered.files, 2);
        assert_eq!(delivered.location, r#"["users.json", "groups.json"]"#);
    }
}
