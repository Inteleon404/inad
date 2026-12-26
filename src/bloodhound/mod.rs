//! BloodHound CE ingest: a subsystem of its own.
//!
//! Its job is producing data BloodHound Community Edition ingests as it is.
//! The pipeline, part by part:
//!
//! 1. [`model`]: the CE data model (JSON format version 6): the record types,
//!    the keys CE decodes per file type, the edge kinds it has.
//! 2. [`transform`]: inAD's collected data becomes the CE files
//!    (users, groups, computers, domains, gpos, ous, containers,
//!    enterprisecas, certtemplates), checked by [`validate`].
//! 3. [`ingest`]: packaging: exactly those files, as one ZIP for CE's
//!    *File Ingest*.
//! 4. [`sink`]: where the package goes, through [`BloodHoundSink`].
//!    `ZipSink` writes it to the file system; a future `HttpIngestSink` will
//!    upload it to the CE API without a change to the callers.
//!
//! The module reads a normalised snapshot and never touches the network. It
//! depends on the object model and the error type, not on reports or sessions.

mod ingest;
mod model;
mod sink;
mod transform;

pub use ingest::{ingest, ingest_name};
pub use sink::{Delivered, ZipSink};
pub use transform::{export, validate, BloodhoundExport, ExportedFile, Kind};

use crate::objects::model::AdSnapshot;

/// Transform and validate in one step: the CE files for the kinds that were
/// collected, or every problem found. Nothing is stored when there is one.
pub fn build(
    snapshot: &AdSnapshot,
    kinds: &[Kind],
) -> std::result::Result<BloodhoundExport, String> {
    let exported = export(snapshot, kinds);
    let problems = validate(&exported);
    if problems.is_empty() {
        Ok(exported)
    } else {
        Err(problems.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_refuses_what_validate_reports() {
        // An export without a domain file is well-formed but incomplete:
        // `build` passes it on with its warning; the caller reports it.
        let snapshot = AdSnapshot {
            domain: "LAB.CORP".to_string(),
            ..Default::default()
        };
        let exported = build(&snapshot, &[Kind::Users]).unwrap();
        assert_eq!(exported.files.len(), 1);
        assert!(!exported.warnings.is_empty());
    }
}
