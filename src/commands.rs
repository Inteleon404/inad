//! Subcommands other than the assessment run: profiles, sessions,
//! `bloodhound`, doctor, `analyze`, `export` and `report`.
//!
//! Every command that reads a session goes through [`session::load`], which
//! verifies the archive before anything is parsed from it. `export` and
//! `report` never leave files behind outside a ZIP unless they print to
//! stdout; `bloodhound --from-session` writes the ingest ZIP and nothing
//! else.

use crate::analysis::Analysis;
use crate::archive::{self, Workspace};
use crate::bloodhound;
use crate::cli::{
    AnalyzeArgs, BloodhoundArgs, Cli, CollectionPlan, ExportArgs, OutputFormat, ProfileAction,
    ReportArgs, SessionAction,
};
use crate::config::ProfileManager;
use crate::error::{InadError, Result};
use crate::export;
use crate::report::Report;
use crate::session::LoadedSession;
use crate::{EXIT_FAILED, EXIT_OK, INAD_VERSION};
use serde::Serialize;
use std::path::{Path, PathBuf};

// ━━ profile ━━

pub fn profile(action: &ProfileAction, cli: &Cli) -> Result<u8> {
    let manager = ProfileManager::new(ProfileManager::default_root());
    match action {
        ProfileAction::Create { name, description } => {
            let mut cfg = crate::resolve_config(cli)?;
            if cfg
                .domain
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                return Err(InadError::MissingValue(
                    "a profile needs at least --domain".to_string(),
                ));
            }
            if let Some(description) = description {
                cfg.meta
                    .insert("description".to_string(), description.clone());
            }
            // `Config` has no password field: a profile can never store one.
            let path = manager.create(name, &cfg)?;
            println!("profile '{name}' saved to {}", path.display());
            println!("profiles never contain a password; pass it at run time");
        }
        ProfileAction::List => {
            let entries = manager.list()?;
            if entries.is_empty() {
                println!("no profiles saved");
            }
            for entry in entries {
                let summary = entry.summary.unwrap_or_default();
                println!(
                    "{:<24} domain={:<24} dc={:<28} user={}",
                    entry.name,
                    summary.domain.unwrap_or_else(|| "-".to_string()),
                    summary.dc.unwrap_or_else(|| "-".to_string()),
                    summary.username.unwrap_or_else(|| "-".to_string()),
                );
                if cli.verbose {
                    println!("{:<24} file: {}", "", entry.path.display());
                }
            }
        }
        ProfileAction::Show { name } => {
            let cfg = manager.show(name)?;
            print!("{}", cfg.to_toml()?);
        }
        ProfileAction::Delete { name } => {
            manager.delete(name)?;
            println!("profile '{name}' deleted");
        }
    }
    Ok(EXIT_OK)
}

// ━━ session ━━

pub fn session(action: &SessionAction, cli: &Cli) -> Result<u8> {
    let json = cli.format == Some(OutputFormat::Json);
    match action {
        SessionAction::List => list_sessions(json)?,
        SessionAction::Show { session_id } => show_session(session_id, json)?,
        SessionAction::Compare {
            session_a,
            session_b,
        } => compare_sessions(session_a, session_b, json)?,
        SessionAction::Validate { target } => {
            let path = crate::session::resolve(target)?;
            return Ok(if describe_verification(&path, json)? {
                EXIT_OK
            } else {
                EXIT_FAILED
            });
        }
        SessionAction::Export { target, to } => export_session(target, to.as_deref())?,
    }
    Ok(EXIT_OK)
}

fn list_sessions(json: bool) -> Result<()> {
    let sessions = crate::open_store()?.list()?;
    if sessions.is_empty() {
        println!("no sessions recorded");
        return Ok(());
    }
    if json {
        crate::print_json(&sessions)?;
        return Ok(());
    }
    for s in &sessions {
        let archive = match &s.archive {
            Some(path) if Path::new(path).is_file() => path.clone(),
            Some(path) => format!("{path} (missing)"),
            None => "-".to_string(),
        };
        println!(
            "{}  {:<9}  {:<28} {}  {}",
            s.session_id.chars().take(8).collect::<String>(),
            s.status.as_str(),
            s.domain,
            s.started_at.format("%Y-%m-%d %H:%M"),
            archive
        );
    }
    Ok(())
}

fn show_session(session_id: &str, json: bool) -> Result<()> {
    let record = crate::open_store()?.get(session_id)?;
    if json {
        crate::print_json(&record)?;
        return Ok(());
    }
    println!("session   : {}", record.session_id);
    println!("status    : {}", record.status.as_str());
    println!("domain    : {}", record.domain);
    println!("started   : {}", record.started_at.to_rfc3339());
    if let Some(finished) = record.finished_at {
        println!("finished  : {}", finished.to_rfc3339());
    }
    println!("modules   : {}", record.modules.join(", "));
    println!("output dir: {}", record.output_dir);
    match &record.archive {
        Some(path) => {
            println!("archive   : {path}");
            if Path::new(path).is_file() {
                describe_verification(Path::new(path), false)?;
            } else {
                println!("            (the archive file no longer exists)");
            }
        }
        None => match crate::session::ingest_zip(record.notes.as_deref()) {
            Some(zip) => println!("archive   : none; the run wrote the ingest ZIP {zip}"),
            None => println!("archive   : (none)"),
        },
    }
    if let Some(notes) = record.notes {
        println!("notes     : {notes}");
    }
    Ok(())
}

fn compare_sessions(a: &str, b: &str, json: bool) -> Result<()> {
    let first = load_intact(&crate::session::resolve(a)?)?;
    let second = load_intact(&crate::session::resolve(b)?)?;
    let diff = crate::session::compare(&first, &second);
    if json {
        crate::print_json(&diff)?;
        return Ok(());
    }
    println!("a: {} ({})", diff.session_a, diff.status_a);
    println!("b: {} ({})", diff.session_b, diff.status_b);
    println!("collected a: {}", diff.collected_a);
    println!("collected b: {}", diff.collected_b);
    println!("count changes: {}", diff.count_changes.len());
    for change in &diff.count_changes {
        println!(
            "  {:<18} {:>6} -> {:>6}",
            change.collection, change.before, change.after
        );
    }
    println!("findings added   : {}", diff.findings_added.len());
    for id in diff.findings_added.iter().take(20) {
        println!("  + {id}");
    }
    println!("findings resolved: {}", diff.findings_resolved.len());
    for id in diff.findings_resolved.iter().take(20) {
        println!("  - {id}");
    }
    println!("findings changed : {}", diff.findings_changed.len());
    for change in diff.findings_changed.iter().take(20) {
        println!("  ~ {} {} -> {}", change.id, change.before, change.after);
    }
    Ok(())
}

/// Verify an archive and describe the result. False when it is not intact.
fn describe_verification(path: &Path, json: bool) -> Result<bool> {
    let verification = archive::verify(path)?;
    let intact = verification.is_ok();
    if json {
        let mut value = serde_json::to_value(&verification).map_err(crate::json_error)?;
        if let serde_json::Value::Object(map) = &mut value {
            map.insert(
                "archive".to_string(),
                serde_json::Value::String(path.display().to_string()),
            );
            map.insert("intact".to_string(), serde_json::Value::Bool(intact));
        }
        crate::print_json(&value)?;
        return Ok(intact);
    }
    println!("archive : {}", path.display());
    println!("files   : {}", verification.files);
    println!("sha256  : {}", verification.archive_sha256);
    for required in archive::REQUIRED_FILES {
        let present = !verification.missing.iter().any(|m| m == required);
        println!("  {} {required}", if present { "ok  " } else { "MISS" });
    }
    for problem in verification
        .problems
        .iter()
        .chain(&verification.missing_from_archive)
    {
        println!("  problem: {problem}");
    }
    println!("result  : {}", if intact { "intact" } else { "NOT intact" });
    Ok(intact)
}

/// `session export`: the one command that unpacks an archive, because the
/// operator asked for it. Existing files are never overwritten.
fn export_session(target: &str, to: Option<&Path>) -> Result<()> {
    let path = crate::session::resolve(target)?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session");
    let dir = to.map(Path::to_path_buf).unwrap_or_else(|| {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(format!("inAD-session-{stem}"))
    });
    let count = archive::extract(&path, &dir)?;
    println!("extracted {count} files to {}", dir.display());
    Ok(())
}

// ━━ bloodhound ━━

/// `inad bloodhound`: the BloodHound CE ingest ZIP, and nothing else.
pub fn bloodhound(
    args: &BloodhoundArgs,
    cli: &Cli,
    log: &crate::logging::LogCapture,
) -> Result<u8> {
    if let Some(target) = &args.from_session {
        return ingest_from_session(target, cli);
    }
    // The subcommand writes the ingest ZIP only. Flags that ask for what the
    // session archive holds are refused with their names, never ignored.
    if cli.session.is_some() {
        return Err(InadError::InvalidInput(
            "`inad bloodhound --session` does not apply: `inad bloodhound --from-session <zip|id>` \
             rebuilds the ingest ZIP from a saved session without contacting the domain \
             controller. For a new session archive run `inad --session <id> --full-session`"
                .to_string(),
        ));
    }
    let mut plan = CollectionPlan::for_run(cli);
    // `--adcs` collects the authorities and templates the ingest files need;
    // the AD CS assessment itself lives in the session archive.
    plan.assess_adcs = false;
    let refused = cli.session_only_requests(&plan);
    if !refused.is_empty() {
        return Err(InadError::InvalidInput(format!(
            "`inad bloodhound` writes only the ingest-ready ZIP, so {} here would produce \
             nothing: their results live in the session archive. Drop them, or run `inad {} \
             --full-session` for the full session",
            refused.join(", "),
            refused.join(" ")
        )));
    }
    crate::run_assessment(cli, log, crate::RunMode::Bloodhound)
}

/// `inad bloodhound --from-session <zip|id>`: package the BloodHound files a
/// session holds as a new ingest ZIP. Nothing is collected: no domain
/// controller is contacted.
fn ingest_from_session(target: &str, cli: &Cli) -> Result<u8> {
    let source = crate::session::resolve(target)?;
    let is_ingest_zip = source
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("inAD-BloodHound-"));
    if is_ingest_zip {
        return Err(InadError::InvalidInput(format!(
            "{} already is an ingest ZIP: upload it in BloodHound CE as it is. To rebuild one, \
             give a session archive (INAD-Session-…zip) or the id of a session that wrote one",
            source.display()
        )));
    }
    let loaded = load_intact(&source)?;
    // The files as they were validated when the session was collected. A
    // session that predates them has its data rebuilt instead.
    let export = match stored_export(&source, &loaded)? {
        Some(export) => export,
        None => {
            let kinds = crate::bloodhound_kinds(&|module| {
                loaded
                    .collection
                    .modules
                    .iter()
                    .any(|m| m.module == module && m.status == "succeeded")
            });
            if kinds.is_empty() {
                return Err(InadError::Export(format!(
                    "{} holds no BloodHound data: none of its modules collected what the \
                     BloodHound files need. `inad export --bloodhound` prints what it has",
                    source.display()
                )));
            }
            bloodhound::build(&loaded.snapshot, &kinds).map_err(|problems| {
                InadError::Export(format!(
                    "the BloodHound files could not be rebuilt from {}: {problems}",
                    source.display()
                ))
            })?
        }
    };
    let output_dir = crate::output_directory(cli)?;
    if !output_dir.is_dir() {
        return Err(InadError::InvalidInput(format!(
            "--output {} is not a directory",
            output_dir.display()
        )));
    }
    let name = cli.zip_name.clone().unwrap_or_else(|| {
        bloodhound::ingest_name(&loaded.session.domain, &loaded.session.session_id)
    });
    let sink = bloodhound::ZipSink::new(output_dir.join(name));
    let delivered = bloodhound::ingest(&export, &sink)?;
    if !cli.quiet {
        println!(
            "session      : {} ({})",
            loaded.session.session_id, loaded.session.domain
        );
        println!("collected    : {}", loaded.session.started_at);
        println!("source       : {}", source.display());
        println!("BloodHound CE: {}", delivered.location);
        println!(
            "             {} files, {} bytes",
            delivered.files, delivered.bytes
        );
        println!("sha256:       {}", delivered.sha256);
        for file in &export.files {
            println!("  {} ({} objects)", file.name, file.objects);
        }
        println!("next: in BloodHound CE open Administration > File Ingest and upload the ZIP");
    }
    Ok(EXIT_OK)
}

/// The BloodHound files a session archive holds, as they were stored.
fn stored_export(
    source: &Path,
    loaded: &LoadedSession,
) -> Result<Option<bloodhound::BloodhoundExport>> {
    if loaded.bloodhound_files.is_empty() {
        return Ok(None);
    }
    let mut files = Vec::new();
    for entry in &loaded.bloodhound_files {
        let bytes = archive::read_entry(source, entry)?;
        let name = entry.rsplit('/').next().unwrap_or(entry);
        let kind = bloodhound::Kind::from_file_name(name).ok_or_else(|| {
            InadError::Export(format!(
                "'{name}' inside {} is not a BloodHound file",
                source.display()
            ))
        })?;
        let objects = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|value| {
                value
                    .get("meta")
                    .and_then(|meta| meta.get("count"))
                    .and_then(serde_json::Value::as_u64)
            })
            .map(|count| count as usize)
            .unwrap_or(0);
        files.push(bloodhound::ExportedFile {
            name: name.to_string(),
            kind: kind.file_type(),
            objects,
            bytes,
        });
    }
    Ok(Some(bloodhound::BloodhoundExport {
        files,
        warnings: Vec::new(),
    }))
}

// ━━ doctor ━━

pub fn doctor(args: &crate::cli::DoctorArgs, cli: &Cli) -> Result<u8> {
    let report = crate::doctor::run(args, cli);
    if cli.format == Some(OutputFormat::Json) {
        crate::print_json(&report)?;
    } else {
        print!("{}", report.render_text());
    }
    Ok(report.exit_code() as u8)
}

// ━━ analyze / export / report ━━

/// The session named by `--input` (ZIP path) or `--session` (id).
fn reference(input: Option<&Path>, session: Option<&str>) -> Result<PathBuf> {
    let target = input
        .map(|p| p.display().to_string())
        .or_else(|| session.map(str::to_string))
        .ok_or_else(|| InadError::MissingValue("--input <zip> or --session <id>".to_string()))?;
    crate::session::resolve(&target)
}

/// Load a session only when its archive is intact.
fn load_intact(path: &Path) -> Result<LoadedSession> {
    let loaded = crate::session::load(path)?;
    if !loaded.intact() {
        let problems = loaded
            .verification
            .problems
            .iter()
            .chain(&loaded.verification.missing)
            .chain(&loaded.verification.missing_from_archive)
            .cloned()
            .collect::<Vec<_>>();
        return Err(InadError::Export(format!(
            "{} failed verification and will not be read: {}",
            path.display(),
            problems.join("; ")
        )));
    }
    Ok(loaded)
}

/// Where a derived archive is written: `--to`, or `default_name` in the
/// current directory. A `--to` that is an existing directory receives
/// `default_name` inside it.
fn derived_target(to: Option<&Path>, default_name: String) -> Result<PathBuf> {
    let base = to
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    if base.is_dir() {
        return Ok(base.join(default_name));
    }
    if base.extension().is_none() {
        return Err(InadError::InvalidInput(format!(
            "--to {} must end in .zip or be an existing directory",
            base.display()
        )));
    }
    Ok(base)
}

fn derived_name(kind: &str, loaded: &LoadedSession) -> String {
    let domain: String = loaded
        .session
        .domain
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
        "inAD-{kind}-{}-{}.zip",
        domain,
        loaded
            .session
            .session_id
            .chars()
            .take(8)
            .collect::<String>()
    )
}

/// Copy every file of a verified archive except its manifest into a
/// workspace, so a derived archive keeps the session intact.
fn copy_entries(source: &Path, ws: &Workspace) -> Result<usize> {
    let mut copied = 0;
    for name in archive::list_entries(source)? {
        if name == "manifest.json" {
            continue;
        }
        let bytes = archive::read_entry(source, &name)?;
        ws.write(&name, &bytes)?;
        copied += 1;
    }
    Ok(copied)
}

/// Build a new archive from an existing one: the source's files, whatever
/// `fill` adds or replaces, a fresh manifest, verification before publishing.
fn derived_archive(
    source: &Path,
    loaded: &LoadedSession,
    to: Option<&Path>,
    kind: &str,
    fill: impl FnOnce(&Workspace) -> Result<()>,
) -> Result<archive::ArchiveOutcome> {
    let to = derived_target(to, derived_name(kind, loaded))?;
    let ws = Workspace::new()?;
    copy_entries(source, &ws)?;
    fill(&ws)?;
    archive::finalize(&ws, &to, &loaded.session.session_id, INAD_VERSION)
}

/// The analysis and the reports of a session, recomputed from its data.
fn regenerate(loaded: &LoadedSession) -> (Analysis, Report) {
    let analysis = loaded.analyze();
    let limitations = stored_limitations(loaded);
    let mut report = Report::build(
        INAD_VERSION,
        &loaded.session,
        &loaded.target,
        &loaded.collection,
        (!loaded.snapshot.is_empty()).then_some(&loaded.snapshot),
        &analysis.findings,
        &analysis.attack_paths,
        limitations,
        loaded.bloodhound_files.clone(),
    );
    report.refresh();
    (analysis, report)
}

/// The limitations recorded with the session, so a regenerated report keeps
/// the caveats that were true when the data was collected.
fn stored_limitations(loaded: &LoadedSession) -> Vec<String> {
    let stored = archive::read_entry(&loaded.path, "reports/report.json")
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Report>(&bytes).ok());
    let mut limitations = stored.map(|r| r.limitations).unwrap_or_default();
    limitations.push(format!(
        "This report was regenerated by `inad report` from session {}.",
        loaded.session.session_id
    ));
    limitations
}

/// The session's data as one JSON document.
fn session_json(loaded: &LoadedSession, analysis: &Analysis) -> serde_json::Value {
    let snapshot = &loaded.snapshot;
    serde_json::json!({
        "session": loaded.session,
        "target": loaded.target,
        "collection": loaded.collection,
        "domain": snapshot.domain,
        "base_dn": snapshot.base_dn,
        "domain_sid": snapshot.domain_sid,
        "collected_at": snapshot.collected_at,
        "users": snapshot.users,
        "groups": snapshot.groups,
        "computers": snapshot.computers,
        "ous": snapshot.ous,
        "gpos": snapshot.gpos,
        "containers": snapshot.containers,
        "domains": snapshot.domains,
        "trusts": snapshot.trusts,
        "certificate_authorities": snapshot.cas,
        "certificate_templates": snapshot.templates,
        "foreign_principals": snapshot.foreign_principals,
        "spn_index": snapshot.spn_index,
        "findings": analysis.findings,
        "kerberos": analysis.kerberos,
        "adcs": analysis.adcs,
        "attack_paths": analysis.attack_paths,
        "relationships": analysis.graph.edges,
    })
}

/// `inad analyze`: re-run the analysis over a saved session and print it.
/// No file is written.
pub fn analyze(args: &AnalyzeArgs) -> Result<u8> {
    let loaded = load_intact(&crate::session::resolve(&args.input)?)?;
    let analysis = loaded.analyze();
    let everything = !args.attack_paths && !args.misconfigurations;
    let mut out = serde_json::Map::new();
    out.insert("session".into(), to_value(&loaded.session)?);
    out.insert("target".into(), to_value(&loaded.target)?);
    out.insert("verification".into(), to_value(&loaded.verification)?);
    out.insert("data_files".into(), to_value(&loaded.data_files)?);
    if everything || args.misconfigurations {
        out.insert("findings".into(), to_value(&analysis.findings)?);
        out.insert("kerberos".into(), to_value(&analysis.kerberos)?);
        out.insert("adcs".into(), to_value(&analysis.adcs)?);
    }
    if everything || args.attack_paths {
        out.insert("attack_paths".into(), to_value(&analysis.attack_paths)?);
        out.insert("relationships".into(), to_value(&analysis.graph.edges)?);
    }
    crate::print_json(&serde_json::Value::Object(out))?;
    Ok(EXIT_OK)
}

fn to_value<T: Serialize>(value: &T) -> Result<serde_json::Value> {
    serde_json::to_value(value).map_err(crate::json_error)
}

/// `inad export`: inventory tables of a saved session.
pub fn export(args: &ExportArgs) -> Result<u8> {
    let path = reference(args.input.as_deref(), args.session.as_deref())?;
    let loaded = load_intact(&path)?;
    let analysis = loaded.analyze();
    let tables = export::tables(&loaded.snapshot, &analysis.findings);
    // The BloodHound files travel with the session: a derived archive keeps
    // every file of the source. The flag only asks for the check.
    if args.bloodhound && loaded.bloodhound_files.is_empty() {
        eprintln!(
            "inAD warning: {} contains no BloodHound data (nothing was collected)",
            path.display()
        );
    }
    match (args.format, args.stdout) {
        (OutputFormat::Csv, true) => {
            for table in &tables {
                println!("# table: {}", table.name);
                print!("{}", table.render());
                println!();
            }
        }
        (OutputFormat::Json, true) => crate::print_json(&session_json(&loaded, &analysis))?,
        (OutputFormat::Txt, true) => print!(
            "{}",
            export::render_text(&loaded.snapshot, &analysis.findings)
        ),
        (OutputFormat::Html, _) | (OutputFormat::Markdown, _) => {
            return Err(InadError::InvalidInput(
                "html and markdown are report formats: use `inad report --format html|markdown`"
                    .to_string(),
            ));
        }
        (OutputFormat::Zip, true) => {
            return Err(InadError::InvalidInput(
                "--stdout cannot print a ZIP; drop --stdout to write one".to_string(),
            ));
        }
        (_, false) => {
            let outcome = derived_archive(&path, &loaded, args.to.as_deref(), "Export", |ws| {
                for table in &tables {
                    ws.write(
                        &format!("exports/{}.csv", table.name),
                        table.render().as_bytes(),
                    )?;
                }
                Ok(())
            })?;
            report_written(&outcome, tables.len());
        }
    }
    Ok(EXIT_OK)
}

fn report_written(outcome: &archive::ArchiveOutcome, extra: usize) {
    println!(
        "written: {} ({} files, {} added or replaced)",
        outcome.path.display(),
        outcome.files,
        extra
    );
    println!("sha256:  {}", outcome.sha256);
}

/// `inad report`: regenerate the report of a saved session.
pub fn report(args: &ReportArgs) -> Result<u8> {
    let path = reference(args.input.as_deref(), args.session.as_deref())?;
    let loaded = load_intact(&path)?;
    let (_, report) = regenerate(&loaded);
    match (args.format, args.stdout) {
        (OutputFormat::Html, true) => print!("{}", report.to_html()),
        (OutputFormat::Markdown, true) => print!("{}", report.to_markdown()),
        (OutputFormat::Txt, true) => print!("{}", report.to_text()),
        (OutputFormat::Json, true) => crate::print_json(&report)?,
        (OutputFormat::Csv, _) => {
            return Err(InadError::InvalidInput(
                "csv is an export format: use `inad export --format csv`".to_string(),
            ));
        }
        (OutputFormat::Zip, true) => {
            return Err(InadError::InvalidInput(
                "--stdout cannot print a ZIP; drop --stdout to write one".to_string(),
            ));
        }
        (format, false) => {
            let outcome = derived_archive(&path, &loaded, args.to.as_deref(), "Report", |ws| {
                ws.write("reports/report.json", &report.to_json()?)?;
                ws.write("reports/report.md", report.to_markdown().as_bytes())?;
                ws.write("reports/report.html", report.to_html().as_bytes())?;
                if format == OutputFormat::Txt {
                    ws.write("reports/report.txt", report.to_text().as_bytes())?;
                }
                Ok(())
            })?;
            report_written(&outcome, if format == OutputFormat::Txt { 4 } else { 3 });
        }
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_name_is_a_plain_file_name() {
        let mut loaded = LoadedSession {
            path: PathBuf::from("x.zip"),
            verification: archive::Verification::default(),
            files: vec![],
            session: crate::output::SessionInfo {
                session_id: "0123456789abcdef".to_string(),
                domain: "lab.corp".to_string(),
                ..Default::default()
            },
            target: Default::default(),
            collection: Default::default(),
            data_files: vec![],
            bloodhound_files: vec![],
            snapshot: Default::default(),
            findings: None,
        };
        assert_eq!(
            derived_name("Export", &loaded),
            "inAD-Export-lab_corp-01234567.zip"
        );
        loaded.session.domain = "LAB.CORP".to_string();
        assert_eq!(
            derived_name("Report", &loaded),
            "inAD-Report-LAB_CORP-01234567.zip"
        );
    }

    #[test]
    fn derived_target_accepts_zip_names_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            derived_target(Some(dir.path()), "x.zip".to_string()).unwrap(),
            dir.path().join("x.zip")
        );
        let file = dir.path().join("out.zip");
        assert_eq!(
            derived_target(Some(&file), "x.zip".to_string()).unwrap(),
            file
        );
        let bare = dir.path().join("noext");
        assert!(derived_target(Some(&bare), "x.zip".to_string()).is_err());
    }

    #[test]
    fn reference_needs_input_or_session() {
        assert!(reference(None, None).is_err());
    }
}
