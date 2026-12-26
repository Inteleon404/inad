//! Integration tests of the `inad` executable.
//!
//! Classification: **Integration, mocked directory**. They run the real
//! binary in a temporary directory, with its configuration and session
//! database isolated from the user's, and use the mock LDAP directory from
//! `support/mock_ldap.rs` wherever directory data is needed. They are not a
//! substitute for a run against an authorized lab.
//!
//! What is checked here is the user-visible contract: a plain collection
//! writes one ingest-ready ZIP for BloodHound CE and nothing else,
//! `--full-session` writes the session archive, a failed module is reported
//! as failed with its stage, the exit code follows the outcome, the archive
//! verifies, and the session commands work on the result.

#[path = "support/mock_ldap.rs"]
mod mock_ldap;

use assert_cmd::Command;
use mock_ldap::Mock;
use predicates::prelude::*;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const PASSWORD: &str = "S3cret-password";

/// A temporary root for everything a test writes.
struct Sandbox {
    _dir: TempDir,
    output: PathBuf,
    config: PathBuf,
    cwd: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        for sub in ["out", "config", "cwd"] {
            fs::create_dir(root.join(sub)).unwrap();
        }
        Self {
            _dir: dir,
            output: root.join("out"),
            config: root.join("config"),
            cwd: root.join("cwd"),
        }
    }

    /// The command, with the archive directory, the working directory and
    /// the configuration/session database isolated from the user's own.
    fn inad(&self) -> Command {
        let mut command = Command::cargo_bin("inad").unwrap();
        command
            .env("INAD_CONFIG_DIR", &self.config)
            .current_dir(&self.cwd);
        command
    }

    fn names_in(&self, dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The one archive in the output directory.
    fn the_archive(&self) -> PathBuf {
        let names = self.names_in(&self.output);
        assert_eq!(names.len(), 1, "exactly one file is written: {names:?}");
        assert!(names[0].ends_with(".zip"), "{names:?}");
        self.output.join(&names[0])
    }
}

/// No temporary workspace older than a few seconds: a run that crashed or
/// leaked one would leave it behind.
fn no_stale_workspaces() {
    let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    let stale: Vec<String> = fs::read_dir(std::env::temp_dir())
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("inad-work-")
                && e.metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .is_some_and(|t| t < cutoff)
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        stale.is_empty(),
        "temporary workspaces left behind: {stale:?}"
    );
}

fn open_archive(path: &Path) -> zip::ZipArchive<fs::File> {
    zip::ZipArchive::new(fs::File::open(path).unwrap()).unwrap()
}

fn entries(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = open_archive(path)
        .file_names()
        .map(str::to_string)
        .collect();
    names.sort();
    names
}

fn entry(path: &Path, name: &str) -> Vec<u8> {
    let mut archive = open_archive(path);
    let mut file = archive
        .by_name(name)
        .unwrap_or_else(|_| panic!("no {name} in {}", path.display()));
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

fn json_entry(path: &Path, name: &str) -> Value {
    serde_json::from_slice(&entry(path, name)).unwrap_or_else(|e| panic!("{name} is not JSON: {e}"))
}

fn every_entry(path: &Path) -> Vec<(String, Vec<u8>)> {
    let mut archive = open_archive(path);
    let mut out = Vec::new();
    for index in 0..archive.len() {
        let mut file = archive.by_index(index).unwrap();
        let name = file.name().to_string();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        out.push((name, bytes));
    }
    out
}

fn module<'a>(status: &'a Value, name: &str) -> &'a Value {
    status["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["module"] == name)
        .unwrap_or_else(|| panic!("no module {name}: {}", status["modules"]))
}

/// A run against the mock directory. `modules` are the module flags,
/// `extra` everything after them; the output goes to the sandbox.
fn against_mock(sandbox: &Sandbox, port: u16, modules: &[&str], extra: &[&str]) -> Command {
    let mut command = sandbox.inad();
    command
        .args([
            "--domain",
            "lab.corp",
            "--dc",
            "127.0.0.1",
            "--dc-ip",
            "127.0.0.1",
        ])
        .arg("--port")
        .arg(port.to_string())
        .args([
            "--use-ldap",
            "-u",
            "operator@lab.corp",
            "--password",
            PASSWORD,
        ])
        .args(modules)
        .arg("--output")
        .arg(&sandbox.output)
        .args(extra);
    command
}

/// Collect from the mock directory over plaintext LDAP into the session
/// archive, which is opt-in since the ingest ZIP is the default output.
fn collect_against_mock(mock: &std::sync::Arc<Mock>, extra: &[&str]) -> (Sandbox, PathBuf, i32) {
    no_stale_workspaces();
    let sandbox = Sandbox::new();
    let port = mock_ldap::start(mock.clone());
    let mut command = against_mock(
        &sandbox,
        port,
        &["--users", "--groups", "--computers", "--full-session"],
        extra,
    );
    // The exit code is part of the contract, so the output is taken as it is.
    let output = command.output().unwrap();
    let code = output.status.code().unwrap_or(-1);
    let archive = sandbox.the_archive();
    (sandbox, archive, code)
}

/// The nine files BloodHound CE ingests, at the root of a ZIP and nowhere else.
const CE_FILES: [&str; 9] = [
    "users.json",
    "groups.json",
    "computers.json",
    "domains.json",
    "ous.json",
    "containers.json",
    "gpos.json",
    "enterprisecas.json",
    "certtemplates.json",
];

// ━━ Command line ━━

#[test]
fn version_and_help() {
    let sandbox = Sandbox::new();
    sandbox
        .inad()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(concat!(
            "inad ",
            env!("CARGO_PKG_VERSION")
        )));
    let help = sandbox.inad().arg("--help").output().unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    for shown in [
        "--all",
        "doctor",
        "--password-prompt",
        "-u,",
        "--full-session",
    ] {
        assert!(
            help.contains(shown),
            "--help does not show {shown}:\n{help}"
        );
    }
    // The eight sections, in order, and nothing loose.
    let mut position = 0;
    for section in [
        "Target:",
        "Authentication:",
        "Transport:",
        "Collection:",
        "BloodHound:",
        "Output:",
        "Performance:",
        "Safety:",
    ] {
        let at = help
            .find(section)
            .unwrap_or_else(|| panic!("--help has no section {section}:\n{help}"));
        assert!(at > position, "{section} is out of order:\n{help}");
        position = at;
    }
    // BloodHound is a command of its own, with its own help and flag.
    assert!(help.contains("\n  bloodhound "), "{help}");
    let sub = sandbox
        .inad()
        .args(["bloodhound", "--help"])
        .output()
        .unwrap();
    let sub = String::from_utf8(sub.stdout).unwrap();
    assert!(sub.contains("--from-session"), "{sub}");
    assert!(sub.contains("Usage: inad bloodhound"), "{sub}");
    // What does not exist is not advertised.
    for hidden in [
        "--threads",
        "--no-parallel",
        "--report",
        "--save-session",
        "--zip ",
        "--zip-include-raw",
        "--read-only",
        "--use-kerberos",
        "--use-ntlm",
        "--rpc",
        "--shares",
        "--tls-verify",
    ] {
        assert!(!help.contains(hidden), "--help advertises {hidden}");
    }
    assert!(sandbox.names_in(&sandbox.cwd).is_empty());
    assert!(sandbox.names_in(&sandbox.output).is_empty());
}

#[test]
fn nothing_requested_prints_help_and_writes_nothing() {
    let sandbox = Sandbox::new();
    for args in [
        vec![],
        vec!["--quiet"],
        vec!["--output", sandbox.output.to_str().unwrap()],
    ] {
        let mut command = sandbox.inad();
        command.args(args);
        command
            .assert()
            .success()
            .stdout(predicate::str::contains("Usage:"));
    }
    assert!(sandbox.names_in(&sandbox.output).is_empty());
    assert!(sandbox.names_in(&sandbox.cwd).is_empty());
}

#[test]
fn dry_run_previews_without_a_session() {
    let sandbox = Sandbox::new();
    sandbox
        .inad()
        .args(["--domain", "LAB.CORP", "--all", "--dry-run", "--output"])
        .arg(&sandbox.output)
        .assert()
        .success()
        .stdout(predicate::str::contains("users"))
        .stdout(predicate::str::contains("attack-paths"))
        .stdout(predicate::str::contains("read-only"));
    assert!(
        sandbox.names_in(&sandbox.output).is_empty(),
        "no archive for a preview"
    );
    assert!(
        !sandbox.config.join("inad.db").exists(),
        "no session is recorded"
    );

    let output = sandbox
        .inad()
        .args([
            "--domain",
            "LAB.CORP",
            "--users",
            "--dry-run",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let preview: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(preview["domain"], "LAB.CORP");
    assert!(preview["modules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "users"));
    assert_eq!(preview["read_only"], true);
}

#[test]
fn unimplemented_authentication_is_rejected_before_anything_runs() {
    let sandbox = Sandbox::new();
    for (args, word) in [
        (vec!["--use-kerberos"], "Kerberos"),
        (vec!["--use-ntlm"], "NTLM"),
        (vec!["--ccache", "/tmp/ccache"], "Kerberos"),
        (vec!["--keytab", "/tmp/keytab"], "Kerberos"),
        (vec!["--use-ldap", "--use-ldaps"], "mutually exclusive"),
        (vec!["--zip-name", "../escape.zip"], "plain file name"),
    ] {
        let mut command = sandbox.inad();
        command
            .args(["--domain", "LAB.CORP", "--users", "--output"])
            .arg(&sandbox.output)
            .args(&args);
        command
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains(word));
    }
    assert!(
        sandbox.names_in(&sandbox.output).is_empty(),
        "no archive is written"
    );
}

#[test]
fn unsupported_authentication_is_refused_from_a_profile_too() {
    let sandbox = Sandbox::new();
    fs::create_dir_all(sandbox.config.join("profiles")).unwrap();
    // A hand-written profile asking for Kerberos: refused, not ignored.
    fs::write(
        sandbox.config.join("profiles").join("kerb.toml"),
        "domain = \"LAB.CORP\"\nuse_kerberos = true\n",
    )
    .unwrap();
    sandbox
        .inad()
        .args([
            "--profile",
            "kerb",
            "--users",
            "--password",
            "x",
            "--output",
        ])
        .arg(&sandbox.output)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Kerberos"))
        .stderr(predicate::str::contains("not implemented"));
    assert!(sandbox.names_in(&sandbox.output).is_empty());
    assert!(
        !sandbox.config.join("inad.db").exists(),
        "no session is recorded"
    );
}

#[test]
fn shipped_examples_work_as_documented() {
    // The files under configs/ and examples/ are what a new user starts from.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sandbox = Sandbox::new();
    let config = root.join("configs");
    let examples = root.join("examples");

    // Credential files: pure JSON, accepted once the mode is 0600.
    for shipped in [
        config.join("credentials.example.json"),
        examples.join("lab-credentials.json"),
    ] {
        let copy = sandbox.cwd.join("creds.json");
        fs::copy(&shipped, &copy).unwrap();
        let mut perms = fs::metadata(&copy).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o600);
        }
        fs::set_permissions(&copy, perms).unwrap();
        // A port nothing listens on: the credential file is read, and the
        // failure is the connection, not the file.
        // The default output: a failed run writes nothing, and says why.
        let mut failed = sandbox.inad();
        failed
            .args([
                "--domain",
                "lab.corp",
                "--dc",
                "127.0.0.1",
                "--port",
                "1",
                "--retries",
                "0",
                "--use-ldap",
                "-u",
                "operator@lab.corp",
            ])
            .arg("--credential-file")
            .arg(&copy)
            .args(["--users", "--output"])
            .arg(&sandbox.output);
        failed
            .assert()
            .code(1)
            .stderr(predicate::str::contains("tcp-connect"));
        assert!(sandbox.names_in(&sandbox.output).is_empty());
        // With the session archive: the failed run left its honest archive;
        // it is not this test's subject.
        let mut archive = sandbox.inad();
        archive
            .args([
                "--domain",
                "lab.corp",
                "--dc",
                "127.0.0.1",
                "--port",
                "1",
                "--retries",
                "0",
                "--use-ldap",
                "--full-session",
            ])
            .arg("--credential-file")
            .arg(&copy)
            .args(["--users", "--output"])
            .arg(&sandbox.output);
        archive
            .assert()
            .code(1)
            .stderr(predicate::str::contains("tcp-connect"));
        fs::remove_file(&copy).unwrap();
        fs::remove_file(sandbox.the_archive()).unwrap();
    }

    // Profiles: valid TOML with nothing unsupported in it.
    for shipped in [
        config.join("profile.example.toml"),
        examples.join("lab-profile.toml"),
    ] {
        fs::create_dir_all(sandbox.config.join("profiles")).unwrap();
        fs::copy(
            &shipped,
            sandbox.config.join("profiles").join("example.toml"),
        )
        .unwrap();
        sandbox
            .inad()
            .args(["--profile", "example", "--users", "--dry-run"])
            .assert()
            .success()
            .stdout(predicate::str::contains("MILLENNIUM.CORP"));
        sandbox
            .inad()
            .args(["profile", "delete", "example"])
            .assert()
            .success();
    }

    // Scope files: read, the controller they allow is in scope, another is not.
    for (shipped, dc) in [
        (config.join("scope.example.toml"), "dc01.example.corp"),
        (examples.join("scope.example.toml"), "dc01.example.corp"),
        (examples.join("lab-scope.toml"), "DC01.MILLENNIUM.CORP"),
    ] {
        let mut in_scope = sandbox.inad();
        in_scope
            .args(["--domain", "lab.corp", "--dc", dc, "--scope"])
            .arg(&shipped)
            .args(["--users", "--dry-run"])
            .assert()
            .success();
        let mut out_of_scope = sandbox.inad();
        out_of_scope
            .args([
                "--domain",
                "lab.corp",
                "--dc",
                "other.example.corp",
                "--scope",
            ])
            .arg(&shipped)
            .args(["--users", "--dry-run"])
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains("out of scope"));
    }
    assert!(sandbox.names_in(&sandbox.output).is_empty());
    assert!(sandbox.names_in(&sandbox.cwd).is_empty());
}

#[test]
fn missing_credentials_are_rejected_before_any_session() {
    let sandbox = Sandbox::new();
    sandbox
        .inad()
        .args(["--domain", "LAB.CORP", "--users", "--output"])
        .arg(&sandbox.output)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("--password-prompt"));
    assert!(
        !sandbox.config.join("inad.db").exists(),
        "no session is recorded"
    );
    assert!(sandbox.names_in(&sandbox.output).is_empty());
}

// ━━ Failure is reported as failure ━━

#[test]
fn refused_connection_is_a_failed_archive_with_the_stage() {
    no_stale_workspaces();
    let sandbox = Sandbox::new();
    // Nothing listens on this port.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    sandbox
        .inad()
        .args([
            "--domain",
            "lab.corp",
            "--dc",
            "127.0.0.1",
            "--dc-ip",
            "127.0.0.1",
            "--retries",
            "0",
        ])
        .arg("--port")
        .arg(port.to_string())
        .args([
            "--use-ldap",
            "-u",
            "operator@lab.corp",
            "--password",
            PASSWORD,
        ])
        .args(["--users", "--groups", "--full-session", "--output"])
        .arg(&sandbox.output)
        .assert()
        .code(1)
        .stdout(predicate::str::contains("status: failed"))
        .stderr(predicate::str::contains("tcp-connect"));
    let archive = sandbox.the_archive();
    assert_eq!(
        sandbox.names_in(&sandbox.output).len(),
        1,
        "no staging or side files"
    );

    let session = json_entry(&archive, "metadata/session.json");
    assert_eq!(session["status"], "failed");
    assert_eq!(session["exit_code"], 1);
    let status = json_entry(&archive, "metadata/collection-status.json");
    assert_eq!(status["status"], "failed");
    for name in ["users", "groups"] {
        let module = module(&status, name);
        assert_eq!(module["status"], "failed", "{name}");
        assert_eq!(module["error"]["stage"], "tcp-connect", "{name}");
        assert!(module["error"]["message"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1"));
        assert!(!module["error"]["hint"].as_str().unwrap().is_empty());
    }
    // The required structure is there even when nothing was collected.
    for required in [
        "manifest.json",
        "metadata/target.json",
        "logs/collection.log",
        "reports/report.json",
        "reports/report.md",
        "reports/report.html",
    ] {
        assert!(
            entries(&archive).contains(&required.to_string()),
            "{required} missing"
        );
    }
    let report = json_entry(&archive, "reports/report.json");
    assert_eq!(report["summary"]["status"], "failed");
    assert_eq!(report["summary"]["modules_failed"], 2);
    assert_eq!(
        report["findings"].as_array().unwrap().len(),
        0,
        "nothing is invented"
    );

    // The session database knows the outcome.
    sandbox
        .inad()
        .args(["session", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("failed"));
    no_stale_workspaces();
}

#[test]
fn an_out_of_scope_controller_is_refused_without_an_archive() {
    let sandbox = Sandbox::new();
    sandbox
        .inad()
        .args([
            "--domain",
            "lab.corp",
            "--dc",
            "dc01.lab.corp",
            "--allowlist",
            "dc02.lab.corp",
            "--users",
            "--output",
        ])
        .arg(&sandbox.output)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("out of scope"));
    assert!(sandbox.names_in(&sandbox.output).is_empty());
}

// ━━ A complete collection ━━

#[test]
fn end_to_end_collection_against_the_mock_directory() {
    let mock = Mock::new();
    let (sandbox, archive, code) = collect_against_mock(
        &mock,
        &[
            "--analyze",
            "--attack-paths",
            "--kerberos",
            "--bloodhound",
            "--export",
        ],
    );
    assert_eq!(code, 0, "every requested module succeeded");
    assert!(
        archive
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("INAD-Session-LAB_CORP-"),
        "{}",
        archive.display()
    );
    assert_eq!(
        sandbox.names_in(&sandbox.output).len(),
        1,
        "exactly one archive, nothing else"
    );
    assert!(
        sandbox.names_in(&sandbox.cwd).is_empty(),
        "nothing is written to the working directory"
    );

    let names = entries(&archive);
    for required in [
        "manifest.json",
        "metadata/session.json",
        "metadata/target.json",
        "metadata/collection-status.json",
        "logs/collection.log",
        "reports/report.json",
        "reports/report.md",
        "reports/report.html",
        "data/users.json",
        "data/groups.json",
        "data/computers.json",
        "data/domains.json",
        "data/meta.json",
        "data/acl_summary.json",
        "data/kerberos.json",
        "data/findings.json",
        "data/relationships.json",
        "data/attack_paths.json",
        "data/rootdse.json",
        "bloodhound/users.json",
        "bloodhound/groups.json",
        "bloodhound/computers.json",
        "bloodhound/domains.json",
        "exports/users.csv",
    ] {
        assert!(
            names.contains(&required.to_string()),
            "{required} missing from {names:?}"
        );
    }
    // Only files that were actually produced: no placeholders for modules
    // that were not requested or have no data.
    for absent in [
        "data/adcs.json",
        "data/ous.json",
        "reports/report.txt",
        "data/smb.json",
    ] {
        assert!(
            !names.contains(&absent.to_string()),
            "{absent} must not exist"
        );
    }

    let session = json_entry(&archive, "metadata/session.json");
    assert_eq!(session["status"], "completed");
    assert_eq!(session["exit_code"], 0);
    assert_eq!(session["read_only"], true);
    assert_eq!(session["inad_version"], env!("CARGO_PKG_VERSION"));
    let status = json_entry(&archive, "metadata/collection-status.json");
    for name in [
        "ldap",
        "users",
        "groups",
        "computers",
        "acl",
        "kerberos",
        "analyze",
        "attack-paths",
        "bloodhound",
    ] {
        assert_eq!(
            module(&status, name)["status"],
            "succeeded",
            "{name}: {}",
            status["modules"]
        );
    }
    assert_eq!(module(&status, "users")["objects"], mock_ldap::USER_COUNT);
    assert_eq!(
        module(&status, "computers")["objects"],
        mock_ldap::COMPUTER_COUNT
    );
    assert_eq!(module(&status, "groups")["objects"], mock_ldap::GROUP_COUNT);

    let users: Value = serde_json::from_slice(&entry(&archive, "data/users.json")).unwrap();
    assert_eq!(users["count"], mock_ldap::USER_COUNT);
    assert_eq!(users["data"][0]["object_identifier"], "S-1-5-21-1-2-3-1100");
    let by_name = |name: &str| {
        users["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["sam_account_name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("no user {name}"))
    };
    assert_eq!(
        by_name("old_admin")["when_created"],
        mock_ldap::DOMAIN_CREATED_UNIX
    );
    assert_eq!(by_name("svc_backup")["trusted_to_auth"], true);
    // Constrained delegation with protocol transition is not unconstrained.
    assert_eq!(by_name("svc_backup")["unconstrained_delegation"], false);
    assert_eq!(by_name("svc_cifs")["unconstrained_delegation"], true);
    assert_eq!(by_name("svc_web")["unconstrained_delegation"], false);
    assert_eq!(
        by_name("svc_web")["allowed_to_delegate_to"],
        serde_json::json!(["http/app01.lab.corp"])
    );
    let computers: Value = serde_json::from_slice(&entry(&archive, "data/computers.json")).unwrap();
    assert_eq!(computers["count"], mock_ldap::COMPUTER_COUNT);
    let dc = computers["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["sam_account_name"] == "DC01$")
        .cloned()
        .unwrap_or_else(|| panic!("no DC01$: {}", computers["data"][1]));
    assert_eq!(dc["is_dc"], true);
    assert_eq!(dc["object_identifier"], "S-1-5-21-1-2-3-1000");

    let target = json_entry(&archive, "metadata/target.json");
    assert_eq!(target["domain"], "LAB.CORP");
    assert_eq!(target["base_dn"], "DC=lab,DC=corp");
    assert_eq!(target["transport"], "plain");
    assert_eq!(target["authentication"]["method"], "simple-bind");
    assert_eq!(target["authentication"]["username"], "operator@lab.corp");
    assert_eq!(target["authentication"]["credential_source"], "inline");
    // A plaintext session is called out in the report.
    let report = json_entry(&archive, "reports/report.json");
    assert!(
        report["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.as_str().unwrap().contains("not encrypted")),
        "{}",
        report["limitations"]
    );

    // BloodHound CE files: format 6, one type per file, real counts.
    for (file, kind, count) in [
        ("bloodhound/users.json", "users", mock_ldap::USER_COUNT),
        ("bloodhound/groups.json", "groups", mock_ldap::GROUP_COUNT),
        (
            "bloodhound/computers.json",
            "computers",
            mock_ldap::COMPUTER_COUNT,
        ),
        ("bloodhound/domains.json", "domains", 1),
    ] {
        let value: Value = serde_json::from_slice(&entry(&archive, file)).unwrap();
        assert_eq!(value["meta"]["type"], kind, "{file}");
        assert_eq!(value["meta"]["version"], 6, "{file}");
        assert_eq!(value["meta"]["count"], count, "{file}");
        assert_eq!(value["data"].as_array().unwrap().len(), count, "{file}");
    }

    // The manifest lists every other file with its size and digest, and the
    // password appears nowhere.
    use sha2::{Digest, Sha256};
    let manifest = json_entry(&archive, "manifest.json");
    let contents = every_entry(&archive);
    let others = contents
        .iter()
        .filter(|(name, _)| name != "manifest.json")
        .count();
    assert_eq!(manifest["files"].as_array().unwrap().len(), others);
    for (name, bytes) in &contents {
        if name == "manifest.json" {
            continue;
        }
        let listed = manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["path"] == *name)
            .unwrap_or_else(|| panic!("{name} is not in the manifest"));
        assert_eq!(
            listed["sha256"],
            format!("{:x}", Sha256::digest(bytes)),
            "{name}"
        );
        assert_eq!(listed["size"], bytes.len() as u64, "{name}");
        assert!(
            !String::from_utf8_lossy(bytes).contains(PASSWORD),
            "{name} leaks the password"
        );
        if name.ends_with(".json") {
            serde_json::from_slice::<Value>(bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
    let log = String::from_utf8(entry(&archive, "logs/collection.log")).unwrap();
    assert!(log.contains("--password [REDACTED]"), "{log}");
    assert!(log.contains("module succeeded"), "{log}");

    // The mock saw the bind the target metadata describes.
    assert_eq!(mock.seen().bind_password.as_deref(), Some(PASSWORD));
    no_stale_workspaces();
}

#[test]
fn every_module_against_the_mock_directory() {
    // `--all` runs every implemented module: policy, containers, trusts,
    // certificate services and the access-control analysis.
    let mock = Mock::new();
    let (sandbox, archive, code) =
        collect_against_mock(&mock, &["--all", "--bloodhound", "--export"]);
    let status = json_entry(&archive, "metadata/collection-status.json");
    // The one part that cannot succeed here is DNS: no server serves the mock
    // domain. The controller was given explicitly, so every other module runs
    // to the end. What DNS reports depends on the host. A server that answers
    // (even negatively) gives the discovery module a result; where no server
    // can be queried the module could not run and is failed with the reason.
    // Either way the outcome is in the archive; the session says so instead
    // of reporting success.
    assert_eq!(code, 2, "{}", status["modules"]);
    let dns = module(&status, "dns");
    assert_eq!(dns["status"], "failed");
    assert_eq!(dns["error"]["stage"], "dns");
    assert!(
        dns["error"]["hint"]
            .as_str()
            .unwrap_or_default()
            .contains("--nameserver"),
        "{}",
        dns
    );
    let names = entries(&archive);
    // A check by hand (an ingestion into BloodHound CE, for example) can
    // keep this archive.
    if let Ok(dir) = std::env::var("INAD_TEST_COPY_ARCHIVE_TO") {
        fs::copy(&archive, Path::new(&dir).join(archive.file_name().unwrap()))
            .expect("copy the archive");
    }
    let discovery = module(&status, "discovery");
    let has_result = names.contains(&"data/discovery.json".to_string());
    match discovery["status"].as_str().unwrap_or_default() {
        // The server answered, and it has no service record for the domain:
        // the module ran, found nothing, and says so.
        "succeeded" => {
            assert_eq!(discovery["objects"], 0, "{discovery}");
            assert!(has_result, "{names:?}");
            let found: Value =
                serde_json::from_slice(&entry(&archive, "data/discovery.json")).unwrap();
            assert!(!found["lookups"].as_array().unwrap().is_empty());
        }
        // No server could be queried: failed, with the reason. Never an
        // empty success.
        "failed" => {
            assert_eq!(discovery["error"]["stage"], "dns", "{discovery}");
            assert!(
                !discovery["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .is_empty(),
                "{discovery}"
            );
            assert!(!has_result, "{names:?}");
        }
        other => panic!("discovery is {other}: {discovery}"),
    }
    for module in status["modules"].as_array().unwrap() {
        let name = module["module"].as_str().unwrap();
        if !matches!(name, "dns" | "discovery") && module["status"] != "not-requested" {
            assert_eq!(module["status"], "succeeded", "{name}: {module}");
        }
    }
    let session = json_entry(&archive, "metadata/session.json");
    assert_eq!(session["status"], "partial");
    assert_eq!(session["exit_code"], 2);
    let failed = status["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["status"] == "failed")
        .count();
    assert!((1..=2).contains(&failed), "{status}");
    let report = json_entry(&archive, "reports/report.json");
    assert_eq!(report["summary"]["modules_failed"], failed as u64);
    assert_eq!(
        sandbox.names_in(&sandbox.output).len(),
        1,
        "still one archive"
    );
    assert!(
        sandbox.names_in(&sandbox.cwd).is_empty(),
        "nothing in the working directory"
    );

    let ran: Vec<&str> = status["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["status"] != "not-requested")
        .map(|m| m["module"].as_str().unwrap())
        .collect();
    for name in [
        "ldap",
        "schema",
        "users",
        "groups",
        "computers",
        "acl",
        "kerberos",
        "adcs",
        "ous",
        "containers",
        "gpo",
        "trusts",
    ] {
        assert!(ran.contains(&name), "{name} did not run: {ran:?}");
    }
    assert!(
        !ran.contains(&"rpc") && !ran.contains(&"shares"),
        "--all never includes a module without an implementation: {ran:?}"
    );

    for (file, objects) in [
        ("data/ous.json", mock_ldap::OU_COUNT),
        ("data/gpos.json", mock_ldap::GPO_COUNT),
        ("data/containers.json", mock_ldap::CONTAINER_COUNT),
        ("data/trusts.json", mock_ldap::TRUST_COUNT),
    ] {
        assert!(
            names.contains(&file.to_string()),
            "{file} missing from {names:?}"
        );
        let value: Value = serde_json::from_slice(&entry(&archive, file)).unwrap();
        assert_eq!(value["count"].as_u64().unwrap(), objects as u64, "{file}");
        assert_eq!(value["data"].as_array().unwrap().len(), objects, "{file}");
    }
    // Certificate services: the authority, the eight templates, and which
    // templates the authority issues (by common name).
    let cas: Value = serde_json::from_slice(&entry(&archive, "data/cas.json")).unwrap();
    assert_eq!(cas["data"][0]["ca_name"], mock_ldap::CA_NAME);
    assert_eq!(
        cas["data"][0]["certificate_templates"]
            .as_array()
            .unwrap()
            .len(),
        mock_ldap::CA_TEMPLATES.len()
    );
    let templates: Value = serde_json::from_slice(&entry(&archive, "data/templates.json")).unwrap();
    assert_eq!(templates["count"], 8);
    let issued: Vec<&str> = templates["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["enabled"] == true)
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(issued.len(), mock_ldap::CA_TEMPLATES.len());

    // BloodHound CE files for every structural object type.
    for (file, kind, count) in [
        ("bloodhound/ous.json", "ous", mock_ldap::OU_COUNT),
        ("bloodhound/gpos.json", "gpos", mock_ldap::GPO_COUNT),
        (
            "bloodhound/containers.json",
            "containers",
            mock_ldap::CONTAINER_COUNT,
        ),
        ("bloodhound/enterprisecas.json", "enterprisecas", 1),
        ("bloodhound/certtemplates.json", "certtemplates", 8),
    ] {
        let value: Value = serde_json::from_slice(&entry(&archive, file))
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(value["meta"]["type"], kind, "{file}");
        assert_eq!(value["meta"]["version"], 6, "{file}");
        assert_eq!(
            value["meta"]["count"].as_u64().unwrap(),
            count as u64,
            "{file}"
        );
        assert_eq!(value["data"].as_array().unwrap().len(), count, "{file}");
    }
    // Only certificates the authority issues are "enabled" in the export.
    let templates: Value =
        serde_json::from_slice(&entry(&archive, "bloodhound/certtemplates.json")).unwrap();
    assert_eq!(
        templates["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["Properties"]["enabled"] == true)
            .count(),
        mock_ldap::CA_TEMPLATES.len()
    );

    // The findings come from the planted exposures, and the password is
    // nowhere in the archive.
    let findings: Value = serde_json::from_slice(&entry(&archive, "data/findings.json")).unwrap();
    let ids: Vec<&str> = findings
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    for id in [
        "ACL-01",
        "ADCS-01",
        "ADCS-04",
        "ADCS-05",
        "ADCS-09",
        "AUTH-01",
        "DELEG-01",
        "DELEG-03",
        "GPO-01",
        "POLICY-02",
    ] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
    for (name, bytes) in every_entry(&archive) {
        assert!(
            !String::from_utf8_lossy(&bytes).contains(PASSWORD),
            "{name} leaks the password"
        );
    }
    no_stale_workspaces();
}

#[test]
fn discovery_that_cannot_run_is_failed_not_empty() {
    // DNS cannot be used at all here (a name server that is not an address).
    // The discovery module did not run to a result, so it is failed with the
    // reason, although a controller was given; the collection goes on with
    // that controller and its results are kept.
    let mock = Mock::new();
    let (_sandbox, archive, code) =
        collect_against_mock(&mock, &["--discovery", "--nameserver", "not.an.ip"]);
    let status = json_entry(&archive, "metadata/collection-status.json");
    assert_eq!(code, 2, "{}", status["modules"]);
    let discovery = module(&status, "discovery");
    assert_eq!(discovery["status"], "failed", "{discovery}");
    assert_eq!(discovery["error"]["stage"], "dns");
    assert!(
        discovery["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("not.an.ip"),
        "{discovery}"
    );
    // The DNS assessment was not asked for, so it is not in the status.
    assert!(
        !status["modules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["module"] == "dns"),
        "{}",
        status["modules"]
    );
    for name in ["users", "groups", "computers"] {
        assert_eq!(
            module(&status, name)["status"],
            "succeeded",
            "{}",
            module(&status, name)
        );
    }
    assert!(
        !entries(&archive).contains(&"data/discovery.json".to_string()),
        "no result was produced, so none is written"
    );
    let session = json_entry(&archive, "metadata/session.json");
    assert_eq!(session["status"], "partial");
    assert_eq!(session["exit_code"], 2);
    no_stale_workspaces();
}

#[test]
fn not_implemented_modules_make_the_session_partial() {
    let mock = Mock::new();
    let (_sandbox, archive, code) = collect_against_mock(&mock, &["--rpc", "--shares"]);
    assert_eq!(
        code, 2,
        "the archive was written, but a requested module did not run"
    );
    let session = json_entry(&archive, "metadata/session.json");
    assert_eq!(session["status"], "partial");
    assert_eq!(session["exit_code"], 2);
    let status = json_entry(&archive, "metadata/collection-status.json");
    for name in ["rpc", "shares"] {
        assert_eq!(module(&status, name)["status"], "not-implemented", "{name}");
        assert_eq!(module(&status, name)["error"]["stage"], "not-implemented");
    }
    assert_eq!(module(&status, "users")["status"], "succeeded");
    let report = json_entry(&archive, "reports/report.json");
    assert_eq!(report["summary"]["modules_not_implemented"], 2);
    assert!(report["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap().contains("rpc")));
    no_stale_workspaces();
}

// ━━ Session commands ━━

#[test]
fn session_commands_work_on_the_archive() {
    let mock = Mock::new();
    let (sandbox, archive, _) = collect_against_mock(&mock, &["--analyze"]);
    let path = archive.display().to_string();
    let id = json_entry(&archive, "metadata/session.json")["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    sandbox
        .inad()
        .args(["session", "validate", &path])
        .assert()
        .success()
        .stdout(predicate::str::contains("intact"))
        .stdout(predicate::str::contains("sha256"));
    let output = sandbox
        .inad()
        .args(["session", "validate", "--format", "json", &path])
        .output()
        .unwrap();
    let verification: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verification["intact"], true);
    assert!(verification["problems"].as_array().unwrap().is_empty());

    sandbox
        .inad()
        .args(["session", "show", &id])
        .assert()
        .success()
        .stdout(predicate::str::contains("completed"))
        .stdout(predicate::str::contains("intact"));
    sandbox
        .inad()
        .args(["session", "compare", &path, &path])
        .assert()
        .success()
        .stdout(predicate::str::contains("count changes: 0"));

    let output = sandbox
        .inad()
        .args(["analyze", "--input", &path])
        .output()
        .unwrap();
    assert!(output.status.success());
    let analysis: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(analysis["findings"].is_array());
    assert!(analysis["data_files"].as_array().unwrap().len() > 5);
    let output = sandbox
        .inad()
        .args(["analyze", "--input", &path, "--attack-paths"])
        .output()
        .unwrap();
    let analysis: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(analysis["attack_paths"].is_array());
    assert!(
        analysis.get("findings").is_none(),
        "only what was asked for"
    );
    assert!(
        sandbox.names_in(&sandbox.cwd).is_empty(),
        "analyze writes nothing"
    );

    let output = sandbox
        .inad()
        .args(["export", "--input", &path, "--stdout", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let exported: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        exported["users"].as_array().unwrap().len(),
        mock_ldap::USER_COUNT
    );
    assert_eq!(exported["domain"], "LAB.CORP");
    sandbox
        .inad()
        .args(["export", "--input", &path, "--stdout", "--format", "csv"])
        .assert()
        .success()
        .stdout(predicate::str::contains("# table: users"))
        .stdout(predicate::str::contains("user0"));
    sandbox
        .inad()
        .args(["export", "--input", &path, "--stdout", "--format", "txt"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "== users ({} rows)",
            mock_ldap::USER_COUNT
        )));

    // Reports on stdout in every text format; nothing is written.
    for (format, needle) in [
        ("markdown", "# inAD assessment report"),
        ("txt", "inAD assessment report"),
        ("html", "<!DOCTYPE html>"),
        ("json", "\"tool\": \"inAD\""),
    ] {
        sandbox
            .inad()
            .args(["report", "--input", &path, "--stdout", "--format", format])
            .assert()
            .success()
            .stdout(predicate::str::contains(needle));
    }
    assert!(
        sandbox.names_in(&sandbox.cwd).is_empty(),
        "stdout output writes no file"
    );
    assert_eq!(
        sandbox.names_in(&sandbox.output).len(),
        1,
        "the source archive is untouched"
    );

    // Derived archives: every file of the source plus the new output.
    sandbox
        .inad()
        .args(["export", "--input", &path, "--format", "csv"])
        .assert()
        .success()
        .stdout(predicate::str::contains("inAD-Export-LAB_CORP-"));
    let exported = sandbox
        .cwd
        .join(format!("inAD-Export-LAB_CORP-{}.zip", &id[..8]));
    assert!(exported.is_file(), "{}", exported.display());
    let source_entries = entries(&archive);
    let derived = entries(&exported);
    // Every file of the source, plus the inventory tables and nothing else.
    let added: Vec<&String> = derived
        .iter()
        .filter(|e| !source_entries.contains(e))
        .collect();
    assert!(
        source_entries.iter().all(|e| derived.contains(e)),
        "the export keeps the session intact"
    );
    assert!(
        added
            .iter()
            .all(|e| e.starts_with("exports/") && e.ends_with(".csv")),
        "{added:?}"
    );
    assert_eq!(derived.len(), source_entries.len() + added.len());
    assert_eq!(added.len(), 6, "{added:?}");
    sandbox
        .inad()
        .arg("session")
        .arg("validate")
        .arg(&exported)
        .assert()
        .success()
        .stdout(predicate::str::contains("intact"));

    fs::remove_file(&exported).unwrap();
    sandbox
        .inad()
        .args(["report", "--input", &path, "--session", &id])
        .assert()
        .success()
        .stdout(predicate::str::contains("inAD-Report-LAB_CORP-"));
    let reported = sandbox
        .cwd
        .join(format!("inAD-Report-LAB_CORP-{}.zip", &id[..8]));
    assert!(reported.is_file());
    let report = json_entry(&reported, "reports/report.json");
    assert!(report["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap().contains("regenerated")));

    // Extracting is explicit, and never overwrites.
    let target = sandbox.cwd.join("extracted");
    sandbox
        .inad()
        .args(["session", "export", &path, "--to"])
        .arg(&target)
        .assert()
        .success()
        .stdout(predicate::str::contains("extracted"));
    assert!(target.join("manifest.json").is_file());
    let count_before = walk_count(&target);
    sandbox
        .inad()
        .args(["session", "export", &path, "--to"])
        .arg(&target)
        .assert()
        .failure()
        .code(1);
    assert_eq!(
        walk_count(&target),
        count_before,
        "existing files are never overwritten"
    );
    no_stale_workspaces();
}

fn walk_count(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| {
            let path = e.path();
            if path.is_dir() {
                walk_count(&path)
            } else {
                1
            }
        })
        .sum()
}

#[test]
fn tampered_archive_is_refused() {
    let mock = Mock::new();
    let (sandbox, archive, _) = collect_against_mock(&mock, &[]);
    let tampered = sandbox.cwd.join("tampered.zip");
    let mut bytes = fs::read(&archive).unwrap();
    // Flip a byte inside the compressed data of an entry.
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    fs::write(&tampered, &bytes).unwrap();
    let path = tampered.display().to_string();
    let validate = sandbox
        .inad()
        .args(["session", "validate", &path])
        .output()
        .unwrap();
    assert_eq!(validate.status.code(), Some(1), "validation fails");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&validate.stdout),
        String::from_utf8_lossy(&validate.stderr)
    );
    assert!(
        text.contains("NOT intact") || text.contains("error"),
        "{text}"
    );
    sandbox
        .inad()
        .args(["analyze", "--input", &path])
        .assert()
        .failure()
        .code(1);
    assert_eq!(
        sandbox.names_in(&sandbox.output).len(),
        1,
        "the original is untouched"
    );
}

#[test]
fn reopened_session_rebuilds_the_analysis_into_a_new_archive() {
    let mock = Mock::new();
    let (sandbox, archive, code) = collect_against_mock(&mock, &[]);
    assert_eq!(code, 0);
    assert!(!entries(&archive).contains(&"data/findings.json".to_string()));
    let source = archive.display().to_string();
    let mut command = sandbox.inad();
    command
        .args([
            "--session",
            &source,
            "--analyze",
            "--attack-paths",
            "--bloodhound",
            "--output",
        ])
        .arg(&sandbox.output);
    command.assert().success().code(0);
    let names = sandbox.names_in(&sandbox.output);
    assert_eq!(names.len(), 2, "{names:?}");
    let source_name = archive.file_name().unwrap().to_str().unwrap().to_string();
    let newest = names
        .iter()
        .find(|n| **n != source_name)
        .unwrap_or_else(|| panic!("{names:?}"));
    let derived = sandbox.output.join(newest);
    let names = entries(&derived);
    assert!(names.contains(&"data/findings.json".to_string()));
    assert!(names.contains(&"data/attack_paths.json".to_string()));
    assert!(
        names.contains(&"data/users.json".to_string()),
        "the collected data travels along"
    );
    let session = json_entry(&derived, "metadata/session.json");
    assert_eq!(session["status"], "completed");
    assert!(session["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n.as_str().unwrap().contains("re-opened from")));
    sandbox
        .inad()
        .arg("session")
        .arg("validate")
        .arg(&derived)
        .assert()
        .success()
        .stdout(predicate::str::contains("intact"));
    // The source archive is untouched.
    assert!(!entries(&archive).contains(&"data/findings.json".to_string()));
    no_stale_workspaces();
}

// ━━ Interrupt ━━

#[test]
fn interrupt_writes_an_archive_and_exits_130() {
    no_stale_workspaces();
    let mock = Mock::with(|mock| mock.stall_first_search = true);
    let port = mock_ldap::start(mock);
    let sandbox = Sandbox::new();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_inad"))
        .args([
            "--domain",
            "lab.corp",
            "--dc",
            "127.0.0.1",
            "--dc-ip",
            "127.0.0.1",
        ])
        .arg("--port")
        .arg(port.to_string())
        .args([
            "--use-ldap",
            "-u",
            "operator@lab.corp",
            "--password",
            PASSWORD,
        ])
        .args(["--users", "--groups", "--full-session", "--output"])
        .arg(&sandbox.output)
        .env("INAD_CONFIG_DIR", &sandbox.config)
        .current_dir(&sandbox.cwd)
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the run waits on the directory"
    );
    // SAFETY: the signal goes to the child inad process only.
    let signalled = std::time::Instant::now();
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGINT);
    }
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(130), "interrupted runs exit with 130");
    // The server says nothing for 20 seconds and the operation timeout is
    // 30: the interrupt ends the wait itself.
    let waited = signalled.elapsed();
    assert!(
        waited < std::time::Duration::from_secs(5),
        "Ctrl+C must not wait for the operation in progress: {waited:?}"
    );
    let archive = sandbox.the_archive();
    let session = json_entry(&archive, "metadata/session.json");
    assert_eq!(session["exit_code"], 130);
    assert!(
        session["status"] == "failed" || session["status"] == "partial",
        "{}",
        session["status"]
    );
    assert!(
        session["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap().contains("interrupted")),
        "{session}"
    );
    let collection = json_entry(&archive, "metadata/collection-status.json");
    assert_eq!(
        module(&collection, "users")["status"],
        "failed",
        "nothing was collected"
    );
    // Reported as interrupted, in the module that was running and in the
    // ones that never started.
    assert_eq!(
        module(&collection, "users")["error"]["stage"],
        "interrupted"
    );
    assert_eq!(
        module(&collection, "groups")["error"]["stage"],
        "interrupted"
    );
    sandbox
        .inad()
        .arg("session")
        .arg("validate")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("intact"));
    no_stale_workspaces();
}

// ━━ doctor ━━

#[test]
fn doctor_offline_reports_the_local_environment() {
    let sandbox = Sandbox::new();
    sandbox
        .inad()
        .args(["doctor", "--offline", "--output"])
        .arg(&sandbox.output)
        .assert()
        .success()
        .stdout(predicate::str::contains("skipped: --offline"))
        .stdout(predicate::str::contains("config directory"))
        .stdout(predicate::str::contains("session database"));
    let output = sandbox
        .inad()
        .args(["doctor", "--offline", "--format", "json", "--output"])
        .arg(&sandbox.output)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    assert!(report["checks"].as_array().unwrap().len() >= 5);
    assert!(
        sandbox.names_in(&sandbox.output).is_empty(),
        "doctor writes no file"
    );
    assert!(sandbox.names_in(&sandbox.cwd).is_empty());
    no_stale_workspaces();
}

// ━━ profiles ━━

#[test]
fn profile_lifecycle() {
    let sandbox = Sandbox::new();
    sandbox
        .inad()
        .args([
            "profile",
            "create",
            "lab",
            "--domain",
            "lab.corp",
            "--username",
            "operator@lab.corp",
            "--use-ldap",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("saved"))
        .stdout(predicate::str::contains("never contain a password"));
    sandbox
        .inad()
        .args(["profile", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("lab.corp"));
    let shown = sandbox
        .inad()
        .args(["profile", "show", "lab"])
        .output()
        .unwrap();
    let shown = String::from_utf8(shown.stdout).unwrap();
    assert!(
        shown.contains("lab.corp") && !shown.contains("password"),
        "{shown}"
    );
    sandbox
        .inad()
        .args(["profile", "create", "empty"])
        .assert()
        .failure()
        .code(1);
    sandbox
        .inad()
        .args(["profile", "delete", "lab"])
        .assert()
        .success();
    sandbox
        .inad()
        .args(["profile", "show", "lab"])
        .assert()
        .failure()
        .code(1);
}

// ━━ BloodHound CE ingest ━━

/// A sandbox and the flags every run against the mock directory needs: the
/// plaintext port of the mock, forced with `--use-ldap --port`.
fn mock_sandbox(mock: &std::sync::Arc<Mock>) -> (Sandbox, Vec<String>) {
    no_stale_workspaces();
    let sandbox = Sandbox::new();
    let port = mock_ldap::start(mock.clone());
    let common = vec![
        "--domain".to_string(),
        "lab.corp".to_string(),
        "--dc".to_string(),
        "127.0.0.1".to_string(),
        "--dc-ip".to_string(),
        "127.0.0.1".to_string(),
        "--port".to_string(),
        port.to_string(),
        "--use-ldap".to_string(),
        "-u".to_string(),
        "operator@lab.corp".to_string(),
        "--password".to_string(),
        PASSWORD.to_string(),
        "--output".to_string(),
        sandbox.output.display().to_string(),
    ];
    (sandbox, common)
}

/// The one ZIP of a directory, and that it is the only file there.
fn the_zip(dir: &Path) -> PathBuf {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names.len(),
        1,
        "exactly one file is written in {}: {names:?}",
        dir.display()
    );
    let zip = dir.join(&names[0]);
    assert!(names[0].ends_with(".zip"), "{names:?}");
    zip
}

fn sorted_ce_files() -> Vec<String> {
    let mut files: Vec<String> = CE_FILES.iter().map(|f| f.to_string()).collect();
    files.sort();
    files
}

/// Assert the ZIP holds the nine CE files at its root and nothing else, as
/// BloodHound CE's File Ingest takes it, with real counts from the mock.
fn assert_ingest_zip(zip: &Path) {
    let mut names = entries(zip);
    names.sort();
    assert_eq!(names, sorted_ce_files(), "the CE files, and nothing else");
    for file in CE_FILES {
        let value = json_entry(zip, file);
        assert_eq!(value["meta"]["version"], 6, "{file}");
        assert_eq!(
            value["meta"]["type"],
            file.trim_end_matches(".json"),
            "{file}"
        );
        let count = value["meta"]["count"].as_u64().unwrap() as usize;
        assert_eq!(value["data"].as_array().unwrap().len(), count, "{file}");
    }
    assert_eq!(
        json_entry(zip, "users.json")["meta"]["count"],
        mock_ldap::USER_COUNT
    );
    assert_eq!(
        json_entry(zip, "groups.json")["meta"]["count"],
        mock_ldap::GROUP_COUNT
    );
    assert_eq!(
        json_entry(zip, "computers.json")["meta"]["count"],
        mock_ldap::COMPUTER_COUNT
    );
    assert_eq!(
        json_entry(zip, "ous.json")["meta"]["count"],
        mock_ldap::OU_COUNT
    );
    assert_eq!(
        json_entry(zip, "domains.json")["data"][0]["Properties"]["name"],
        "LAB.CORP"
    );
    // LAPS is collected with the computers: the two mock machines that use
    // it are marked, and a LAPS reader is an edge CE understands.
    let computers = json_entry(zip, "computers.json");
    let laps: Vec<&str> = computers["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["Properties"]["haslaps"] == true)
        .filter_map(|c| c["Properties"]["name"].as_str())
        .collect();
    assert_eq!(laps.len(), 2, "WEB01 and SQL01 use LAPS: {laps:?}");
    assert!(
        laps.iter()
            .all(|n| n.starts_with("WEB01") || n.starts_with("SQL01")),
        "{laps:?}"
    );
    assert!(
        serde_json::to_string(&computers)
            .unwrap()
            .contains("ReadLAPSPassword"),
        "a LAPS reader is an edge"
    );
    for (name, bytes) in every_entry(zip) {
        assert!(
            !String::from_utf8_lossy(&bytes).contains(PASSWORD),
            "{name} leaks the password"
        );
    }
}

#[test]
fn a_plain_collection_writes_the_ingest_zip_and_nothing_else() {
    // The default: no module flag, no output flag.
    let mock = Mock::new();
    let (sandbox, common) = mock_sandbox(&mock);
    let output = sandbox.inad().args(&common).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );

    // One file, named by convention; nothing in the working directory.
    let zip = the_zip(&sandbox.output);
    let name = zip.file_name().unwrap().to_str().unwrap().to_string();
    assert!(name.starts_with("inAD-BloodHound-LAB_CORP-"), "{name}");
    assert!(name.ends_with(".zip"), "{name}");
    assert!(sandbox.names_in(&sandbox.cwd).is_empty());
    assert_ingest_zip(&zip);

    // The summary names the package, its digest and what to do with it.
    for word in [
        "status: completed",
        "exit code: 0",
        "BloodHound CE:",
        &name,
        "9 files",
        "sha256",
        "users.json",
        "File Ingest",
    ] {
        assert!(
            stdout.contains(word),
            "{word} is missing from the summary:\n{stdout}"
        );
    }

    // The session is recorded, without a session archive.
    let id = stdout
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_string();
    sandbox
        .inad()
        .args(["session", "show", &id])
        .assert()
        .success()
        .stdout(predicate::str::contains("completed"))
        .stdout(predicate::str::contains("ingest ZIP"))
        .stdout(predicate::str::contains(&name));
    // There is nothing to re-open: the session archive needs --full-session.
    sandbox
        .inad()
        .args(["analyze", "--input", &id])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("wrote only the ingest ZIP"))
        .stderr(predicate::str::contains("--full-session"));

    // An existing file is never written over.
    let mut named = sandbox.inad();
    named.args(&common).args(["--zip-name", "fixed.zip"]);
    let _ = named.output().unwrap();
    let again = sandbox
        .inad()
        .args(&common)
        .args(["--zip-name", "fixed.zip"])
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    assert!(stderr.contains("--zip-name"), "{stderr}");
    assert_eq!(
        sandbox.names_in(&sandbox.output).len(),
        2,
        "the first ZIP and the one under its given name"
    );
    no_stale_workspaces();
}

#[test]
fn full_session_flag_writes_the_session_archive_as_before() {
    let mock = Mock::new();
    let (sandbox, common) = mock_sandbox(&mock);
    let output = sandbox
        .inad()
        .args(&common)
        .args(["--full-session"])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let archive = the_zip(&sandbox.output);
    let name = archive.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("INAD-Session-LAB_CORP-"), "{name}");
    let names = entries(&archive);
    for required in [
        "manifest.json",
        "metadata/session.json",
        "metadata/target.json",
        "metadata/collection-status.json",
        "logs/collection.log",
        "reports/report.json",
        "reports/report.md",
        "reports/report.html",
        "data/meta.json",
        "data/users.json",
        "data/groups.json",
        "data/computers.json",
        "data/domains.json",
        "data/ous.json",
        "data/containers.json",
        "data/gpos.json",
        "data/cas.json",
        "data/templates.json",
        "data/trusts.json",
        "data/rootdse.json",
    ] {
        assert!(
            names.contains(&required.to_string()),
            "{required} missing: {names:?}"
        );
    }
    // The same CE files as the ingest ZIP, under bloodhound/.
    for file in CE_FILES {
        assert!(names.contains(&format!("bloodhound/{file}")), "{file}");
    }
    // Nothing that was not asked for.
    assert!(
        !names.iter().any(|n| n.starts_with("exports/")),
        "{names:?}"
    );
    let session = json_entry(&archive, "metadata/session.json");
    assert_eq!(session["status"], "completed");
    assert_eq!(session["exit_code"], 0);
    sandbox
        .inad()
        .arg("session")
        .arg("validate")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("intact"));
    no_stale_workspaces();
}

#[test]
fn bloodhound_subcommand_writes_only_the_ingest_zip() {
    let mock = Mock::new();
    let (sandbox, common) = mock_sandbox(&mock);
    let output = sandbox
        .inad()
        .arg("bloodhound")
        .args(&common)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let zip = the_zip(&sandbox.output);
    let name = zip.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("inAD-BloodHound-LAB_CORP-"), "{name}");
    assert!(sandbox.names_in(&sandbox.cwd).is_empty());
    assert_ingest_zip(&zip);

    // Flags of the session archive are refused by name, never ignored, and
    // nothing more is written.
    for flags in [
        vec!["--full-session"],
        vec!["--analyze"],
        vec!["--attack-paths"],
        vec!["--kerberos"],
        vec!["--acl"],
        vec!["--spns"],
        vec!["--dns"],
        vec!["--smb"],
        vec!["--export"],
        vec!["--format", "csv"],
        vec!["--all"],
    ] {
        let mut command = sandbox.inad();
        command.arg("bloodhound").args(&common).args(&flags);
        let output = command.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{flags:?}: {stderr}");
        assert!(
            stderr.contains("`inad bloodhound` writes only the ingest-ready ZIP"),
            "{flags:?}: {stderr}"
        );
        assert!(stderr.contains(flags[0]), "{flags:?}: {stderr}");
        assert!(stderr.contains("--full-session"), "{flags:?}: {stderr}");
    }
    // `--session` has its replacement named.
    let mut command = sandbox.inad();
    command
        .arg("bloodhound")
        .args(&common)
        .args(["--session", "abc"]);
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--from-session"));
    assert_eq!(sandbox.names_in(&sandbox.output).len(), 1, "still one ZIP");
    no_stale_workspaces();
}

#[test]
fn bloodhound_from_session_rebuilds_the_zip_without_the_directory() {
    let mock = Mock::new();
    let (sandbox, common) = mock_sandbox(&mock);
    let output = sandbox
        .inad()
        .args(&common)
        .args(["--full-session"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let archive = sandbox.the_archive();
    let id = json_entry(&archive, "metadata/session.json")["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let expected_name = format!("inAD-BloodHound-LAB_CORP-{}.zip", &id[..8]);
    let seen_before = mock.seen().searches.len();

    // From the archive path, into another directory: the session's own
    // BloodHound files, byte for byte.
    let ingest = sandbox.cwd.join("ingest");
    fs::create_dir(&ingest).unwrap();
    let output = sandbox
        .inad()
        .args(["bloodhound", "--from-session"])
        .arg(&archive)
        .arg("--output")
        .arg(&ingest)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    assert_eq!(sandbox.names_in(&ingest), vec![expected_name.clone()]);
    let zip = ingest.join(&expected_name);
    let mut names = entries(&zip);
    names.sort();
    assert_eq!(names, sorted_ce_files());
    for file in CE_FILES {
        assert_eq!(
            entry(&zip, file),
            entry(&archive, &format!("bloodhound/{file}")),
            "{file} differs from what the session holds"
        );
    }
    for word in [
        "BloodHound CE:",
        &expected_name,
        "9 files",
        "File Ingest",
        "sha256",
    ] {
        assert!(stdout.contains(word), "{word} is missing from:\n{stdout}");
    }

    // From the session id, into the working directory.
    let output = sandbox
        .inad()
        .args(["bloodhound", "--from-session", &id])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let written: Vec<String> = fs::read_dir(&sandbox.cwd)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(written, vec![expected_name.clone()]);

    // Never over an existing file.
    let output = sandbox
        .inad()
        .args(["bloodhound", "--from-session", &id])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("already exists"));

    // An ingest ZIP is not a session: refused, with the reason.
    let output = sandbox
        .inad()
        .args(["bloodhound", "--from-session"])
        .arg(&zip)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("already is an ingest ZIP"));

    // A file that is neither: refused before anything is written.
    let output = sandbox
        .inad()
        .args(["bloodhound", "--from-session", "no-such-session"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));

    // No domain controller was contacted: the directory saw no new request.
    assert_eq!(mock.seen().searches.len(), seen_before);
    no_stale_workspaces();
}

#[test]
fn a_failed_module_leaves_its_file_out_of_the_ingest_zip() {
    let mock = Mock::with(|mock| mock.fail_search = Some(("userAccountControl", 50)));
    let (sandbox, common) = mock_sandbox(&mock);
    let output = sandbox.inad().args(&common).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The users module was refused: the package is written with what the
    // other modules collected, and the run says which module failed.
    assert_eq!(output.status.code(), Some(2), "{stdout}\n{stderr}");
    assert!(stdout.contains("status: partial"), "{stdout}");
    assert!(stderr.contains("failed: users"), "{stderr}");
    assert!(stderr.contains("hint:"), "{stderr}");
    assert!(stderr.contains("--full-session"), "{stderr}");
    let zip = the_zip(&sandbox.output);
    // users.json is absent: nothing is invented for a module that failed.
    let names = entries(&zip);
    assert!(!names.contains(&"users.json".to_string()), "{names:?}");
    assert!(names.contains(&"groups.json".to_string()), "{names:?}");
    no_stale_workspaces();
}

// ━━ Transport detection ━━

#[test]
fn transport_detection_names_every_port_it_tried() {
    // Nothing forced, nothing listening on 127.0.0.1: the error says which
    // ports were tried and what to do.
    no_stale_workspaces();
    let sandbox = Sandbox::new();
    let output = sandbox
        .inad()
        .args([
            "--domain",
            "lab.corp",
            "--dc-ip",
            "127.0.0.1",
            "--retries",
            "0",
            "--timeout",
            "2",
            "-u",
            "operator@lab.corp",
            "--password",
            PASSWORD,
            "--output",
        ])
        .arg(&sandbox.output)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(stdout.contains("status: failed"), "{stdout}");
    assert!(stderr.contains("no ingest ZIP was written"), "{stderr}");
    assert!(stderr.contains("[tcp-connect]"), "{stderr}");
    assert!(
        stderr.contains("no LDAP port accepted a connection"),
        "{stderr}"
    );
    for label in [
        "LDAPS (636)",
        "global catalog over TLS (3269)",
        "LDAP with StartTLS (389)",
    ] {
        assert!(stderr.contains(label), "{label} is not named:\n{stderr}");
    }
    // The plaintext catalog was left out, and the hint says where to look.
    assert!(stderr.contains("was not tried"), "{stderr}");
    assert!(stderr.contains("inad doctor"), "{stderr}");
    assert!(
        sandbox.names_in(&sandbox.output).is_empty(),
        "a failed run writes no package"
    );
    assert!(sandbox.names_in(&sandbox.cwd).is_empty());
    no_stale_workspaces();
}

#[test]
fn transport_detection_binds_the_plaintext_catalog_only_without_a_password() {
    // The detection only tries the well-known ports; 3268 is one a test can
    // listen on.
    let mock = Mock::new();
    if mock_ldap::start_on(
        mock.clone(),
        std::net::SocketAddr::from(([127, 0, 0, 1], 3268)),
    )
    .is_err()
    {
        // Taken on this machine. The unit tests of the detection cover it.
        eprintln!("TCP 3268 is in use: the detection is not exercised against it here");
        return;
    }
    let sandbox = Sandbox::new();

    // Without a password the first port that answers is the plaintext global
    // catalog, after the encrypted ones.
    let output = sandbox
        .inad()
        .args([
            "--domain",
            "lab.corp",
            "--dc-ip",
            "127.0.0.1",
            "--retries",
            "0",
            "--no-pass",
            "--full-session",
            "--output",
        ])
        .arg(&sandbox.output)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let archive = sandbox.the_archive();
    let target = json_entry(&archive, "metadata/target.json");
    assert_eq!(target["transport"], "plain");
    assert_eq!(target["port"], 3268);
    assert_eq!(target["ldap_url"], "ldap://127.0.0.1:3268");
    let session = json_entry(&archive, "metadata/session.json");
    let notes = session["notes"].to_string();
    assert!(
        notes.contains("using plaintext global catalog (3268)"),
        "{notes}"
    );
    for label in [
        "LDAPS (636)",
        "global catalog over TLS (3269)",
        "LDAP with StartTLS (389)",
    ] {
        assert!(
            notes.contains(label),
            "{label} is not in the notes: {notes}"
        );
    }

    // With a password the plaintext port is never tried, and the server
    // never sees the credentials.
    let elsewhere = sandbox.cwd.join("second");
    fs::create_dir(&elsewhere).unwrap();
    let output = sandbox
        .inad()
        .args([
            "--domain",
            "lab.corp",
            "--dc-ip",
            "127.0.0.1",
            "--retries",
            "0",
            "-u",
            "operator@lab.corp",
            "--password",
            PASSWORD,
            "--output",
        ])
        .arg(&elsewhere)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("was not tried"), "{stderr}");
    assert!(stderr.contains("--use-ldap"), "{stderr}");
    assert!(sandbox.names_in(&elsewhere).is_empty());
    assert!(
        mock.seen().bind_name.is_none(),
        "the password never reached the plaintext server"
    );
    no_stale_workspaces();
}

#[test]
fn dry_run_names_the_package_and_the_transport() {
    let sandbox = Sandbox::new();
    let preview = |extra: &[&str]| {
        let mut command = sandbox.inad();
        command
            .args(["--domain", "LAB.CORP", "--dc-ip", "192.0.2.10", "--dry-run"])
            .args(extra);
        String::from_utf8(command.output().unwrap().stdout).unwrap()
    };
    let text = preview(&[]);
    assert!(text.contains("BloodHound CE ingest ZIP"), "{text}");
    assert!(
        text.contains("transport     : detected, in this order: LDAPS (636)"),
        "{text}"
    );
    // The collection of a plain run is the BloodHound one.
    for module in [
        "ldap",
        "adcs",
        "trusts",
        "gpo",
        "users",
        "groups",
        "computers",
        "ous",
        "containers",
    ] {
        assert!(
            text.contains(&format!("modules       : {module}")) || text.contains(module),
            "{module}: {text}"
        );
    }
    let text = preview(&["--full-session"]);
    assert!(text.contains("full session archive"), "{text}");
    let text = preview(&["--use-ldaps"]);
    assert!(text.contains("forced with --use-ldaps"), "{text}");
    assert!(sandbox.names_in(&sandbox.cwd).is_empty());
    assert!(
        !sandbox.config.join("inad.db").exists(),
        "no session is recorded"
    );
}
