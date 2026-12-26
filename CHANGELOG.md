# Changelog

All notable changes to inAD are documented here.

## [0.1.1] — 2026-12-27 — BloodHound CE ingest as the default output

A focused release. No new dependency; the collectors are unchanged. What
changed is how the BloodHound output is organised, what a run writes by
default, how the LDAP transport is chosen, and how the command line reads.

### Added

BloodHound CE as a subsystem of its own

- `src/bloodhound/` owns the whole ingest pipeline, one module per concern:
  - `model.rs`: the CE data model (JSON format version 6) — the record types,
    the keys CE decodes per file type, the edge kinds it has.
  - `transform.rs`: inAD's collected data becomes the nine CE files (users,
    groups, computers, domains, gpos, ous, containers, enterprisecas,
    certtemplates), checked by `validate`.
  - `ingest.rs`: packaging — a ZIP holding exactly those files, at its root,
    for CE's *File Ingest*.
  - `sink.rs`: the `BloodHoundSink` trait and its one implementation,
    `ZipSink`. The seam is there for a future `HttpIngestSink`; live upload
    is not implemented.
  - The module depends on the object model and the error type only — not on
    the report or the session.
- **The ingest ZIP is the default output.** A plain collection (no module
  flag) gathers what the nine CE files need — the domain, users, groups,
  computers, organizational units, containers, GPOs, trusts, certificate
  authorities and templates — and writes
  `inAD-BloodHound-<DOMAIN>-<id8>.zip`: the nine JSON files and nothing else.
  It is built in a temporary file, verified by reading every entry back, and
  never overwrites an existing file.
- **`inad bloodhound`**: the same ZIP by name. `inad bloodhound
  --from-session <zip|id>` rebuilds it from a saved session archive without
  contacting a domain controller: the session's own BloodHound files, byte
  for byte (rebuilt from the stored data for a session that has none).
- `--full-session`: the complete session archive, as 0.1.0 always wrote it.
  It is implied by everything whose results live only in that archive:
  `--all`, `--export`, `--format csv|txt`, `--kerberos`, `--adcs`, `--acl`,
  `--spns`, `--analyze`, `--attack-paths`, `--discovery`, `--dns`, `--smb`.

Transport detection, no new flag

- Without `--use-ldaps`, `--use-ldap` or `--port`, the transport is detected:
  LDAPS 636 → global catalog over TLS 3269 → StartTLS 389 → global catalog
  3268. The ports are probed at once (the probe `doctor` uses); then the
  candidates are tried in that order and the first that binds is used.
- The plaintext global catalog is never used for a password. A server that
  answered the bind ends the detection: a wrong password is sent once, never
  to a second port.
- When nothing bound, the error names every candidate with what it said,
  and the one that got furthest with its own reason and hint.
- A simple bind the domain controller refuses on policy grounds (LDAP
  signing, channel binding) fails with the server's reason and an
  actionable hint.
- `inad doctor` walks the same candidate list, in the same order.

Command line

- Eight sections, in `--help` and in `cli.rs`: Target, Authentication,
  Transport, Collection, BloodHound, Output, Performance, Safety. Every
  option sits in one of them; nothing is loose.
- `--bloodhound` is the explicit shortcut, under its own "BloodHound"
  heading.
- `-u` as the short form of `--username`.

### Fixed

- **LAPS was reported as absent in every run without an analysis flag.**
  The pass that marks which computers have a LAPS password (one read-only
  search per LAPS attribute, for its presence — never a password) ran only
  next to `--analyze`, `--attack-paths`, `--kerberos` or `--adcs`. Without
  one of them every computer read `haslaps: false`, also in
  `computers.json` for BloodHound CE, with no LAPS-reader edges. It now
  runs whenever computers are collected. Found by ingesting the new default
  ZIP into BloodHound CE.

### Changed

- **Default output.** `inad --domain …` wrote `INAD-Session-…zip` in 0.1.0;
  it now writes `inAD-BloodHound-…zip`. For the session archive add
  `--full-session`. This is the one behaviour an existing script can notice.
- A run that fails before anything was collected writes no ZIP (exit code 1)
  and says why; with `--full-session` it still writes the honest failed
  archive. A run with failed modules writes the package with what the others
  collected (exit code 2) and lists every failure with its hint.
- An ingest run is recorded in the session database without an archive.
  Commands that need one (`--session`, `analyze`, `export`, `report`) say so
  and name `--full-session`.
- `--dry-run` names the transport and the package the run writes.
- `inad` with no target and no module prints the help; `inad --domain X` is
  the default collection.

### Hidden (still accepted)

Compatibility flags that do nothing any more, and options of features this
version does not have, are hidden from `--help` so the help never promises
what does not exist: `--threads`, `--no-parallel`, `--report`,
`--save-session`, `--zip`, `--zip-include-raw`, `--read-only`,
`--tls-verify`, `--use-kerberos`, `--use-ntlm`, `--ccache`, `--keytab`,
`--rpc`, `--shares`. They parse as before: the first eight are accepted,
the Kerberos and NTLM options are refused with an explanation, and
`--rpc` / `--shares` are recorded as `not-implemented`.

### Verified

- 347 unit and 27 integration tests pass with Rust 1.99.1 (host), 1.89.0 and
  1.101.0 (containers, no network); `cargo fmt --check` and
  `cargo clippy -D warnings` clean (1.101.0); `cargo build --release`.
- The ingest ZIP written by the release binary was uploaded as one file to a
  fresh BloodHound CE instance of the official image: job `Complete`,
  9 files, 0 errors, 0 warnings; the graph read back through CE's API.

### Documentation

- README: a three-line quickstart (collect → ingest-ready ZIP → BloodHound
  CE File Ingest), and the default output throughout.
- `docs/cli-reference.md`, `architecture.md`, `zip-export.md`,
  `bloodhound-compatibility.md`, `known-limitations.md`, `testing.md`.

### Not done in this release

- No live upload to the BloodHound CE API (see *Planned*).
- The transport detection was tested against a mock directory and closed
  local ports, not against a domain controller; in particular the
  signing and channel-binding hints were not exercised against a real
  policy.

### Planned / v0.2.0

- Kerberos and NTLM (pass-the-hash) binds.
- An ADWS (9389) collector.
- Direct upload to the BloodHound CE API (`HttpIngestSink`).
- Kerberoast / AS-REP / LAPS output for BloodHound CE.
- Session diff.

## [0.1.0] — 2026-12-26 — audit, fixes and verification

### Fixed — defects found by testing against a realistic directory

LDAP collection and object model

- `whenCreated` and `whenChanged` are GeneralizedTime strings on a domain
  controller; they were not parsed, so creation and change times were absent.
- Password policy flags: `DOMAIN_PASSWORD_COMPLEX` and
  `DOMAIN_PASSWORD_STORE_CLEARTEXT` had the wrong values, which raised a
  false "reversible encryption" finding on default domains.
- `SE_DACL_PROTECTED` used the bit of "DACL auto-inherited", so nearly every
  object was exported as ACL-protected.
- Group policy objects were collected a second time as containers.
- A certificate authority's templates are listed by common name; matching by
  distinguished name left every template "not issued".
- An account with a delegation list (`msDS-AllowedToDelegateTo`) is
  constrained-delegation, not unconstrained; it was reported as both.
- Duplicate entries in group membership and delegation targets.
- An LDAP entry with an integer, a boolean or a non-UTF-8 value could crash
  the collector; entries are now decoded without assumptions.

Active Directory Certificate Services

- Three template flag constants did not match [MS-CRTD]:
  `CT_FLAG_NO_SECURITY_EXTENSION` (0x80000, not 0x800 — ESC9 could never be
  found on a real domain), `CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL` (0x1, not
  0x100) and `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME` (0x10000, not
  0x100000).
- ESC1 counts `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` only: the certificate
  authority ignores the alternative-name flag ([MS-WCCE]).
- Write access granted by a plain access-allowed entry on a certificate
  template, a certificate authority or the domain object was not recognised
  (ESC4 and ESC5 could be missed).
- Evidence shows the flag bits by name, not only as a hexadecimal value.
- ESC15 (CVE-2024-49019) is reported; patterns are ordered by number.

Reporting

- Every account without `msDS-SupportedEncryptionTypes` was listed under weak
  encryption. Only accounts whose key can be collected (a service principal
  name) or that name DES/RC4 explicitly are listed now.
- DCSync holders reach the domain object, which is a goal of its own.
- `data/domains.json` held the key `name` twice and could not be read back;
  `session compare` failed on it.
- A plaintext LDAP session was recorded under a prose value, so the report
  never raised the "not encrypted" limitation.

Sessions and the archive

- The archive was never built: the layout check required `manifest.json`,
  which is written last.
- Logs went to stdout and broke every JSON output; they go to stderr.
- Ctrl+C waited for the operation in progress (up to the operation timeout).
  The session socket is now shut down and the run ends at once; modules end
  with the stage `interrupted`.
- Re-opening a session with `--session` asked for `--domain`.
- The domain was recorded in different letter case in the session, the target
  and the data; it is upper case everywhere.

Command line

- `session`, `doctor` and `--dry-run` print readable text; `--format json`
  gives JSON. `--format` is optional.
- Unsupported authentication settings in a profile or a credential file
  (`use_kerberos`, `use_ntlm`, `ccache`, `keytab`, `auth = "kerberos"`) were
  silently ignored; they are refused with an explanation.
- `--auth` values are checked instead of being ignored.
- `doctor` stopped when the controller's name did not resolve although
  `--dc-ip` was given, and did not connect the way a collection does.
- `doctor` printed the summary of each local check a second time, as its
  first detail line.
- A controller given with `--dc` / `--dc-ip` keeps the collection going when
  DNS has no service record for the domain; the `dns` module still reports
  the missing records.
- When DNS cannot be queried at all, the `discovery` module is recorded as
  failed with the reason. It was recorded as succeeded without a result, and
  a run with `--discovery` alone reported `completed`.
- The shipped credential example was not valid JSON and the profile example
  used Kerberos settings and a `results/` directory; both work as documented.

BloodHound CE export

- `HostingComputer` is the computer's SID. With a distinguished name,
  BloodHound CE created a second, unidentified computer for every authority.

Manifest

- `rust-version` declared 1.75 while the locked dependencies need 1.89. It is
  1.89 now, and the project is verified with 1.89.0.

### Changed

- One session is one ZIP archive with a SHA-256 manifest. No `results/` or
  `output/` directory is left behind; `inad session export` is the only
  command that unpacks.
- Exit codes follow the outcome: 0 completed, 2 partial, 1 failed, 130
  interrupted. A module that failed is recorded as failed with its stage and
  hint; one that does not exist is recorded as `not-implemented`. Neither is
  presented as a result.
- BloodHound CE JSON format version 6 for nine object types
  (`docs/bloodhound-compatibility.md`).
- Reports in JSON, Markdown and HTML always; text and CSV on request.
- All documentation rewritten to describe what the binary does.
- `docs/implementation-report.md`: what the audit found, what changed, what
  was verified and what was not.

### Added

- `inad doctor` with real diagnostics: local environment, DNS, TCP ports,
  each step of the LDAP session, scope.
- Session commands `validate` and `export`; re-opening a session with
  `--session` to add analysis without collecting again.
- A mock directory with schema, security descriptors, trusts and certificate
  services, used by the unit and integration tests.
- The rule engine: 34 rules in eight families (ESC1–5, 9, 13, 15; trusts; GPO
  write access; delegation; privileged accounts; password policy).

### Security

- Read-only is the only mode. A controller outside the scope stops the run
  before anything is contacted.
- The password never reaches the archive, the log or the database. Password
  attributes are never requested.
- Archive entry names are checked, duplicates are rejected, every file is
  verified by SHA-256 before the archive is reported, and the temporary
  workspace (mode 0700) is removed on success, failure and interrupt.
- TLS certificates are verified; a password is never sent over plaintext
  LDAP without `--use-ldap`.

### Tests

- 324 unit tests and 19 integration tests, all passing, on Rust 1.99.1,
  1.89.0 and 1.101.0. `cargo fmt --check`, `cargo clippy --all-targets
  --all-features -- -D warnings`, `cargo check`, `cargo test --all-features`
  and `cargo build --release` are clean (`docs/testing.md`).
- The unit tests write only inside temporary directories they remove
  afterwards. The session-store tests left a database file in the system's
  temporary directory on every run, and the `doctor` tests probed the user's
  own `~/.inad`.

### Not implemented in 0.1.0 (declared)

- Kerberos and NTLM binds; Kerberos ticket operations.
- SMB sessions, shares, logged-on sessions, local groups, registry data.
- RPC enumeration (`--rpc`) and share inventory (`--shares`): recorded as
  `not-implemented`.
- AD CS patterns that need CA registry, KDC or HTTP data
  (`docs/known-limitations.md`).

## [0.1.0-dev] — 2026-12-17 — initial implementation

The first implementation of the LDAP engine, the object collectors, the
access-control, Kerberos and AD CS assessments, the rule and graph engines,
session storage and the report and export engines, as a single crate. Its
BloodHound export used format version 5 and sessions were directories. It
was replaced by the state above; its defects are listed under *Fixed*.
