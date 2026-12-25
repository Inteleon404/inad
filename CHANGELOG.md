# Changelog

All notable changes to inAD are documented here. The project version remains
**0.1.0** throughout this development cycle.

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

## [0.1.0] — 2026-12-17 — earlier state of the cycle

The first implementation of the LDAP engine, the object collectors, the
access-control, Kerberos and AD CS assessments, the rule and graph engines,
session storage and the report and export engines, as a single crate. Its
BloodHound export used format version 5 and sessions were directories. It
was replaced by the state above; its defects are listed under *Fixed*.
