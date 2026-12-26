# Testing

## How to run

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo check --all-targets --all-features
cargo test --all-features
cargo build --release
```

`cargo test --all-features` needs no network access and takes a few seconds.
A passing run leaves nothing behind: not in the system's temporary directory,
not in the source tree, not in `~/.inad` (the tests that need a profile
directory, a session database or an output directory get temporary ones).

## Classes

| Class | What it is | Count | Status |
|---|---|---|---|
| **Unit** | `#[test]` functions next to the code, in the binary crate (`cargo test --bin inad`) | 347 | Run, all pass |
| **Mocked** | Unit and integration tests that drive the real collection, analysis and export code against a mock directory over a real TCP socket | 27 unit tests in `src/ldap/mock.rs` (the transport detection included, against the mock on plaintext and closed ports), and the integration tests that need data | Run, all pass |
| **Integration** | `tests/integration.rs`: the real binary, in a temporary directory with its own configuration and session database | 27 | Run, all pass |
| **BloodHound ingestion** | Upload of inAD's output into a real BloodHound CE instance | 0.1.0: 9 files, by hand. 0.1.1: the ingest ZIP itself, as it comes out of the release binary | 0 errors, 0 warnings, both times. Details under *BloodHound ingestion* |
| **Real AD lab** | A collection with credentials against the lab domain | 0 | **Not performed** |

For 0.1.1: with Rust 1.99.1 (the host) `cargo check --all-targets --all-features`,
`cargo test --all-features` and `cargo build --release` are clean. In
containers without network access, with 1.89.0 (the oldest supported
version) and 1.101.0 (the current stable): check and the full test suite
again, 347 + 27 passed, 0 failed. `cargo fmt --all --check` and
`cargo clippy --all-targets --all-features -- -D warnings` were run with
1.101.0 (the host has neither installed): clean, no diagnostic.

### Unit tests by module

| File | Tests | Covers |
|---|---|---|
| `objects/mod.rs`, `objects/model.rs` | 31, 25 | Decoding of account flags, times (FILETIME, GeneralizedTime), SIDs, GUIDs, group links, the password policy bits, template flags and their names, JSON round trip of the whole snapshot |
| `acl/mod.rs` | 25 | Security descriptor parsing, control bits, every relationship by entry type, class-chain and attribute resolution, LAPS reads, enrollment rights, the SID namespacing |
| `ldap/mock.rs` | 27 | The collection, analysis and export against the mock directory: every connection stage and its error, paging, scopes and filters, the whole directory read, no secret attribute requested, integer-tagged values, page-size limits, end-to-end access control, BloodHound export, findings and attack paths. The transport detection: the first candidate that binds, the password kept off plaintext with every port named, a server that answered ends the detection, the error when nothing listens |
| `ldap/mod.rs`, `ldap/tls.rs` | 24, 5 | Address resolution, TCP errors and timeouts, bind identity, base and configuration DN, error stages and hints (the bind hints for signing and channel binding included), the candidate order, TLS policy and client configuration |
| `rules/mod.rs` | 20 | Each rule family, severities, evidence, ordering |
| `bloodhound/transform.rs`, `sink.rs`, `ingest.rs`, `mod.rs` | 18, 5, 2, 1 | The record shape of every type, typed principals, edge kinds, the CA hosting computer, validation of what is written, file names back to their kind; the ingest ZIP: exactly the files at the root, delivered through the trait, never over an existing file, refusing what ingest cannot read; the name convention and exactly the exported files handed to the sink; `build` refusing what `validate` reports |
| `archive/mod.rs` | 15 | Path safety, manifest, finalize, verification of intact and tampered archives, extraction |
| `adcs/mod.rs` | 15 | Every pattern, confidence, the effect of approval and of a template no authority issues |
| `cli.rs` | 20 | Parsing, the collection plan, the default BloodHound collection, what implies the full session, a bare `inad` prints the help, the eight help sections with nothing loose, hidden flags that still parse |
| `main.rs` | 11 | Exit codes, module bookkeeping, request validation, argument redaction, archive names |
| `kerberos/mod.rs` | 11 | Roasting exposure, delegation classes, encryption types |
| `credential.rs` | 9 | Secret redaction, every source, file permissions, refusal of Kerberos files |
| `scope.rs`, `report.rs`, `doctor.rs`, `config.rs` | 10, 8, 8, 8 | Scope decisions and the dry-run preview (transport and package named); report rendering; doctor checks; profiles |
| `export.rs`, `graph/mod.rs`, `dns.rs` | 7, 6, 6 | Tables and cells; the graph and attack paths; negative answers versus failed queries |
| `storage.rs`, `session.rs`, `smb/mod.rs` | 5 each | Session records; loading and comparing sessions; probe results |
| `discovery.rs`, `output.rs`, `logging.rs`, `commands.rs`, `analysis.rs` | 4, 3, 3, 3, 2 | Discovery results; status roll-up; redaction and colours; subcommands; analysis |

### The mock directory

`tests/support/mock_ldap/` is a small LDAP server written for the tests and a
synthetic domain `lab.corp` with:

- 262 accounts (a generic range plus named ones: administrators, service
  accounts, a gMSA, accounts with no pre-authentication, DES-only, RC4-only,
  unconstrained, constrained and protocol-transition delegation),
- 17 groups (including nested ones and built-in groups), 5 computers (one
  domain controller, two with LAPS),
- 6 organizational units and 18 containers, 5 group policy objects with links,
- 3 trusts (a child domain, a forest trust, an external trust), foreign
  security principals,
- a configuration naming context with the schema, the extended rights, a
  certificate authority and 8 templates (one per pattern and hardened ones),
- security descriptors on every object with deliberate exposures (full control
  by a user over another, deny entries, a protected descriptor, inherit-only
  entries, class-restricted inherited rights, LAPS and gMSA readers).

The server evaluates LDAP scopes and filters (equality, presence, substring,
`extensibleMatch` with bitwise AND, `objectClass` through the class chain),
serves paged results with cookies, answers as the bind account allows, and can
be told to refuse a bind, fail a search, return a page-size error, stall, or
not answer at all. No account, SID or GUID in it is real.

### Integration tests

| Test | Verifies |
|---|---|
| `version_and_help` | Version string; the eight sections in their order; `bloodhound` is a command with `--from-session`; `-u`; the hidden flags are absent from the help |
| `nothing_requested_prints_help_and_writes_nothing` | No target and no module (bare, with `--quiet`, with `--output` only): usage, no file |
| `a_plain_collection_writes_the_ingest_zip_and_nothing_else` | The default: one ZIP named `inAD-BloodHound-…`, the nine CE files at its root and nothing else, real counts, format 6, the two LAPS machines marked with a reader edge, no password; the summary names the ZIP, its digest and the next step; the session is recorded without an archive, `analyze` on it says why; `--zip-name`; an existing file is never overwritten |
| `full_session_flag_writes_the_session_archive_as_before` | `--full-session`: one `INAD-Session-…zip` with the manifest, metadata, data, the same nine files under `bloodhound/`, reports and log; it verifies |
| `bloodhound_subcommand_writes_only_the_ingest_zip` | The subcommand writes only the ingest ZIP; the flags of the session archive and `--session` are refused by name, nothing more is written |
| `bloodhound_from_session_rebuilds_the_zip_without_the_directory` | `--from-session` from a path and from a session id: the session's own files, byte for byte; named by convention; never over an existing file; an ingest ZIP is refused as a source; the mock directory saw no new request |
| `a_failed_module_leaves_its_file_out_of_the_ingest_zip` | A refused search: exit 2, the ZIP without that file, the failure and its hint on stderr |
| `transport_detection_names_every_port_it_tried` | Nothing forced, nothing listening: exit 1, no file, the error names LDAPS (636), global catalog over TLS (3269) and StartTLS (389), says the plaintext catalog was not tried, and hints at `inad doctor` |
| `transport_detection_binds_the_plaintext_catalog_only_without_a_password` | A listener on 3268: an anonymous bind gets there through the three closed encrypted ports (transport, port, URL and the notes say so); with a password that port is never tried and the server never sees the credentials |
| `dry_run_names_the_package_and_the_transport` | The preview names the ingest ZIP, the detected candidates, and what a forced transport says |
| `dry_run_previews_without_a_session` | Preview in text and JSON; no archive, no session record |
| `unimplemented_authentication_is_rejected_before_anything_runs` | Kerberos, NTLM, conflicting options, an archive name with a path: exit 1, nothing written |
| `unsupported_authentication_is_refused_from_a_profile_too` | The same for a profile |
| `missing_credentials_are_rejected_before_any_session` | No credentials: exit 1, nothing written |
| `shipped_examples_work_as_documented` | The files under `configs/` and `examples/` are valid and behave as documented; a failed default run writes no file, with `--full-session` its honest archive |
| `refused_connection_is_a_failed_archive_with_the_stage` | Nothing listening, `--full-session`: archive with `status: failed`, the stage `tcp-connect`, a hint, no findings, the required files, the database |
| `an_out_of_scope_controller_is_refused_without_an_archive` | Exit 1, no archive |
| `end_to_end_collection_against_the_mock_directory` | One session archive and nothing else; the layout; counts; target metadata without the password; BloodHound files; the manifest with size and SHA-256 of every file; the log with the password redacted; the bind the mock saw |
| `every_module_against_the_mock_directory` | `--all`: every implemented module runs; DNS cannot succeed here (no server serves the mock domain) and is failed with the stage `dns`, which makes the session `partial` with exit 2. A DNS server that answers negatively leaves `discovery` a result; where no server can be queried (a container without network) `discovery` is failed with the reason. Either way OUs, GPOs, containers, trusts, certificate services, findings and BloodHound files are there |
| `discovery_that_cannot_run_is_failed_not_empty` | A name server that cannot be used: `--discovery` is failed with the reason (stage `dns`) although a controller was given; the collection goes on, its results are kept, the session is `partial` (exit 2); no result file is invented |
| `not_implemented_modules_make_the_session_partial` | `--rpc`, `--shares`: recorded as `not-implemented`, exit 2, the rest collected |
| `interrupt_writes_an_archive_and_exits_130` | Ctrl+C during an operation that never answers, `--full-session`: exit 130 within seconds, stage `interrupted`, a valid archive |
| `session_commands_work_on_the_archive` | `validate`, `show`, `compare`; `analyze`, `export`, `report` on stdout write nothing; derived archives; extraction never overwrites |
| `tampered_archive_is_refused` | One flipped byte: `validate` fails, `analyze` refuses |
| `reopened_session_rebuilds_the_analysis_into_a_new_archive` | `--session` adds the analysis without `--domain`; the source is untouched |
| `doctor_offline_reports_the_local_environment` | Local checks in text and JSON; no archive, nothing in the working directory |
| `profile_lifecycle` | Create, list, show (no password), delete |

## Real Active Directory lab

**Not performed.** The tests use no lab credentials, and none were available.

What was run against the real lab, read-only and without credentials:

| When | Run | Result |
|---|---|---|
| 2026-12-25 | `inad --domain millennium.corp --dc DC01.MILLENNIUM.CORP --dc-ip <address> --port 3268 --use-ldap --no-pass --users` | The controller did not answer: `status: failed`, exit code 1, stage `tcp-connect`, an archive holding the honest failure |
| 2026-12-25 | `inad doctor --domain millennium.corp --dc … --dc-ip … --use-ldap --no-pass` | 25 checks: the local environment and DNS reported; no port answered (88, 135, 389, 445, 53, 636, 3268, 3269); LDAP checks skipped as "no LDAP port is reachable"; exit 1 |

At that time the lab was not reachable from the machine (its name did not
resolve and every connection timed out). These runs show the failure path on
a real target, not a collection. **No data was ever collected from a real
domain**, and nothing in this project claims otherwise.

To run the tests that are missing, on an authorized isolated lab:

```bash
inad doctor --domain LAB.CORP --dc dc01.lab.corp -u operator@LAB.CORP --password-prompt
inad --domain LAB.CORP --dc dc01.lab.corp -u operator@LAB.CORP --password-prompt --output ./ingest
inad --domain LAB.CORP --dc dc01.lab.corp -u operator@LAB.CORP --password-prompt \
     --full-session --all --output ./assessments
inad session validate ./assessments/<archive>.zip
inad bloodhound --from-session ./assessments/<archive>.zip
```

Then compare the counts in `reports/report.json` with what the directory
holds, and upload the ingest ZIP to a BloodHound CE instance.

## BloodHound ingestion

Performed by hand with fresh instances of the official
`specterops/bloodhound` image (build of 2026-12-16,
`sha256:6e39fbe7b81a5767f9c9779c452c1ca53978b31840d4a05218593baf3fff580f`),
each on a private network with its own PostgreSQL and Neo4j containers:

| Version | What was uploaded | Result |
|---|---|---|
| 0.1.0 | The nine JSON files of a session archive, one by one | 9 accepted, 0 errors, 0 warnings |
| 0.1.1 | `inAD-BloodHound-LAB_CORP-<id>.zip`, the output of the release binary for a plain collection, uploaded as one file | Job `Complete`: 9 files, 0 failed, 0 partially failed; 0 errors, 0 warnings |

The graph was then read through CE's own API. What CE built from the 0.1.1
ZIP: 5 computers (2 marked LAPS), 6 OUs, 5 GPOs, 18 containers, 1 enterprise
CA, 8 certificate templates; 262 users, 17 groups and the domain, plus the
placeholder nodes CE creates itself for trusted domains and well-known
principals named in access-control entries (263 `User`, 43 `Group`, 4
`Domain` in all); 323 `Contains`, 7 `PublishedTo`,
`DC01@LAB.CORP —HostsCAService→ LAB-CA`, and the LAPS readers
`USER12 —ReadLAPSPassword→ WEB01`, `USER11 —ReadLAPSPassword→ SQL01`.

It is not part of `cargo test`. How to repeat it:
`docs/bloodhound-compatibility.md`.

## What the tests cannot show

- Behaviour against a real domain controller's exact LDAP answers. The mock
  follows the RFC and the attribute formats of Active Directory, but it is
  not Windows.
- Performance on a large domain: the mock has a few hundred objects.
- The transport detection against a real domain controller: the tests drive
  it against a mock directory on plaintext and against closed local ports.
  The encrypted candidates were not tried against a server with a real
  certificate, and the hints for a refused simple bind (LDAP signing,
  channel binding) were not exercised against a real policy.
- SMB, RPC, Kerberos or NTLM protocols: not implemented, so not tested.
