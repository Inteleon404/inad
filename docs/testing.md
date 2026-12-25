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
| **Unit** | `#[test]` functions next to the code, in the binary crate (`cargo test --bin inad`) | 324 | Run, all pass |
| **Mocked** | Unit and integration tests that drive the real collection, analysis and export code against a mock directory over a real TCP socket | 23 unit tests in `src/ldap/mock.rs`, and the 8 integration tests that need data | Run, all pass |
| **Integration** | `tests/integration.rs`: the real binary, in a temporary directory with its own configuration and session database | 19 | Run, all pass |
| **BloodHound ingestion** | Upload of an inAD archive's BloodHound files into a real BloodHound CE instance | 1 manual run, 9 files | Performed once by hand; 0 errors, 0 warnings |
| **Real AD lab** | A collection with credentials against the lab domain | 0 | **Not performed** |

Executed with Rust 1.99.1 (host), 1.89.0 (the oldest supported version, in a
container) and 1.101.0 (the current stable, in a container). On all three:
324 + 19 passed, 0 failed, and `cargo check --all-targets --all-features` and
`cargo build --release` without a warning. `cargo fmt --all --check` and
`cargo clippy --all-targets --all-features -- -D warnings` were run with
1.101.0 (the host has neither installed): clean, no diagnostic. The container
runs had no network access.

### Unit tests by module

| File | Tests | Covers |
|---|---|---|
| `objects/mod.rs`, `objects/model.rs` | 31, 25 | Decoding of account flags, times (FILETIME, GeneralizedTime), SIDs, GUIDs, group links, the password policy bits, template flags and their names, JSON round trip of the whole snapshot |
| `acl/mod.rs` | 25 | Security descriptor parsing, control bits, every relationship by entry type, class-chain and attribute resolution, LAPS reads, enrollment rights, the SID namespacing |
| `ldap/mock.rs` | 23 | The collection, analysis and export against the mock directory: every connection stage and its error, paging, scopes and filters, the whole directory read, no secret attribute requested, integer-tagged values, page-size limits, end-to-end access control, BloodHound export, findings and attack paths |
| `ldap/mod.rs`, `ldap/tls.rs` | 22, 5 | Address resolution, TCP errors and timeouts, bind identity, base and configuration DN, error stages and hints, TLS policy and client configuration |
| `rules/mod.rs` | 20 | Each rule family, severities, evidence, ordering |
| `bloodhound/mod.rs` | 17 | The record shape of every type, typed principals, edge kinds, the CA hosting computer, validation of what is written |
| `archive/mod.rs` | 15 | Path safety, manifest, finalize, verification of intact and tampered archives, extraction |
| `adcs/mod.rs` | 15 | Every pattern, confidence, the effect of approval and of a template no authority issues |
| `cli.rs` | 13 | Parsing, the collection plan, implied and not-implemented modules |
| `main.rs` | 11 | Exit codes, module bookkeeping, request validation, argument redaction, archive names |
| `kerberos/mod.rs` | 11 | Roasting exposure, delegation classes, encryption types |
| `credential.rs` | 9 | Secret redaction, every source, file permissions, refusal of Kerberos files |
| `scope.rs`, `report.rs`, `doctor.rs`, `config.rs` | 9, 8, 8, 8 | Scope decisions and dry-run preview; report rendering; doctor checks; profiles |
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
| `version_and_help` | Version string; the help names every option and says which modules are not implemented |
| `nothing_requested_prints_help_and_writes_nothing` | No module selected: usage, no file |
| `dry_run_previews_without_a_session` | Preview in text and JSON; no archive, no session record |
| `unimplemented_authentication_is_rejected_before_anything_runs` | Kerberos, NTLM, conflicting options, an archive name with a path: exit 1, nothing written |
| `unsupported_authentication_is_refused_from_a_profile_too` | The same for a profile |
| `missing_credentials_are_rejected_before_any_session` | No credentials: exit 1, nothing written |
| `shipped_examples_work_as_documented` | The files under `configs/` and `examples/` are valid and behave as documented |
| `refused_connection_is_a_failed_archive_with_the_stage` | Nothing listening: archive with `status: failed`, the stage `tcp-connect`, a hint, no findings, the required files, the database |
| `an_out_of_scope_controller_is_refused_without_an_archive` | Exit 1, no archive |
| `end_to_end_collection_against_the_mock_directory` | One archive and nothing else; the layout; counts; target metadata without the password; BloodHound files; the manifest with size and SHA-256 of every file; the log with the password redacted; the bind the mock saw |
| `every_module_against_the_mock_directory` | `--all`: every implemented module runs; DNS cannot succeed here (no server serves the mock domain) and is failed with the stage `dns`, which makes the session `partial` with exit 2. A DNS server that answers negatively leaves `discovery` a result; where no server can be queried (a container without network) `discovery` is failed with the reason. Either way OUs, GPOs, containers, trusts, certificate services, findings and BloodHound files are there |
| `discovery_that_cannot_run_is_failed_not_empty` | A name server that cannot be used: `--discovery` is failed with the reason (stage `dns`) although a controller was given; the collection goes on, its results are kept, the session is `partial` (exit 2); no result file is invented |
| `not_implemented_modules_make_the_session_partial` | `--rpc`, `--shares`: recorded as `not-implemented`, exit 2, the rest collected |
| `interrupt_writes_an_archive_and_exits_130` | Ctrl+C during an operation that never answers: exit 130 within seconds, stage `interrupted`, a valid archive |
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
inad doctor --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt
inad --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt \
     --all --bloodhound --export --output ./assessments
inad session validate ./assessments/<archive>.zip
```

Then compare the counts in `reports/report.json` with what the directory
holds, and upload `bloodhound/*.json` to a BloodHound CE instance.

## BloodHound ingestion

Performed by hand once, with a fresh instance of the official
`specterops/bloodhound` image: all 9 files accepted, 0 errors, 0 warnings,
and the graph checked through CE's API. Details and how to repeat it:
`docs/bloodhound-compatibility.md`. It is not part of `cargo test`.

## What the tests cannot show

- Behaviour against a real domain controller's exact LDAP answers. The mock
  follows the RFC and the attribute formats of Active Directory, but it is
  not Windows.
- Performance on a large domain: the mock has a few hundred objects.
- SMB, RPC, Kerberos or NTLM protocols: not implemented, so not tested.
