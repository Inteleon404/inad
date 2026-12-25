# Implementation report — inAD 0.1.0

**Developer:** Inteleon404 · **Organization:** BOUNTRIX
**Version:** 0.1.0 (not changed) · **Date:** 2026-12-26

This report records what the audit of the inAD 0.1.0 source found, what was
changed and why, and what was verified. Every test result below is the output
of a command that was run; what was **not** performed is listed in section 10.

## 1. Result

The source was audited, repaired and completed without changing the version
or the command line. inAD 0.1.0 now collects a directory over LDAP, analyses
it with 34 built-in rules, writes BloodHound CE files that a real BloodHound CE
instance ingests without an error, and leaves exactly one verified ZIP archive
per session.

| Area | State | Shown by |
|---|---|---|
| LDAP collection, DNS and DC discovery, StartTLS / LDAPS, TLS verification | Implemented | 22 + 5 + 6 + 4 unit tests, 23 mock tests, 19 integration tests |
| Failure classification by stage | Implemented, 16 stage names | `every_error_has_a_hint_and_a_stage`, `failure_stage_names_the_ldap_step` |
| Authentication (argument, prompt, environment, file); Kerberos and NTLM refused | Implemented / refused with an explanation | 9 tests in `credential.rs`, `unsupported_authentication_is_refused_wherever_it_is_set`, `kerberos_and_ntlm_are_reported_as_not_implemented`, 2 integration tests |
| `inad doctor` with real diagnostics | Implemented | 8 unit tests, 1 integration test, a run against the lab |
| Findings, attack paths, reports (JSON, Markdown, HTML; text and CSV on request) | Implemented, 34 rules | 20 + 6 + 8 + 7 tests |
| BloodHound CE export, format 6, nine object types | Implemented, ingested by CE | 17 unit tests, 1 manual ingestion |
| One session = one ZIP archive with a SHA-256 manifest | Implemented | 15 unit tests, 5 integration tests |
| SMB / RPC enumeration, shares, Kerberos and NTLM binds | **Not implemented**, reported as such | `not_implemented_modules_make_the_session_partial` |
| Collection with credentials against a real AD lab | **Not performed** | section 10 |

## 2. The starting point

Two states of the source were audited.

### 2.1 First state (`INAD-v0.1.0.zip`)

| What | Found |
|---|---|
| Source | 13 flat files in `src/`, 4,674 lines |
| Dependencies | No LDAP, TLS or ZIP library at all |
| Modules | Every module except discovery ran through one function, `run_module_stub`, which wrote `{"module": …, "status": "not-implemented", …}` into the session directory and returned `Ok(())` |
| Session status | `completed` whenever discovery had no warning — with stub files as the only result |
| Output | A permanent tree `./results/<DOMAIN>/session-<id>/` |
| `doctor` | Two DNS lookups (LDAP and Kerberos SRV counts), printed as raw JSON; the controller's name was used as the DNS server when `--nameserver` was absent |
| `analyze`, attack paths | Returned `NotImplemented` |
| Rules | `rules/` was empty; there was no rule engine |
| Tests | 59 unit tests, 8 integration tests; the README said "57 unit tests + 8 integration tests". None of the 8 integration tests collected anything |

### 2.2 Second state (`inad.zip`) — the base of this work

| What | Found |
|---|---|
| Source | 24 files (the 13 above plus `acl`, `adcs`, `archive`, `bloodhound`, `graph`, `kerberos`, `ldap`, `objects`, `rules`, `smb`), 10,546 lines |
| Tests | 142 unit tests, the same 8 integration tests. No test ever ran a collection against a directory, so the LDAP engine, the assessments and the export were never executed end to end |
| Output | The `./results/…/session-<id>/` tree was always written; the ZIP was optional (`--zip`) and written from the tree afterwards |
| BloodHound export | The collection run's export wrote format version 5 with lower-case keys and `methods: 127999`. Decoded with BloodHound CE's own Go types, `groups.json` and `users.json` failed (`cannot unmarshal string into Group.members.0 of type TypedPrincipal`). The `export --bloodhound` subcommand wrote a placeholder file — its own comment: "the real graph data would be produced by the relationship engine" |
| Manifest | `rust-version = "1.75"` while the locked dependencies need 1.89; `anyhow` and `urlencoding` were declared and unused |
| Documentation | Described the full specification; the usage examples included `--kerberos`, `--smb` and `--rpc` |

Testing this state against a realistic directory, and then testing the code
written for this version, produced the defects of section 4.

## 3. Root causes

1. **Nothing exercised the code.** The eight integration tests were identical
   in both states and covered the help text, the version, the dry run, the
   offline doctor, profiles and the session list. The collection, analysis,
   archive and export code had never read an entry.
2. **Documentation stood in for behaviour.** Flags existed for every module of
   the specification; in the first state they ended in a stub, in the second in
   code that had never run.
3. **Protocol values were not checked against the specifications.** Three
   certificate-template flags, two password-policy flags and one
   security-descriptor control bit had wrong values (section 4).
4. **The output model was a directory tree.** The ZIP was an optional extra,
   built from that tree afterwards.
5. **Tests asserted shapes, not results.** The test of the placeholder
   export, `export_bloodhound_produces_json`, passed because the text
   contained "BloodHound" and "generator".

The fix for the first cause is the mock directory
(`tests/support/mock_ldap/`): a small LDAP server with a synthetic domain
(262 accounts, 17 groups, 5 computers, 6 OUs, 18 containers, 5 GPOs, 3 trusts,
a schema, a certificate authority and 8 templates, security descriptors with
deliberate exposures), over which the real collection, analysis and export code
runs in the unit and integration tests.

## 4. Defects found and fixed

Each row names the tests that cover the fix; all of them pass. The rows are
defects of the delivered source and defects of the code written for this
version, found by the tests before delivery.

### LDAP collection and object model

| Defect | Root cause | Fix | Covered by |
|---|---|---|---|
| Creation and change times absent | `whenCreated` / `whenChanged` are GeneralizedTime strings on a controller; only FILETIME was read | Both forms are decoded | `directory_times_are_generalized_time`, `timestamp_known_value` |
| False "reversible encryption" finding on default domains | `DOMAIN_PASSWORD_COMPLEX` and `DOMAIN_PASSWORD_STORE_CLEARTEXT` had wrong values | 0x1 and 0x10 | `domain_password_policy_uses_history_attribute`, `lockout_and_reversible_encryption_findings` |
| Almost every object reported as ACL-protected | `SE_DACL_PROTECTED` held the bit of "DACL auto-inherited" (0x0400 instead of 0x1000) | Bit corrected; test-only control bits moved into the tests | `protected_dacl_flag`, `analyze_marks_protected_dacl` |
| GPOs collected twice, as GPOs and as containers | Container filter matched `groupPolicyContainer` | Excluded | `collection_reads_the_whole_directory` |
| Every CA template "not issued" | `certificateTemplates` holds common names; they were matched by DN | Matched on `cn`, then on the CN of the DN | `enrollment_services_name_templates_by_common_name`, `certificate_authority_lists_templates_and_host` |
| Constrained-delegation accounts also reported as unconstrained | `TRUSTED_FOR_DELEGATION` not compared with the delegation list | Unconstrained only when the list is empty | `unconstrained_and_constrained_split`, `analysis_of_the_collected_directory_finds_the_planted_exposures` |
| Duplicate members and delegation targets | Lists not reduced | Sorted and reduced | `collection_reads_the_whole_directory`, `spn_index_dedups_by_source` |
| An integer, boolean or non-UTF-8 attribute value could stop the collector | Values read as strings without checking the tag | Decoded by tag; a malformed entry ends the module with a protocol error that names the search, not a crash | `int_ci_parses_numbers`, `binary_attribute_falls_back_to_text_values`, `hex_roundtrip`, `integer_tagged_values_are_accepted` |

### Active Directory Certificate Services

| Defect | Root cause | Fix | Covered by |
|---|---|---|---|
| ESC9 could never be found on a real domain | `CT_FLAG_NO_SECURITY_EXTENSION` was 0x800 (the "enroll on behalf of" bit) | 0x80000, per [MS-CRTD] | `template_flag_names_follow_the_specification`, `esc9_needs_client_authentication` |
| Wrong values for two more flags | `CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL` 0x100, alternative-name flag 0x100000 | 0x1 and 0x10000 | `key_archival_is_the_lowest_private_key_flag` |
| ESC1 raised for templates the CA would not abuse | Both "enrollee supplies" flags counted; the CA ignores the alternative-name flag ([MS-WCCE]) | Only `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` | `only_the_subject_flag_lets_the_enrollee_name_the_subject`, `template_esc1_pattern_detected` |
| ESC4 and ESC5 could be missed | A plain access-allowed entry granting `GENERIC_WRITE` (on a template, an authority, the domain object) was not read as write access | Recognised on objects of every kind | `template_write_access_is_a_write_relationship`, `generic_all_and_generic_write_on_plain_ace`, `esc4_for_non_admin_writers_only`, `esc5_for_ca_object_writers` |
| Evidence was a hexadecimal number only | Flag bits not decoded | Named bits; undocumented bits named as such | `evidence_lists_attribute_values` |
| ESC15 (CVE-2024-49019) not reported; patterns unsorted | Missing rule | Added; findings ordered by pattern | `esc15_schema_version_one`, `adcs_findings_are_grouped_by_esc` |

### Reporting and analysis

| Defect | Root cause | Fix | Covered by |
|---|---|---|---|
| Every account without `msDS-SupportedEncryptionTypes` listed under weak encryption | Unset treated as "weak" | Listed only when the key can be collected (a service principal name) or DES/RC4 is named | `weak_encryption_detected`, `des_only_accounts` |
| DCSync holders reported only on group membership | Domain object not a goal of its own | It is one | `dcsync_rights_on_domain_object` |
| `data/domains.json` could not be read back; `session compare` failed | The key `name` was written twice | The domain's DNS name is `dns_name` | `model_roundtrips_through_json`, `collected_data_round_trips_through_json` |

### Sessions, archive, logging

| Defect | Root cause | Fix | Covered by |
|---|---|---|---|
| The new archive was not built at first | Its layout check required `manifest.json`, which is written last | Required files checked first, manifest written, then the archive built and verified | `finalize_refuses_incomplete_sessions`, `archive_roundtrip_verifies` |
| Logs broke every JSON output | Logs went to stdout | stderr only; the same events go to `logs/collection.log` | `capture_layer_records_events`; the integration tests parse stdout |
| Ctrl+C waited for the operation in progress | Nothing interrupted the socket | The session socket is shut down; modules end with the stage `interrupted` | `interrupt_writes_an_archive_and_exits_130`, `exit_codes_follow_status_and_interrupt` |
| `--session` asked for `--domain` | Validation applied to re-opened sessions too | Not required to re-open | `reopened_session_rebuilds_the_analysis_into_a_new_archive` |
| Domain recorded in different letter case | No normalisation | Upper case in the session, the target and the data | `archive_name_sanitizes_domain`, `collected_data_round_trips_through_json` |

### Command line and diagnostics

| Defect | Root cause | Fix | Covered by |
|---|---|---|---|
| `session`, `doctor`, `--dry-run` printed raw JSON | No text renderer | Text by default, JSON with `--format json` | `format_is_optional`, `dry_run_previews_without_a_session`, `session_commands_work_on_the_archive` |
| Kerberos / NTLM settings from a profile or a credential file were ignored | Only the command line was checked | Refused with an explanation | `unsupported_authentication_is_refused_from_a_profile_too`, `kerberos_files_are_refused_not_ignored` |
| `--auth` values ignored | Not validated | Validated | `unsupported_authentication_is_refused_wherever_it_is_set` |
| `doctor` stopped when the controller's name did not resolve, and did not connect the way a collection does | Own connection code | Continues with `--dc-ip`; connects as a collection would | `doctor_accepts_dc_ip`, `tcp_check_reports_a_listener` |
| `doctor` repeated the summary of each local check as a detail line | The summary is the first line of a local check's detail, and both were printed | Printed once | `offline_doctor_in_a_writable_directory_succeeds` |
| A collection failed although a controller was given and DNS had no service record for the domain | DNS was treated as mandatory for the run | The controller given with `--dc` / `--dc-ip` is used; the `dns` module reports the missing records | `dc_choice_prefers_explicit_configuration`, `every_module_against_the_mock_directory` |
| `discovery` was reported as `succeeded` with no result when DNS could not be queried at all (found by the test run in a container without network) | A controller given explicitly made the module "succeed by configuration" even when it had not run; with `--discovery` alone the run reported `completed` | The module is failed with the stage `dns` and the reason; the collection goes on with the given controller | `discovery_that_cannot_run_is_failed_not_empty`, `every_module_against_the_mock_directory` |
| Shipped examples unusable | `credentials.example.json` was not JSON; the profile used Kerberos settings and a `results/` directory | Corrected | `shipped_examples_work_as_documented` |

### BloodHound CE export

| Defect | Root cause | Fix | Covered by |
|---|---|---|---|
| A second, unidentified computer for every certificate authority in CE | `HostingComputer` held a distinguished name | The computer's SID; left out when no computer matches | `ca_hosting_computer_is_resolved_by_host_name`, `ca_hosting_computer_follows_the_authoritys_host_name` |

### Manifest

| Defect | Fix |
|---|---|
| `rust-version = "1.75"` | 1.89; verified with 1.89.0 |
| `anyhow`, `urlencoding`, `homepage` | Removed |

### Tests

| Defect | Root cause | Fix | Covered by |
|---|---|---|---|
| Every test run left database files in the system's temporary directory (65 had accumulated on the development machine) | The session-store unit tests copied their database to `/tmp/inad-test-<id>.db`, because their temporary directory was dropped too early | The temporary directory lives as long as the test | The five tests of `storage.rs`; a full run leaves nothing behind |
| The `doctor` unit tests probed the user's own `~/.inad` and the current directory | `doctor::run` always took the default locations | The locations are a parameter; the tests pass temporary ones | `offline_doctor_in_a_writable_directory_succeeds` asserts that the report is about the locations it was given |
| One `doctor` test would have failed under root | It relied on a path under `/` being impossible to create | It uses a path below a file, which nobody can create | `offline_doctor_runs_local_checks_only` |

## 5. Requirements and their state

| Requirement | State | Where / evidence |
|---|---|---|
| DC discovery over DNS, `--dc`, `--dc-ip`, `--nameserver` | Implemented | `src/discovery.rs`, `src/dns.rs`; `srv_query_names`, `negative_answer_and_failed_query_are_told_apart`, `resolve_returns_literal_addresses`, `resolve_reports_unresolvable_names` |
| Paging | Implemented: simple paged results, 100–1000 entries per page, cookies followed to the end | `bind_read_rootdse_and_page_through_the_users`, `a_server_page_size_limit_is_honoured` |
| Timeouts and retries | Implemented | `tcp_timeout_is_a_tcp_error`, `a_server_that_never_answers_is_reported_as_timeout`, `refused_tcp_connection_is_reported_as_tcp_stage` |
| Referrals | Counted and reported, deliberately not followed: inAD never contacts a server it was not given | `search_references_are_counted_not_followed`, `operation_errors_name_the_stage` |
| LDAPS, StartTLS, certificate verification, custom CA | Implemented; StartTLS is tried first; `--tls-no-verify` is recorded | `default_policy_verifies`, `client_config_builds_with_system_roots`, `missing_ca_file_is_reported`, `starttls_refused_is_reported_as_tls_stage_and_sends_no_password` |
| Tell DNS, DC discovery, TCP, bind, TLS, query and permission failures apart | 16 stage names, each with a hint: `dns-resolution`, `dc-discovery`, `dns`, `tcp-connect`, `tls`, `authentication`, `permissions`, `query`, `timeout`, `protocol`, `scope`, `not-implemented`, `interrupted`, `io`, `export`, `internal` | `every_error_has_a_hint_and_a_stage`, `bind_failure_reasons`, `operation_errors_name_the_stage` |
| A failed collection never becomes a successful result | Module recorded as failed with stage and hint; session `failed` or `partial`; exit code 1 or 2; an incomplete layout is refused | `modules_that_never_ran_or_do_not_exist_are_never_success`, `run_module_records_success_and_failure`, `overall_status_reflects_module_outcomes`, `refused_connection_is_a_failed_archive_with_the_stage`, `discovery_that_cannot_run_is_failed_not_empty` |
| Results of a module are not discarded because another failed | Successful modules keep their data; the session is `partial` | `every_module_against_the_mock_directory`, `not_implemented_modules_make_the_session_partial`, `discovery_that_cannot_run_is_failed_not_empty` |
| User name and password by argument, prompt, environment variable, credential file | Implemented; the file must be mode 0600 | `inline_password_resolves`, `env_password_resolves`, `credential_file_rejects_permissive_mode`, `credential_file_accepts_strict_mode` |
| Kerberos, ccache, keytab, NTLM | **Not implemented**; refused before anything runs, also from a profile or a credential file | `unimplemented_authentication_is_rejected_before_anything_runs`, `unsupported_authentication_is_refused_from_a_profile_too`, `kerberos_files_are_refused_not_ignored` |
| `inad doctor` with actual results | Local environment, DNS, every TCP port, each step of the LDAP session, scope | `tcp_check_reports_a_listener`, `offline_doctor_runs_local_checks_only`, `doctor_offline_reports_the_local_environment`; section 10 |
| BloodHound compatibility | Format 6, nine object types; ingested by a real CE instance | section 8 |
| One ZIP per session, no `results/` or `output/` tree | Private workspace under `/tmp` (mode 0700), removed on success, failure and interrupt | `workspace_is_private_and_cleaned_up`, `end_to_end_collection_against_the_mock_directory` |
| Layout `manifest.json`, `metadata/`, `bloodhound/`, `data/`, `reports/`, `logs/`; only files that were produced | Enforced at finalize | `layout_problems_lists_missing_files`, `only_requested_kinds_produce_files` |
| Every entry validated, integrity verified | SHA-256 and size per file in the manifest; the archive is read back before success is reported | `archive_roundtrip_verifies`, `unlisted_and_broken_json_entries_are_reported`, `broken_manifest_is_a_problem_not_a_crash` |
| Unsafe paths and duplicates prevented | Entry names checked on write and on extraction; duplicates reported; extraction never overwrites | `safe_relative_rejects_traversal_and_odd_names`, `duplicate_entries_are_reported`, `extract_refuses_to_overwrite_and_restores_files`, `finalize_never_overwrites` |
| No credentials in the ZIP | The password never reaches the archive, the log or the database; password attributes are never requested | `no_secret_attribute_is_requested`, `sanitize_args_removes_passwords`, `target_metadata_never_has_a_password_field`; section 9 |
| Never report success for an incomplete archive | Finalize refuses; exit code follows the status | `finalize_refuses_incomplete_sessions`, `exit_codes_follow_status_and_interrupt` |
| Session create, load, validate, integrity, export | `session list / show / compare / validate / export`, `--session` to re-open | `load_rebuilds_the_snapshot_and_metadata`, `archive_path_is_recorded_and_read_back`, `session_commands_work_on_the_archive` |
| Only modules that exist are advertised | Help and README name what is not implemented; `--rpc`, `--shares` are recorded as `not-implemented` | `not_implemented_modules_are_reported_not_run`, `version_and_help` |
| Reports in JSON, HTML, Markdown, text with findings, evidence, recommendations | JSON, Markdown, HTML always; text with `--format txt`; CSV with `--export` | `json_report_roundtrips`, `markdown_is_well_formed_and_escapes`, `html_is_valid_and_escapes`, `text_report_lists_failures`, `evidence_lists_attribute_values` |
| No fabricated findings or risk scores | A rule produces a finding only for an object it applies to, quoting the attribute values; a value that was not collected is absent. There is no numeric score | `no_findings_without_data`, `empty_snapshot_yields_no_findings`, `report_without_data_has_no_findings` |
| Read-only, scope enforcement, no automatic expansion | No write operation exists; a controller outside the allowlist stops the run before anything is contacted | `default_config_is_read_only`, `an_out_of_scope_controller_is_refused_without_an_archive`, `allowlist_restricts` |
| No plaintext password logging | `Secret` redacts itself; the log layer redacts known secrets | `redact_removes_known_secrets`, `secret_redacts_in_display` |
| Version stays 0.1.0 | Unchanged | `version_and_help` |
| Existing command line kept | Every option, alias and subcommand of both states still parses; `--zip`, `--zip-include-raw`, `--save-session`, `--report`, `--read-only` are accepted for compatibility | section 11 |

## 6. Files changed

Compared with the second state (`inad.zip`). Lines are lines of the current
files.

| File | Lines | State |
|---|---|---|
| `src/main.rs` | 2,342 | Changed: run, module bookkeeping, interrupt, exit codes, archive name |
| `src/cli.rs` | 835 | Changed |
| `src/config.rs` | 549 | Changed |
| `src/credential.rs` | 545 | Changed |
| `src/discovery.rs` | 357 | Changed |
| `src/dns.rs` | 361 | Changed |
| `src/error.rs` | 54 | Changed |
| `src/export.rs` | 768 | Changed |
| `src/logging.rs` | 170 | Changed: stderr, redaction, capture into the archive |
| `src/output.rs` | 211 | Changed |
| `src/report.rs` | 1,596 | Changed: JSON, Markdown, HTML, text |
| `src/storage.rs` | 364 | Changed |
| `src/scope.rs` | 433 | Unchanged |
| `src/acl/mod.rs` | 1,717 | Changed |
| `src/adcs/mod.rs` | 717 | Changed |
| `src/archive/mod.rs` | 1,116 | Changed: workspace, manifest, finalize, verify, extract |
| `src/bloodhound/mod.rs` | 1,918 | Changed: format 6 |
| `src/graph/mod.rs` | 619 | Changed |
| `src/kerberos/mod.rs` | 604 | Changed |
| `src/ldap/mod.rs` | 1,794 | Changed |
| `src/objects/model.rs` | 1,588 | Changed |
| `src/objects/mod.rs` | 2,195 | Changed |
| `src/rules/mod.rs` | 1,435 | Changed: 34 rules |
| `src/smb/mod.rs` | 209 | Changed |
| `src/analysis.rs` | 94 | New: one entry point for everything derived |
| `src/commands.rs` | 615 | New: subcommand handlers |
| `src/doctor.rs` | 1,318 | New |
| `src/ldap/tls.rs` | 235 | New: TLS policy and client configuration |
| `src/ldap/mock.rs` | 1,951 | New: the collection run against the mock directory |
| `src/session.rs` | 589 | New: loading and comparing sessions |
| `tests/integration.rs` | 1,587 | Changed: 19 tests |
| `tests/support/mock_ldap.rs`, `mock_ldap/{accounts,builders,configuration,directory}.rs` | 3,398 | New: the mock directory |
| `Cargo.toml`, `Cargo.lock` | — | Changed: `rust-version`, unused dependencies |
| `README.md`, `CHANGELOG.md`, `docs/architecture.md`, `docs/cli-reference.md` | — | Rewritten |
| `docs/zip-export.md`, `docs/bloodhound-compatibility.md`, `docs/known-limitations.md`, `docs/testing.md` | — | New |
| `configs/*`, `examples/*`, `configs/README.md` | — | Corrected; README new |
| `rules/example-rules.toml` | — | Rewritten as the reference of the 34 rules (documentation; the rules are compiled in) |
| `.gitignore`, `LICENSE`, `rust-toolchain.toml` | — | Unchanged |

In total 36 Rust files with 32,284 lines (source and tests), against 25 files
with 10,706 lines.

## 7. Tests executed

### Commands and results

Run on 2026-12-26 on the final source:

| Command | Rust 1.99.1 (host) | Rust 1.89.0 (container) | Rust 1.101.0 (container) |
|---|---|---|---|
| `cargo fmt --all --check` | not installed on the host | not installed | exit 0, no output |
| `cargo clippy --all-targets --all-features -- -D warnings` | not installed on the host | not installed | exit 0, 0 diagnostics |
| `cargo check --all-targets --all-features` | exit 0 | exit 0 | exit 0 |
| `cargo test --all-features` | 324 + 19 passed, 0 failed | 324 + 19 passed, 0 failed | 324 + 19 passed, 0 failed |
| `cargo build --release` | exit 0 | exit 0 | exit 0 |

The container runs had no network access (`docker run --network none`), so
the tests need none. A passing run leaves nothing behind, neither in the
system's temporary directory nor in the source tree nor in `~/.inad`. The
release binary on the host is 10,117,744 bytes and prints `inad 0.1.0`.

```
test result: ok. 324 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
test result: ok.  19 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

The first run in the container without network failed one test and exposed
a defect of section 4: on the host the DNS server answers every query
negatively, so the path "DNS cannot be queried at all" had never been taken.
It is fixed, covered by a test of its own, and the results above are from the
run after the fix. The same run showed that the tests left files behind
(section 4, *Tests*); that is fixed too.

### Classes

| Class | Count | Result |
|---|---|---|
| Unit (`#[test]` next to the code) | 324 | Passed |
| Mocked — 23 unit tests in `src/ldap/mock.rs` and the 8 integration tests that collect against the mock directory | 31 | Passed |
| Integration (`tests/integration.rs`, the real binary) | 19 | Passed |
| BloodHound ingestion | 1 manual run, 9 files | 0 errors, 0 warnings |
| Real AD lab with credentials | 0 | **Not performed** |

The per-file list of the unit tests and what each integration test verifies
is in `docs/testing.md`.

### Integration tests (19)

`version_and_help`, `nothing_requested_prints_help_and_writes_nothing`,
`dry_run_previews_without_a_session`,
`unimplemented_authentication_is_rejected_before_anything_runs`,
`unsupported_authentication_is_refused_from_a_profile_too`,
`shipped_examples_work_as_documented`,
`missing_credentials_are_rejected_before_any_session`,
`refused_connection_is_a_failed_archive_with_the_stage`,
`an_out_of_scope_controller_is_refused_without_an_archive`,
`end_to_end_collection_against_the_mock_directory`,
`every_module_against_the_mock_directory`,
`discovery_that_cannot_run_is_failed_not_empty`,
`not_implemented_modules_make_the_session_partial`,
`session_commands_work_on_the_archive`, `tampered_archive_is_refused`,
`reopened_session_rebuilds_the_analysis_into_a_new_archive`,
`interrupt_writes_an_archive_and_exits_130`,
`doctor_offline_reports_the_local_environment`, `profile_lifecycle`.

## 8. BloodHound CE verification

A complete `--all --bloodhound` run against the mock directory was uploaded
file by file to a fresh BloodHound CE instance started from the official image
(`specterops/bloodhound`, built 2026-12-16, graph schema 9.11.2).

| File | Records | Errors | Warnings |
|---|---|---|---|
| `users.json` | 262 | 0 | 0 |
| `groups.json` | 17 | 0 | 0 |
| `computers.json` | 5 | 0 | 0 |
| `domains.json` | 1 | 0 | 0 |
| `ous.json` | 6 | 0 | 0 |
| `containers.json` | 18 | 0 | 0 |
| `gpos.json` | 5 | 0 | 0 |
| `enterprisecas.json` | 1 | 0 | 0 |
| `certtemplates.json` | 8 | 0 | 0 |

The graph CE built was queried through CE's API: 262 users, 17 groups, 5
computers, the domain, 6 OUs, 5 GPOs, 18 containers, 1 enterprise CA and 8
certificate templates, plus the placeholder nodes CE creates itself for
trusted domains and for principals named in ACEs; 323 `Contains` edges;
`DC01@LAB.CORP —HostsCAService→ LAB-CA`; 7 templates `—PublishedTo→ LAB-CA`;
`OPS_ADMIN —DCSync→ LAB.CORP` derived by CE from the exported
`GetChanges` / `GetChangesAll`; the three trusts.

CE's own shortest path from `USER0` to `DOMAIN ADMINS` is
`USER0 —MemberOf→ HELPDESK —ForceChangePassword→ OLD_ADMIN —MemberOf→
DOMAIN ADMINS`, the path inAD's attack-path analysis reports for the same
directory.

Limits: the data came from the mock directory, not from a real domain, and
one CE build was tested. Details and how to repeat it:
`docs/bloodhound-compatibility.md`.

## 9. ZIP integrity verification

A `--all --bloodhound --export` run against the mock directory, with the final
build, produced `INAD-Session-LAB_CORP-001c05e7.zip` (131,830 bytes). Checked
with the release binary:

```
$ inad session validate INAD-Session-LAB_CORP-001c05e7.zip
archive : /tmp/inad-sample/final/INAD-Session-LAB_CORP-001c05e7.zip
files   : 50
sha256  : 3ac743f08ae0793a0fa4b7196220bd0c7634b350cf110101d2dc795de0edde5e
  ok   manifest.json
  ok   metadata/session.json
  ok   metadata/target.json
  ok   metadata/collection-status.json
  ok   logs/collection.log
  ok   reports/report.json
  ok   reports/report.md
  ok   reports/report.html
result  : intact            (exit 0)
```

| Check | Result |
|---|---|
| Entries: 9 in `bloodhound/`, 23 in `data/`, 10 in `exports/`, 3 in `metadata/`, 3 in `reports/`, `logs/collection.log`, `manifest.json` | 50 files; the manifest lists 49 (every file but itself) |
| Independent check with a separate script: size and SHA-256 of every manifest entry | 49 of 49 match |
| `unzip -tq` | "No errors detected in compressed data" |
| `sha256sum` of the archive | `3ac743f0…edde5e`, equal to the value `session validate` prints |
| The password inside the archive | 0 occurrences in the 50 files; the recorded command line reads `--password [REDACTED]` |
| Session content (host: a DNS server answers, it has no record for the mock domain) | `status: partial`, exit code 2: 21 modules requested, 20 succeeded, `dns` failed with stage `dns`; the other 20 modules keep their data |
| The same run in a container without network (DNS cannot be queried) | 49 files, no `data/discovery.json`: `discovery` and `dns` are both failed with the reason ("no DNS server answered the queries for 'lab.corp'"), 19 modules succeeded, the same 25 findings, `status: partial`, exit code 2 |
| One byte of a copy flipped | `session validate` exits 1: "read data/users.json from archive: Invalid checksum"; `analyze` refuses the same copy |
| Temporary workspaces left in `/tmp` | None |

The same checks run automatically in `tampered_archive_fails_verification`,
`tampered_archive_is_refused`, `duplicate_entries_are_reported` and
`end_to_end_collection_against_the_mock_directory`.

## 10. What was not performed and what is not implemented

**Not performed: a collection with credentials against a real Active
Directory lab.** No lab credentials were available and the lab did not answer.
What was run against the real lab, read-only and without credentials, on
2026-12-25:

| Run | Result |
|---|---|
| `inad --domain millennium.corp --dc DC01.MILLENNIUM.CORP --dc-ip <address> --port 3268 --use-ldap --no-pass --users` | `status: failed`, exit code 1, stage `tcp-connect` (every attempt timed out) |
| `inad doctor --domain millennium.corp --dc … --dc-ip … --use-ldap --no-pass` | 25 checks: 8 ok, 4 warnings, 10 failed, 3 skipped; no port answered (88, 135, 389, 445, 53, 636, 3268, 3269); exit 1 |

These runs show the failure path on a real target; **no data was collected
from a real domain**. Consequently the behaviour against a Windows domain
controller's exact LDAP answers, and performance on a large domain, are not
verified. The mock directory follows the RFC and the attribute formats of
Active Directory, but it is not Windows.

**Not implemented in 0.1.0, and reported as such:** Kerberos and NTLM binds
and ticket operations; SMB sessions, shares, logged-on sessions, local groups,
registry data; RPC enumeration and share inventory (recorded as
`not-implemented`); AD CS patterns that need CA registry, KDC or HTTP data
(ESC6, ESC8, ESC10, ESC11, ESC16); the content of GPO files; the BloodHound
CE types that depend on this data.

**Known limits:** deny entries are counted, not evaluated; referrals are not
followed; what the reading account cannot see is absent from the result; one
controller is read; the whole snapshot is held in memory. The complete list:
`docs/known-limitations.md`. Every report carries the limitations that apply
to its own session.

## 11. Backward compatibility

- Every option, alias and subcommand of both earlier states still parses
  (compared field by field). Added: the `session validate` subcommand,
  `--tls-no-verify`, and `--to` / `--stdout` for `export` and `report`. The
  global `--format` is optional now and selects an extra report format.
- `--zip`, `--zip-include-raw`, `--save-session`, `--report` and
  `--read-only` are accepted and documented as compatibility flags: the
  archive and the reports are always written, read-only is the only mode.
- Existing session directories are not read: a session is a ZIP now. This is
  the one deliberate break, required by the ZIP-only policy.

## 12. How to reproduce

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo check --all-targets --all-features
cargo test --all-features
cargo build --release

# A real archive to inspect:
mkdir -p /tmp/inad-bh
INAD_TEST_COPY_ARCHIVE_TO=/tmp/inad-bh cargo test --test integration every_module
target/release/inad session validate /tmp/inad-bh/*.zip
unzip -t /tmp/inad-bh/*.zip
```

The oldest supported toolchain was verified with the official image, from
the project directory. The crates come from the host's Cargo cache and the
container has no network:

```bash
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target -e RUSTUP_TOOLCHAIN=1.89.0 \
  -v "$PWD":/work -w /work -v "$HOME/.cargo/registry":/cargo/registry \
  -v "$(mktemp -d)":/cargo -v "$(mktemp -d)":/target \
  rust:1.89-bookworm cargo test --all-features
```

Formatting and clippy were run the same way in the `rust:1-bookworm` image
(rustfmt 1.12.0, clippy 0.1.101), with a rustup directory that already held
the stable toolchain with both components.

On an authorized isolated lab (not done, see section 10):

```bash
inad doctor --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt
inad --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt \
     --all --bloodhound --export --output ./assessments
inad session validate ./assessments/<archive>.zip
```

## 13. Deliverables

| Deliverable | Content |
|---|---|
| **A. Source** | `inAD-0.1.0-Source.zip` with one root folder `inad-0.1.0/`: `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `src/`, `tests/`, `docs/`, `configs/`, `examples/`, `rules/`, `README.md`, `CHANGELOG.md`, `LICENSE`. No `target/`, no results |
| **C. Documentation** | `README.md` (what it does, installation, usage examples, exit codes, sessions, the archive, rules, testing, structure); `CHANGELOG.md`; `docs/cli-reference.md`; `docs/architecture.md`; `docs/zip-export.md`; `docs/bloodhound-compatibility.md`; `docs/known-limitations.md`; `docs/testing.md`; `configs/README.md`; `examples/` |
| **D. This report** | `docs/implementation-report.md` |
