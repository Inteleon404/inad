# Architecture

**One CLI. One target configuration. One run, one ZIP.**

inAD is a single Rust binary (one crate, no workspace). The operator gives
the connection details once and selects modules; the run decides what to
collect, records the outcome of every module, and turns the result into one
verified package: the BloodHound CE ingest ZIP by default, the session
archive with `--full-session`.

```
inad [target, auth, transport, modules, bloodhound, output, performance, safety]
  │
  ├─ subcommand: profile · session · bloodhound · doctor · analyze · export · report
  │
  └─ assessment (default)
       1. resolve configuration   defaults ← profile ← command line
       2. the plan                the modules asked for, or the BloodHound collection
       3. the package             ingest ZIP, or the session archive when --full-session
                                  or a module implies it
       4. resolve scope           --scope file, --allowlist, --exclude, --no-auto-scope
       5. validate the request    unsupported authentication, conflicting options, archive name
       6. check scope             a controller given with --dc / --dc-ip must be in scope
       7. --dry-run?              print the preview, stop
       8. --session?              re-open: load and verify the archive, go to 12
       9. resolve credentials     prompt → environment → file → argument; or anonymous
      10. record the session      SQLite row (status "running"); private workspace /tmp/inad-work-<uuid>
      11. collect                 discovery (DNS SRV) · one LDAP session · SMB probes
                                  the BloodHound files are built from what was collected
      12. analyse                 access control · Kerberos exposure · AD CS · rules · attack paths
      13. ingest ZIP              validate → stage → verify → move into place
          or session archive      data/ · exports/ · bloodhound/ · reports/ · logs/ → manifest → verify
```

## Principles

| Principle | Where it is enforced |
|---|---|
| Read-only | There is no write operation anywhere; `--read-only` exists for compatibility and is the only mode |
| Explicit scope | `scope.rs`: the controller is checked before the first packet; `--smb` probes only in-scope computers |
| No secrets at rest | `Secret` redacts itself; the log redacts known secrets; `metadata/target.json` records the source, never the value |
| Failure stays failure | `CollectionStatus`: one `ModuleStatus` per module; overall status `completed` / `partial` / `failed`; exit code 0 / 2 / 1 |
| One package | Ingest ZIP: `bloodhound::sink` stages, verifies and never overwrites. Session archive: `archive.rs` assembles everything in a private workspace; `finalize` refuses an incomplete layout and verifies the ZIP before reporting success |
| The password once | `ldap::connect_auto`: a server that answered the bind ends the transport detection; a password never goes over plaintext |
| Nothing invented | The model uses `Option` for every value that may be absent; findings quote the values they are based on |

## Modules

| Area | Files | Responsibility |
|---|---|---|
| Orchestration | `main.rs` | The run: configuration, scope, validation, credentials, module bookkeeping, interrupt handling, archive finalization, exit code |
| Command line | `cli.rs` | Every option and subcommand (`clap`), in eight help sections; `CollectionPlan` (which modules run, the default BloodHound collection, which are not implemented); which package a run writes |
| Configuration | `config.rs` | `Config` (defaults ← profile ← command line), `ProfileManager` (TOML profiles; never a password) |
| Scope | `scope.rs` | Allowlist / exclusions, the dry-run preview |
| Credentials | `credential.rs` | `Secret`, the resolution chain, the credential file (JSON, mode 0600), refusal of Kerberos files |
| DNS | `dns.rs` | SRV, A and AAAA lookups (`hickory-resolver`), with a negative answer told apart from a failed query |
| Discovery | `discovery.rs` | The five AD service record queries and the host records, each with its outcome |
| LDAP | `ldap/mod.rs`, `ldap/tls.rs` | Address resolution, parallel port probes, transport detection (`AUTO_ENDPOINTS`, `connect_auto`), forced StartTLS / LDAPS / plaintext, TCP connect with retries, simple or anonymous bind, rootDSE, schema-driven paged search, referrals, tolerant entry decoding, errors by stage with a hint |
| Objects | `objects/` | The object model (`AdSnapshot` and its parts), the collectors, and the resolution after collection (identifiers, containers, group members, primary groups, LAPS, enabled templates) |
| Access control | `acl/` | Self-relative security descriptor parsing; relationships by entry type with the schema (class chain, attribute and extended-right GUIDs); inheritance; enrollment rights |
| Assessments | `kerberos/`, `adcs/` | Delegation, roasting exposure, encryption types; certificate template and CA patterns with a confidence |
| Analysis | `analysis.rs`, `rules/`, `graph/` | One entry point for everything derived: 34 rules, the relationship graph, attack paths (reverse BFS from privileged targets) |
| BloodHound | `bloodhound/` | The CE ingest pipeline: `model.rs` (the CE data model, format version 6), `transform.rs` (collected data → the nine CE files, `validate`), `ingest.rs` (packaging the ZIP), `sink.rs` (`BloodHoundSink` and `ZipSink`). Reads a snapshot; never the network; not the report or the session |
| Output | `report.rs`, `export.rs`, `session.rs` | JSON / Markdown / HTML / text reports; CSV tables; the data files; loading a session back |
| Archive | `archive.rs` | Workspace, manifest, finalize, verify, extract |
| Sessions | `storage.rs` | SQLite index of sessions (`rusqlite`, bundled) |
| Diagnostics | `doctor.rs` | Local environment, DNS, ports, every LDAP candidate of the collection's list with each step of the session |
| SMB | `smb/` | TCP connect to 445 and 135 |
| Support | `output.rs`, `logging.rs`, `error.rs` | Status types; `tracing` to stderr with redaction; the error type |

## The LDAP session

```
select controller       --dc / --dc-ip, else the SRV records of the domain
   │
resolve addresses       --dc-ip, else the name via --nameserver or the system resolver
   │
choose the transport    forced by --use-ldaps, --use-ldap or --port — or detected:
   │                      probe 636, 3269, 389, 3268 at once, then in that order
   │                      the first that binds is used; plaintext only without a password
   │                      a server that answered the bind ends the detection
   │
TCP connect             retries, connect timeout ..................... stage tcp-connect
   │
TLS                     StartTLS on 389 or LDAPS on 636 / 3269 ....... stage tls
   │                    certificate verified against --dc's name, system roots or --tls-ca
   │                    plaintext only with --use-ldap, or without a secret
bind                    simple bind, or anonymous with --no-pass .... stage authentication
   │
rootDSE                 naming contexts, functional levels ........... stage query / timeout
   │
paged search            page size --page-size (100–1000), cookies followed to the end
                        attribute list only, size and time limits, referrals counted
```

Each stage has its own error type with a `stage` name and a `hint`. The
same classification is used by the collection, by `doctor`, and in
`metadata/collection-status.json`:

| Stage | Meaning |
|---|---|
| `dns-resolution` | The controller's name has no address on this machine |
| `dc-discovery` | No controller given and none found in DNS (or `--no-auto-scope`) |
| `dns` | The DNS assessment found no service record for the domain, no server answered, or the name server given with `--nameserver` is unusable |
| `tcp-connect` | Connection refused or timed out — for a detected transport, on every candidate: the error names each |
| `tls` | StartTLS refused, certificate not verified, CA file unusable, or a plaintext connection would carry the password |
| `authentication` | Bind refused — wrong credentials, or a policy of the domain controller (LDAP signing, channel binding), with the server's reason — or rootDSE unreadable afterwards |
| `permissions` | LDAP result 50 (insufficient access) |
| `query` | Any other LDAP result code |
| `timeout` | An operation did not answer in time |
| `protocol` | The answer could not be decoded |
| `scope` | A target outside the allowed scope |
| `not-implemented` | Requested, absent from this version |
| `interrupted` | Ended by Ctrl+C |
| `io`, `export`, `internal` | Local problems |

Entry decoding never assumes a value is a string: integers and booleans are
rendered as text, a non-UTF-8 value makes the attribute binary (hex), and a
malformed entry stops the module with a protocol error that names the search
base, filter and number of entries read before it — instead of a crash.

### Interrupts

SIGINT and SIGTERM set a flag and shut the session socket down (the only
system call a signal handler may make), so the operation in progress returns
at once. The collection loop sees the flag between steps; modules without a
result are recorded with the stage `interrupted`, the package is written
with what was collected and the exit code is 130.

## Collection and resolution

All collectors share **one LDAP session**, run in sequence, and read only
the attribute lists they need. Password attributes are never requested.

After the collectors, `objects::finalize` resolves what the raw entries only
name: identifiers (SID for principals, object GUID otherwise), the parent of
every object, group membership into and out of groups, the primary group,
LAPS presence, which templates each certificate authority issues.

`acl::analyze` then parses every collected security descriptor and turns its
entries into named relationships: ownership, `GenericAll`, `GenericWrite`,
`WriteDacl`, `WriteOwner`, `AddMember`, `ForceChangePassword`,
`AddAllowedToAct`, `ReadLAPSPassword`, `ReadGMSAPassword`, `WriteSPN`,
`AddKeyCredentialLink`, `WriteGPLink`, the replication rights. For each
entry it applies the schema: an inherited entry counts only when its object
class restriction admits the object's class chain; an entry scoped to a
property is matched by the attribute's `schemaIDGUID`; rights held by
administrative principals are still recorded, and filtered where a rule
expects them. Deny entries are counted and not evaluated.

## BloodHound CE ingest

`bloodhound` is a pipeline with four parts, each in its own file:

1. **Model** (`model.rs`): the CE JSON format version 6 — the record types,
   the keys CE decodes per file type, the edge kinds it has.
2. **Transform** (`transform.rs`): `AdSnapshot` → `BloodhoundExport`, one
   `ExportedFile` per type for which something was collected, plus the
   warnings for what could not be represented. `validate` checks the result
   against the model; `build` does both and passes on either the export or
   every problem.
3. **Packaging** (`ingest.rs`): the name of the ZIP
   (`inAD-BloodHound-<DOMAIN>-<id8>.zip`) and `ingest`, which hands exactly
   the export's files to a sink.
4. **Sink** (`sink.rs`): the `BloodHoundSink` trait — `deliver(&files)`.
   `ZipSink` is the one implementation: it writes the files at the root of
   one ZIP after checking that each name is a plain `<type>.json`, builds it
   in a staging file, verifies every entry byte for byte and publishes it
   without overwriting. A future `HttpIngestSink` uploads the same files to
   the CE API; the callers know the trait only.

The module reads a snapshot and never touches the network. It depends on the
object model and the error type, not on the report or the session — which is
what lets `inad bloodhound --from-session` rebuild a package from a stored
session, and lets a live upload arrive without a change above the sink.

In a run, `collect_ldap` builds the export once, from the modules that
succeeded (`bloodhound_kinds`). The session archive stores the files under
`bloodhound/`; an ingest run keeps the export in memory and delivers it at
the end of the run.

## Analysis

`analysis::analyze` is the single entry point, used by the collection run and
by the `analyze`, `report` and `export` subcommands alike, so a re-opened
session gives the same results as the original run:

1. **Kerberos exposure** from account flags and attributes.
2. **AD CS** from template flags, EKUs, issuance policy links, enrollment
   rights and write access, each with a confidence (`high`, `medium`, `low`).
3. **Rules**: 34 rules in eight families over the snapshot and the two
   assessments. A rule with no affected object is not a finding.
4. **Graph and attack paths**: nodes are objects, edges are membership,
   delegation and control relationships, with `DCSync` as one edge per
   principal holding both replication rights. A reverse breadth-first search
   from the privileged targets (groups with `adminCount` or marked high
   value, accounts with `adminCount`, the well-known administrative SIDs,
   domain controllers, the domain itself) marks everything that can reach
   them; a forward search
   from each unprivileged account then returns the shortest path, which ends
   at the first privileged object it reaches.

## Output

A run ends in one package (`docs/zip-export.md`). The **ingest ZIP** is the
default: the BloodHound CE files, verified and moved into place. The
**session archive** is everything assembled in the private workspace and
finalised under a manifest — written with `--full-session`, and by every
module whose results exist only there (`--analyze`, `--attack-paths`,
`--kerberos`, `--adcs`, `--acl`, `--spns`, `--discovery`, `--dns`, `--smb`,
`--all`, `--export`). A re-opened session always writes the archive.

Long tables in the human-readable reports stop at 50 rows; the JSON report
and the `data/` files are complete.

Logs go to **stderr**, so JSON on stdout stays parseable. By default inAD's
own events are logged at `info` and everything else at `warn`; `--verbose`
logs everything at `info`, `--debug` at `debug` (with target, file and line),
`--quiet` at `warn`. The `RUST_LOG` environment variable replaces these
defaults. Colours are used only when stderr is a terminal and `NO_COLOR` is
not set. The same events, with secrets redacted, go to
`logs/collection.log`.

## Testing

Unit tests live next to the code they test. `src/ldap/mock.rs` includes the
mock directory of `tests/support/mock_ldap/` and drives the real collection,
analysis and export code against it over a real TCP socket. The integration
tests run the real binary. Details: `docs/testing.md`.
