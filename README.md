# inAD

**Active Directory Intelligence Framework**

> Beyond the Directory. Into the Infrastructure.

**Developer:** Inteleon404
**Organization:** BOUNTRIX
**Language:** Rust
**Binary:** `inad`
**Version:** 0.1.1

---

## What is inAD?

inAD is a read-only Active Directory security assessment tool in one binary.
One command collects the directory over LDAP, analyses it, and leaves exactly
one file behind: a ZIP that BloodHound CE ingests as it is or, with
`--full-session`, the complete session archive with the collected data, the
findings and a report.

**One run = one ZIP. Nothing else is written.**

### What 0.1.1 does

| Area | Status | What it really does |
|---|---|---|
| BloodHound CE ingest | Implemented, tested | **The default output.** A plain collection writes `inAD-BloodHound-<DOMAIN>-<id>.zip`: the nine JSON files (format version 6) CE's File Ingest reads, at the root of the ZIP and nothing else. Ingested by BloodHound CE without errors (see `docs/bloodhound-compatibility.md`). |
| `inad bloodhound` | Implemented | The same ZIP by name, from a new collection or rebuilt from a saved session with `--from-session` (no domain controller is contacted). |
| LDAP collection | Implemented | Simple bind or anonymous bind. The transport is detected unless it is forced: LDAPS 636, global catalog over TLS 3269, StartTLS 389, then the plaintext global catalog 3268 without a password. Paging; schema-aware attribute decoding. |
| Discovery and DNS | Implemented | Queries the AD service records (`_ldap._tcp`, `_kerberos._tcp`, `_gc._tcp`, `_kpasswd._tcp`, `_ldap._tcp.dc._msdcs`) and records the outcome of every query. |
| Inventories | Implemented | Users, groups, computers, service principal names, organizational units, containers, group policy objects, trusts, foreign security principals, certificate authorities and templates. |
| Access control | Implemented | Reads every object's security descriptor: ownership, control rights, extended rights, LAPS and gMSA password readers, enrollment rights. |
| Kerberos exposure | Implemented (from LDAP) | AS-REP and Kerberoastable accounts, unconstrained / constrained / resource-based delegation, weak encryption types. No Kerberos network traffic. |
| AD CS | Implemented (from LDAP) | ESC1, 2, 3, 4, 5, 9, 13 and 15 from template flags, EKUs, enrollment rights and write access. |
| Findings and attack paths | Implemented | 34 built-in rules with evidence; shortest paths from unprivileged accounts to privileged targets (up to 6 steps, 100 paths). In the session archive (`--full-session`). |
| Reports | Implemented | JSON, Markdown, HTML (always in the session archive), text and CSV tables (on request). |
| Sessions | Implemented | SQLite index, `list`, `show`, `compare`, `validate`, `export`; re-open a session to add analysis without collecting again. |
| Diagnostics | Implemented | `inad doctor`: local environment, DNS, TCP ports, every LDAP candidate with the result of each step of the session. |
| SMB / RPC | **Partial** | TCP reachability of ports 445 and 135 only. No SMB session, shares, sessions or registry. |
| RPC enumeration, shares | **Not implemented** | Requested with `--rpc` / `--shares`: recorded as `not-implemented`, never faked. |
| Kerberos and NTLM binds | **Not implemented** | `--use-kerberos`, `--ccache`, `--keytab`, `--use-ntlm` are refused with an explanation. |

The full list of what is not collected is in `docs/known-limitations.md`.

### Rules the tool follows

- **Read-only.** inAD only reads. There is no write mode.
- **Scope.** Only the controller you name (with `--dc` / `--dc-ip`) is contacted, plus the DNS server. With `--smb`, the in-scope computers get a TCP connect on ports 445 and 135. A controller outside `--allowlist` stops the run before anything is contacted.
- **No secrets.** The password never reaches the archive, the log or the session database. It is never sent over a plaintext connection unless `--use-ldap` is given. Credential files must be mode `0600`.
- **Failure is failure.** A module that fails is recorded as failed, with its stage and a hint. It never becomes an empty success. The exit code says what happened.
- **Nothing invented.** Findings quote the attribute values behind them. A number that was not collected is absent, not zero.

## Installation

inAD is one binary, built from this source. There is nothing else to install
and no configuration is needed: profiles and the session database are created
under `~/.inad/` (or `$INAD_CONFIG_DIR`) on first use.

Requirements: Rust 1.89 or later (the project tracks `stable`; 1.89 is the
oldest version the locked dependencies build with, and it was verified) and
a C compiler (for the bundled SQLite).

```bash
cargo build --release
cp target/release/inad ~/.local/bin/      # any directory on your PATH
inad --version                            # inad 0.1.1
inad doctor --offline                     # checks the local environment; writes no file
```

`doctor --offline` prints the actual result of each local check: the
configuration directory, the session database, a temporary workspace, the
output directory, the TLS configuration and the bind method. It writes no
file and nothing in the working directory; it creates the configuration
directory and the session database if they do not exist yet, as a collection
does.

## Quick start

```bash
# 1. Collect (the transport is detected; the password is asked for, not typed on the command line)
inad --domain LAB.CORP --dc dc01.lab.corp -u operator@LAB.CORP --password-prompt

# 2. You get one file: the nine BloodHound CE JSON files and nothing else
inAD-BloodHound-LAB_CORP-<id>.zip

# 3. Ingest: BloodHound CE → Administration → File Ingest → upload the ZIP
```

Nothing to extract, nothing to rename. A plain collection (no module flag)
gathers what those nine files need: the domain, users, groups, computers
(with which of them use LAPS), organizational units, containers, group policy
objects, trusts, certificate authorities and certificate templates.

The terminal names the ZIP, its SHA-256 and every file with its object count:

```
session c575392a-f02c-4787-a276-66555e30579b  status: completed  exit code: 0
  succeeded    ldap (1 objects)
  ...
  succeeded    bloodhound (9 objects)
BloodHound CE: inAD-BloodHound-LAB_CORP-c575392a.zip
             9 files, 20997 bytes
sha256:       8e2ca85d9da33b4ca8f930afbc262832a33345aa4702dc4428785d2152369bee
  domains.json (1 objects)
  ...
next: in BloodHound CE open Administration > File Ingest and upload the ZIP
```

`inad bloodhound …` does the same by name. `inad bloodhound --from-session
<zip | id>` rebuilds the ZIP from a saved session archive without contacting
the domain controller.

### Check the environment first (optional)

```bash
inad doctor --domain LAB.CORP --dc dc01.lab.corp -u operator@LAB.CORP --password-prompt
```

`doctor` reports what it finds, one line per check: DNS records, every TCP
port, each step of each LDAP candidate (connect, TLS, bind, rootDSE) in the
order a collection tries them. `inad doctor --offline` checks the local
environment only.

### Preview

```bash
inad --domain LAB.CORP --dc dc01.lab.corp -u operator@LAB.CORP --password-prompt --dry-run
```

`--dry-run` prints what would run — the modules, the transport, the package
and where it goes — and touches nothing.

### The full session archive

```bash
inad --domain LAB.CORP --dc dc01.lab.corp -u operator@LAB.CORP --password-prompt \
     --full-session --output ./assessments
```

`--full-session` writes `./assessments/INAD-Session-LAB_CORP-<id>.zip`:
the collected data, the BloodHound files, the reports, the log and a manifest
with a SHA-256 for every file. It is also implied by everything whose results
live only in that archive: `--all`, `--export`, `--format csv|txt`,
`--kerberos`, `--adcs`, `--acl`, `--spns`, `--analyze`, `--attack-paths`,
`--discovery`, `--dns` and `--smb`.

When a run does not complete, the summary says so and the exit code follows:

```
session b6114f59-69e1-49b9-8f12-f44152152355  status: failed  exit code: 1
  failed       users
no ingest ZIP was written
  failed: users [tcp-connect] TCP connection failed (2 attempt(s)): <dc-ip>:3268: timed out after 20s (…)
          hint: check the address, and that a VPN or firewall lets LDAP through (…)
```

A run that fails before anything was collected writes no ZIP (exit code 1).
A run in which some modules failed writes the package with what the others
collected (exit code 2) and lists each failure with its hint.

In the session archive, start with `reports/report.html` (or `.md`) inside
the ZIP.

`--all` runs every implemented module, including discovery and the DNS
assessment. If the host cannot resolve the domain's service records, give the
controller explicitly as above: the collection then works with that
controller, the DNS modules report what happened (no service record found, or
DNS could not be queried), and the session is `partial` (exit code 2). To
assess DNS as well, run where the domain resolves or pass
`--nameserver <address>`.

### Selected modules only

```bash
inad --domain LAB.CORP --dc dc01.lab.corp -u operator@LAB.CORP --password-prompt \
     --users --groups --computers
```

| Flag | Collects | Output |
|---|---|---|
| `--users` `--groups` `--computers` | Accounts, groups, computers | ingest ZIP with those files |
| `--ous` `--containers` `--gpo` | Organizational units, containers, group policy objects | ingest ZIP with those files |
| `--trusts` | Trusts | ingest ZIP |
| `--adcs` | Certificate authorities, templates, and the AD CS assessment | session archive |
| `--acl` | The access-control relationships of every collected object | session archive |
| `--spns` | Service principal names, and the accounts that carry them | session archive |
| `--kerberos` | Delegation and roasting exposure | session archive |
| `--discovery` `--dns` | Service records over DNS | session archive |
| `--smb` | TCP reachability of 445 and 135 on in-scope hosts | session archive |
| `--analyze` `--attack-paths` | Findings; attack paths | session archive |
| `--bloodhound` | Adds what the CE files need (domain, users, groups, computers, trusts) to any run | — |
| `--export` | CSV tables | session archive |

`--acl`, `--kerberos`, `--analyze`, `--attack-paths` and `--bloodhound`
collect what their analysis needs (the domain, users, groups, computers and
trusts) by themselves, so `inad --domain LAB.CORP --dc dc01.lab.corp --analyze
--attack-paths -u operator@LAB.CORP --password-prompt` is a complete run.
`--adcs` collects the certificate authorities and templates, `--spns` the
accounts and computers that carry them.

## Connecting

| Situation | Command line |
|---|---|
| Normal | `--dc dc01.lab.corp`: the transport is detected — LDAPS 636 → global catalog over TLS 3269 → StartTLS 389 |
| Only an IP address is known | `--dc-ip 10.0.0.5 --dc dc01.lab.corp` (the name is checked against the TLS certificate) |
| LDAPS | `--use-ldaps` (port 636) |
| Plaintext | `--use-ldap` (the password travels unencrypted; never chosen for you) |
| Private CA | `--tls-ca ./lab-ca.pem` |
| One port only | `--port 3268` (Global Catalog) or `--port 3269` |
| Other DNS server | `--nameserver 10.0.0.5` |

The four ports are probed at once and the candidates are tried in the order
above until one binds. A server that answered the bind ends the detection: a
wrong password is sent once, never to a second port. The plaintext global
catalog (3268) is left out whenever a password would be sent. When nothing
bound, the error names every candidate with what it said, and a hint.

The certificate is always checked against the name given with `--dc`. With
`--dc-ip` alone that name is the address, and a certificate issued for the
host name does not match: pass `--dc <hostname>` as well, or `--tls-no-verify`
(insecure; the session records it).

If the domain controller refuses the simple bind itself — LDAP signing
required, channel binding — the run stops with the server's reason and what
to do about it.

### Credentials

| Source | Flag | Notes |
|---|---|---|
| Prompt | `--password-prompt` | Recommended. Not in the history, not in the process list. |
| Environment variable | `--password-env VAR` | |
| File | `--credential-file FILE` | JSON, mode `0600` or stricter (see `configs/`). |
| Argument | `--password '…'` | Visible in the history and the process list. |
| Anonymous | `--no-pass` | Usually reads the rootDSE only. |

The user name may be given as `user@lab.corp`, `DOMAIN\user`, a bare user
name (completed with `--domain`) or a distinguished name. Simple bind is the
only implemented bind.
Kerberos and NTLM are not implemented: their options are refused with an
explanation, also when they come from a profile or a credential file.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `completed`: every requested module succeeded. |
| 2 | `partial`: the ZIP was written, but a module failed or is not implemented. |
| 1 | `failed`: nothing was collected, the package could not be written, an invalid request, or an out-of-scope target. |
| 130 | Interrupted (Ctrl+C): the ZIP holds what was collected before. |

## Working with a session

```bash
inad session list                      # sessions recorded in the local database
inad session show <id>                 # one session, and whether its archive is intact
inad session validate <id | file.zip>  # verify every file's SHA-256, the required files, the JSON
inad session compare <a> <b>           # what changed between two sessions
inad session export <file.zip> --to ./out   # the only command that unpacks an archive

# The BloodHound CE ingest ZIP of a session, without collecting again:
inad bloodhound --from-session <id | INAD-Session-….zip>

# Add analysis to an existing session without collecting again:
inad --session <id | file.zip> --analyze --attack-paths --output ./assessments

# Print, without writing anything:
inad analyze --input file.zip
inad report  --input file.zip --stdout --format markdown
inad export  --input file.zip --stdout --format csv
```

`analyze`, `export` and `report` refuse an archive whose contents no longer
match its manifest. They need a session archive: a collection writes one with
`--full-session`.

## The two packages

**The ingest ZIP** — `inAD-BloodHound-<DOMAIN>-<id>.zip`, the default:

```
├── users.json  groups.json  computers.json  domains.json
├── ous.json  containers.json  gpos.json
└── enterprisecas.json  certtemplates.json
```

Nine files at the root, and nothing else: no manifest, no metadata, no
report. Built in a temporary file, verified by reading every entry back, then
moved into place; an existing file is never overwritten.

**The session archive** — `INAD-Session-<DOMAIN>-<id>.zip`, with `--full-session`:

```
├── manifest.json                     every file with its size and SHA-256
├── metadata/
│   ├── session.json                  status, exit code, modules, notes
│   ├── target.json                   domain, controller, transport, bind method, scope
│   └── collection-status.json        one entry per module: status, objects, error, hint
├── bloodhound/                       the same nine files as the ingest ZIP
├── data/                             what was collected, as JSON
│   ├── meta.json  rootdse.json  schema.json  discovery.json
│   ├── users.json  groups.json  computers.json  ous.json  containers.json
│   ├── gpos.json  trusts.json  foreign_principals.json  spn_index.json
│   ├── cas.json  templates.json  smb.json
│   └── acl_summary.json  kerberos.json  adcs.json  findings.json
│       relationships.json  attack_paths.json
├── exports/                          with --export or --format csv
├── logs/collection.log
└── reports/
    ├── report.html  report.md  report.json
    └── report.txt                   with --format txt
```

Only files that were actually produced are in the archive. Details, the
integrity rules and the guarantees: `docs/zip-export.md`.

## Findings

34 rules in eight families: `AUTH` (roasting, encryption), `DELEG`, `PRIV`,
`POLICY`, `TRUST`, `ACL`, `GPO`, `ADCS`. Each finding carries its severity, a
confidence, the affected objects and the evidence (the attribute values).
The complete reference is `rules/example-rules.toml`.

## Testing

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo check --all-targets --all-features
cargo test --all-features
cargo build --release
```

347 unit tests and 27 integration tests run against a realistic mock LDAP
directory with no network access. What was tested, how, and what was not:
`docs/testing.md`.

## Documentation

| Document | Content |
|---|---|
| `docs/cli-reference.md` | Every option and subcommand |
| `docs/architecture.md` | How the pieces fit together |
| `docs/zip-export.md` | The ingest ZIP and the session archive: layout, integrity, guarantees |
| `docs/bloodhound-compatibility.md` | The BloodHound CE files and how they were verified |
| `docs/known-limitations.md` | What inAD 0.1.1 does not collect or decide |
| `docs/testing.md` | Test classes and results |
| `docs/implementation-report.md` | The audit of 0.1.0: findings, root causes, changes, verification |
| `configs/README.md` | Credential, profile and scope files |
| `rules/example-rules.toml` | Reference of the built-in rules |

## Project structure

```
inad-0.1.1/
├── Cargo.toml  Cargo.lock  rust-toolchain.toml
├── src/
│   ├── main.rs            run, module bookkeeping, session, interrupt handling
│   ├── cli.rs  config.rs  scope.rs  credential.rs
│   ├── dns.rs  discovery.rs  doctor.rs
│   ├── ldap/              connection, TLS policy, transport detection, paged search, error stages
│   ├── objects/           object model, collectors, post-collection resolution
│   ├── acl/               security descriptor parsing and relationships
│   ├── kerberos/  adcs/  rules/  graph/  analysis.rs
│   ├── bloodhound/        the BloodHound CE subsystem
│   │   ├── model.rs       the CE data model (format version 6)
│   │   ├── transform.rs   collected data → the nine CE files
│   │   ├── ingest.rs      packaging the ingest ZIP
│   │   └── sink.rs        BloodHoundSink (ZipSink; HttpIngestSink to come)
│   ├── archive/  session.rs  storage.rs  report.rs  export.rs
│   └── commands.rs  output.rs  logging.rs  error.rs
├── tests/
│   ├── integration.rs     the real binary, end to end
│   └── support/mock_ldap/ a mock directory with schema, descriptors, ADCS and trusts
├── docs/  configs/  examples/  rules/
├── README.md  CHANGELOG.md  LICENSE
```

## Licence

MIT
