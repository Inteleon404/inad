# inAD

**Active Directory Intelligence Framework**

> Beyond the Directory. Into the Infrastructure.

**Developer:** Inteleon404
**Organization:** BOUNTRIX
**Language:** Rust
**Binary:** `inad`
**Version:** 0.1.0

---

## What is inAD?

inAD is a read-only Active Directory security assessment tool in one binary.
One command collects the directory over LDAP, analyses it, and leaves exactly
one file behind: a ZIP archive with the collected data, the findings, a report
and, on request, BloodHound CE compatible files.

**One session = one ZIP. Nothing else is written.**

### What 0.1.0 does

| Area | Status | What it really does |
|---|---|---|
| Discovery and DNS | Implemented | Queries the AD service records (`_ldap._tcp`, `_kerberos._tcp`, `_gc._tcp`, `_kpasswd._tcp`, `_ldap._tcp.dc._msdcs`) and records the outcome of every query. |
| LDAP collection | Implemented | Simple bind or anonymous bind; StartTLS (tried first), LDAPS, or plaintext with `--use-ldap`; paging; Global Catalog port; schema-aware attribute decoding. |
| Inventories | Implemented | Users, groups, computers, service principal names, organizational units, containers, group policy objects, trusts, foreign security principals, certificate authorities and templates. |
| Access control | Implemented | Reads every object's security descriptor: ownership, control rights, extended rights, LAPS and gMSA password readers, enrollment rights. |
| Kerberos exposure | Implemented (from LDAP) | AS-REP and Kerberoastable accounts, unconstrained / constrained / resource-based delegation, weak encryption types. No Kerberos network traffic. |
| AD CS | Implemented (from LDAP) | ESC1, 2, 3, 4, 5, 9, 13 and 15 from template flags, EKUs, enrollment rights and write access. |
| Findings and attack paths | Implemented | 34 built-in rules with evidence; shortest paths from unprivileged accounts to privileged targets (up to 6 steps, 100 paths). |
| Reports | Implemented | JSON, Markdown, HTML (always), text and CSV tables (on request). |
| BloodHound CE export | Implemented, tested | JSON format version 6 for nine object types; ingested by BloodHound CE without errors (see `docs/bloodhound-compatibility.md`). |
| Sessions | Implemented | SQLite index, `list`, `show`, `compare`, `validate`, `export`; re-open a session to add analysis without collecting again. |
| Diagnostics | Implemented | `inad doctor`: local environment, DNS, TCP ports, LDAP/TLS steps, with the actual result of each. |
| SMB / RPC | **Partial** | TCP reachability of ports 445 and 135 only. No SMB session, shares, sessions or registry. |
| RPC enumeration, shares | **Not implemented** | Requested with `--rpc` / `--shares`: recorded as `not-implemented`, never faked. |
| Kerberos and NTLM binds | **Not implemented** | `--use-kerberos`, `--ccache`, `--keytab`, `--use-ntlm` are refused with an explanation. |

The full list of what is not collected is in `docs/known-limitations.md`.

### Rules the tool follows

- **Read-only.** inAD only reads. There is no write mode.
- **Scope.** Only the controller you name (with `--dc` / `--dc-ip`) is contacted, plus the DNS server. With `--smb`, the in-scope computers get a TCP connect on ports 445 and 135. A controller outside `--allowlist` stops the run before anything is contacted.
- **No secrets.** The password never reaches the archive, the log or the session database. Credential files must be mode `0600`.
- **Failure is failure.** A module that fails is recorded as failed, with its stage and a hint. It never becomes an empty success. The exit code says what happened.
- **Nothing invented.** Findings quote the attribute values behind them. A number that was not collected is absent, not zero.

## Installation

inAD is one binary, built from this source. There is nothing else to install
and no configuration is needed: profiles and the session database are created
under `~/.inad/` (or `$INAD_CONFIG_DIR`) on first use.

Requirements: Rust 1.89 or later (the project tracks `stable`; 1.89 is the
oldest version the locked dependencies build with, and it was verified) and a
C compiler (for the bundled SQLite).

```bash
cargo build --release
cp target/release/inad ~/.local/bin/      # any directory on your PATH
inad --version                            # inad 0.1.0
inad doctor --offline                     # checks the local environment; writes no archive
```

`doctor --offline` prints the actual result of each local check: the
configuration directory, the session database, a temporary workspace, the
output directory, the TLS configuration and the bind method. It writes no
archive and nothing in the working directory; it creates the configuration
directory and the session database if they do not exist yet, as a collection
does.

## Quick start

### 1. Check the environment and the target

```bash
inad doctor --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt
```

`doctor` reports what it finds, one line per check: DNS records, every TCP port, each step of the LDAP session (connect, TLS, bind, rootDSE). `inad doctor --offline` checks the local environment only.

### 2. Preview

```bash
inad --domain LAB.CORP --dc dc01.lab.corp \
     --username operator@LAB.CORP --password-prompt \
     --all --bloodhound --dry-run
```

`--dry-run` prints what would run and touches nothing.

### 3. Collect

```bash
inad --domain LAB.CORP --dc dc01.lab.corp \
     --username operator@LAB.CORP --password-prompt \
     --all --bloodhound --export --output ./assessments
```

The result is one file, `./assessments/INAD-Session-LAB_CORP-<id>.zip`, and
a summary on the terminal: the status and exit code, one line per module with
its object count, the archive with its size, and its SHA-256. A module that
failed is listed again with its error stage, the error and a hint.

When a run does not complete, the summary says so and the exit code follows:

```
session b6114f59-69e1-49b9-8f12-f44152152355  status: failed  exit code: 1
  failed       users
archive: INAD-Session-MILLENNIUM_CORP-b6114f59.zip (8 files, 7987 bytes)
sha256:  21436e81575b6ad07f5cfbdff454216431fa8aa15e83ffa5647fe7b905549aab
  failed: users [tcp-connect] TCP connection failed (2 attempt(s)): <dc-ip>:3268: timed out after 20s (…)
          hint: verify the port is reachable (…); --port selects another port, 3268 is the Global Catalog
```

Start with `reports/report.html` (or `.md`) inside the ZIP.

`--all` runs every implemented module, including discovery and the DNS assessment. If the host cannot resolve the domain's service records, give the controller explicitly as above: the collection then works with that controller, the DNS modules report what happened (no service record found, or DNS could not be queried), and the session is `partial` (exit code 2). To assess DNS as well, run where the domain resolves or pass `--nameserver <address>`.

### Selected modules only

```bash
inad --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt \
     --users --groups --computers --acl --analyze --attack-paths
```

| Flag | Collects |
|---|---|
| `--users` `--groups` `--computers` `--spns` | Accounts, groups, computers, service principal names |
| `--ous` `--containers` `--gpo` | Organizational units, containers, group policy objects |
| `--trusts` `--adcs` | Trusts; certificate authorities and templates |
| `--acl` | Access-control relationships |
| `--kerberos` | Delegation and roasting exposure |
| `--discovery` `--dns` | Service records over DNS |
| `--smb` | TCP reachability of 445 and 135 on in-scope hosts |
| `--analyze` `--attack-paths` | Findings; attack paths |
| `--bloodhound` `--export` | BloodHound CE files; CSV tables |

`--acl`, `--kerberos`, `--analyze`, `--attack-paths` and `--bloodhound` collect
what their analysis needs (the domain, users, groups, computers and trusts) by
themselves, so `inad --domain LAB.CORP --dc dc01.lab.corp --analyze
--attack-paths --username … --password-prompt` is a complete run. `--adcs`
collects the certificate authorities and templates, `--spns` the accounts and
computers that carry them.

## Connecting

| Situation | Command line |
|---|---|
| Normal | `--dc dc01.lab.corp` (StartTLS on 389 is tried first; fall back only with `--use-ldap`) |
| LDAPS | `--use-ldaps` (port 636) |
| Only an IP address is known | `--dc-ip 10.0.0.5 --dc dc01.lab.corp` (the name is checked against the TLS certificate) |
| Private CA | `--tls-ca ./lab-ca.pem` |
| Global Catalog only | `--port 3268` (or `3269` with `--use-ldaps`) |
| Other DNS server | `--nameserver 10.0.0.5` |

A password is never sent over a plaintext connection unless `--use-ldap` is
given. `--tls-no-verify` disables certificate verification; a run that used it
says so in its report.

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
| 2 | `partial`: the archive was written, but a module failed or is not implemented. |
| 1 | `failed`: no data, an invalid request, or an out-of-scope target. |
| 130 | Interrupted (Ctrl+C): the archive holds what was collected before. |

## Working with a session

```bash
inad session list                      # sessions recorded in the local database
inad session show <id>                 # one session, and whether its archive is intact
inad session validate <id | file.zip>  # verify every file's SHA-256, the required files, the JSON
inad session compare <a> <b>           # what changed between two sessions
inad session export <file.zip> --to ./out   # the only command that unpacks an archive

# Add analysis to an existing session without collecting again:
inad --session <id | file.zip> --analyze --attack-paths --bloodhound --output ./assessments

# Print, without writing anything:
inad analyze --input file.zip
inad report  --input file.zip --stdout --format markdown
inad export  --input file.zip --stdout --format csv
```

`analyze`, `export` and `report` refuse an archive whose contents no longer match its manifest.

## The archive

```
INAD-Session-LAB_CORP-<id>.zip
├── manifest.json                     every file with its size and SHA-256
├── metadata/
│   ├── session.json                  status, exit code, modules, notes
│   ├── target.json                   domain, controller, transport, bind method, scope
│   └── collection-status.json        one entry per module: status, objects, error, hint
├── bloodhound/                       with --bloodhound
│   ├── users.json  groups.json  computers.json  domains.json
│   ├── ous.json  gpos.json  containers.json
│   └── enterprisecas.json  certtemplates.json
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

324 unit tests and 19 integration tests run against a realistic mock LDAP
directory with no network access. What was tested, how, and what was not:
`docs/testing.md`.

## Documentation

| Document | Content |
|---|---|
| `docs/cli-reference.md` | Every option and subcommand |
| `docs/architecture.md` | How the pieces fit together |
| `docs/zip-export.md` | The session archive: layout, integrity, guarantees |
| `docs/bloodhound-compatibility.md` | The BloodHound CE files and how they were verified |
| `docs/known-limitations.md` | What inAD 0.1.0 does not collect or decide |
| `docs/testing.md` | Test classes and results |
| `docs/implementation-report.md` | Audit findings, root causes, changes, verification |
| `configs/README.md` | Credential, profile and scope files |
| `rules/example-rules.toml` | Reference of the built-in rules |

## Project structure

```
inad-0.1.0/
├── Cargo.toml  Cargo.lock  rust-toolchain.toml
├── src/
│   ├── main.rs            run, module bookkeeping, session, interrupt handling
│   ├── cli.rs  config.rs  scope.rs  credential.rs
│   ├── dns.rs  discovery.rs  doctor.rs
│   ├── ldap/              connection, TLS policy, paged search, error stages
│   ├── objects/           object model, collectors, post-collection resolution
│   ├── acl/               security descriptor parsing and relationships
│   ├── kerberos/  adcs/  rules/  graph/  analysis.rs
│   ├── bloodhound/        BloodHound CE export (format 6)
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
