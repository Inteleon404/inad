<p align="center">
  <a href="https://inad.redrecon.cfd/">
    <img src="https://raw.githubusercontent.com/Inteleon404/inad/main/docs/brand/inad-logo.svg" alt="inAD logo" width="190">
  </a>
</p>

<h3 align="center">Active Directory Intelligence Framework</h3>

<p align="center">A read-only Active Directory security assessment tool, in a single Rust binary.</p>

<p align="center">
  <a href="https://github.com/Inteleon404/inad/releases"><img src="https://img.shields.io/github/v/release/Inteleon404/inad?style=flat-square&color=4c8cff&label=release" alt="Latest release"></a>
  <a href="https://github.com/Inteleon404/inad/blob/main/LICENSE"><img src="https://img.shields.io/github/license/Inteleon404/inad?style=flat-square&color=17b9b0&label=license" alt="License"></a>
  <img src="https://img.shields.io/badge/rust-1.89%2B-orange?style=flat-square&logo=rust" alt="Rust 1.89 or newer">
  <img src="https://img.shields.io/badge/mode-read--only-2f9e44?style=flat-square" alt="Read-only mode">
  <a href="https://inad.redrecon.cfd/"><img src="https://img.shields.io/badge/docs-online-4c8cff?style=flat-square" alt="Online documentation"></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#features">Features</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#the-archive">Archive</a> ·
  <a href="https://inad.redrecon.cfd/">Docs</a>
</p>

---

## Overview

**inAD** authenticates to a domain controller over LDAP, collects the directory in a single read-only session, analyses it for misconfigurations and privilege-escalation paths, and leaves one file behind: by default a BloodHound CE ingest ZIP, or — with `--full-session` — a full session archive with the collected data, the findings and a report.

Collection is strictly read-only, scoped to the controller you name, and honest about its results: a module that fails is recorded as failed with its stage and a hint, never an empty success, and findings quote the attribute values behind them.

> **One run, one ZIP. Nothing else is written.**

## Features

| Area | What it does |
|---|---|
| **Collection** | Users, groups, computers, SPNs, OUs, containers, GPOs, trusts, foreign principals, CAs and certificate templates — over a single LDAP bind. |
| **Access control** | Every object's security descriptor: ownership, control and extended rights, LAPS and gMSA readers, enrollment rights. |
| **Kerberos** | Roastable accounts, unconstrained / constrained / RBCD delegation, and weak encryption — derived from LDAP, with no Kerberos network traffic. |
| **AD CS** | ESC1, 2, 3, 4, 5, 9, 13 and 15 from template flags, EKUs, enrollment and write access. |
| **Analysis** | 34 finding rules with evidence, and shortest attack paths from unprivileged accounts to privileged targets. |
| **Output** | BloodHound CE ingest ZIP as the **default output** (format v6); JSON / Markdown / HTML reports and verifiable, re-openable sessions with `--full-session`. |

Full capability matrix, including what inAD does *not* collect, is in [`docs/known-limitations.md`](docs/known-limitations.md).

## Installation

### Debian · Kali · Ubuntu (amd64)

```bash
sudo dpkg -i inad_0.1.1-1_amd64.deb
inad --version
```

### From source

Requires **Rust 1.89+** and a C compiler (for the bundled SQLite). No configuration is needed — profiles and the session database are created under `~/.inad/` on first use.

```bash
git clone https://github.com/inteleon404/inad && cd inad
cargo build --release
cp target/release/inad ~/.local/bin/
inad doctor --offline
```

`inad doctor --offline` verifies the local environment and writes nothing.

## Usage

**1 — Verify the environment and the target**

```bash
inad doctor --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt
```

`doctor` reports one line per check: DNS records, every TCP port, and each step of the LDAP session.

**2 — Preview the plan**

```bash
inad --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt --dry-run
```

`--dry-run` prints what would run — the modules, the transport, the package — and touches nothing.

**3 — Collect**

```bash
inad --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt
```

A plain collection writes one upload-ready file, `inAD-BloodHound-LAB_CORP-<id>.zip` — the nine BloodHound CE JSON files, ready for **BloodHound CE → Administration → File Ingest**. `inad bloodhound …` does the same by name, and `inad bloodhound --from-session <zip|id>` rebuilds the ZIP from a saved session without contacting the controller.

For the complete session archive — collected data, findings, reports — add `--full-session`:

```bash
inad --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt \
     --full-session --export --output ./assessments
```

The result is `./assessments/INAD-Session-LAB_CORP-<id>.zip`, plus a short terminal summary (status, exit code, per-module object counts, archive size and SHA-256). Start with `reports/report.html` inside it.

### Selected modules

```bash
inad --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt \
     --users --groups --computers --acl --analyze --attack-paths
```

| Group | Flags |
|---|---|
| Inventory | `--users` `--groups` `--computers` `--spns` `--ous` `--containers` `--gpo` |
| Security | `--acl` `--kerberos` `--adcs` `--trusts` |
| Discovery | `--discovery` `--dns` `--smb` |
| Analysis | `--analyze` `--attack-paths` |
| Output | `--bloodhound` `--export` |

The analysis modules (`--acl`, `--kerberos`, `--analyze`, `--attack-paths`, `--bloodhound`) pull what they need on their own, so an `--analyze --attack-paths` run is complete by itself. Modules whose results live only in the session archive imply `--full-session`. Every option and subcommand is in [`docs/cli-reference.md`](docs/cli-reference.md).

### Connecting

| Situation | Command line |
|---|---|
| Normal | `--dc dc01.lab.corp` — transport auto-detected: LDAPS 636 → global catalog over TLS 3269 → StartTLS 389 |
| LDAPS | `--use-ldaps` (port 636) |
| Only an IP is known | `--dc-ip 10.0.0.5 --dc dc01.lab.corp` (name checked against the TLS cert) |
| One port only | `--port 3268` or `--port 3269` |
| Plaintext | `--use-ldap` (password travels unencrypted; never chosen for you) |
| Private CA | `--tls-ca ./lab-ca.pem` |
| Other DNS server | `--nameserver 10.0.0.5` |

The candidates are probed at once and tried in order until one binds; the plaintext global catalog (3268) is never used for a password. A simple bind the controller refuses on policy grounds (LDAP signing, channel binding) stops the run with the server's reason and a hint.

### Credentials

| Source | Flag |
|---|---|
| Prompt (recommended) | `--password-prompt` |
| Environment variable | `--password-env VAR` |
| File, mode `0600` | `--credential-file FILE` |
| Anonymous | `--no-pass` |

Simple bind is the only implemented bind; Kerberos and NTLM options are refused with an explanation.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | **completed** — every requested module succeeded. |
| `2` | **partial** — the ZIP was written, but a module failed or is not implemented. |
| `1` | **failed** — no data, an invalid request, or an out-of-scope target. |
| `130` | **interrupted** — Ctrl+C; the ZIP holds what was collected before. |

## Working with a session

```bash
inad session list
inad session show <id>
inad session compare <a> <b>
inad bloodhound --from-session <id>
inad --session <id> --analyze --attack-paths
```

- `session list` — recorded sessions.
- `session show <id>` — one session, and whether its archive is intact.
- `session compare <a> <b>` — what changed between two sessions.
- `bloodhound --from-session <id>` — rebuild the ingest ZIP from a saved session, no controller contact.
- `--session <id> --analyze …` — re-analyse an existing session without collecting again (needs a `--full-session` archive).

## The archive

A plain run writes the **ingest ZIP** — `inAD-BloodHound-<DOMAIN>-<id>.zip`: nine CE JSON files at the root and nothing else. With `--full-session` you get the complete archive:

```
INAD-Session-LAB_CORP-<id>.zip
├── manifest.json     every file with its size and SHA-256
├── metadata/         session, target and per-module status
├── bloodhound/       the nine CE files (same as the default ingest ZIP)
├── data/             the collected directory, as JSON
├── exports/          with --export or --format csv
├── logs/
└── reports/          report.html · report.md · report.json
```

Only files actually produced appear in the archive. Layout, integrity and guarantees are in [`docs/zip-export.md`](docs/zip-export.md).

## Findings

34 rules in eight families — `AUTH`, `DELEG`, `PRIV`, `POLICY`, `TRUST`, `ACL`, `GPO`, `ADCS` — each carrying a severity, a confidence, the affected objects and the evidence. Full rule reference: [`rules/example-rules.toml`](rules/example-rules.toml).

## Testing

```bash
cargo test --all-features
cargo build --release
```

347 unit tests and 27 integration tests run against a realistic mock LDAP directory, with no network access. Details: [`docs/testing.md`](docs/testing.md).

## Documentation

Full documentation: **[inad.redrecon.cfd](https://inad.redrecon.cfd/)**

| Document | Content |
|---|---|
| [`docs/cli-reference.md`](docs/cli-reference.md) | Every option and subcommand |
| [`docs/architecture.md`](docs/architecture.md) | How the pieces fit together |
| [`docs/zip-export.md`](docs/zip-export.md) | The session archive |
| [`docs/bloodhound-compatibility.md`](docs/bloodhound-compatibility.md) | BloodHound CE files and verification |
| [`docs/known-limitations.md`](docs/known-limitations.md) | What inAD does not collect |

## Star History

<p align="center">
  <a href="https://www.star-history.com/#inteleon404/inad&Date">
    <img src="https://api.star-history.com/svg?repos=inteleon404/inad&type=Date&legend=top-left" alt="Star History" width="600">
  </a>
</p>
