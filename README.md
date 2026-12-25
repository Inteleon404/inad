<p align="center">
  <img src="docs/brand/inad-logo.svg" alt="inAD" width="180">
</p>

<h3 align="center">Active Directory Intelligence Framework</h3>

<p align="center"><i>Beyond the Directory. Into the Infrastructure.</i></p>

<p align="center">
  <a href="https://github.com/inteleon404/inad/stargazers"><img src="https://img.shields.io/github/stars/inteleon404/inad?style=flat-square&color=f5c518&label=Stars" alt="Stars"></a>
  <a href="https://github.com/inteleon404/inad/network/members"><img src="https://img.shields.io/github/forks/inteleon404/inad?style=flat-square&color=8a8a8a&label=Forks" alt="Forks"></a>
  <a href="https://github.com/inteleon404/inad/releases"><img src="https://img.shields.io/github/v/release/inteleon404/inad?style=flat-square&color=4c8cff&label=Release" alt="Release"></a>
  <a href="https://github.com/inteleon404/inad/issues"><img src="https://img.shields.io/github/issues/inteleon404/inad?style=flat-square&color=d64545&label=Issues" alt="Issues"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/inteleon404/inad?style=flat-square&color=17b9b0&label=License" alt="License"></a>
  <img src="https://img.shields.io/badge/built%20with-Rust-orange?style=flat-square&logo=rust" alt="Rust">
  <img src="https://img.shields.io/badge/mode-read--only-2f9e44?style=flat-square" alt="Read-only">
  <a href="https://inad.redrecon.cfd/"><img src="https://img.shields.io/badge/docs-inad.redrecon.cfd-4c8cff?style=flat-square" alt="Docs"></a>
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#installation">Installation</a> •
  <a href="#quick-start">Quick start</a> •
  <a href="#connecting">Connecting</a> •
  <a href="#the-archive">Archive</a> •
  <a href="https://inad.redrecon.cfd/">Documentation</a>
</p>

<p align="center">
  <sub>If inAD is useful to you, consider leaving a ⭐ — it helps others find the project.</sub>
</p>

---

**inAD** is a read-only Active Directory security-assessment tool in a single binary. One command collects the directory over LDAP, analyses it, and leaves exactly one file behind: a ZIP archive with the collected data, the findings, a report and — on request — BloodHound CE compatible files.

> **One session = one ZIP. Nothing else is written.**

<table>
<tr><td><b>Developer</b></td><td>Inteleon404</td><td><b>Language</b></td><td>Rust</td></tr>
<tr><td><b>Organization</b></td><td>BOUNTRIX</td><td><b>Binary</b></td><td><code>inad</code></td></tr>
</table>

## Features

- **Read-only by design** — inAD only reads. There is no write mode, and the password never reaches the archive, the log or the session database.
- **One-session collection** — users, groups, computers, SPNs, OUs, containers, GPOs, trusts, foreign principals, certificate authorities and templates over a single LDAP bind.
- **Access-control analysis** — every object's security descriptor: ownership, control and extended rights, LAPS and gMSA readers, enrollment rights.
- **Kerberos exposure (from LDAP)** — AS-REP / Kerberoastable accounts, unconstrained / constrained / RBCD delegation, weak encryption — with no Kerberos network traffic.
- **AD CS** — ESC1, 2, 3, 4, 5, 9, 13 and 15 from template flags, EKUs, enrollment and write access.
- **Findings & attack paths** — 34 built-in rules with evidence; shortest paths from unprivileged accounts to privileged targets (up to 6 steps, 100 paths).
- **BloodHound CE export** — format version 6 for nine object types, ingested without errors.
- **Portable, verifiable sessions** — SQLite index with `list`, `show`, `compare`, `validate`, `export`; re-open a session to add analysis without collecting again.
- **Honest failure** — a failed module is recorded as failed with its stage and a hint, never an empty success. Nothing is invented; findings quote the attribute values behind them.

## Installation

### Debian · Kali · Ubuntu (amd64)

```bash
sudo dpkg -i inad_0.1.0-1_amd64.deb
inad --version
```

### From source

Requires **Rust 1.89+** and a C compiler (for the bundled SQLite). No configuration needed — profiles and the session database are created under `~/.inad/` on first use.

```bash
git clone https://github.com/inteleon404/inad
cd inad
cargo build --release
cp target/release/inad ~/.local/bin/
inad --version
inad doctor --offline      # checks the local environment; writes no archive
```

## Quick start

**1 — Check the environment and the target**

```bash
inad doctor --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt
```

`doctor` reports one line per check: DNS records, every TCP port, each step of the LDAP session (connect, TLS, bind, rootDSE).

**2 — Preview (touches nothing)**

```bash
inad --domain LAB.CORP --dc dc01.lab.corp \
     --username operator@LAB.CORP --password-prompt \
     --all --bloodhound --dry-run
```

**3 — Collect**

```bash
inad --domain LAB.CORP --dc dc01.lab.corp \
     --username operator@LAB.CORP --password-prompt \
     --all --bloodhound --export --output ./assessments
```

The result is one file — `./assessments/INAD-Session-LAB_CORP-<id>.zip` — and a terminal summary: status and exit code, one line per module with its object count, the archive with its size and SHA-256. Start with `reports/report.html` inside the ZIP.

### Selected modules

```bash
inad --domain LAB.CORP --dc dc01.lab.corp --username operator@LAB.CORP --password-prompt \
     --users --groups --computers --acl --analyze --attack-paths
```

| Flag | Collects |
|---|---|
| `--users` `--groups` `--computers` `--spns` | Accounts, groups, computers, SPNs |
| `--ous` `--containers` `--gpo` | OUs, containers, group policy objects |
| `--trusts` `--adcs` | Trusts; certificate authorities and templates |
| `--acl` | Access-control relationships |
| `--kerberos` | Delegation and roasting exposure |
| `--discovery` `--dns` | Service records over DNS |
| `--smb` | TCP reachability of 445 and 135 on in-scope hosts |
| `--analyze` `--attack-paths` | Findings; attack paths |
| `--bloodhound` `--export` | BloodHound CE files; CSV tables |

`--acl`, `--kerberos`, `--analyze`, `--attack-paths` and `--bloodhound` pull what their analysis needs by themselves, so an `--analyze --attack-paths` run is complete on its own.

## Connecting

| Situation | Command line |
|---|---|
| Normal | `--dc dc01.lab.corp` (StartTLS on 389 first; fall back only with `--use-ldap`) |
| LDAPS | `--use-ldaps` (port 636) |
| Only an IP is known | `--dc-ip 10.0.0.5 --dc dc01.lab.corp` (name checked against the TLS cert) |
| Private CA | `--tls-ca ./lab-ca.pem` |
| Global Catalog only | `--port 3268` (or `3269` with `--use-ldaps`) |
| Other DNS server | `--nameserver 10.0.0.5` |

### Credentials

| Source | Flag | Notes |
|---|---|---|
| Prompt | `--password-prompt` | Recommended — not in history or process list. |
| Environment variable | `--password-env VAR` | |
| File | `--credential-file FILE` | JSON, mode `0600` or stricter. |
| Argument | `--password '…'` | Visible in history and process list. |
| Anonymous | `--no-pass` | Usually reads the rootDSE only. |

Simple bind is the only implemented bind. Kerberos and NTLM options are refused with an explanation, including from a profile or credential file.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | **completed** — every requested module succeeded. |
| `2` | **partial** — the archive was written, but a module failed or is not implemented. |
| `1` | **failed** — no data, an invalid request, or an out-of-scope target. |
| `130` | **interrupted** (Ctrl+C) — the archive holds what was collected before. |

## Working with a session

```bash
inad session list                      # sessions in the local database
inad session show <id>                 # one session, and whether its archive is intact
inad session validate <id | file.zip>  # verify SHA-256, required files, the JSON
inad session compare <a> <b>           # what changed between two sessions
inad session export <file.zip> --to ./out

# Add analysis to an existing session without collecting again:
inad --session <id | file.zip> --analyze --attack-paths --bloodhound --output ./assessments
```

## The archive

```
INAD-Session-LAB_CORP-<id>.zip
├── manifest.json            every file with its size and SHA-256
├── metadata/                session, target and per-module status
├── bloodhound/              with --bloodhound (nine object types)
├── data/                    the collected directory, as JSON
├── exports/                 with --export or --format csv
├── logs/collection.log
└── reports/                 report.html · report.md · report.json
```

Only files actually produced appear in the archive. Full layout and integrity rules: [`docs/zip-export.md`](docs/zip-export.md).

## Findings

34 rules in eight families — `AUTH`, `DELEG`, `PRIV`, `POLICY`, `TRUST`, `ACL`, `GPO`, `ADCS`. Each finding carries its severity, a confidence, the affected objects and the evidence. Reference: [`rules/example-rules.toml`](rules/example-rules.toml).

## Testing

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo build --release
```

324 unit tests and 19 integration tests run against a realistic mock LDAP directory with no network access.

## Documentation

Full documentation: **[inad.redrecon.cfd](https://inad.redrecon.cfd/)**

| Document | Content |
|---|---|
| [`docs/cli-reference.md`](docs/cli-reference.md) | Every option and subcommand |
| [`docs/architecture.md`](docs/architecture.md) | How the pieces fit together |
| [`docs/zip-export.md`](docs/zip-export.md) | Session archive: layout, integrity, guarantees |
| [`docs/bloodhound-compatibility.md`](docs/bloodhound-compatibility.md) | BloodHound CE files and verification |
| [`docs/known-limitations.md`](docs/known-limitations.md) | What inAD 0.1.0 does not collect |
| [`docs/testing.md`](docs/testing.md) | Test classes and results |

## Star History

<p align="center">
  <a href="https://www.star-history.com/#inteleon404/inad&Date">
    <img src="https://api.star-history.com/svg?repos=inteleon404/inad&type=Date&legend=top-left" alt="Star History Chart" width="600">
  </a>
</p>

## Disclaimer

inAD is a read-only assessment tool for **authorized use only**. Run it only against domains you own or are explicitly contracted, in writing, to assess. The authors accept no liability for misuse.

## License

Released under the [MIT License](LICENSE). Built by **Inteleon404** · BOUNTRIX.

---

<p align="center"><sub>⭐ Star the repo to follow development · <a href="https://github.com/inteleon404/inad/issues">Report an issue</a> · <a href="https://inad.redrecon.cfd/">Docs</a></sub></p>
