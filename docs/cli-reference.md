# Command line reference

`inad --help` prints the complete list in eight sections — Target,
Authentication, Transport, Collection, BloodHound, Output, Performance,
Safety — and `inad <subcommand> --help` the options of one subcommand.
Options have a long form; three also have a short one: `-u` (`--username`),
`-v` (`--verbose`), `-q` (`--quiet`).

```
inad [OPTIONS] [COMMAND]
```

Without a subcommand, inAD runs an assessment. With no target and no module
it prints the usage and writes nothing. With a target and no module it runs
the default collection: what the nine BloodHound CE files need.

## What a run writes

| Invocation | Package |
|---|---|
| A plain collection (`inad --domain … -u … --password-prompt`) | `inAD-BloodHound-<DOMAIN>-<id8>.zip` |
| Inventories only (`--users`, `--groups`, `--computers`, `--ous`, `--containers`, `--gpo`, `--trusts`, `--ldap`) | the same, with those files |
| `inad bloodhound …` | the same, always |
| `--full-session` | `INAD-Session-<DOMAIN>-<id>.zip` |
| `--all`, `--export`, `--format csv` or `txt`, `--kerberos`, `--adcs`, `--acl`, `--spns`, `--analyze`, `--attack-paths`, `--discovery`, `--dns`, `--smb` | the session archive: implied |
| `--session ID_OR_ZIP` | `INAD-Session-<DOMAIN>-<id>.zip` (new id) |
| `inad bloodhound --from-session ID_OR_ZIP` | `inAD-BloodHound-<DOMAIN>-<id8>.zip` of that session |

The ingest ZIP holds the BloodHound CE files of the modules that succeeded
and nothing else. The session archive holds everything: collected data,
the same CE files under `bloodhound/`, reports, log, manifest
(`docs/zip-export.md`).

| Outcome | Ingest ZIP | Session archive |
|---|---|---|
| Every module succeeded | written, exit 0 | written, exit 0 |
| A module failed | written with the files that succeeded, exit 2 | written, exit 2 |
| Nothing was collected | **not written**, exit 1 | written with the failure, exit 1 |
| Interrupted | written with what was collected, exit 130 | written, exit 130 |

## Target

| Option | Meaning |
|---|---|
| `--domain DOMAIN` | The Active Directory domain, e.g. `LAB.CORP`. Required for every LDAP module (not for a re-opened session). |
| `--dc HOST` | The domain controller's host name. It is also the name checked against the TLS certificate. |
| `--dc-ip ADDRESS` | The domain controller's address. Use both: the address to connect to, the name for the certificate. |
| `--forest NAME` | The forest; read from the rootDSE when not given. |
| `--nameserver ADDRESS` | The DNS server to ask, instead of the system resolver. |
| `--profile NAME` | A saved target profile (see *Profiles*). |

Without `--dc` and `--dc-ip`, inAD asks DNS for the domain's service records
and uses the controller they name.

## Authentication

| Option | Meaning |
|---|---|
| `-u, --username NAME` | `user@lab.corp`, `DOMAIN\\user`, a bare user name or a distinguished name. |
| `--password-prompt` | Read the password from the terminal without echoing it. Recommended. |
| `--password-env VAR` | Read the password from an environment variable. |
| `--credential-file FILE` | JSON file with `username` and `password`; mode `0600` or stricter. |
| `--password PASSWORD` | On the command line. Visible in the history and in the process list. |
| `--no-pass` | Anonymous bind. Reads the rootDSE on most controllers, and little else. |
| `--auth METHOD` | `ldap` (a simple bind): the only implemented method. |

Resolution order: `--no-pass`, then prompt, environment, file, argument.

Kerberos and NTLM binds are not implemented. `--use-kerberos`, `--use-ntlm`,
`--ccache` and `--keytab` are hidden from the help and refused with an
explanation before anything runs, also when they come from a profile or a
credential file.

## Transport

| Option | Meaning |
|---|---|
| `--use-ldaps` | TLS from the first byte (port 636). |
| `--use-ldap` | Plaintext LDAP (port 389). The only way a password is sent unencrypted. Mutually exclusive with `--use-ldaps`. |
| `--port N` | One port (3268 Global Catalog, 3269 Global Catalog over TLS), with StartTLS unless `--use-ldaps` or `--use-ldap` says otherwise. |
| `--tls-ca FILE` | The issuing CA's certificate (PEM or DER) of a private hierarchy. |
| `--tls-no-verify` | Do not verify the certificate. Insecure; the session records it. |

Without `--use-ldaps`, `--use-ldap` and `--port`, the transport is
**detected**:

1. The four ports are probed at once (the probe `doctor` uses).
2. The candidates are tried in this order, and the first that binds is used:
   **LDAPS 636 → global catalog over TLS 3269 → StartTLS 389 → global
   catalog 3268.** For a controller found through an SRV record, StartTLS
   uses the port the record published.
3. The plaintext global catalog is left out whenever a password would be
   sent; it is used for an anonymous bind.
4. A server that answered the bind ends the detection — a wrong password is
   sent once, never to a second port.

When nothing bound, the error names every candidate with what it said,
and the candidate that got furthest with its own reason and hint. A simple
bind the domain controller refuses on policy grounds (LDAP signing required,
channel binding) fails with the server's reason and what to do about it.

The certificate is always checked against the name given with `--dc`. With
`--dc-ip` alone that name is the address, and a certificate issued for the
host name does not match: pass `--dc <hostname>` as well, or `--tls-no-verify`.

## Collection

| Option | Module | Collects / does |
|---|---|---|
| `--all` | — | Every implemented module below, `--discovery` to `--attack-paths`. Never `--rpc` or `--shares`. Implies the session archive. |
| `--discovery` | `discovery` | The AD service records of the domain over DNS. |
| `--dns` | `dns` | The DNS assessment: which of the service record queries was answered. |
| `--ldap` | `ldap` | The rootDSE, the schema and the domain object. |
| `--kerberos` | `kerberos` | Delegation and roasting exposure of accounts and computers. |
| `--adcs` | `adcs` | Certificate authorities and templates; the AD CS assessment. |
| `--smb` | `smb` | TCP reachability of ports 445 and 135 on the in-scope computers. |
| `--trusts` | `trusts` | Trusts to other domains and forests. |
| `--acl` | `acl` | The access-control relationships of every collected object. |
| `--gpo` | `gpo` | Group policy objects. |
| `--users` | `users` | User and managed service accounts. |
| `--groups` | `groups` | Groups, and the foreign security principals their members resolve to. |
| `--computers` | `computers` | Computers (domain controllers included); with an analysis also which of them use LAPS. |
| `--spns` | `spns` | The service principal names and the accounts that carry them. |
| `--ous` | `ous` | Organizational units. |
| `--containers` | `containers` | Containers. |
| `--analyze` | `analyze` | The findings: all rules over what was collected. |
| `--attack-paths` | `attack-paths` | Paths from unprivileged accounts to privileged targets. |

With no module flag, the run is the default collection: `ldap`, `adcs`
(authorities and templates, without the assessment), `trusts`, `gpo`,
`users`, `groups`, `computers`, `ous`, `containers`.

Whenever computers are collected, the LAPS pass runs with them (`laps` in
the status): it marks the computers that have a LAPS password, which the
reports, the CSV and the BloodHound files (`haslaps`, the LAPS reader
edges) rely on.

`--acl`, `--kerberos`, `--analyze`, `--attack-paths` and `--bloodhound`
collect the domain, users, groups, computers and trusts they need.

## BloodHound

| Option | Meaning |
|---|---|
| `--bloodhound` | The explicit shortcut: adds what the nine BloodHound CE files need (the domain, users, groups, computers, trusts) to a run of other modules. The files themselves are built whenever their data was collected — this is the default output. |

The ingest ZIP is the default package of a run (*What a run writes*).
`inad bloodhound` is the command of the subsystem (*Subcommands*).
The files: `docs/bloodhound-compatibility.md`.

## Output

| Option | Meaning |
|---|---|
| `--output DIR` | Where the ZIP is written. Default: the current directory. It must exist. |
| `--full-session` | The session archive instead of the ingest ZIP. Implied by `--all`, `--export`, `--format csv` or `txt`, and by every module whose results live only in the archive (`--kerberos`, `--adcs`, `--acl`, `--spns`, `--analyze`, `--attack-paths`, `--discovery`, `--dns`, `--smb`). |
| `--export` | CSV tables (`exports/*.csv`) in the session archive. |
| `--format FORMAT` | `txt`: also `reports/report.txt`. `csv`: the CSV tables. `json`: no extra file, but `session`, `doctor` and `--dry-run` print JSON instead of text. `html`, `markdown`, `zip`: nothing extra, the standard reports are always written. |
| `--zip-name FILE` | Another name for the ZIP: a plain file name ending in `.zip`. |
| `--session ID_OR_ZIP` | Re-open a saved session instead of collecting (see *Re-opening a session*). |
| `-v, --verbose` | Log everything at `info`. |
| `--debug` | Log at `debug`, with target, file and line. |
| `-q, --quiet` | No summary, warnings and errors only. |
| `--no-color` | No colours. |

## Performance

| Option | Meaning | Default |
|---|---|---|
| `--timeout SECONDS` | Connect and query timeout. LDAP operations never time out in less than 30 seconds. | `10` |
| `--retries N` | Additional attempts per TCP connect. | `2` |
| `--page-size N` | LDAP page size, 100 to 1000. | `1000` |
| `--delay MS` | A pause before each module. Ctrl+C ends it. | none |

## Safety

| Option | Meaning |
|---|---|
| `--dry-run` | Print what would run: target, modules, transport, scope, the package and its directory. Nothing is contacted, nothing is written, no session is recorded. |
| `--scope FILE` | A TOML file with `allowlist`, `exclude` and `no_auto_scope`. |
| `--allowlist HOST…` | Only these hosts and addresses may be contacted. |
| `--exclude HOST…` | These are never contacted. |
| `--no-auto-scope` | Never use the controllers published in DNS; only `--dc` / `--dc-ip`. |

A controller given with `--dc` or `--dc-ip` that is not in scope stops the
run with exit code 1 before anything is contacted.

## Profiles

`--profile NAME` uses a saved profile (`~/.inad/profiles/NAME.toml`, or
`$INAD_CONFIG_DIR/profiles/`). Command-line options override it; an
unsupported setting in it is refused like one on the command line.

## Re-opening a session

`--session ID_OR_ZIP` loads a saved session archive instead of collecting.
Add the analysis to run: `--analyze`, `--attack-paths`, `--kerberos`,
`--adcs`, `--bloodhound`, `--export`. The result is a new session archive
that contains everything of the source plus the new output; the source is
not modified. `--domain` and the credentials are not needed.

```
inad --session 9f1c2b7a --analyze --attack-paths --output ./assessments
```

Only a session archive can be re-opened. A collection writes one with
`--full-session`; a run that wrote only the ingest ZIP is recorded, and the
commands that need its archive say so.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | `completed`, or the command succeeded |
| `2` | `partial`: the ZIP was written, a module failed or is not implemented |
| `1` | `failed`: nothing collected, invalid request, out of scope, the ZIP could not be written, archive not intact |
| `130` | Interrupted |

## Subcommands

### `inad bloodhound`

```
inad bloodhound [--from-session ID_OR_ZIP] [target, authentication, transport …]
```

The BloodHound CE ingest ZIP, and nothing else.

- Without `--from-session`: a collection with the default modules (or the
  ones the flags name), written as the ingest ZIP.
- With `--from-session`: the BloodHound files a saved session archive
  holds, packaged as a new ingest ZIP. No domain controller is contacted.
  The files are the session's own, byte for byte; a session collected
  before they existed has them rebuilt from its data.

The flags of the session archive are refused by name, never ignored:
`--full-session`, `--export`, `--format csv|txt`, `--analyze`,
`--attack-paths`, `--kerberos`, `--adcs`, `--acl`, `--spns`, `--discovery`,
`--dns`, `--smb`, `--all`. `--session` is refused as well, with
`--from-session` named in its place. An ingest ZIP given to
`--from-session` is refused: it is ready to upload as it is.

The ZIP is written to `--output DIR`, else the current directory, as
`inAD-BloodHound-<DOMAIN>-<id8>.zip` or the name `--zip-name` gives. An
existing file is never overwritten.

### `inad doctor`

```
inad doctor [--domain DOMAIN] [--dc HOST] [--dc-ip ADDRESS] [--offline]
            [--username …] [--password-prompt | …] [--use-ldaps | --use-ldap] [--tls-ca FILE]
            [--nameserver ADDRESS] [--timeout N] [--retries N] [--format json]
```

Runs checks in five groups and prints each with its real result — `ok`,
`warn`, `FAIL` or `skip` — and a hint for everything that is not `ok`:

| Group | Checks |
|---|---|
| local | Configuration directory, session database, temporary workspace (created, written, removed), output directory, TLS configuration |
| authentication | Bind method; whether credentials were given |
| dns | The system resolver or `--nameserver`; the SRV records of the domain; whether the controller's name resolves |
| connectivity | TCP 88, 135, 389, 445, 53, 636, 3268, 3269, probed in parallel |
| ldap | The candidates a collection tries, in its order — LDAPS (636), global catalog over TLS (3269), LDAP with StartTLS (389), plaintext global catalog (3268): each step of the session (resolved, TCP, TLS, bind, rootDSE); whether the directory serves the requested domain |
| scope | The allowlist and exclusions; whether the controller is in scope |

A candidate whose port is not reachable is `skip`; so is the plaintext
global catalog when a password would be sent and `--use-ldap` was not
given.

`--offline` runs the local group only. It writes no file and nothing in the
working directory, but it creates the configuration directory and the
session database if they do not exist yet, as a collection does. The other
options connect the same way a collection would. With `--format json` the
report is printed as JSON. Exit code `0` when no check failed, `1` otherwise.

### `inad session`

| Command | Meaning |
|---|---|
| `inad session list` | The sessions of the local database: id, status, domain, start, archive (`-` when the run wrote only the ingest ZIP). |
| `inad session show ID` | One session, then whether its archive is intact. |
| `inad session validate ID_OR_ZIP` | Verify an archive: `files`, `sha256` of the archive, the required files, every problem, and `intact` or `NOT intact`. |
| `inad session compare A B` | Two sessions: object counts that changed, findings added, resolved and changed. |
| `inad session export ZIP --to DIR` | Unpack an archive into `DIR`. Existing files are never overwritten. |

`--format json` prints machine-readable output for `list`, `show`, `validate`
and `compare`.

### `inad analyze`

```
inad analyze --input ID_OR_ZIP [--attack-paths] [--misconfigurations]
```

Re-runs the analysis over a saved session and prints JSON. With neither
`--attack-paths` nor `--misconfigurations`, everything is printed; with one
of them only that part. Writes nothing.

### `inad export`

```
inad export (--input ZIP | --session ID) [--format json|csv|txt|html|markdown|zip]
            [--bloodhound] [--stdout] [--to FILE]
```

Prints, or writes a new archive that contains everything of the source plus
the new output. With `--stdout` nothing is written: `json` prints the data,
`csv` the tables (each introduced by `# table: <name>`), `txt` the
inventories. `--bloodhound` checks that the session holds BloodHound data
and warns when it has none. To package that data as the ingest ZIP, use
`inad bloodhound --from-session`.

### `inad report`

```
inad report (--input ZIP | --session ID) [--format html|markdown|txt|json|zip]
            [--stdout] [--to FILE]
```

Regenerates the report. With `--stdout` it is printed in the given format
and nothing is written; otherwise a new archive is written. A regenerated
report says so in its limitations.

### `inad profile`

| Command | Meaning |
|---|---|
| `inad profile create NAME [--description TEXT]` | Save the target options given on the command line. Refuses a name that exists, and stores no password. |
| `inad profile list` | The saved profiles. |
| `inad profile show NAME` | A profile as TOML. |
| `inad profile delete NAME` | Remove a profile. |

## Environment

| Variable | Meaning |
|---|---|
| `INAD_CONFIG_DIR` | Where profiles (`profiles/*.toml`) and the session database (`inad.db`) live. Default `~/.inad`. |
| `NO_COLOR` | Disables colours in the log. |
| `RUST_LOG` | Replaces the default log filter, e.g. `RUST_LOG=inad=debug`. |
| A variable named by `--password-env` | Holds the password. |

## Compatibility

Options the original command line had are still accepted, so existing
scripts keep working, but they are **hidden from the help** because they no
longer do anything: `--report`, `--save-session`, `--zip`,
`--zip-include-raw`, `--threads`, `--no-parallel`, `--read-only`,
`--tls-verify`. `--rpc` and `--shares` are hidden too: they are not
implemented, and a run that asks for them records them as such.

Behaviours that changed on purpose:

- A collection writes the BloodHound CE ingest ZIP; the session archive
  needs `--full-session` (0.1.0 always wrote it).
- Output is always one ZIP file (never a `results/` directory); `session`,
  `doctor` and `--dry-run` print readable text by default (`--format json`
  gives JSON); `--all` never includes a module that does not exist.
