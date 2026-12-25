# Command line reference

`inad --help` prints the complete list; `inad <subcommand> --help` the options
of one subcommand. Every option has a long form only.

```
inad [OPTIONS] [COMMAND]
```

Without a subcommand, inAD runs an assessment. With no module selected it
prints the usage and writes nothing.

## Target

| Option | Meaning |
|---|---|
| `--domain DOMAIN` | The Active Directory domain, e.g. `LAB.CORP`. Required for every LDAP module (not for a re-opened session). |
| `--dc HOST` | The domain controller's host name. It is also the name checked against the TLS certificate. |
| `--dc-ip ADDRESS` | The domain controller's address. Use both: the address to connect to, the name for the certificate. |
| `--forest NAME` | The forest; read from the rootDSE when not given. |
| `--nameserver ADDRESS` | The DNS server to ask, instead of the system resolver. |
| `--port N` | Another LDAP port (3268 Global Catalog, 3269 Global Catalog over TLS). |

Without `--dc` and `--dc-ip`, inAD asks DNS for the domain's service records
and uses the controller they name.

## Credentials

| Option | Meaning |
|---|---|
| `--username NAME` | `user@lab.corp`, `DOMAIN\\user`, a bare user name or a distinguished name. |
| `--password-prompt` | Read the password from the terminal without echoing it. Recommended. |
| `--password-env VAR` | Read the password from an environment variable. |
| `--credential-file FILE` | JSON file with `username` and `password`; mode `0600` or stricter. |
| `--password PASSWORD` | On the command line. Visible in the history and in the process list. |
| `--no-pass` | Anonymous bind. Reads the rootDSE on most controllers, and little else. |

Resolution order: `--no-pass`, then prompt, environment, file, argument.

| Option | Meaning |
|---|---|
| `--use-ldaps` | TLS from the first byte (port 636). |
| `--use-ldap` | Accept a plaintext connection. Without it, a password is never sent over plaintext LDAP. Mutually exclusive with `--use-ldaps`. |
| `--tls-verify` | Verify the certificate (the default; kept for compatibility). |
| `--tls-no-verify` | Do not verify the certificate. Insecure; the report records it. |
| `--tls-ca FILE` | The issuing CA's certificate (PEM or DER) of a private hierarchy. |
| `--auth METHOD` | `ldap` (a simple bind): the only implemented method. |
| `--use-kerberos`, `--ccache`, `--keytab`, `--use-ntlm` | **Not implemented.** Refused with an explanation before anything runs. |

By default inAD connects on port 389 and tries the StartTLS operation first.
If the server does not offer it, the run fails with a `tls` error unless
`--use-ldap` was given or the bind is anonymous.

## Modules

| Option | Module | Collects / does |
|---|---|---|
| `--all` | — | Every implemented module below, `--discovery` to `--attack-paths`. Never `--rpc` or `--shares`. |
| `--discovery` | `discovery` | The AD service records of the domain over DNS. |
| `--dns` | `dns` | The DNS assessment: which of the service record queries was answered. |
| `--ldap` | `ldap` | The rootDSE, the schema and the domain object. |
| `--users` | `users` | User and managed service accounts. |
| `--groups` | `groups` | Groups, and the foreign security principals their members resolve to. |
| `--computers` | `computers` | Computers (domain controllers included); with an analysis also which of them use LAPS. |
| `--spns` | `spns` | The service principal names and the accounts that carry them. |
| `--ous` | `ous` | Organizational units. |
| `--containers` | `containers` | Containers. |
| `--gpo` | `gpo` | Group policy objects. |
| `--trusts` | `trusts` | Trusts to other domains and forests. |
| `--adcs` | `adcs` | Certificate authorities and templates; the AD CS assessment. |
| `--acl` | `acl` | The access-control relationships of every collected object. |
| `--kerberos` | `kerberos` | Delegation and roasting exposure of accounts and computers. |
| `--analyze` | `analyze` | The findings: all rules over what was collected. |
| `--attack-paths` | `attack-paths` | Paths from unprivileged accounts to privileged targets. |
| `--smb` | `smb` | TCP reachability of ports 445 and 135 on the in-scope computers. |
| `--rpc` | `rpc` | **Not implemented**; recorded as such. |
| `--shares` | `shares` | **Not implemented**; recorded as such. |

`--acl`, `--kerberos`, `--analyze`, `--attack-paths` and `--bloodhound`
collect the domain, users, groups, computers and trusts they need.

## Output

| Option | Meaning |
|---|---|
| `--output DIR` | Where the session ZIP is written. Default: the current directory. It must exist. |
| `--bloodhound` | BloodHound CE files (`bloodhound/*.json`) in the archive. |
| `--export` | CSV tables (`exports/*.csv`) in the archive. |
| `--format FORMAT` | `txt`: also `reports/report.txt`. `csv`: the CSV tables. `json`: no extra file, but `session`, `doctor` and `--dry-run` print JSON instead of text. `html`, `markdown`, `zip`: nothing extra, the standard reports are always written. |
| `--zip-name FILE` | Another archive name: a plain file name ending in `.zip`. |
| `--quiet` | No terminal summary. |
| `--no-color` | No colours. |

`reports/report.json`, `.md` and `.html` are always in the archive.
`--report`, `--save-session`, `--zip` and `--zip-include-raw` are accepted
for compatibility: the report, the session and the archive are always made.

## Performance

| Option | Meaning | Default |
|---|---|---|
| `--timeout SECONDS` | Connect and query timeout. LDAP operations never time out in less than 30 seconds. | `10` |
| `--retries N` | Additional attempts per TCP connect. | `2` |
| `--page-size N` | LDAP page size, 100 to 1000. | `1000` |
| `--delay MS` | A pause before each module. Ctrl+C ends it. | none |
| `--threads N`, `--no-parallel` | Accepted for compatibility: collection uses one LDAP session, in sequence. | `8` |

## Safety

| Option | Meaning |
|---|---|
| `--dry-run` | Print what would run: target, modules, scope, output directory. Nothing is contacted, nothing is written, no session is recorded. |
| `--scope FILE` | A TOML file with `allowlist`, `exclude` and `no_auto_scope`. |
| `--allowlist HOST…` | Only these hosts and addresses may be contacted. |
| `--exclude HOST…` | These are never contacted. |
| `--no-auto-scope` | Never use the controllers published in DNS; only `--dc` / `--dc-ip`. |
| `--read-only` | The default and the only mode. |

A controller given with `--dc` or `--dc-ip` that is not in scope stops the
run with exit code 1 before anything is contacted.

## Profiles

`--profile NAME` uses a saved profile (`~/.inad/profiles/NAME.toml`, or
`$INAD_CONFIG_DIR/profiles/`). Command-line options override it; an
unsupported setting in it is refused like one on the command line.

## Re-opening a session

`--session ID_OR_ZIP` loads a saved session instead of collecting. Add the
analysis to run: `--analyze`, `--attack-paths`, `--kerberos`, `--adcs`,
`--bloodhound`, `--export`. The result is a new archive that contains
everything of the source plus the new output; the source is not modified.
`--domain` and the credentials are not needed.

```
inad --session 9f1c2b7a --analyze --attack-paths --bloodhound --output ./assessments
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | `completed`, or the command succeeded |
| `2` | `partial`: archive written, a module failed or is not implemented |
| `1` | `failed`, invalid request, out of scope, archive not intact |
| `130` | Interrupted |

## Subcommands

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
| ldap | LDAPS (636), LDAP with StartTLS (389), Global Catalog over TLS (3269), Global Catalog plaintext (3268 without a password): each step of the session (resolved, TCP, TLS, bind, rootDSE); whether the directory serves the requested domain |
| scope | The allowlist and exclusions; whether the controller is in scope |

`--offline` runs the local group only. It writes no archive and nothing in
the working directory, but it creates the configuration directory and the
session database if they do not exist yet, as a collection does. The other
options connect the same way a collection would. With `--format json` the
report is printed as JSON. Exit code `0` when no check failed, `1` otherwise.

### `inad session`

| Command | Meaning |
|---|---|
| `inad session list` | The sessions of the local database: id, status, domain, start, archive. |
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
(it is not created from a session that has none; re-open the session with
`--session ID --bloodhound` instead).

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
scripts keep working: `--report`, `--save-session`, `--zip`,
`--zip-include-raw`, `--threads`, `--no-parallel`, `--read-only`, `--tls-verify`,
`--auth`. Their meaning is the one given above. Three behaviours changed on
purpose, because the old one produced misleading results: output is always a
ZIP archive (never a `results/` directory); `session`, `doctor` and `--dry-run`
print readable text by default (they printed JSON regardless of `--format`;
`--format json` gives that output); and `--all` never includes a module that
does not exist.
