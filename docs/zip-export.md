# The session archive

**One session = one ZIP file.** Every assessment, every re-opened session,
every export and every regenerated report is one ZIP. inAD never leaves a
`results/` or `output/` directory behind, and the only command that unpacks an
archive is `inad session export`, because the operator asked for it.

## Name and place

| Produced by | Name | Written to |
|---|---|---|
| A collection (`inad … --users …`) | `INAD-Session-<DOMAIN>-<id>.zip` | `--output DIR`, else the current directory |
| A re-opened session (`--session …`) | `INAD-Session-<DOMAIN>-<id>.zip` (new id) | `--output DIR`, else the current directory |
| `inad export` (without `--stdout`) | `inAD-Export-<DOMAIN>-<id8>.zip` | `--to FILE`, else the current directory |
| `inad report` (without `--stdout`) | `inAD-Report-<DOMAIN>-<id8>.zip` | `--to FILE`, else the current directory |

`<DOMAIN>` is the domain in upper case with dots replaced by underscores.
`--zip-name FILE` chooses another name: a plain file name ending in `.zip`,
without any path, so it cannot leave the output directory.

An existing archive is never overwritten.

## Layout

```
INAD-Session-LAB_CORP-c8e71339-2ac5-4551-bb3c-7a95a351d88a.zip
├── manifest.json
├── metadata/
│   ├── session.json
│   ├── target.json
│   └── collection-status.json
├── logs/collection.log
├── reports/
│   ├── report.json
│   ├── report.md
│   ├── report.html
│   └── report.txt            only with --format txt
├── data/                     only what was collected or computed
├── exports/                  only with --export or --format csv
└── bloodhound/               only with --bloodhound
```

### Always present

| File | Content |
|---|---|
| `manifest.json` | `tool`, `version`, `session_id`, `created_at`, and for **every other file** its `path`, `size` and `sha256`. |
| `metadata/session.json` | Session id, status (`completed`, `partial`, `failed`), exit code, start and end, the requested modules, read-only flag, notes (the command line with the password redacted, warnings, "interrupted"). |
| `metadata/target.json` | Domain, base DN, forest, controller name and address, port, `transport` (`plain`, `starttls`, `ldaps`), LDAP URL, whether the TLS certificate was verified, nameserver, scope, bind method (`simple-bind` or `anonymous`), user name, credential source, functional levels. **No password.** |
| `metadata/collection-status.json` | One entry per module: `status` (`succeeded`, `failed`, `not-implemented`, `not-requested`), object count, duration, and for a failure the `stage`, `message` and `hint`. Plus the overall `status` and a `summary`. |
| `logs/collection.log` | The run's log. Passwords are replaced by `[REDACTED]`. |
| `reports/report.json` | Everything: session, target, collection status, summary, findings with evidence, attack paths, inventories, limitations. |
| `reports/report.md`, `reports/report.html` | The same report for reading. Long tables are cut at 50 rows; the JSON has the full lists. |

A run that could not collect anything still produces these files, with
`status: failed`, the failing module's stage and hint, and no findings.

### `data/` — what was collected

| File | Produced by |
|---|---|
| `meta.json` | Whenever any other data file was written: `domain`, `base_dn`, `domain_sid`, `forest`, `collected_at` |
| `rootdse.json` | Every run whose LDAP session was established: the rootDSE |
| `schema.json` | The attributes, classes and extended rights the access-control analysis resolves (`schema` module) |
| `discovery.json` | `--discovery`, `--dns`: every SRV query with its outcome |
| `domains.json` | Every LDAP collection (the domain object with its password policy) |
| `users.json`, `computers.json` | `--users`, `--computers`, `--spns`, and the analyses below |
| `groups.json` | `--groups` and the analyses below |
| `foreign_principals.json` | Collected with the groups |
| `trusts.json` | `--trusts` and the analyses below |
| `ous.json`, `containers.json`, `gpos.json` | `--ous`, `--containers`, `--gpo` |
| `cas.json`, `templates.json` | `--adcs` |
| `spn_index.json` | `--spns` |
| `smb.json` | `--smb`: the result of each TCP probe |
| `acl_summary.json` | `--acl`, or an analysis: descriptors parsed, relationships, protected objects, deny entries seen, descriptors that could not be parsed |
| `kerberos.json` | `--kerberos` |
| `adcs.json` | `--adcs` |
| `findings.json` | `--analyze` |
| `relationships.json`, `attack_paths.json` | `--attack-paths` |

"The analyses below" are `--acl`, `--kerberos`, `--analyze`, `--attack-paths`
and `--bloodhound`: each collects the domain, users, groups, computers and
trusts it needs.

The collected objects use flat keys (the fields of the object and its base
together). Principals are identified by SID, structural objects by object GUID.
Two keys differ from what the field names suggest: the domain's DNS name is
`dns_name` (its `name` key is the directory's own `name` attribute), and a
trust's `name` is the target domain's DNS name in upper case (`flat_name` is
the NetBIOS name).

### `exports/`

One CSV per table, with `--export` or `--format csv`: `users`, `groups`,
`computers`, `ous`, `gpos`, `trusts`, `access_control`,
`certificate_authorities`, `certificate_templates`, `findings`.

### `bloodhound/`

See `docs/bloodhound-compatibility.md`.

## Integrity

**While the run is in progress** the files are assembled in a private
temporary directory (`/tmp/inad-work-<uuid>`, mode `0700`, files mode `0600`).
It is removed when the archive is built, also when the run fails or is
interrupted. A workspace left behind by a killed process (older than one day,
owned by the same user) is removed by the next run.

**Building the archive** (`finalize`):

1. The required files must all exist. If one is missing, no archive is
   written and the run fails with the reason.
2. `manifest.json` is written last, over every other file.
3. The ZIP is built under a temporary name next to the target (`.NAME.partial-<id>`).
4. The finished ZIP is re-opened and verified: entry names are safe and
   unique, every entry matches its size and SHA-256 in the manifest, every
   JSON file parses. A failed check removes the file and the run fails.
5. Only then is the file moved to its final name, never over an existing one.

**Verifying an archive** — `inad session validate <id | FILE>`:

| Check | Reported as |
|---|---|
| Entry names: not absolute, no `..`, no drive or backslash, at most 1024 bytes | `unsafe entry name` |
| Duplicate entries (read from the ZIP's own directory, before decompression) | `duplicate entry` |
| Size and SHA-256 of every file against `manifest.json` | `… does not match the manifest` |
| Files present but not in the manifest | `… is not listed in the manifest` |
| Files in the manifest but not in the archive | `missing from archive` |
| The eight required files | `missing` |
| Every `.json` file parses | `… is not valid JSON` |

Exit code 0 when `intact`, 1 otherwise. `inad analyze`, `export` and `report`
run the same verification before they read an archive, and refuse one that is
not intact.

One limit: archives larger than 4 GiB (ZIP64) are read, but their duplicate
entry check is skipped; `validate` then lists that as a problem and does not
call the archive intact.

## What is never in an archive

- The password, in any file. It is replaced by `[REDACTED]` in the command
  line recorded in the notes and in the log; `metadata/target.json` records
  the user name and the *source* of the credential (`prompt`, `env`, `file`,
  `inline`, `no-pass`), not the credential.
- Password attributes. inAD never requests `unicodePwd`, `userPassword`,
  `msDS-ManagedPassword`, `supplementalCredentials`, `ntPwdHistory`,
  `msMcs-AdmPwd` or the LAPS password attributes; a unit test asserts it.
  The *right to read* a LAPS or gMSA password is an access-control relationship
  and is reported as such.
- Raw security descriptors. They are parsed during collection and not
  serialized; the relationships they yielded are.
- Placeholders. A file exists only if something produced it. A module that
  was not requested is `not-requested`, one that failed is `failed` with its
  error; neither leaves an empty file that could pass for a result.
