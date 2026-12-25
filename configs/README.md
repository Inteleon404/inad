# Configuration examples

| File | Purpose | Used with |
|---|---|---|
| `credentials.example.json` | Credential file | `--credential-file FILE` |
| `profile.example.toml` | Saved target profile | `inad --profile NAME` |
| `scope.example.toml` | Scope (allowlist / exclusions) | `--scope FILE` |

## Credential file

Plain JSON: the file has no comments, so copy it, fill in the values and
remove nothing else.

```bash
cp configs/credentials.example.json ./creds.json
chmod 600 ./creds.json
inad --domain LAB.CORP --dc dc01.lab.corp --credential-file ./creds.json --all
```

inAD refuses a credential file that is readable by group or others (the mode
must be `0600` or stricter). Only `username` and `password` are used in
0.1.0: `ccache` and `keytab` name Kerberos credentials, which are not
implemented, and are refused.

## Profile

```bash
mkdir -p ~/.inad/profiles
cp configs/profile.example.toml ~/.inad/profiles/lab.toml
inad profile list
inad --profile lab --users --password-prompt
```

A profile holds target and connection settings only. Settings a profile
shares with the command line follow the same rules: an unsupported one
(`use_kerberos`, `use_ntlm`, `ccache`, `keytab`, `auth = "kerberos"`) stops
the run with an explanation instead of being ignored.

## Scope

`allowlist` and `exclude` take host names and IP addresses. With
`no_auto_scope = true`, hosts found by discovery are never contacted.
