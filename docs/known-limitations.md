# Known limitations of inAD 0.1.1

What the tool does not collect, cannot decide, or does only in part. Every
report carries the limitations that apply to its own session.

## Not implemented (refused or reported, never simulated)

| Area | Behaviour |
|---|---|
| Kerberos bind (`--use-kerberos`, `--ccache`, `--keytab`) | Refused before anything runs, also when set in a profile or a credential file |
| NTLM bind (`--use-ntlm`) | The same |
| RPC enumeration (`--rpc`) | Recorded as `not-implemented`; the session is `partial` (exit code 2) |
| Share inventory (`--shares`) | The same |
| Kerberos attacks (AS-REP roasting, Kerberoasting, brute force) | None. "Kerberos analysis" reads delegation and account flags from the directory |
| Certificate requests | None. AD CS analysis reads template and CA configuration |

## Partial

| Area | What is done | What is not |
|---|---|---|
| SMB / RPC (`--smb`) | A TCP connect to ports 445 and 135 on in-scope computers | SMB session, share listing, logged-on sessions, local groups, signing status |
| AD CS (`--adcs`) | ESC1, 2, 3, 4, 5, 9, 13, 15 from LDAP data | ESC6, ESC8, ESC16 (CA registry), ESC10, ESC11 (KDC and mapping settings); ESC5 only for the enrollment-service objects |
| Kerberos analysis | Delegation (unconstrained, constrained, protocol transition, resource-based), AS-REP and Kerberoastable accounts, encryption types, gMSA password readers | Anything that needs a KDC exchange |
| GPO (`--gpo`) | GPO objects, links, enforced flag, block-inheritance, write access | The content of GPO files (SYSVOL): no `GPOChanges` |
| BloodHound CE ingest | Nine object types (see `docs/bloodhound-compatibility.md`) | Sessions, local groups, registry data, CA registry data, web enrollment; no live upload to the CE API (the ZIP goes through File Ingest) |
| Transport detection (`src/ldap/mod.rs`) | LDAPS 636, global catalog over TLS 3269, StartTLS 389, plaintext global catalog 3268, in that order | A controller that serves LDAP on another port only: `--port` names it. The hostname is never learned from an unencrypted answer to check a certificate against |
| Trusts | Direction, type, attributes, SID filtering, TGT delegation flag, target SID | Whether a trust is actually usable (no authentication across it) |

## Not collected at all

- Local group membership and local administrators.
- Remote sessions and logged-on users.
- Registry data of any host (CA configuration, LAPS settings, etc.).
- SYSVOL / GPO files, scripts and passwords in them.
- Permissions on file shares, NTFS, or in local SAM databases.
- Deleted objects (tombstones), Recycle Bin, BitLocker and TPM keys, DFS,
  sites and subnets (beyond what the rootDSE reports), Exchange and other
  schema extensions.
- The functional level or any other property of a trusted forest.

## How to read the results

- **Attack paths are possibilities.** They are derived from directory
  relationships and end at the first privileged object they reach. A path
  says "this account could get there", not "it did". Paths are capped at
  6 steps, 100 per report, and 5000 starting accounts.
- **Deny entries are not evaluated.** Access control is read from the
  security descriptors; an allow relationship is reported even where a deny
  entry could neutralise it. The report states how many deny entries were
  seen.
- **LDAP referrals are counted, not followed.** Search references the
  controller returns are not chased, so inAD never contacts a server it was
  not given: the count is a session note and a limitation of the report. A
  search that the controller answers with a referral instead of data is a
  query error naming the referral targets.
- **Inherited ACEs are resolved with the collected schema.** A class or
  attribute the account cannot read in the schema is unknown to the
  analysis; relationships that depend on it are not reported.
- **LAPS** adoption is visible only where the reading account may see the
  LAPS password attributes; the password itself is never read.
- **`msDS-SupportedEncryptionTypes` unset** means an account's key is RC4
  (the legacy default). Such accounts are listed under weak encryption only
  when they have a service principal name, because only then can a ticket
  encrypted with that key be collected.
- **`ms-DS-MachineAccountQuota`** is reported when it is above zero; whether
  users actually create computers is not checked.
- **Times** are the directory's own values (`whenCreated`, `lastLogon`,
  `lastLogonTimestamp`, `pwdLastSet`); `lastLogon` is not replicated and is
  only as current as the queried controller.
- **inAD reports what the reading account can see.** An attribute the
  account may not read is absent, and so is every relationship that depends on
  it; the collection cannot tell "not present" from "not readable" for such
  attributes. A standard domain user can read most of the directory.
- **The collection reads one domain controller.** Changes made on other
  controllers may not have replicated yet. Only the collected domain and the
  forest's configuration are read; trusted domains are not collected.

## Operational

- **Plain LDAP.** Without `--use-ldap` a password is only sent over StartTLS
  or LDAPS. A session that used plaintext says so in its report.
- **Transport detection.** Without `--use-ldaps`, `--use-ldap` or `--port`
  the transport is detected from the four well-known ports. A server that
  answered the bind ends the detection, so a wrong password is sent once.
  The certificate is checked against the name given with `--dc`; with
  `--dc-ip` alone that is the address, and a certificate issued for the
  host name does not match.
- **The ingest ZIP holds what succeeded.** A module that failed leaves its
  file out of the ZIP; the run lists the failure with its hint and exits
  with code 2. The findings, attack paths and assessments of a run are only
  in the session archive (`--full-session`).
- **`--tls-no-verify`** disables certificate verification. The report records
  that it was disabled.
- **`--all` includes discovery and the DNS assessment.** Where the host
  cannot resolve the domain's service records, the DNS assessment fails;
  where DNS cannot be queried at all, discovery fails as well. Both are
  recorded with the reason, the collection goes on with the controller given
  with `--dc` / `--dc-ip`, and the session is `partial` (exit code 2)
  although everything else was collected.
- **Interrupt (Ctrl+C).** The operation in progress is ended at once and the
  session's socket is closed; the archive holds what was collected before.
  Modules that did not finish are recorded with the stage `interrupted`.
- **Large environments.** A search is capped at 10 million entries and an
  LDAP page can hold 100 to 1000 entries. Reports show at most 50 rows per
  table (the JSON has everything). Archives over 4 GiB cannot be checked for
  duplicate entries by `session validate`.
- **One platform.** Built and tested on Linux. The password prompt uses the
  controlling terminal; the credential file permission check is the Unix one.
- **Memory.** The whole snapshot is held in memory during collection and
  analysis, so memory use grows with the number of objects in the domain.
