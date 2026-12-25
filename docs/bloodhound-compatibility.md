# BloodHound CE compatibility

`--bloodhound` writes BloodHound CE JSON files into the session archive, under
`bloodhound/`. They can be uploaded to BloodHound CE as they are (single JSON
files or the whole ZIP: CE accepts `application/json` and `application/zip`).

## Files

| File | `meta.type` | One record per | Written when |
|---|---|---|---|
| `users.json` | `users` | User and managed service account | users were collected |
| `groups.json` | `groups` | Group | groups were collected |
| `computers.json` | `computers` | Computer, domain controllers included | computers were collected |
| `domains.json` | `domains` | Domain | the domain object was read |
| `ous.json` | `ous` | Organizational unit | `--ous` |
| `containers.json` | `containers` | Container | `--containers` |
| `gpos.json` | `gpos` | Group policy object | `--gpo` |
| `enterprisecas.json` | `enterprisecas` | Certificate authority | `--adcs` |
| `certtemplates.json` | `certtemplates` | Certificate template | `--adcs` |

Only files for which something was collected are written.

Every file has this shape, the BloodHound JSON **format version 6**:

```json
{
  "data": [ { "ObjectIdentifier": "…", "Properties": { "…": "…" }, "…": "…" } ],
  "meta": { "methods": 0, "type": "users", "count": 262, "version": 6 }
}
```

## What each record holds

Only keys inAD fills from directory data are written; nothing is padded with
empty or invented values.

| Record | Keys outside `Properties` | `Properties` |
|---|---|---|
| All | `ObjectIdentifier`, `Properties`, `Aces`, `IsDeleted`, `IsACLProtected`, `ContainedBy` | `name`, `domain`, `distinguishedname`, `whencreated` |
| User | `PrimaryGroupSID`, `AllowedToDelegate`, `HasSIDHistory` | `displayname`, `email`, `description`, `enabled`, `pwdneverexpires`, `passwordnotreqd`, `dontreqpreauth`, `sensitive`, `hasspn`, `serviceprincipalnames`, `unconstraineddelegation`, `trustedtoauth`, `admincount`, `highvalue`, `sidhistory`, `lastlogon`, `lastlogontimestamp`, `pwdlastset` |
| Group | `Members`, `HasSIDHistory` | `admincount`, `highvalue` |
| Computer | `PrimaryGroupSID`, `AllowedToDelegate`, `AllowedToAct`, `HasSIDHistory` | `dnshostname`, `operatingsystem`, `operatingsystemversion`, `enabled`, `isdc`, `isreadonlydc`, `unconstraineddelegation`, `haslaps`, `highvalue`, `serviceprincipalnames`, `pwdlastset`, `lastlogontimestamp` |
| Domain | `ChildObjects`, `Trusts`, `Links` | `domainsid`, `netbios`, `functionallevel`, `collected`, `minpwdlength`, `pwdproperties`, `pwdhistorylength`, `lockoutthreshold`, `lockoutduration`, `lockoutobservationwindow`, `machineaccountquota` |
| OU | `ChildObjects`, `Links` | `description`, `blockinheritance` |
| Container | `ChildObjects` | |
| GPO | | `gpcfilesyspath` |
| Enterprise CA | `EnabledCertTemplates`, `HostingComputer`, `DomainSID` | `dnshostname` |
| Certificate template | | `displayname`, `description`, `schema_version`, `certificate_name_flag`, `enrollment_flag`, `private_key_flag`, `no_security_extension`, `ekus`, `enrollee_supplies_subject`, `requires_manager_approval`, `authorized_signatures_required`, `enabled`, `issuing_cas` |

Rules that matter to CE:

- **Identifiers.** Users, groups, computers and domains are identified by
  SID; OUs, GPOs, containers, CAs and templates by object GUID (upper case).
- **Foreign principals** are namespaced the way BloodHound does it:
  `<DOMAIN>-<SID>` with the name of the domain the SID belongs to
  (`CHILD.LAB.CORP-S-1-5-21-…` for a trusted domain, the collected domain for
  well-known SIDs such as `LAB.CORP-S-1-5-11`).
- **`Aces`** lists `PrincipalSID`, `PrincipalType`, `RightName` and
  `IsInherited`. Only relationship kinds CE has an edge for are written:
  `Owns`, `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `AddMember`,
  `AddSelf`, `AddAllowedToAct`, `WriteAccountRestrictions`, `WriteGPLink`,
  `AddKeyCredentialLink`, `WriteSPN`, `ReadLAPSPassword`, `ReadGMSAPassword`,
  `AllExtendedRights`, `GetChanges`, `GetChangesAll`,
  `GetChangesInFilteredSet`, `ForceChangePassword`.
- **Replication rights** are exported as `GetChanges` and `GetChangesAll` on
  the domain object. BloodHound CE derives `DCSync` from them itself; inAD
  does not write a `DCSync` entry.
- **Deny entries** are not evaluated (as in BloodHound.py); the report's
  limitations say how many were seen.
- **`HostingComputer`** is the SID of the computer the authority runs on,
  found by the authority's `dNSHostName`. When no collected computer matches,
  the key is left out, so CE does not create a placeholder computer.
- **`EnabledCertTemplates`** lists the templates the authority issues, by
  object GUID. The authority names them by common name (`certificateTemplates`);
  a template is matched on its `cn`, and on the CN of its distinguished name
  otherwise.
- **`enabled`** on a template is true only for templates at least one collected
  authority issues.
- Times are Unix seconds. `whencreated` comes from the directory's GeneralizedTime
  value, logon times from FILETIME.

## What is not exported

These BloodHound CE types need data inAD 0.1.0 does not collect, so the files
do not exist rather than exist empty: `sessions`, `localgroups`,
`registry-values`, `aiacas`, `rootcas`, `ntauthstores`, `certservices` (CA
registry data, web enrollment endpoints), `gpochanges` (SYSVOL files),
`smbinfo`, `status` (computer reachability from SharpHound's point of view).
GPO analysis that reads `GPOChanges` therefore finds nothing; OU and container
hierarchy, ACLs, group membership, delegation, trusts, LAPS and certificate
services are present.

## How this was verified

**BloodHound CE ingestion.** A complete `--all --bloodhound` run against the
mock directory was uploaded, file by file, through the file-ingest API of a
fresh BloodHound CE instance started from the official image
(`specterops/bloodhound`, image built 2026-12-16,
`sha256:6e39fbe7b81a5767f9c9779c452c1ca53978b31840d4a05218593baf3fff580f`,
graph schema version 9.11.2). Result of the ingest job:

| File | Records | Errors | Warnings |
|---|---|---|---|
| `users.json` | 262 | 0 | 0 |
| `groups.json` | 17 | 0 | 0 |
| `computers.json` | 5 | 0 | 0 |
| `domains.json` | 1 | 0 | 0 |
| `ous.json` | 6 | 0 | 0 |
| `containers.json` | 18 | 0 | 0 |
| `gpos.json` | 5 | 0 | 0 |
| `enterprisecas.json` | 1 | 0 | 0 |
| `certtemplates.json` | 8 | 0 | 0 |

The graph CE built from them was then queried through CE's own API:

| What | CE shows |
|---|---|
| Nodes | 262 users, 17 groups, 5 computers, 1 domain, 6 OUs, 5 GPOs, 18 containers, 1 enterprise CA, 8 certificate templates (plus the placeholder nodes CE creates itself for trusted domains and well-known principals named in ACEs) |
| CA hosting | `DC01@LAB.CORP —HostsCAService→ LAB-CA` |
| Template issuance | 7 templates `—PublishedTo→ LAB-CA` |
| Hierarchy | 323 `Contains` edges |
| Trusts | `LAB.CORP —SameForestTrust→ CHILD`, `—CrossForestTrust→ FABRIKAM`, `—CrossForestTrust→ OLDNET` |
| Group nesting | `ADMINISTRATOR@LAB.CORP`, `OLD_ADMIN@LAB.CORP` reach `DOMAIN ADMINS@LAB.CORP` |
| Control edges | `HELPDESK@LAB.CORP —ForceChangePassword→ OLD_ADMIN@LAB.CORP`; `OPS_ADMIN@LAB.CORP —DCSync→ LAB.CORP`; `SVC_BACKUP@LAB.CORP —AllowedToDelegate→ WEB01 / SQL01`; LAPS readers on `WEB01`, `SQL01` |
| CE shortest path, `USER0` → `DOMAIN ADMINS` | `USER0 —MemberOf→ HELPDESK —ForceChangePassword→ OLD_ADMIN (tier zero) —MemberOf→ DOMAIN ADMINS` |

That is the same path inAD's own attack-path analysis reports for the mock
directory.

The ingestion test is **not** part of `cargo test`: it needs a BloodHound CE
instance. `tests/integration.rs` has a hook for reproducing it by hand: set
`INAD_TEST_COPY_ARCHIVE_TO=<dir>` to keep the archive a test run produces:

```bash
mkdir -p /tmp/inad-bh
INAD_TEST_COPY_ARCHIVE_TO=/tmp/inad-bh cargo test --test integration every_module
unzip -j /tmp/inad-bh/*.zip 'bloodhound/*' -d /tmp/inad-bh
# Upload the files in the CE UI (Administration → File Ingest) or through /api/v2/file-upload.
```

**Limits of the verification.** The data came from inAD's mock directory, a
synthetic lab, not from a real domain. Compatibility was shown for one CE
build; a CE release could change its JSON model. Fields inAD does not collect
are absent, so CE analyses depending on them (session and local group paths,
GPO file changes) stay empty.
