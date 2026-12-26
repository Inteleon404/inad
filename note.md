# inAD

**Active Directory Intelligence Framework** — a read-only AD security-assessment tool in Rust. Collects a domain over LDAP/LDAPS and reports misconfigurations and attack paths in one portable archive.

> **Authorized use only.**

## Download
Debian · Kali · Ubuntu (amd64) — `inad_0.1.1-1_amd64.deb`

```bash
sudo dpkg -i inad_0.1.1-1_amd64.deb
inad --version
```

## Notes
- Requires a reachable domain controller. The transport is auto-detected: LDAPS 636 → global catalog over TLS 3269 → StartTLS 389 (plaintext GC 3268 only with `--use-ldap`).
- Default output is an upload-ready BloodHound CE ZIP; `--full-session` writes the complete archive.
- Kerberos/NTLM auth, RPC and share enumeration are not yet implemented.
- Other platforms will follow in a future release.

**Documentation:** https://inad.redrecon.cfd/
