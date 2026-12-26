//! Credential handling.
//!
//! Credentials are resolved from one of four sources, in priority order:
//!
//! 1. `--password-prompt` - interactive prompt (recommended, never written to disk)
//! 2. `--password-env VAR` - read from an environment variable
//! 3. `--credential-file path` - read from a JSON file that must have 0600 perms
//! 4. `--password '...'` - inline argument (least preferred; discouraged)
//!
//! If `--no-pass` is set, inAD assumes an existing credential context (e.g. a
//! Kerberos ticket) and no password resolution occurs.
//!
//! Passwords are stored in [`Credential`] as `Secret` wrappers that redact
//! themselves when printed via `Debug` or formatted into logs.

use crate::error::{InadError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// A password that redacts itself on display.
#[derive(Clone, Default)]
pub struct Secret(pub Option<String>);

impl Secret {
    /// Create a new secret from a string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Some(value.into()))
    }

    /// Create an empty secret.
    pub fn empty() -> Self {
        Self(None)
    }

    /// Reveal the secret value.
    pub fn reveal(&self) -> Option<&str> {
        self.0.as_deref()
    }

    /// Returns true if the secret has a non-empty value.
    pub fn is_set(&self) -> bool {
        self.0.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(**REDACTED**)")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("**REDACTED**")
    }
}

impl Serialize for Secret {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str("**REDACTED**")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Secret::new(s))
    }
}

/// The resolved credential for an inAD run.
#[derive(Debug, Clone, Default)]
pub struct Credential {
    pub username: Option<String>,
    pub password: Secret,
    /// True if the operator opted into `--no-pass` (use existing context).
    pub no_pass: bool,
    /// Kerberos credential cache path.
    pub ccache: Option<PathBuf>,
    /// Kerberos keytab path.
    pub keytab: Option<PathBuf>,
}

impl Credential {
    /// Returns true if this credential has enough material to attempt auth.
    pub fn is_usable(&self) -> bool {
        self.no_pass
            || (self.username.is_some()
                && (self.password.is_set() || self.ccache.is_some() || self.keytab.is_some()))
    }
}

/// Credential file format (JSON). Example:
///
/// ```json
/// {
///   "username": "operator@MILLENNIUM.CORP",
///   "password": "PASSWORD"
/// }
/// ```
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CredentialFile {
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ccache: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keytab: Option<PathBuf>,
}

/// How the password was obtained, for audit logging (the value itself is never
/// logged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    Prompt,
    Env,
    File,
    Inline,
    NoPass,
    None,
}

impl std::fmt::Display for CredentialSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            CredentialSource::Prompt => "prompt",
            CredentialSource::Env => "env",
            CredentialSource::File => "file",
            CredentialSource::Inline => "inline",
            CredentialSource::NoPass => "no-pass",
            CredentialSource::None => "none",
        };
        f.write_str(s)
    }
}

/// Inputs gathered from the CLI for credential resolution.
pub struct CredentialRequest {
    pub username: Option<String>,
    pub password_inline: Option<String>,
    pub password_prompt: bool,
    pub password_env: Option<String>,
    pub credential_file: Option<PathBuf>,
    pub no_pass: bool,
    pub ccache: Option<PathBuf>,
    pub keytab: Option<PathBuf>,
}

/// A Kerberos credential cache or key tab is used by a Kerberos bind, which
/// inAD does not implement. It is refused, never ignored.
fn refuse_kerberos_files(ccache: Option<&PathBuf>, keytab: Option<&PathBuf>) -> Result<()> {
    if ccache.is_some() || keytab.is_some() {
        return Err(InadError::InvalidInput(format!(
            "Kerberos credential caches and key tabs (--ccache, --keytab, or the ccache / keytab keys \
             of a credential file) are not implemented in inAD {}. Use a username with a \
             password, or --no-pass for an anonymous bind.",
            crate::INAD_VERSION
        )));
    }
    Ok(())
}

/// Resolve a [`Credential`] from a [`CredentialRequest`].
///
/// Priority: prompt > env > file > inline. If `--no-pass` is set, the other
/// sources are ignored.
pub fn resolve(req: &CredentialRequest) -> Result<(Credential, CredentialSource)> {
    refuse_kerberos_files(req.ccache.as_ref(), req.keytab.as_ref())?;
    if req.no_pass {
        return Ok((
            Credential {
                username: req.username.clone(),
                password: Secret::empty(),
                no_pass: true,
                ccache: req.ccache.clone(),
                keytab: req.keytab.clone(),
            },
            CredentialSource::NoPass,
        ));
    }

    if req.password_prompt {
        let password = read_password_from_tty()?;
        return Ok((
            Credential {
                username: req.username.clone(),
                password: Secret::new(password),
                no_pass: false,
                ccache: req.ccache.clone(),
                keytab: req.keytab.clone(),
            },
            CredentialSource::Prompt,
        ));
    }

    if let Some(var) = &req.password_env {
        let value = std::env::var(var).map_err(|_| {
            InadError::Credential(format!("environment variable '{}' is not set", var))
        })?;
        return Ok((
            Credential {
                username: req.username.clone(),
                password: Secret::new(value),
                no_pass: false,
                ccache: req.ccache.clone(),
                keytab: req.keytab.clone(),
            },
            CredentialSource::Env,
        ));
    }

    if let Some(path) = &req.credential_file {
        let cred = read_credential_file(path)?;
        refuse_kerberos_files(cred.ccache.as_ref(), cred.keytab.as_ref())?;
        return Ok((
            Credential {
                username: req.username.clone().or(cred.username),
                password: Secret::new(cred.password.unwrap_or_default()),
                no_pass: false,
                ccache: req.ccache.clone().or(cred.ccache),
                keytab: req.keytab.clone().or(cred.keytab),
            },
            CredentialSource::File,
        ));
    }

    if let Some(pw) = &req.password_inline {
        return Ok((
            Credential {
                username: req.username.clone(),
                password: Secret::new(pw.clone()),
                no_pass: false,
                ccache: req.ccache.clone(),
                keytab: req.keytab.clone(),
            },
            CredentialSource::Inline,
        ));
    }

    Ok((
        Credential {
            username: req.username.clone(),
            password: Secret::empty(),
            no_pass: false,
            ccache: req.ccache.clone(),
            keytab: req.keytab.clone(),
        },
        CredentialSource::None,
    ))
}

/// Read a password without echoing it.
///
/// The password is read from the controlling terminal (`/dev/tty`) with echo
/// switched off, so it is not shown on screen and works even when stdin is
/// redirected. When there is no controlling terminal the password is read from
/// stdin instead; echo cannot be controlled there, so that is logged.
fn read_password_from_tty() -> Result<String> {
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    {
        Ok(tty) => read_password_from_terminal(tty),
        Err(_) => {
            tracing::warn!(
                "no controlling terminal; reading the password from stdin (echo cannot be disabled)"
            );
            read_password_from_stdin()
        }
    }
}

fn read_password_from_stdin() -> Result<String> {
    use std::io::BufRead;
    let mut buf = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut buf)
        .map_err(|e| InadError::Credential(format!("read password: {}", e)))?;
    Ok(buf.trim_end_matches(['\r', '\n']).to_string())
}

/// Prompt on `terminal` and read one line with terminal echo disabled. The
/// original terminal attributes are always restored, including when the read
/// fails.
fn read_password_from_terminal(terminal: std::fs::File) -> Result<String> {
    use std::io::{BufRead, BufReader, Write};
    let mut reader = BufReader::new(
        terminal
            .try_clone()
            .map_err(|e| InadError::Credential(format!("clone terminal: {}", e)))?,
    );
    let mut out = terminal;
    let _ = write!(out, "inAD password: ");
    let _ = out.flush();

    let echo = EchoGuard::disable(&out);
    let mut buf = String::new();
    let result = reader.read_line(&mut buf);
    drop(echo);
    let _ = writeln!(out);
    result.map_err(|e| InadError::Credential(format!("read password: {}", e)))?;
    Ok(buf.trim_end_matches(['\r', '\n']).to_string())
}

/// Restores the terminal's echo flag when dropped.
struct EchoGuard {
    fd: std::os::fd::RawFd,
    saved: Option<libc::termios>,
}

impl EchoGuard {
    fn disable(terminal: &std::fs::File) -> Self {
        use std::os::fd::AsRawFd;
        let fd = terminal.as_raw_fd();
        let mut current = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `current` is a valid, writable buffer for a termios struct.
        let ok = unsafe { libc::tcgetattr(fd, current.as_mut_ptr()) } == 0;
        if !ok {
            tracing::warn!("cannot disable terminal echo; the password may be shown on screen");
            return Self { fd, saved: None };
        }
        // SAFETY: tcgetattr succeeded, so `current` holds an initialised termios.
        let saved = unsafe { current.assume_init() };
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // SAFETY: `quiet` is an initialised termios for a valid file descriptor.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) };
        Self {
            fd,
            saved: Some(saved),
        }
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if let Some(saved) = self.saved {
            // SAFETY: `saved` came from tcgetattr on this same descriptor.
            unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &saved) };
        }
    }
}

/// Load and validate a credential file. The file must:
/// - be valid JSON matching [`CredentialFile`]
/// - have mode 0600 on unix (owner read/write only)
pub fn read_credential_file(path: &Path) -> Result<CredentialFile> {
    let meta = fs::metadata(path)
        .map_err(|e| InadError::Credential(format!("stat {}: {}", path.display(), e)))?;
    check_permissions(path, &meta)?;

    let text = fs::read_to_string(path)
        .map_err(|e| InadError::Credential(format!("read {}: {}", path.display(), e)))?;
    serde_json::from_str(&text)
        .map_err(|e| InadError::Credential(format!("parse credential JSON: {}", e)))
}

#[cfg(unix)]
fn check_permissions(path: &Path, meta: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode();
    let masked = mode & 0o077;
    if masked != 0 {
        return Err(InadError::Credential(format!(
            "credential file {} is too permissive (mode {:o}); expected 0600 or stricter",
            path.display(),
            mode
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path, _meta: &fs::Metadata) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    #[test]
    fn secret_redacts_in_debug() {
        let s = Secret::new("hunter2");
        let dbg = format!("{:?}", s);
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("hunter2"));
    }

    #[test]
    fn secret_redacts_in_display() {
        let s = Secret::new("hunter2");
        assert_eq!(s.to_string(), "**REDACTED**");
    }

    #[test]
    fn no_pass_resolves_without_password() {
        let req = CredentialRequest {
            username: Some("operator".to_string()),
            password_inline: None,
            password_prompt: false,
            password_env: None,
            credential_file: None,
            no_pass: true,
            ccache: None,
            keytab: None,
        };
        let (cred, src) = resolve(&req).unwrap();
        assert!(cred.is_usable());
        assert!(cred.no_pass);
        assert!(!cred.password.is_set());
        assert_eq!(src, CredentialSource::NoPass);
    }

    #[test]
    fn kerberos_files_are_refused_not_ignored() {
        // On the command line...
        let mut req = CredentialRequest {
            username: Some("operator".to_string()),
            password_inline: Some("pw".to_string()),
            password_prompt: false,
            password_env: None,
            credential_file: None,
            no_pass: false,
            ccache: Some(PathBuf::from("/tmp/krb5cc_1000")),
            keytab: None,
        };
        let err = resolve(&req).unwrap_err();
        assert!(
            matches!(err, InadError::InvalidInput(ref m) if m.contains("not implemented")),
            "{err}"
        );
        // ...and in a credential file.
        req.ccache = None;
        let dir = tempdir().unwrap();
        let path = dir.path().join("creds.json");
        std::fs::write(
            &path,
            r#"{"username":"u","password":"p","keytab":"/tmp/user.keytab"}"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&path, perms).unwrap();
        req.credential_file = Some(path);
        let err = resolve(&req).unwrap_err();
        assert!(
            matches!(err, InadError::InvalidInput(ref m) if m.contains("credential file")),
            "{err}"
        );
    }

    #[test]
    fn inline_password_resolves() {
        let req = CredentialRequest {
            username: Some("operator".to_string()),
            password_inline: Some("pw".to_string()),
            password_prompt: false,
            password_env: None,
            credential_file: None,
            no_pass: false,
            ccache: None,
            keytab: None,
        };
        let (cred, src) = resolve(&req).unwrap();
        assert!(cred.is_usable());
        assert_eq!(cred.password.reveal(), Some("pw"));
        assert_eq!(src, CredentialSource::Inline);
    }

    #[test]
    fn env_password_resolves() {
        std::env::set_var("INAD_TEST_PW", "secret123");
        let req = CredentialRequest {
            username: Some("operator".to_string()),
            password_inline: None,
            password_prompt: false,
            password_env: Some("INAD_TEST_PW".to_string()),
            credential_file: None,
            no_pass: false,
            ccache: None,
            keytab: None,
        };
        let (cred, src) = resolve(&req).unwrap();
        assert_eq!(cred.password.reveal(), Some("secret123"));
        assert_eq!(src, CredentialSource::Env);
        std::env::remove_var("INAD_TEST_PW");
    }

    #[test]
    fn credential_file_rejects_permissive_mode() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("creds.json");
        std::fs::write(&path, r#"{"username":"u","password":"p"}"#).unwrap();
        // Make world-readable.
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&path, perms).unwrap();

        let err = read_credential_file(&path).unwrap_err();
        assert!(matches!(err, InadError::Credential(_)));
    }

    #[test]
    fn credential_file_accepts_strict_mode() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("creds.json");
        std::fs::write(&path, r#"{"username":"u","password":"p"}"#).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&path, perms).unwrap();

        let cred = read_credential_file(&path).unwrap();
        assert_eq!(cred.username.as_deref(), Some("u"));
        assert_eq!(cred.password.as_deref(), Some("p"));
    }

    #[test]
    fn none_source_when_no_password_provided() {
        let req = CredentialRequest {
            username: Some("operator".to_string()),
            password_inline: None,
            password_prompt: false,
            password_env: None,
            credential_file: None,
            no_pass: false,
            ccache: None,
            keytab: None,
        };
        let (cred, src) = resolve(&req).unwrap();
        assert!(!cred.is_usable());
        assert_eq!(src, CredentialSource::None);
    }
}
