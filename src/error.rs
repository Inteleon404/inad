//! Unified error types for inAD.
//!
//! All modules convert their internal errors into [`InadError`] so that the
//! CLI layer can present consistent diagnostics to the operator.

use thiserror::Error;

/// Top-level error type returned by inAD operations.
#[derive(Debug, Error)]
pub enum InadError {
    /// Invalid CLI input or configuration value.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// A required argument or configuration value was missing.
    #[error("missing required value: {0}")]
    MissingValue(String),

    /// Scope validation rejected the planned operation.
    #[error("scope violation: {0}")]
    ScopeViolation(String),

    /// Credential handling failed (file unreadable, wrong permissions, etc.).
    #[error("credential error: {0}")]
    Credential(String),

    /// I/O failure (filesystem, network, etc.).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Configuration parsing failure.
    #[error("config error: {0}")]
    Config(String),

    /// SQLite storage failure.
    #[error("storage error: {0}")]
    Storage(String),

    /// DNS resolution failure.
    #[error("dns error: {0}")]
    Dns(String),

    /// LDAP connection or query failure. The variant carries the stage the
    /// failure happened in (see `LdapError::stage`).
    #[error(transparent)]
    Ldap(#[from] crate::ldap::LdapError),

    /// Export, archive or report generation failure.
    #[error("export error: {0}")]
    Export(String),
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, InadError>;
