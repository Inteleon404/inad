//! TLS policy for LDAP connections (LDAPS and StartTLS).
//!
//! Builds the `rustls` client configuration that [`super::LdapEngine`](super::LdapEngine)
//! hands to `ldap3`. Verification is on by default: the server certificate must chain
//! to a root in the system store or to a CA supplied with `--tls-ca`, and its name
//! must match the DC hostname used in the LDAP URL.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// How the TLS layer validates the server certificate.
#[derive(Debug, Clone)]
pub struct TlsPolicy {
    /// Verify the certificate chain and hostname. Only disabled by an explicit
    /// `--tls-no-verify`.
    pub verify: bool,
    /// Extra CA certificates (PEM or DER), trusted in addition to the system store.
    pub ca_paths: Vec<PathBuf>,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            verify: true,
            ca_paths: Vec::new(),
        }
    }
}

impl TlsPolicy {
    /// Build the client configuration: custom CAs first, then the system roots.
    pub fn client_config(&self) -> Result<Arc<rustls::ClientConfig>, TlsSetupError> {
        let provider = ring_provider();
        let mut roots = rustls::RootCertStore::empty();
        for path in &self.ca_paths {
            for cert in load_certificates(path)? {
                roots.add(cert).map_err(|e| {
                    TlsSetupError::CaRejected(path.display().to_string(), e.to_string())
                })?;
            }
        }
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            // A single unparsable system root should not block the connection.
            let _ = roots.add(cert);
        }
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| TlsSetupError::Setup(e.to_string()))?;
        let mut config = if self.verify {
            builder.with_root_certificates(roots).with_no_client_auth()
        } else {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerification))
                .with_no_client_auth()
        };
        // LDAP has no ALPN; never offer one.
        config.alpn_protocols = Vec::new();
        Ok(Arc::new(config))
    }
}

/// The ring crypto provider. ldap3 is built with its `tls-rustls-ring` feature,
/// so inAD must select the same provider for the shared handshake code.
#[allow(deprecated)] // "no support for post-quantum algorithms": matches ldap3's build.
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Read all certificates from a PEM or DER file.
fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsSetupError> {
    if !path.is_file() {
        return Err(TlsSetupError::CaUnreadable(
            path.display().to_string(),
            "no such file".to_string(),
        ));
    }
    let mut out = Vec::new();
    for cert in CertificateDer::pem_file_iter(path)
        .map_err(|e| TlsSetupError::CaUnreadable(path.display().to_string(), e.to_string()))?
    {
        out.push(
            cert.map_err(|e| {
                TlsSetupError::CaUnreadable(path.display().to_string(), e.to_string())
            })?,
        );
    }
    if out.is_empty() {
        // Not PEM: accept a single bare DER certificate.
        let bytes = std::fs::read(path)
            .map_err(|e| TlsSetupError::CaUnreadable(path.display().to_string(), e.to_string()))?;
        if bytes.first() == Some(&0x30) {
            out.push(CertificateDer::from(bytes));
        }
    }
    if out.is_empty() {
        return Err(TlsSetupError::CaUnreadable(
            path.display().to_string(),
            "no PEM or DER certificates found".to_string(),
        ));
    }
    Ok(out)
}

/// Problems that prevent a TLS configuration from being built.
#[derive(Debug, thiserror::Error)]
pub enum TlsSetupError {
    #[error("cannot read CA file '{0}': {1}")]
    CaUnreadable(String, String),
    #[error("CA file '{0}' could not be used: {1}")]
    CaRejected(String, String),
    #[error("TLS configuration failed: {0}")]
    Setup(String),
}

/// Accepts any server certificate. Installed only when verification was
/// explicitly disabled.
#[derive(Debug)]
struct NoVerification;

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_verifies() {
        assert!(TlsPolicy::default().verify);
        let insecure = TlsPolicy {
            verify: false,
            ca_paths: Vec::new(),
        };
        assert!(!insecure.verify);
    }

    #[test]
    fn client_config_builds_with_system_roots() {
        assert!(TlsPolicy::default().client_config().is_ok());
        let insecure = TlsPolicy {
            verify: false,
            ca_paths: Vec::new(),
        };
        assert!(insecure.client_config().is_ok());
    }

    #[test]
    fn missing_ca_file_is_reported() {
        let err = TlsPolicy {
            verify: true,
            ca_paths: vec![PathBuf::from("/nonexistent/inad-test-ca.pem")],
        }
        .client_config()
        .unwrap_err();
        assert!(matches!(err, TlsSetupError::CaUnreadable(..)));
        assert!(err.to_string().contains("/nonexistent/inad-test-ca.pem"));
    }

    #[test]
    fn garbage_ca_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, b"this is not a certificate").unwrap();
        let err = TlsPolicy {
            verify: true,
            ca_paths: vec![path.clone()],
        }
        .client_config()
        .unwrap_err();
        assert!(matches!(err, TlsSetupError::CaUnreadable(..)));
    }

    #[test]
    fn empty_ca_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.pem");
        std::fs::write(&path, b"").unwrap();
        let err = TlsPolicy {
            verify: true,
            ca_paths: vec![path],
        }
        .client_config()
        .unwrap_err();
        assert!(matches!(err, TlsSetupError::CaUnreadable(..)));
    }
}
