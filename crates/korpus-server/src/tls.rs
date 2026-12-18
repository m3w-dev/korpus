//! Self-signed TLS material for the household server.
//!
//! The server is reached over the local network, so it issues its own
//! certificate instead of relying on a public CA. Agents pin the certificate by
//! its SHA-256 fingerprint; the first run generates the identity, persists it
//! beside the database, and reports the fingerprint for the administrator to
//! hand to each agent. Later runs load the same files, so a pin survives a
//! restart.

use std::fmt;
use std::path::Path;

use base64::Engine as _;
use sha2::{Digest, Sha256};

/// File name of the persisted certificate.
const CERT_FILE: &str = "cert.pem";

/// File name of the persisted private key.
const KEY_FILE: &str = "key.pem";

/// Names the self-signed certificate is valid for.
const SUBJECT_ALT_NAMES: [&str; 2] = ["localhost", "korpus.local"];

/// The server's self-signed identity, as persisted in the data directory.
#[derive(Debug, Clone)]
pub struct ServerTls {
    /// The certificate chain encoded as one PEM document.
    pub cert_pem: Vec<u8>,
    /// The private key encoded as one PEM document.
    pub key_pem: Vec<u8>,
    /// Lowercase hexadecimal SHA-256 digest of the certificate's DER encoding.
    pub fingerprint: String,
}

/// Loads the server identity from `data_dir`, generating and persisting it on
/// first use.
///
/// The directory is created when it does not exist. When both `cert.pem` and
/// `key.pem` are present they are loaded and the fingerprint is recomputed from
/// the certificate. Otherwise a fresh self-signed certificate covering
/// `localhost` and `korpus.local` is generated and both files are written with
/// owner-only permissions on Unix.
///
/// # Errors
///
/// Returns [`TlsError`] when the directory or persisted files cannot be read or
/// written, when certificate generation fails, or when a loaded certificate or
/// private key is not valid TLS material.
pub fn ensure_self_signed(data_dir: &Path) -> Result<ServerTls, TlsError> {
    std::fs::create_dir_all(data_dir).map_err(TlsError::Io)?;

    let cert_path = data_dir.join(CERT_FILE);
    let key_path = data_dir.join(KEY_FILE);

    if cert_path.is_file() && key_path.is_file() {
        let cert_pem = std::fs::read(&cert_path).map_err(TlsError::Io)?;
        let key_pem = std::fs::read(&key_path).map_err(TlsError::Io)?;
        let fingerprint = fingerprint(&cert_pem)?;
        let key_text = std::str::from_utf8(&key_pem)
            .map_err(|_| TlsError::InvalidCertificate("the private key PEM is not valid UTF-8"))?;
        rcgen::KeyPair::from_pem(key_text).map_err(|_| {
            TlsError::InvalidCertificate("the private key PEM is not a valid private key")
        })?;
        return Ok(ServerTls {
            cert_pem,
            key_pem,
            fingerprint,
        });
    }

    let names: Vec<String> = SUBJECT_ALT_NAMES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let issued = rcgen::generate_simple_self_signed(names).map_err(TlsError::Certificate)?;
    let cert_pem = issued.cert.pem().into_bytes();
    let key_pem = issued.signing_key.serialize_pem().into_bytes();
    let fingerprint = hex::encode(Sha256::digest(issued.cert.der().as_ref()));

    write_private(&cert_path, &cert_pem)?;
    write_private(&key_path, &key_pem)?;

    Ok(ServerTls {
        cert_pem,
        key_pem,
        fingerprint,
    })
}

/// A failure while preparing the server's TLS identity.
#[derive(Debug)]
pub enum TlsError {
    /// A file or directory operation failed.
    Io(std::io::Error),
    /// Generating the self-signed certificate failed.
    Certificate(rcgen::Error),
    /// A persisted certificate or private key is malformed.
    InvalidCertificate(&'static str),
}

impl fmt::Display for TlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "TLS material i/o failed: {error}"),
            Self::Certificate(error) => {
                write!(
                    formatter,
                    "self-signed certificate generation failed: {error}"
                )
            }
            Self::InvalidCertificate(detail) => {
                write!(formatter, "stored TLS material is invalid: {detail}")
            }
        }
    }
}

impl std::error::Error for TlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Certificate(error) => Some(error),
            Self::InvalidCertificate(_) => None,
        }
    }
}

/// Computes the lowercase hexadecimal SHA-256 fingerprint of a certificate PEM.
fn fingerprint(cert_pem: &[u8]) -> Result<String, TlsError> {
    let text = std::str::from_utf8(cert_pem)
        .map_err(|_| TlsError::InvalidCertificate("the PEM is not valid UTF-8"))?;
    let der = decode_certificate(text)?;
    Ok(hex::encode(Sha256::digest(&der)))
}

/// Extracts the DER bytes from the first certificate in a PEM document.
fn decode_certificate(pem: &str) -> Result<Vec<u8>, TlsError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let start = pem.find(BEGIN).ok_or(TlsError::InvalidCertificate(
        "the PEM has no certificate header",
    ))? + BEGIN.len();
    let rest = &pem[start..];
    let end = rest.find(END).ok_or(TlsError::InvalidCertificate(
        "the PEM has no certificate footer",
    ))?;

    // PEM wraps the body at 64 columns; the standard engine does not accept
    // that whitespace.
    let body: Vec<u8> = rest.as_bytes()[..end]
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| TlsError::InvalidCertificate("the PEM body is not valid base64"))
}

/// Writes a file only its owner can read or write.
#[cfg(unix)]
fn write_private(path: &Path, contents: &[u8]) -> Result<(), TlsError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(TlsError::Io)?;
    file.write_all(contents).map_err(TlsError::Io)?;
    file.sync_all().map_err(TlsError::Io)?;
    // `mode` only applies when the file is created, so an existing permissive
    // file is tightened explicitly.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(TlsError::Io)?;
    Ok(())
}

/// Writes a file, leaving permissions to the platform default.
#[cfg(not(unix))]
fn write_private(path: &Path, contents: &[u8]) -> Result<(), TlsError> {
    std::fs::write(path, contents).map_err(TlsError::Io)
}
