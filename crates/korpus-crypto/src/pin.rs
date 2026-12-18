//! SHA-256 certificate pinning and the rustls pinned-certificate verifier.

use core::fmt;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::error::CryptoError;

/// A SHA-256 certificate pin.
///
/// The pin is the digest of a certificate's DER encoding. Two encodings of the
/// same certificate may differ in their DER bytes, so pins must be computed
/// from the exact bytes the server presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificatePin {
    sha256: [u8; 32],
}

impl CertificatePin {
    /// Computes the pin as the SHA-256 digest of a DER-encoded certificate.
    #[must_use]
    pub fn from_der(der: &[u8]) -> Self {
        let digest = Sha256::digest(der);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&digest);
        Self { sha256 }
    }

    /// Parses a pin from exactly 64 hexadecimal characters.
    ///
    /// Both uppercase and lowercase hexadecimal are accepted; [`to_hex`] always
    /// returns lowercase.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidPin`] when the input is not exactly 64
    /// hexadecimal characters.
    ///
    /// [`to_hex`]: CertificatePin::to_hex
    pub fn from_sha256_hex(encoded: &str) -> Result<Self, CryptoError> {
        if encoded.len() != 64 {
            return Err(CryptoError::InvalidPin);
        }

        let mut sha256 = [0u8; 32];
        hex::decode_to_slice(encoded, &mut sha256).map_err(|_| CryptoError::InvalidPin)?;
        Ok(Self { sha256 })
    }

    /// Returns the pin as lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.sha256)
    }

    /// Returns `true` when the SHA-256 digest of `der` matches this pin.
    ///
    /// The comparison runs over the whole digest without early exit.
    #[must_use]
    pub fn matches(&self, der: &[u8]) -> bool {
        let digest = Sha256::digest(der);
        let mut difference = 0u8;
        for (pinned, actual) in self.sha256.iter().zip(digest.iter()) {
            difference |= pinned ^ actual;
        }
        difference == 0
    }
}

/// A rustls server certificate verifier that accepts a single pinned certificate.
///
/// Verification checks only that the server's end-entity certificate has the
/// pinned DER digest. It deliberately does not validate the certificate chain,
/// hostname, or validity period: the pin itself is the trust decision. TLS
/// handshake signature verification is delegated to the ring-backed provider.
#[derive(Clone)]
pub struct PinnedCertVerifier {
    pin: CertificatePin,
    supported_algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl PinnedCertVerifier {
    /// Creates a verifier that accepts only certificates matching `pin`.
    ///
    /// The ring-backed rustls provider supplies the supported TLS signature
    /// schemes.
    ///
    /// The provider accessor is deprecated because ring has no post-quantum
    /// key exchange, which is unrelated to the signature algorithms used here;
    /// Korpus uses ring deliberately as its only crypto backend.
    #[must_use]
    #[allow(deprecated)]
    pub fn new(pin: CertificatePin) -> Self {
        let supported_algorithms =
            rustls::crypto::ring::default_provider().signature_verification_algorithms;
        Self {
            pin,
            supported_algorithms,
        }
    }
}

impl fmt::Debug for PinnedCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedCertVerifier")
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if self.pin.matches(end_entity.as_ref()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algorithms.supported_schemes()
    }
}
