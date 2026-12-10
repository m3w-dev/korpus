//! Ed25519 keys, request signing, and certificate pinning for Korpus.
//!
//! This crate is the single implementation of the cryptographic operations
//! shared by the Korpus agent, the household server, and the CLI. It takes raw
//! byte slices so that it does not depend on any other workspace crate; callers
//! convert their own types (for example a device identifier) at the edge.
//!
//! The public surface is deliberately small:
//!
//! - [`DeviceKeyPair`] and [`Signature`] for Ed25519 signing and verification.
//! - [`sign_request`] and [`verify_request`] for binding an HTTP request to a
//!   device identity.
//! - [`CertificatePin`] and [`PinnedCertVerifier`] for certificate pinning.
//! - [`encode_public_key`] and [`decode_public_key`] for the wire encoding of
//!   public keys.
//! - [`CryptoError`] for the fallible constructors in this crate.

use core::fmt;
use std::error::Error;

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use sha2::{Digest, Sha256};

/// Domain-separation prefix for the canonical request message.
///
/// Changing this value invalidates every previously produced request
/// signature, so it is versioned and must only change with a protocol bump.
const REQUEST_MESSAGE_PREFIX: &[u8] = b"korpus-request-v1";

/// An Ed25519 keypair used to sign requests on behalf of a device.
///
/// The secret half is a 32-byte seed. The type deliberately does not expose the
/// seed except through [`DeviceKeyPair::to_seed_bytes`], and its `Debug`
/// implementation redacts it.
pub struct DeviceKeyPair {
    signing_key: SigningKey,
}

impl DeviceKeyPair {
    /// Generates a new keypair from the operating system CSPRNG.
    ///
    /// # Panics
    ///
    /// Panics if the operating system random number generator fails. There is
    /// no meaningful recovery from a failing system CSPRNG when generating a
    /// long-lived device identity, and silently continuing would risk reusing
    /// a predictable seed.
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("the operating system CSPRNG failed");
        Self::from_seed(seed)
    }

    /// Derives a keypair deterministically from a 32-byte secret seed.
    ///
    /// The seed is the Ed25519 secret key as defined by RFC 8032; it is hashed
    /// internally and is not used as a scalar directly.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Returns the 32-byte secret seed.
    ///
    /// This value is secret material. Callers must not log it or send it over
    /// the network.
    #[must_use]
    pub fn to_seed_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Returns the 32-byte Ed25519 public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Signs an arbitrary message with this keypair.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        let signature = self.signing_key.sign(message);
        Signature(signature.to_bytes())
    }
}

impl fmt::Debug for DeviceKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeyPair")
            .field("public_key", &hex::encode(self.public_key_bytes()))
            .field("secret_seed", &"[redacted]")
            .finish()
    }
}

/// An Ed25519 signature over a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature([u8; 64]);

impl Signature {
    /// Wraps a 64-byte signature.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Parses a signature from a byte slice of exactly 64 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSignatureLength`] when the slice is not
    /// exactly 64 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let array: [u8; 64] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidSignatureLength)?;
        Ok(Self(array))
    }

    /// Returns the raw 64 signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Returns the signature as lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// Verifies an Ed25519 signature using strict verification.
///
/// Strict verification rejects signatures with a small-order public key or a
/// small-order `R` component, in addition to the ordinary Ed25519 equation.
/// This function never panics; malformed public keys simply verify as `false`.
#[must_use]
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &Signature) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&signature.0);
    verifying_key.verify_strict(message, &signature).is_ok()
}

/// Builds the canonical byte string that a request signature covers.
///
/// The encoding is fixed-length and length-prefixed so that no combination of
/// attacker-controlled method or path bytes can be reinterpreted as another
/// request. Fields are concatenated in this order:
///
/// 1. the ASCII prefix `korpus-request-v1`;
/// 2. the method, prefixed by its length as a big-endian `u64`;
/// 3. the path, prefixed by its length as a big-endian `u64`;
/// 4. the 32-byte SHA-256 digest of the body;
/// 5. the timestamp as a big-endian two's-complement `i64`;
/// 6. the 16-byte device identifier.
///
/// Every field is therefore bound into the signature, and changing any one of
/// them changes the message.
fn request_message(
    method: &str,
    path: &str,
    body: &[u8],
    timestamp: i64,
    device_id: &[u8; 16],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        REQUEST_MESSAGE_PREFIX.len() + 8 + method.len() + 8 + path.len() + 32 + 8 + device_id.len(),
    );

    message.extend_from_slice(REQUEST_MESSAGE_PREFIX);
    push_length_prefixed(&mut message, method.as_bytes());
    push_length_prefixed(&mut message, path.as_bytes());

    let body_digest = Sha256::digest(body);
    message.extend_from_slice(&body_digest[..]);

    message.extend_from_slice(&timestamp.to_be_bytes());
    message.extend_from_slice(device_id);

    message
}

/// Appends a field as a big-endian `u64` length followed by the field bytes.
fn push_length_prefixed(message: &mut Vec<u8>, field: &[u8]) {
    let length = u64::try_from(field.len()).unwrap_or(u64::MAX);
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(field);
}

/// Signs the canonical representation of an HTTP request.
///
/// The signature covers the method, path, SHA-256 digest of the body, timestamp,
/// and device identifier. The canonical message is:
///
/// 1. the ASCII prefix `korpus-request-v1`;
/// 2. the method, prefixed by its length as a big-endian `u64`;
/// 3. the path, prefixed by its length as a big-endian `u64`;
/// 4. the 32-byte SHA-256 digest of the body;
/// 5. the timestamp as a big-endian two's-complement `i64`;
/// 6. the 16-byte device identifier.
///
/// The length prefixes make the encoding unambiguous even when the method or
/// path contains arbitrary bytes, and every field is bound into the signature.
#[must_use]
pub fn sign_request(
    keypair: &DeviceKeyPair,
    method: &str,
    path: &str,
    body: &[u8],
    timestamp: i64,
    device_id: &[u8; 16],
) -> Signature {
    let message = request_message(method, path, body, timestamp, device_id);
    keypair.sign(&message)
}

/// Verifies a signature produced by [`sign_request`].
///
/// Returns `true` only when all of the method, path, body, timestamp, and
/// device identifier match the signed request.
#[must_use]
pub fn verify_request(
    public_key: &[u8; 32],
    method: &str,
    path: &str,
    body: &[u8],
    timestamp: i64,
    device_id: &[u8; 16],
    signature: &Signature,
) -> bool {
    let message = request_message(method, path, body, timestamp, device_id);
    verify(public_key, &message, signature)
}

/// Encodes a public key as standard base64 with padding.
#[must_use]
pub fn encode_public_key(public_key: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(public_key)
}

/// Decodes a public key encoded by [`encode_public_key`].
///
/// # Errors
///
/// Returns [`CryptoError::InvalidEncoding`] when the input is not standard
/// base64 or does not decode to exactly 32 bytes.
pub fn decode_public_key(encoded: &str) -> Result<[u8; 32], CryptoError> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidEncoding)
}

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

/// Errors produced by the fallible constructors in this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// A signature byte slice was not exactly 64 bytes long.
    InvalidSignatureLength,
    /// Encoded input was not valid base64 or did not decode to the expected length.
    InvalidEncoding,
    /// A certificate pin was not exactly 64 hexadecimal characters.
    InvalidPin,
    /// The operating system random number generator failed.
    Rng,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignatureLength => f.write_str("signature must be exactly 64 bytes"),
            Self::InvalidEncoding => f.write_str("invalid encoding"),
            Self::InvalidPin => f.write_str("invalid certificate pin"),
            Self::Rng => f.write_str("operating system random number generator failed"),
        }
    }
}

impl Error for CryptoError {}
