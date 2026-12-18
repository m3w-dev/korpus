//! Ed25519 device keys, signatures, verification, and public-key encoding.

use std::fmt;

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};

use crate::error::CryptoError;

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
