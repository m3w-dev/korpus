//! Errors produced by the fallible constructors in this crate.

use core::fmt;
use std::error::Error;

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
