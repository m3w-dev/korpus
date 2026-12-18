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

mod error;
mod keys;
mod pin;
mod request;

pub use error::CryptoError;
pub use keys::{DeviceKeyPair, Signature, decode_public_key, encode_public_key, verify};
pub use pin::{CertificatePin, PinnedCertVerifier};
pub use request::{sign_request, verify_request};
