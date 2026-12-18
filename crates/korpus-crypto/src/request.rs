//! Canonical request signing and verification.

use sha2::{Digest, Sha256};

use crate::keys::{DeviceKeyPair, Signature, verify};

/// Domain-separation prefix for the canonical request message.
///
/// Changing this value invalidates every previously produced request
/// signature, so it is versioned and must only change with a protocol bump.
const REQUEST_MESSAGE_PREFIX: &[u8] = b"korpus-request-v1";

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
