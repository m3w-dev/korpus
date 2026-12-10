//! Behavioural tests for `korpus-crypto`: device keypairs, Ed25519 request
//! signing, certificate pinning, and public-key encoding.
//!
//! Every test is deterministic and uses only fixed seeds, fixed messages, and
//! `std`; there are no clock reads, network calls, or filesystem access.

use korpus_crypto::{
    CertificatePin, CryptoError, DeviceKeyPair, Signature, decode_public_key, encode_public_key,
    sign_request, verify, verify_request,
};

/// Fixed secret seed used by the deterministic tests.
const SEED_A: [u8; 32] = [7u8; 32];
/// A second, distinct seed used to prove keys differ.
const SEED_B: [u8; 32] = [9u8; 32];
/// Fixed device identifier bound into request signatures.
const DEVICE: [u8; 16] = [3u8; 16];

/// SHA-256 of the empty input.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Lowercase hex encoding, so tests do not depend on a hex crate.
fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// T-001 keypair: seed round-trip, deterministic public keys, and secret
/// redaction in `Debug`.
#[test]
fn t_001_keypair_seed_round_trip_and_redaction() {
    let first = DeviceKeyPair::from_seed(SEED_A);
    let second = DeviceKeyPair::from_seed(SEED_A);

    assert_eq!(
        first.public_key_bytes(),
        second.public_key_bytes(),
        "the same seed must yield the same public key"
    );
    assert_eq!(first.to_seed_bytes(), SEED_A, "the seed must round-trip");

    let debug = format!("{first:?}");
    assert!(
        debug.contains("[redacted]"),
        "Debug output must mark the secret as redacted: {debug}"
    );
    let seed_hex = lower_hex(&SEED_A);
    assert!(
        !debug.contains(seed_hex.as_str()),
        "Debug output must not leak the seed hex: {debug}"
    );

    let other = DeviceKeyPair::from_seed(SEED_B);
    assert_ne!(
        first.public_key_bytes(),
        other.public_key_bytes(),
        "different seeds must yield different public keys"
    );
}

/// T-002 sign/verify: round-trip, tamper detection, wrong key, length
/// validation, signature bytes, and Ed25519 determinism.
#[test]
fn t_002_sign_and_verify() {
    let keypair = DeviceKeyPair::from_seed(SEED_A);
    let public_key = keypair.public_key_bytes();
    let message = b"korpus request payload";

    let signature = keypair.sign(message);
    assert!(
        verify(&public_key, message, &signature),
        "a valid signature must verify"
    );

    let mut tampered = message.to_vec();
    tampered[0] ^= 0x01;
    assert!(
        !verify(&public_key, &tampered, &signature),
        "a tampered message must not verify"
    );

    let other_public = DeviceKeyPair::from_seed(SEED_B).public_key_bytes();
    assert!(
        !verify(&other_public, message, &signature),
        "a different public key must not verify"
    );

    let short: Result<Signature, CryptoError> = Signature::from_slice(&[0u8; 63]);
    assert!(short.is_err(), "a 63-byte signature must be rejected");

    let bytes = [42u8; 64];
    let signature = Signature::from_bytes(bytes);
    assert_eq!(
        signature.as_bytes(),
        &bytes,
        "as_bytes must return the original bytes"
    );
    assert_eq!(
        signature.to_hex(),
        lower_hex(&bytes),
        "to_hex must lower-hex the signature bytes"
    );
    let parsed = Signature::from_slice(&bytes).expect("a 64-byte slice is a valid signature");
    assert_eq!(
        parsed.as_bytes(),
        &bytes,
        "from_slice must accept a 64-byte signature"
    );

    let first = keypair.sign(message);
    let second = keypair.sign(message);
    assert_eq!(
        first.as_bytes(),
        second.as_bytes(),
        "Ed25519 signatures must be deterministic"
    );
}

/// T-003 request signing: the signature verifies for matching inputs and is
/// bound to the method, path, body, timestamp, and device id.
#[test]
fn t_003_request_signing_binds_every_field() {
    let keypair = DeviceKeyPair::from_seed(SEED_A);
    let public_key = keypair.public_key_bytes();
    let method = "POST";
    let path = "/v1/devices/heartbeat";
    let body = b"{\"status\":\"ok\"}";
    let timestamp: i64 = 1_700_000_000;
    let device = DEVICE;

    let signature = sign_request(&keypair, method, path, body, timestamp, &device);
    assert!(
        verify_request(
            &public_key,
            method,
            path,
            body,
            timestamp,
            &device,
            &signature
        ),
        "matching request inputs must verify"
    );

    assert!(
        !verify_request(
            &public_key,
            "GET",
            path,
            body,
            timestamp,
            &device,
            &signature
        ),
        "the method must be bound into the signature"
    );
    assert!(
        !verify_request(
            &public_key,
            method,
            "/v1/devices/enroll",
            body,
            timestamp,
            &device,
            &signature,
        ),
        "the path must be bound into the signature"
    );
    assert!(
        !verify_request(
            &public_key,
            method,
            path,
            b"{\"status\":\"bad\"}",
            timestamp,
            &device,
            &signature,
        ),
        "the body must be bound into the signature"
    );
    assert!(
        !verify_request(
            &public_key,
            method,
            path,
            body,
            timestamp + 1,
            &device,
            &signature,
        ),
        "the timestamp must be bound into the signature"
    );
    let other_device = [4u8; 16];
    assert!(
        !verify_request(
            &public_key,
            method,
            path,
            body,
            timestamp,
            &other_device,
            &signature,
        ),
        "the device id must be bound into the signature"
    );

    let repeat = sign_request(&keypair, method, path, body, timestamp, &device);
    assert_eq!(
        signature.as_bytes(),
        repeat.as_bytes(),
        "request signatures must be deterministic"
    );
}

/// T-019a certificate pin: SHA-256 hex of the DER bytes, matching, hex
/// round-trip, and hex validation.
#[test]
fn t_019a_certificate_pin_sha256() {
    let pin = CertificatePin::from_der(b"");
    assert_eq!(
        pin.to_hex(),
        EMPTY_SHA256,
        "the pin must be the SHA-256 of the DER bytes"
    );
    assert!(pin.matches(b""), "the pin must match the same DER bytes");
    assert!(
        !pin.matches(b"x"),
        "the pin must not match different DER bytes"
    );

    let round_trip =
        CertificatePin::from_sha256_hex(EMPTY_SHA256).expect("valid SHA-256 hex must parse");
    assert_eq!(
        round_trip.to_hex(),
        EMPTY_SHA256,
        "the SHA-256 hex must round-trip"
    );

    let odd: Result<CertificatePin, CryptoError> =
        CertificatePin::from_sha256_hex(&EMPTY_SHA256[..63]);
    assert!(odd.is_err(), "odd-length hex must be rejected");

    let non_hex = format!("{}z", &EMPTY_SHA256[..63]);
    let invalid: Result<CertificatePin, CryptoError> = CertificatePin::from_sha256_hex(&non_hex);
    assert!(invalid.is_err(), "non-hex characters must be rejected");
}

/// T-019b public-key encoding: base64 round-trip, invalid base64 rejection,
/// and wrong decoded length rejection.
#[test]
fn t_019b_public_key_encoding() {
    let keypair = DeviceKeyPair::from_seed(SEED_A);
    let public_key = keypair.public_key_bytes();

    let encoded = encode_public_key(&public_key);
    let decoded = decode_public_key(&encoded).expect("an encoded public key must decode");
    assert_eq!(
        decoded, public_key,
        "the public key must round-trip through encoding"
    );

    let invalid: Result<[u8; 32], CryptoError> = decode_public_key("not valid base64!!!");
    assert!(invalid.is_err(), "invalid base64 must be rejected");

    // Valid base64 for 31 zero-padded 'A' bytes: decodes to the wrong length.
    let wrong_length: Result<[u8; 32], CryptoError> =
        decode_public_key("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==");
    assert!(
        wrong_length.is_err(),
        "a decoded length other than 32 bytes must be rejected"
    );
}
