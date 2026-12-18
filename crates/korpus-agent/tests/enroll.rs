//! Behavioural tests for the C-008 agent enrollment and heartbeat boundary.
//!
//! Every test drives the real agent API through a fake [`Transport`] that
//! records the outgoing request and returns a canned reply. The wire types and
//! the signing primitive are the real ones from `korpus-proto` and
//! `korpus-crypto`, so the tests pin the agent/server contract without linking
//! the AGPL `korpus-server` crate. Key material lives in a [`TempDir`]; the
//! tests never touch the network, the system clock, or a real vault.

use std::sync::Mutex;

use korpus_agent::{
    AgentConfig, AgentError, AgentPaths, Transport, TransportError, TransportResponse, enroll,
    heartbeat_once, load_config, save_config,
};
use korpus_crypto::{DeviceKeyPair, Signature, verify_request};
use korpus_proto::v1::{self, ErrorBody, ErrorCode, HeartbeatRequest};
use tempfile::TempDir;

/// Fixed instant every test uses for the server's reported time.
const NOW: i64 = 1_000_000;
/// The address the agent enrolls against, matching the server's `server_address`.
const SERVER: &str = "https://127.0.0.1:8443";
/// A well-formed 64-hex-character certificate pin.
const PIN: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
/// The one-time setup code handed to the agent.
const CODE: &str = "ABCDEFGHJK";
/// The human-readable device name supplied at enrollment.
const NAME: &str = "Kitchen Sensor";
/// Device identifier the fake server assigns, as 16 bytes of lowercase hex.
const DEVICE_ID: &str = "0123456789abcdef0123456789abcdef";
/// Household identifier the fake server assigns, as 16 bytes of lowercase hex.
const HOUSEHOLD_ID: &str = "fedcba9876543210fedcba9876543210";
/// Deterministic Ed25519 seed used for the heartbeat identity.
const SEED: [u8; 32] = [7u8; 32];

/// A request the fake transport observed.
#[derive(Clone, Debug)]
struct Call {
    url: String,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

/// The canned reply a [`FakeTransport`] hands back.
enum Reply {
    Response(TransportResponse),
    Failure(TransportError),
}

/// A [`Transport`] that records one request and returns a configured reply.
struct FakeTransport {
    reply: Mutex<Option<Reply>>,
    calls: Mutex<Vec<Call>>,
}

impl FakeTransport {
    /// Builds a transport that answers the next request with `response`.
    fn responding(response: TransportResponse) -> Self {
        Self {
            reply: Mutex::new(Some(Reply::Response(response))),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Builds a transport that fails the next request with `error`.
    fn failing(error: TransportError) -> Self {
        Self {
            reply: Mutex::new(Some(Reply::Failure(error))),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Returns the single request the transport recorded.
    fn take_call(&self) -> Call {
        let mut calls = self.calls.lock().expect("lock the recorded calls");
        assert_eq!(calls.len(), 1, "exactly one request must be sent");
        calls.remove(0)
    }
}

impl Transport for FakeTransport {
    async fn post(
        &self,
        url: &str,
        body: Vec<u8>,
        headers: Vec<(String, String)>,
    ) -> Result<TransportResponse, TransportError> {
        self.calls
            .lock()
            .expect("lock the recorded calls")
            .push(Call {
                url: url.to_owned(),
                body,
                headers,
            });
        measured_reply(self.reply.lock().expect("lock the reply").take())
    }
}

/// Unwraps the configured reply, failing loudly if a request was unexpected.
fn measured_reply(reply: Option<Reply>) -> Result<TransportResponse, TransportError> {
    match reply {
        Some(Reply::Response(response)) => Ok(response),
        Some(Reply::Failure(error)) => Err(error),
        None => panic!("the fake transport was called without a configured reply"),
    }
}

/// A 200 reply with the given JSON body bytes.
fn ok_json(body: Vec<u8>) -> TransportResponse {
    TransportResponse { status: 200, body }
}

/// A 400 reply carrying an [`ErrorBody`] with `code` and `message`.
fn bad_request(code: ErrorCode, message: &str) -> TransportResponse {
    TransportResponse {
        status: 400,
        body: serde_json::to_vec(&ErrorBody {
            code,
            message: message.to_owned(),
        })
        .expect("serialize the error body"),
    }
}

/// A 401 reply carrying an [`ErrorBody`] with `code` and `message`.
fn unauthorized(code: ErrorCode, message: &str) -> TransportResponse {
    TransportResponse {
        status: 401,
        body: serde_json::to_vec(&ErrorBody {
            code,
            message: message.to_owned(),
        })
        .expect("serialize the error body"),
    }
}

/// Decodes exactly `N` bytes of hexadecimal.
fn hex_decode<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2, "hex input must encode exactly {N} bytes");
    let mut bytes = [0u8; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .unwrap_or_else(|_| panic!("invalid hex in: {text}"));
    }
    bytes
}

/// Reads a recorded header by case-insensitive name.
fn header<'a>(call: &'a Call, name: &str) -> Option<&'a str> {
    call.headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Builds the successful enrollment reply the fake server returns.
fn enrollment_response() -> TransportResponse {
    ok_json(
        serde_json::to_vec(&v1::EnrollmentResponse {
            device_id: DEVICE_ID.to_owned(),
            household_id: HOUSEHOLD_ID.to_owned(),
            server_time: NOW,
        })
        .expect("serialize the enrollment response"),
    )
}

// T-018a: a successful enrollment persists the device key and config, and the
// config round-trips through `load_config`.
#[tokio::test]
async fn t_018a_enroll_success_persists_key_and_config() {
    let dir = TempDir::new().expect("create the data directory");
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let transport = FakeTransport::responding(enrollment_response());

    let config = enroll(&paths, SERVER, CODE, PIN, NAME, &transport)
        .await
        .expect("a 200 enrollment response must succeed");

    assert_eq!(
        config.server, SERVER,
        "the config records the server address"
    );
    assert_eq!(config.pin, PIN, "the config records the pinned fingerprint");
    assert_eq!(
        config.device_id, DEVICE_ID,
        "the config records the assigned device id"
    );
    assert_eq!(config.name, NAME, "the config records the device name");

    let call = transport.take_call();
    assert!(
        call.url.ends_with("/v1/enroll"),
        "enrollment must POST to /v1/enroll, got {}",
        call.url
    );
    let request: v1::EnrollmentRequest = serde_json::from_slice(&call.body)
        .expect("the enrollment body must be an EnrollmentRequest");
    assert_eq!(
        request.version,
        v1::VERSION,
        "the request names the protocol version"
    );
    assert_eq!(
        request.setup_code, CODE,
        "the request carries the setup code"
    );
    assert_eq!(
        request.device_name, NAME,
        "the request carries the device name"
    );

    let key_path = dir.path().join("device.key");
    let metadata = std::fs::metadata(&key_path).expect("enrollment must write device.key");
    assert_eq!(
        metadata.len(),
        32,
        "device.key must hold a 32-byte Ed25519 seed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            metadata.permissions().mode() & 0o777,
            0o600,
            "device.key must be readable only by its owner"
        );
    }

    let loaded = load_config(&paths).expect("the saved config must load again");
    assert_eq!(
        loaded, config,
        "load_config must return the config enroll wrote"
    );
}

// T-018b: a reused setup code is rejected with a plain-language message, and no
// config is written.
#[tokio::test]
async fn t_018b_reused_setup_code_is_rejected() {
    let dir = TempDir::new().expect("create the data directory");
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let transport = FakeTransport::responding(bad_request(
        ErrorCode::TokenAlreadyConsumed,
        "the enrollment code has already been used",
    ));

    let error = enroll(&paths, SERVER, CODE, PIN, NAME, &transport)
        .await
        .expect_err("a consumed setup code must fail");

    assert!(
        matches!(&error, AgentError::SetupCodeRejected),
        "a consumed code must map to SetupCodeRejected, got {error:?}"
    );
    assert_eq!(
        error.user_message(),
        "That setup code didn't work. Create a new one and try again."
    );
    assert!(
        load_config(&paths).is_err(),
        "a failed enrollment must not leave a config behind"
    );
}

// T-018c: an expired setup code is rejected with a plain-language message.
#[tokio::test]
async fn t_018c_expired_setup_code_is_rejected() {
    let dir = TempDir::new().expect("create the data directory");
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let transport = FakeTransport::responding(bad_request(
        ErrorCode::TokenExpired,
        "the enrollment code has expired",
    ));

    let error = enroll(&paths, SERVER, CODE, PIN, NAME, &transport)
        .await
        .expect_err("an expired setup code must fail");

    assert!(
        matches!(&error, AgentError::SetupCodeExpired),
        "an expired code must map to SetupCodeExpired, got {error:?}"
    );
    assert_eq!(
        error.user_message(),
        "That setup code has expired. Create a new one and try again."
    );
}

// T-018d: a transport failure (for example a rejected pinned certificate) is
// surfaced as a reachability error with a plain-language message.
//
// Limitation: the fake returns an opaque `TransportError`, so the agent cannot
// tell a pin mismatch from any other TLS/network failure. The contract permits
// `PinMismatch` only when the implementation can distinguish it; here the
// `Transport` outcome is the honest one.
#[tokio::test]
async fn t_018d_transport_failure_is_reported() {
    let dir = TempDir::new().expect("create the data directory");
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let transport = FakeTransport::failing(TransportError::new(
        "the TLS handshake was rejected by the pinned verifier",
    ));

    let error = enroll(&paths, SERVER, CODE, PIN, NAME, &transport)
        .await
        .expect_err("a transport failure must fail enrollment");

    assert!(
        matches!(&error, AgentError::Transport(_)),
        "a transport failure must map to AgentError::Transport, got {error:?}"
    );
    assert_eq!(
        error.user_message(),
        "Could not reach the server. Check that it is running and try again."
    );
    assert!(
        load_config(&paths).is_err(),
        "a failed enrollment must not leave a config behind"
    );
}

// T-018e: a heartbeat is signed over the exact body for the configured device,
// and carries the device, timestamp, and signature headers.
#[tokio::test]
async fn t_018e_heartbeat_is_signed_and_sent() {
    let dir = TempDir::new().expect("create the data directory");
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let keypair = DeviceKeyPair::from_seed(SEED);

    let config = AgentConfig {
        server: SERVER.to_owned(),
        pin: PIN.to_owned(),
        device_id: DEVICE_ID.to_owned(),
        name: NAME.to_owned(),
    };
    save_config(&paths, &config).expect("persist the config");
    std::fs::write(dir.path().join("device.key"), SEED).expect("persist the device seed");

    let transport = FakeTransport::responding(ok_json(
        serde_json::to_vec(&v1::HeartbeatResponse { server_time: NOW })
            .expect("serialize the heartbeat response"),
    ));
    heartbeat_once(&paths, &config, &transport, NOW)
        .await
        .expect("a 200 heartbeat response must succeed");

    let call = transport.take_call();
    assert!(
        call.url.ends_with("/v1/heartbeat"),
        "the heartbeat must POST to /v1/heartbeat, got {}",
        call.url
    );

    let request: HeartbeatRequest =
        serde_json::from_slice(&call.body).expect("the heartbeat body must be a HeartbeatRequest");
    assert_eq!(
        request.sent_at, NOW,
        "the heartbeat records the supplied send time"
    );
    assert_eq!(
        request.device_id, DEVICE_ID,
        "the heartbeat names the configured device"
    );

    let device = header(&call, "x-korpus-device").expect("the x-korpus-device header is required");
    let timestamp =
        header(&call, "x-korpus-timestamp").expect("the x-korpus-timestamp header is required");
    let signature_hex =
        header(&call, "x-korpus-signature").expect("the x-korpus-signature header is required");
    assert_eq!(
        device, DEVICE_ID,
        "the device header names the configured device"
    );

    let timestamp: i64 = timestamp
        .parse()
        .expect("the timestamp header must be a decimal integer");
    let signature = Signature::from_slice(&hex_decode::<64>(signature_hex))
        .expect("the signature header must be 64 bytes of hex");
    let device_bytes = hex_decode::<16>(DEVICE_ID);

    assert!(
        verify_request(
            &keypair.public_key_bytes(),
            "POST",
            "/v1/heartbeat",
            &call.body,
            timestamp,
            &device_bytes,
            &signature,
        ),
        "the heartbeat signature must verify over the exact body bytes"
    );
}

// T-018f: a heartbeat refused because the device was removed or is unknown is
// reported with a specific, plain-language message so the household member
// knows to ask the admin to add the device again.
#[tokio::test]
async fn t_018f_heartbeat_reports_revoked_and_unknown_device() {
    let dir = TempDir::new().expect("create the data directory");
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let config = AgentConfig {
        server: SERVER.to_owned(),
        pin: PIN.to_owned(),
        device_id: DEVICE_ID.to_owned(),
        name: NAME.to_owned(),
    };
    save_config(&paths, &config).expect("persist the config");
    std::fs::write(dir.path().join("device.key"), SEED).expect("persist the device seed");

    let revoked_transport = FakeTransport::responding(unauthorized(
        ErrorCode::DeviceRevoked,
        "the device has been revoked",
    ));
    let revoked = heartbeat_once(&paths, &config, &revoked_transport, NOW)
        .await
        .expect_err("a revoked device heartbeat must fail");
    assert!(
        matches!(&revoked, AgentError::DeviceRevoked),
        "a revoked device must map to DeviceRevoked, got {revoked:?}"
    );
    assert_eq!(
        revoked.user_message(),
        "This device was removed. Ask the household admin to add it again."
    );

    let unknown_transport = FakeTransport::responding(unauthorized(
        ErrorCode::UnknownDevice,
        "the device is unknown",
    ));
    let unknown = heartbeat_once(&paths, &config, &unknown_transport, NOW)
        .await
        .expect_err("an unknown device heartbeat must fail");
    assert!(
        matches!(&unknown, AgentError::UnknownDevice),
        "an unknown device must map to UnknownDevice, got {unknown:?}"
    );
    assert_eq!(
        unknown.user_message(),
        "This device is not registered. Ask the household admin to add it again."
    );
}
