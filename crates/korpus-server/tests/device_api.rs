//! Behavioural tests for the C-005b1 device-facing HTTP API.
//!
//! Every test drives the real router with [`tower::ServiceExt::oneshot`] against
//! a file-backed SQLite store inside a [`TempDir`]. Time is supplied by
//! [`TestClock`]; the tests never sleep or read the system clock. Requests are
//! signed exactly as an agent would sign them: the canonical JSON body is signed
//! with an Ed25519 key, and the device id, timestamp, and signature travel in
//! the `x-korpus-*` headers.
//!
//! The wire types, signing primitive, and public-key encoding are the real ones
//! from `korpus-proto` and `korpus-crypto`, so the tests pin the boundary rather
//! than a local stand-in.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use korpus_crypto::{DeviceKeyPair, Signature, encode_public_key, sign_request};
use korpus_domain::shared::{Clock, DeviceId, HouseholdId, Timestamp};
use korpus_proto::v1::{
    self, EnrollmentRequest, ErrorBody, ErrorCode, HEADER_DEVICE_ID, HEADER_SIGNATURE,
    HEADER_TIMESTAMP, HeartbeatRequest,
};
use korpus_server::app::{build_router, build_router_with_info};
use korpus_server::store::Store;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

/// Fixed instant every test starts from.
const NOW: i64 = 1_000_000;
/// Deterministic Ed25519 seed for the enrolling device.
const SEED: [u8; 32] = [7u8; 32];
/// The accepted timestamp-skew bound, in seconds.
const MAX_SKEW_SECS: i64 = 300;

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn household_id() -> HouseholdId {
    HouseholdId::from_bytes([1u8; 16])
}

/// Lowercase hexadecimal, matching the wire encoding for device ids and
/// signatures.
fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

/// Decodes hexadecimal, accepting either case. Used to turn a device id from
/// the wire back into its 16 bytes.
fn hex_decode(input: &str) -> Vec<u8> {
    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            other => panic!("invalid hex digit: {}", char::from(other)),
        }
    }

    let bytes = input.as_bytes();
    assert!(
        bytes.len().is_multiple_of(2),
        "hex input must have an even length, got: {input}"
    );
    bytes
        .chunks_exact(2)
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

/// Rebuilds the 16-byte device id returned by enrollment.
fn parse_device_id(encoded: &str) -> DeviceId {
    let bytes = hex_decode(encoded);
    let array: [u8; 16] = bytes.as_slice().try_into().unwrap_or_else(|_| {
        panic!("the enrollment device_id must be 16 bytes of hex, got: {encoded}")
    });
    DeviceId::from_bytes(array)
}

/// A clock the test can move forward deterministically.
struct TestClock {
    now: AtomicI64,
}

impl TestClock {
    fn new(secs: i64) -> Self {
        Self {
            now: AtomicI64::new(secs),
        }
    }

    fn advance(&self, secs: i64) {
        self.now.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        ts(self.now.load(Ordering::SeqCst))
    }
}

fn db_path(dir: &TempDir) -> String {
    dir.path()
        .join("korpus.sqlite")
        .to_str()
        .expect("the temporary path is valid UTF-8")
        .to_owned()
}

async fn open_store(dir: &TempDir) -> Store {
    Store::open(&db_path(dir)).await.expect("open the store")
}

async fn build_app(store: &Store, clock: &Arc<TestClock>) -> Router {
    let concrete: Arc<TestClock> = Arc::clone(clock);
    let clock: Arc<dyn Clock> = concrete;
    build_router(store.clone(), clock)
        .await
        .expect("build the application router")
}

async fn build_app_with_skew(store: &Store, clock: &Arc<TestClock>, skew_secs: i64) -> Router {
    let concrete: Arc<TestClock> = Arc::clone(clock);
    let clock: Arc<dyn Clock> = concrete;
    build_router_with_info(
        store.clone(),
        clock,
        "https://127.0.0.1:8443".to_owned(),
        String::new(),
        skew_secs,
    )
    .await
    .expect("build the application router with a custom skew bound")
}

/// One test fixture: the temp directory (kept alive for the store), the store,
/// the movable clock, and the router built over them.
struct Harness {
    _dir: TempDir,
    store: Store,
    clock: Arc<TestClock>,
    app: Router,
}

async fn harness() -> Harness {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = open_store(&dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;
    Harness {
        _dir: dir,
        store,
        clock,
        app,
    }
}

/// Issues a single-use enrollment token at [`NOW`] with the given lifetime.
async fn issue_token(store: &Store, code: &str, ttl_secs: i64) {
    store
        .issue_enrollment_token(household_id(), code, ts(NOW), ttl_secs, "admin")
        .await
        .expect("issue the enrollment token");
}

fn json_post(uri: &str, body: &str, headers: &[(&str, String)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    builder
        .body(Body::from(body.to_owned()))
        .expect("build a JSON POST request")
}

/// Sends `request` through the router and reads the status and body.
async fn call(app: &Router, request: Request<Body>) -> (StatusCode, String) {
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("send the request");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read the response body");
    let body = String::from_utf8(bytes.to_vec()).expect("the response body is UTF-8");
    (status, body)
}

fn enrollment_body(code: &str, keypair: &DeviceKeyPair) -> String {
    enrollment_body_with_name(code, keypair, "Kitchen Sensor")
}

fn enrollment_body_with_name(code: &str, keypair: &DeviceKeyPair, device_name: &str) -> String {
    serde_json::to_string(&EnrollmentRequest {
        version: v1::VERSION,
        setup_code: code.to_owned(),
        device_name: device_name.to_owned(),
        public_key: encode_public_key(&keypair.public_key_bytes()),
    })
    .expect("serialize the enrollment request")
}

/// Enrolls a device, asserting success, and returns the parsed device id.
async fn enroll_device(app: &Router, code: &str, keypair: &DeviceKeyPair) -> DeviceId {
    let (status, body) = call(
        app,
        json_post("/v1/enroll", &enrollment_body(code, keypair), &[]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "POST /v1/enroll must succeed, got {status}: {body}"
    );
    let response: v1::EnrollmentResponse = serde_json::from_str(&body).unwrap_or_else(|error| {
        panic!("the enrollment response must be an EnrollmentResponse ({error}): {body}")
    });
    parse_device_id(&response.device_id)
}

fn heartbeat_body(device_id: DeviceId, sent_at: i64) -> String {
    serde_json::to_string(&HeartbeatRequest {
        device_id: hex_encode(device_id.as_bytes()),
        sent_at,
    })
    .expect("serialize the heartbeat request")
}

/// Builds a heartbeat request from an already-serialized, already-signed body.
fn heartbeat_request(
    body: &str,
    device_id: DeviceId,
    timestamp: i64,
    signature: &Signature,
) -> Request<Body> {
    let headers = [
        (HEADER_DEVICE_ID, hex_encode(device_id.as_bytes())),
        (HEADER_TIMESTAMP, timestamp.to_string()),
        (HEADER_SIGNATURE, signature.to_hex()),
    ];
    json_post("/v1/heartbeat", body, &headers)
}

/// Serializes and signs a heartbeat exactly as the agent would: the signature
/// covers the method, path, the exact body bytes, the timestamp, and the device
/// id.
fn signed_heartbeat(
    keypair: &DeviceKeyPair,
    device_id: DeviceId,
    sent_at: i64,
    timestamp: i64,
) -> Request<Body> {
    let body = heartbeat_body(device_id, sent_at);
    let signature = sign_request(
        keypair,
        "POST",
        "/v1/heartbeat",
        body.as_bytes(),
        timestamp,
        device_id.as_bytes(),
    );
    heartbeat_request(&body, device_id, timestamp, &signature)
}

fn parse_error(body: &str) -> ErrorBody {
    serde_json::from_str(body).unwrap_or_else(|error| {
        panic!("the failure response must be an ErrorBody ({error}): {body}")
    })
}

/// Asserts a 4xx refusal and parses its `ErrorBody`.
///
/// A missing route falls through to the router's `404` with an empty body, so
/// the parse failure still surfaces clearly as an unimplemented endpoint.
fn client_error_body(status: StatusCode, body: &str, context: &str) -> ErrorBody {
    assert!(
        status.is_client_error(),
        "{context} must be a 4xx refusal, got {status}: {body}"
    );
    serde_json::from_str(body).unwrap_or_else(|error| {
        panic!("{context} must return an ErrorBody (status {status}, {error}): {body}")
    })
}

/// Asserts a 4xx refusal and reads the raw `code` string, for classifications
/// the shared `ErrorCode` enum cannot yet name.
fn raw_client_error_code(status: StatusCode, body: &str, context: &str) -> String {
    assert!(
        status.is_client_error(),
        "{context} must be a 4xx refusal, got {status}: {body}"
    );
    let value: Value = serde_json::from_str(body).unwrap_or_else(|error| {
        panic!("{context} must return an ErrorBody (status {status}, {error}): {body}")
    });
    value
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            panic!(
                "{context} must return an ErrorBody with a string code (status {status}): {body}"
            )
        })
        .to_owned()
}

// T-015: a heartbeat advances the device's last-seen time, and the injected
// clock (not the signed send time) is what is recorded.
#[tokio::test(flavor = "multi_thread")]
async fn t_015_heartbeat_advances_last_seen() {
    let harness = harness().await;
    let code = "T015-CODE";
    issue_token(&harness.store, code, 900).await;

    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    let (status, body) = call(
        &harness.app,
        signed_heartbeat(&keypair, device_id, NOW, NOW),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the first heartbeat must succeed, got {status}: {body}"
    );
    let device = harness
        .store
        .find_device(device_id)
        .await
        .expect("find the device")
        .expect("the device exists");
    assert_eq!(
        device.last_seen_at(),
        Some(ts(NOW)),
        "the first heartbeat must record NOW as last seen"
    );

    harness.clock.advance(60);
    let (status, body) = call(
        &harness.app,
        signed_heartbeat(&keypair, device_id, NOW + 60, NOW + 60),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the second heartbeat must succeed, got {status}: {body}"
    );
    let device = harness
        .store
        .find_device(device_id)
        .await
        .expect("find the device")
        .expect("the device exists");
    assert_eq!(
        device.last_seen_at(),
        Some(ts(NOW + 60)),
        "the second heartbeat must advance last seen to NOW + 60"
    );
}

// T-016: a revoked device is refused even with a correctly signed heartbeat.
#[tokio::test(flavor = "multi_thread")]
async fn t_016_revoked_device_is_refused() {
    let harness = harness().await;
    let code = "T016-CODE";
    issue_token(&harness.store, code, 900).await;

    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    harness
        .store
        .revoke_device(household_id(), device_id, ts(NOW), "admin")
        .await
        .expect("revoke the device");

    let (status, body) = call(
        &harness.app,
        signed_heartbeat(&keypair, device_id, NOW, NOW),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a revoked device must be refused with 401, got {status}: {body}"
    );
    assert_eq!(
        parse_error(&body).code,
        ErrorCode::DeviceRevoked,
        "the refusal must be DeviceRevoked: {body}"
    );
}

// T-022: a stale signed timestamp is refused, and a repeated send time is a
// replay.
#[tokio::test(flavor = "multi_thread")]
async fn t_022_stale_and_replayed_heartbeats() {
    let harness = harness().await;
    let code = "T022-CODE";
    issue_token(&harness.store, code, 900).await;

    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    // (a) A timestamp one second beyond the skew bound is stale.
    let stale = NOW - MAX_SKEW_SECS - 1;
    let (status, body) = call(
        &harness.app,
        signed_heartbeat(&keypair, device_id, stale, stale),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a stale timestamp must be refused with 401, got {status}: {body}"
    );
    assert_eq!(
        parse_error(&body).code,
        ErrorCode::StaleTimestamp,
        "the refusal must be StaleTimestamp: {body}"
    );

    // (b) An accepted heartbeat at NOW cannot be replayed with the same send
    // time.
    let (status, body) = call(
        &harness.app,
        signed_heartbeat(&keypair, device_id, NOW, NOW),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the first heartbeat must succeed, got {status}: {body}"
    );

    let (status, body) = call(
        &harness.app,
        signed_heartbeat(&keypair, device_id, NOW, NOW),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a replayed heartbeat must be refused with 401, got {status}: {body}"
    );
    assert_eq!(
        parse_error(&body).code,
        ErrorCode::ReplayedRequest,
        "the refusal must be ReplayedRequest: {body}"
    );
}

// T-023: a bad signature is unauthorized, and an unknown device is refused.
#[tokio::test(flavor = "multi_thread")]
async fn t_023_bad_signature_and_unknown_device() {
    let harness = harness().await;
    let code = "T023-CODE";
    issue_token(&harness.store, code, 900).await;

    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    // (a) Flip one byte of an otherwise valid signature.
    let body = heartbeat_body(device_id, NOW);
    let good = sign_request(
        &keypair,
        "POST",
        "/v1/heartbeat",
        body.as_bytes(),
        NOW,
        device_id.as_bytes(),
    );
    let mut tampered = *good.as_bytes();
    tampered[0] ^= 0x01;
    let tampered = Signature::from_bytes(tampered);

    let (status, response) = call(
        &harness.app,
        heartbeat_request(&body, device_id, NOW, &tampered),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a bad signature must be refused with 401, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::Unauthorized,
        "the refusal must be Unauthorized: {response}"
    );

    // (b) A validly signed heartbeat for a device id the server has never seen.
    let unknown = DeviceId::from_bytes([0xAB; 16]);
    let (status, response) =
        call(&harness.app, signed_heartbeat(&keypair, unknown, NOW, NOW)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "an unknown device must be refused with 401, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::UnknownDevice,
        "the refusal must be UnknownDevice: {response}"
    );
}

// Enrollment rejection (a): a consumed setup code cannot enroll a second
// device.
#[tokio::test(flavor = "multi_thread")]
async fn t_enrollment_rejects_consumed_code() {
    let harness = harness().await;
    let code = "CONSUMED-CODE";
    issue_token(&harness.store, code, 900).await;

    let first = DeviceKeyPair::from_seed(SEED);
    enroll_device(&harness.app, code, &first).await;

    let second = DeviceKeyPair::from_seed([8u8; 32]);
    let (status, body) = call(
        &harness.app,
        json_post("/v1/enroll", &enrollment_body(code, &second), &[]),
    )
    .await;
    let error = client_error_body(status, &body, "reusing a consumed code");
    assert_eq!(
        error.code,
        ErrorCode::TokenAlreadyConsumed,
        "the refusal must be TokenAlreadyConsumed: {body}"
    );
}

// Enrollment rejection (b): a setup code whose lifetime has elapsed is refused.
#[tokio::test(flavor = "multi_thread")]
async fn t_enrollment_rejects_expired_code() {
    let harness = harness().await;
    let code = "EXPIRED-CODE";
    issue_token(&harness.store, code, 60).await;

    harness.clock.advance(60);

    let keypair = DeviceKeyPair::from_seed(SEED);
    let (status, body) = call(
        &harness.app,
        json_post("/v1/enroll", &enrollment_body(code, &keypair), &[]),
    )
    .await;
    let error = client_error_body(status, &body, "enrolling with an expired code");
    assert_eq!(
        error.code,
        ErrorCode::TokenExpired,
        "the refusal must be TokenExpired: {body}"
    );
}

// Enrollment rejection (c): a setup code that was never issued is refused.
#[tokio::test(flavor = "multi_thread")]
async fn t_enrollment_rejects_unknown_code() {
    let harness = harness().await;

    let keypair = DeviceKeyPair::from_seed(SEED);
    let (status, body) = call(
        &harness.app,
        json_post(
            "/v1/enroll",
            &enrollment_body("NEVER-ISSUED-CODE", &keypair),
            &[],
        ),
    )
    .await;
    let code = raw_client_error_code(status, &body, "enrolling with an unknown code");
    assert_eq!(
        code, "token_unknown",
        "the refusal must be TokenUnknown: {body}"
    );
}

// T-041: device names are validated and normalized at enrollment. An empty
// (whitespace-only) or overlong name is refused; a padded name is trimmed
// before it is stored.
#[tokio::test(flavor = "multi_thread")]
async fn t_041_device_name_is_validated_and_trimmed() {
    let harness = harness().await;
    let keypair = DeviceKeyPair::from_seed(SEED);

    issue_token(&harness.store, "T041-SPACE", 900).await;
    let (status, body) = call(
        &harness.app,
        json_post(
            "/v1/enroll",
            &enrollment_body_with_name("T041-SPACE", &keypair, "   "),
            &[],
        ),
    )
    .await;
    let error = client_error_body(status, &body, "enrolling with a whitespace-only name");
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a whitespace-only device name must be 400, got {status}: {body}"
    );
    assert_eq!(
        error.code,
        ErrorCode::InvalidRequest,
        "a whitespace-only device name must be InvalidRequest: {body}"
    );

    issue_token(&harness.store, "T041-LONG", 900).await;
    let overlong = "a".repeat(65);
    let (status, body) = call(
        &harness.app,
        json_post(
            "/v1/enroll",
            &enrollment_body_with_name("T041-LONG", &keypair, &overlong),
            &[],
        ),
    )
    .await;
    let error = client_error_body(status, &body, "enrolling with a 65-character name");
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a 65-character device name must be 400, got {status}: {body}"
    );
    assert_eq!(
        error.code,
        ErrorCode::InvalidRequest,
        "a 65-character device name must be InvalidRequest: {body}"
    );

    issue_token(&harness.store, "T041-CTRL", 900).await;
    let (status, body) = call(
        &harness.app,
        json_post(
            "/v1/enroll",
            &enrollment_body_with_name("T041-CTRL", &keypair, "Bad\nName"),
            &[],
        ),
    )
    .await;
    let error = client_error_body(
        status,
        &body,
        "enrolling with a control character in the name",
    );
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a device name with a control character must be 400, got {status}: {body}"
    );
    assert_eq!(
        error.code,
        ErrorCode::InvalidRequest,
        "a device name with a control character must be InvalidRequest: {body}"
    );

    issue_token(&harness.store, "T041-TRIM", 900).await;
    let (status, body) = call(
        &harness.app,
        json_post(
            "/v1/enroll",
            &enrollment_body_with_name("T041-TRIM", &keypair, "  Kitchen  "),
            &[],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a padded device name must be accepted, got {status}: {body}"
    );
    let response: v1::EnrollmentResponse = serde_json::from_str(&body)
        .unwrap_or_else(|error| panic!("expected an EnrollmentResponse ({error}): {body}"));
    let device_id = parse_device_id(&response.device_id);
    let device = harness
        .store
        .find_device(device_id)
        .await
        .expect("find the enrolled device")
        .expect("the enrolled device must exist");
    assert_eq!(
        device.name(),
        "Kitchen",
        "the stored device name must be trimmed"
    );
}

// T-043: the body sent_at is also skew-checked, not just the request header
// timestamp. A body time more than 300 seconds in the past or future is stale
// even when the signed header timestamp is current.
#[tokio::test(flavor = "multi_thread")]
async fn t_043_body_sent_at_is_skew_checked() {
    let harness = harness().await;
    let code = "T043-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    let (status, body) = call(
        &harness.app,
        signed_heartbeat(&keypair, device_id, NOW - MAX_SKEW_SECS - 1, NOW),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a body sent_at 301 seconds in the past must be refused with 401, got {status}: {body}"
    );
    assert_eq!(
        parse_error(&body).code,
        ErrorCode::StaleTimestamp,
        "a stale body sent_at must be StaleTimestamp: {body}"
    );

    let (status, body) = call(
        &harness.app,
        signed_heartbeat(&keypair, device_id, NOW + MAX_SKEW_SECS + 1, NOW),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a body sent_at 301 seconds in the future must be refused with 401, got {status}: {body}"
    );
    assert_eq!(
        parse_error(&body).code,
        ErrorCode::StaleTimestamp,
        "a future body sent_at must be StaleTimestamp: {body}"
    );
}

// T-044: the heartbeat skew bound is configurable through
// build_router_with_info; with a one-second bound, a two-second-old request is
// stale and a one-second-old request is accepted.
#[tokio::test(flavor = "multi_thread")]
async fn t_044_heartbeat_skew_is_configurable() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = open_store(&dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app_with_skew(&store, &clock, 1).await;

    let code = "T044-CODE";
    issue_token(&store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&app, code, &keypair).await;

    let (status, body) = call(
        &app,
        signed_heartbeat(&keypair, device_id, NOW - 2, NOW - 2),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a two-second-old heartbeat must be stale under a one-second bound, got {status}: {body}"
    );
    assert_eq!(
        parse_error(&body).code,
        ErrorCode::StaleTimestamp,
        "the refusal must be StaleTimestamp: {body}"
    );

    let (status, body) = call(
        &app,
        signed_heartbeat(&keypair, device_id, NOW - 1, NOW - 1),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a one-second-old heartbeat must be accepted under a one-second bound, got {status}: {body}"
    );
}

// T-045: the device id is compared by bytes, so an uppercase hex device id in
// the header matches the lowercase hex device id in the signed JSON body.
#[tokio::test(flavor = "multi_thread")]
async fn t_045_heartbeat_device_id_comparison_is_case_insensitive() {
    let harness = harness().await;
    let code = "T045-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    let lowercase = hex_encode(device_id.as_bytes());
    let uppercase = lowercase.to_uppercase();
    let body = heartbeat_body(device_id, NOW);
    assert!(
        body.contains(&lowercase),
        "the heartbeat body must carry the lowercase device id: {body}"
    );
    let signature = sign_request(
        &keypair,
        "POST",
        "/v1/heartbeat",
        body.as_bytes(),
        NOW,
        device_id.as_bytes(),
    );
    let headers = [
        (HEADER_DEVICE_ID, uppercase),
        (HEADER_TIMESTAMP, NOW.to_string()),
        (HEADER_SIGNATURE, signature.to_hex()),
    ];
    let (status, response) = call(&harness.app, json_post("/v1/heartbeat", &body, &headers)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an uppercase header device id must match the lowercase body device id, got {status}: {response}"
    );
}
