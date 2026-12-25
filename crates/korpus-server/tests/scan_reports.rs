//! Behavioural tests for scan report persistence and the signed scan-report
//! endpoint.
//!
//! Store tests open a real file-backed SQLite database inside a [`TempDir`].
//! Endpoint tests drive the real router with [`tower::ServiceExt::oneshot`]
//! over that store, injecting [`TestClock`] so nothing sleeps or reads the
//! system clock. Requests are signed exactly as an agent signs them: the
//! canonical JSON body is signed with an Ed25519 key over the POST method, the
//! `/v1/scan-reports` path, the exact body bytes, the timestamp, and the device
//! id, with those values also carried in the `x-korpus-*` headers.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use korpus_crypto::{DeviceKeyPair, Signature, encode_public_key, sign_request};
use korpus_domain::detection::{Evidence, Match, NotEvaluatedReason, Verdict};
use korpus_domain::shared::{
    ArtifactPath, Clock, DeviceId, FileHash, HouseholdId, RuleId, Timestamp,
};
use korpus_domain::telemetry::ScanReport;
use korpus_proto::v1::{
    self, EnrollmentRequest, ErrorBody, ErrorCode, HEADER_DEVICE_ID, HEADER_SIGNATURE,
    HEADER_TIMESTAMP, HEARTBEAT_PATH, SCAN_REPORT_PATH, SIGNED_METHOD, ScanReportResponse,
};
use korpus_server::app::build_router;
use korpus_server::store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

/// Fixed instant every test starts from.
const NOW: i64 = 1_000_000;
/// Deterministic Ed25519 seed for the enrolling device.
const SEED: [u8; 32] = [7u8; 32];
/// The accepted timestamp-skew bound, in seconds.
const MAX_SKEW_SECS: i64 = 300;
/// Deterministic SHA-256 digest byte for the valid report hash.
const HASH_BYTE: u8 = 0x5A;

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn household_id() -> HouseholdId {
    HouseholdId::from_bytes([1u8; 16])
}

fn other_household_id() -> HouseholdId {
    HouseholdId::from_bytes([2u8; 16])
}

/// Builds a 16-byte device id filled with `byte`.
fn device_with(byte: u8) -> DeviceId {
    DeviceId::from_bytes([byte; 16])
}

fn artifact_path(value: &str) -> ArtifactPath {
    ArtifactPath::parse(value).expect("valid artifact path")
}

fn file_hash(byte: u8) -> FileHash {
    FileHash::from_bytes([byte; 32])
}

fn rule_id(value: &str) -> RuleId {
    RuleId::parse(value).expect("valid rule id")
}

/// Lowercase hexadecimal, matching the wire encoding for device ids,
/// signatures, and file hashes.
fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

/// Builds a 64-character lowercase hexadecimal file hash filled with `byte`.
fn hex_file_hash(byte: u8) -> String {
    hex_encode(&[byte; 32])
}

/// Decodes hexadecimal, accepting either case.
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

/// Constructs a domain scan report with the supplied fields.
fn make_report(
    device: DeviceId,
    path_value: &str,
    file_size: u64,
    hash: Option<FileHash>,
    verdict: Verdict,
    scanned_at: i64,
) -> ScanReport {
    ScanReport::new(
        device,
        artifact_path(path_value),
        file_size,
        hash,
        verdict,
        ts(scanned_at),
    )
}

/// One endpoint test fixture: the temp directory (kept alive for the store),
/// the store, and the router built over them with the fixed test clock.
struct Harness {
    _dir: TempDir,
    store: Store,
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
    serde_json::to_string(&EnrollmentRequest {
        version: v1::VERSION,
        setup_code: code.to_owned(),
        device_name: "Kitchen Sensor".to_owned(),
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

/// Serializes a JSON object into the exact wire body that will be signed.
fn to_body(value: &Value) -> String {
    serde_json::to_string(value).expect("serialize the scan report request")
}

/// Builds a valid clean scan report body, before any test-specific mutation.
fn valid_report_value(device_id: DeviceId, scanned_at: i64) -> Value {
    json!({
        "device_id": hex_encode(device_id.as_bytes()),
        "scanned_at": scanned_at,
        "path": "artifacts/clean.bin",
        "file_size": 2048,
        "file_hash": hex_file_hash(HASH_BYTE),
        "verdict": "clean",
        "evidence": { "kind": "no_match" }
    })
}

/// Builds a scan-report request from already-serialized body bytes and an
/// already-computed signature.
fn scan_report_request(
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
    json_post(SCAN_REPORT_PATH, body, &headers)
}

/// Serializes and signs a scan report exactly as an agent would: the signature
/// covers the method, the scan-report path, the exact body bytes, the
/// timestamp, and the device id.
fn signed_scan_report_request(
    keypair: &DeviceKeyPair,
    device_id: DeviceId,
    timestamp: i64,
    body: &str,
) -> Request<Body> {
    let signature = sign_request(
        keypair,
        SIGNED_METHOD,
        SCAN_REPORT_PATH,
        body.as_bytes(),
        timestamp,
        device_id.as_bytes(),
    );
    scan_report_request(body, device_id, timestamp, &signature)
}

fn parse_error(body: &str) -> ErrorBody {
    serde_json::from_str(body).unwrap_or_else(|error| {
        panic!("the failure response must be an ErrorBody ({error}): {body}")
    })
}

/// Asserts that a scan report body is refused as a bad request and reads its
/// error classification.
async fn expect_invalid_request(
    app: &Router,
    keypair: &DeviceKeyPair,
    device_id: DeviceId,
    body: &str,
    context: &str,
) {
    let request = signed_scan_report_request(keypair, device_id, NOW, body);
    let (status, response) = call(app, request).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{context} must be a 400 refusal, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::InvalidRequest,
        "{context} must be InvalidRequest: {response}"
    );
}

// T-020: reports are listed newest appended first, an earlier row is unchanged
// by a later append, the limit keeps the newest rows, and rows survive reopening
// the same SQLite file.
#[tokio::test(flavor = "multi_thread")]
async fn t_020_recent_scan_reports_newest_first_and_survive_restart() {
    let dir = TempDir::new().expect("create a temporary directory");
    let db = db_path(&dir);
    let household = household_id();
    let report_a = make_report(
        device_with(1),
        "artifacts/a.bin",
        100,
        Some(file_hash(0xA1)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW,
    );
    let report_b = make_report(
        device_with(2),
        "artifacts/b.bin",
        200,
        Some(file_hash(0xB2)),
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::TimeCap)),
        NOW + 10,
    );

    {
        let store = Store::open(&db).await.expect("open the store");
        store
            .ensure_household(household, ts(NOW))
            .await
            .expect("ensure the household");
        store
            .insert_scan_report(household, &report_a, ts(NOW))
            .await
            .expect("insert report A");
        store
            .insert_scan_report(household, &report_b, ts(NOW + 10))
            .await
            .expect("insert report B");

        let recent = store
            .recent_scan_reports(household, 10)
            .await
            .expect("read the recent reports");
        assert_eq!(
            recent,
            vec![report_b.clone(), report_a.clone()],
            "reports must be listed newest appended first"
        );

        let earlier = store
            .recent_scan_reports(household, 10)
            .await
            .expect("read the recent reports again");
        assert_eq!(
            earlier[1], report_a,
            "the earlier report must be unchanged after appending a newer one"
        );

        let newest_only = store
            .recent_scan_reports(household, 1)
            .await
            .expect("read the single newest report");
        assert_eq!(
            newest_only,
            vec![report_b.clone()],
            "the limit must keep only the newest reports"
        );
    }

    let reopened = Store::open(&db).await.expect("reopen the store");
    let persisted = reopened
        .recent_scan_reports(household, 10)
        .await
        .expect("read the persisted reports");
    assert_eq!(
        persisted,
        vec![report_b, report_a],
        "scan reports must survive reopening the same SQLite file"
    );
}

// T-021: scan reports are scoped to the household they were stored under.
#[tokio::test(flavor = "multi_thread")]
async fn t_021_scan_reports_are_household_isolated() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = open_store(&dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");
    store
        .ensure_household(other_household_id(), ts(NOW))
        .await
        .expect("ensure the other household");

    let report = make_report(
        device_with(1),
        "artifacts/own.bin",
        100,
        Some(file_hash(0x11)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW,
    );
    let other_report = make_report(
        device_with(2),
        "artifacts/other.bin",
        200,
        Some(file_hash(0x22)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW,
    );

    store
        .insert_scan_report(household_id(), &report, ts(NOW))
        .await
        .expect("insert the household report");
    store
        .insert_scan_report(other_household_id(), &other_report, ts(NOW))
        .await
        .expect("insert the other household report");

    let own = store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the household reports");
    assert_eq!(
        own,
        vec![report],
        "a household must see only the reports stored under it"
    );

    let other = store
        .recent_scan_reports(other_household_id(), 10)
        .await
        .expect("read the other household reports");
    assert_eq!(
        other,
        vec![other_report],
        "the other household must see only its own reports"
    );
}

// T-022: every verdict and evidence variant with its corresponding optional
// fingerprint round-trips through persistence as an equal domain report.
#[tokio::test(flavor = "multi_thread")]
async fn t_022_all_verdict_and_evidence_variants_round_trip() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = open_store(&dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");
    let device = device_with(4);

    let reports = vec![
        make_report(
            device,
            "artifacts/hash-match.bin",
            10,
            Some(file_hash(0x01)),
            Verdict::from_evidence(Evidence::HashMatch(file_hash(0x01))),
            NOW,
        ),
        make_report(
            device,
            "artifacts/rule-match.bin",
            20,
            Some(file_hash(0x02)),
            Verdict::from_evidence(Evidence::RuleMatch(Match {
                rule_id: rule_id("rule-a"),
                offset: 42,
            })),
            NOW + 1,
        ),
        make_report(
            device,
            "artifacts/clean.bin",
            30,
            Some(file_hash(0x03)),
            Verdict::from_evidence(Evidence::NoMatch),
            NOW + 2,
        ),
        make_report(
            device,
            "artifacts/size-cap.bin",
            40,
            None,
            Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::SizeCap)),
            NOW + 3,
        ),
        make_report(
            device,
            "artifacts/time-cap.bin",
            50,
            None,
            Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::TimeCap)),
            NOW + 4,
        ),
        make_report(
            device,
            "artifacts/concurrency-cap.bin",
            60,
            None,
            Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::ConcurrencyCap)),
            NOW + 5,
        ),
        make_report(
            device,
            "artifacts/read-error.bin",
            70,
            None,
            Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::ReadError)),
            NOW + 6,
        ),
    ];

    for report in &reports {
        store
            .insert_scan_report(household_id(), report, ts(NOW))
            .await
            .expect("insert the scan report");
    }

    let stored = store
        .recent_scan_reports(household_id(), reports.len())
        .await
        .expect("read the stored reports");
    let mut expected = reports;
    expected.reverse();
    assert_eq!(
        stored, expected,
        "every verdict and evidence variant must round-trip through persistence"
    );
}

// T-023: identical reports appended twice are both kept; history is append-only
// with no deduplication.
#[tokio::test(flavor = "multi_thread")]
async fn t_023_identical_reports_are_both_kept() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = open_store(&dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");

    let report = make_report(
        device_with(1),
        "artifacts/clean.bin",
        100,
        Some(file_hash(0x11)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW,
    );

    store
        .insert_scan_report(household_id(), &report, ts(NOW))
        .await
        .expect("insert the first copy");
    store
        .insert_scan_report(household_id(), &report, ts(NOW + 1))
        .await
        .expect("insert the second copy");

    let stored = store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the stored reports");
    assert_eq!(
        stored,
        vec![report.clone(), report],
        "append-only history must retain both identical reports"
    );
}

// T-030: a valid signed scan report returns the server time and is persisted
// under the authenticated device's household.
#[tokio::test(flavor = "multi_thread")]
async fn t_030_signed_scan_report_is_persisted() {
    let harness = harness().await;
    let code = "T030-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    let body = to_body(&valid_report_value(device_id, NOW));
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW, &body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a valid signed scan report must succeed, got {status}: {response}"
    );
    let parsed: ScanReportResponse = serde_json::from_str(&response).unwrap_or_else(|error| {
        panic!("the response must be a ScanReportResponse ({error}): {response}")
    });
    assert_eq!(
        parsed.server_time, NOW,
        "the response must carry the injected server clock"
    );

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the persisted scan reports");
    assert_eq!(
        reports.len(),
        1,
        "the accepted report must be persisted once"
    );
    let report = &reports[0];
    assert_eq!(report.device_id(), device_id);
    assert_eq!(report.path(), &artifact_path("artifacts/clean.bin"));
    assert_eq!(report.file_size(), 2048);
    assert_eq!(report.file_hash(), Some(file_hash(HASH_BYTE)));
    assert_eq!(report.verdict(), &Verdict::from_evidence(Evidence::NoMatch));
    assert_eq!(report.scanned_at(), ts(NOW));
}

// T-031: a scan report signed for a device the server has never seen is refused
// as UnknownDevice and nothing is persisted.
#[tokio::test(flavor = "multi_thread")]
async fn t_031_unknown_device_is_refused() {
    let harness = harness().await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let unknown = device_with(0xAB);

    let body = to_body(&valid_report_value(unknown, NOW));
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, unknown, NOW, &body),
    )
    .await;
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

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the scan reports");
    assert!(
        reports.is_empty(),
        "a refused report must not be persisted: {reports:?}"
    );
}

// T-032: a revoked device is refused even with a correctly signed report, and
// nothing is persisted.
#[tokio::test(flavor = "multi_thread")]
async fn t_032_revoked_device_is_refused() {
    let harness = harness().await;
    let code = "T032-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    harness
        .store
        .revoke_device(household_id(), device_id, ts(NOW), "admin")
        .await
        .expect("revoke the device");

    let body = to_body(&valid_report_value(device_id, NOW));
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW, &body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a revoked device must be refused with 401, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::DeviceRevoked,
        "the refusal must be DeviceRevoked: {response}"
    );

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the scan reports");
    assert!(
        reports.is_empty(),
        "a refused report must not be persisted: {reports:?}"
    );
}

// T-033: a tampered signature and a signature bound to the heartbeat path
// instead of the scan-report path are both Unauthorized, and nothing is
// persisted.
#[tokio::test(flavor = "multi_thread")]
async fn t_033_bad_signature_and_wrong_path_are_unauthorized() {
    let harness = harness().await;
    let code = "T033-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    let body = to_body(&valid_report_value(device_id, NOW));
    let good = sign_request(
        &keypair,
        SIGNED_METHOD,
        SCAN_REPORT_PATH,
        body.as_bytes(),
        NOW,
        device_id.as_bytes(),
    );

    // (a) Flip one byte of an otherwise valid signature.
    let mut tampered = *good.as_bytes();
    tampered[0] ^= 0x01;
    let tampered = Signature::from_bytes(tampered);
    let (status, response) = call(
        &harness.app,
        scan_report_request(&body, device_id, NOW, &tampered),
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

    // (b) A signature computed for the heartbeat path is not valid for the
    // scan-report path.
    let wrong_path = sign_request(
        &keypair,
        SIGNED_METHOD,
        HEARTBEAT_PATH,
        body.as_bytes(),
        NOW,
        device_id.as_bytes(),
    );
    let (status, response) = call(
        &harness.app,
        scan_report_request(&body, device_id, NOW, &wrong_path),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a heartbeat-path signature must be refused with 401, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::Unauthorized,
        "the refusal must be Unauthorized: {response}"
    );

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the scan reports");
    assert!(
        reports.is_empty(),
        "refused reports must not be persisted: {reports:?}"
    );
}

// T-034: the signed header timestamp and the body scanned_at are both
// skew-checked against the injected clock; one second beyond the bound is
// StaleTimestamp and the exact boundary is accepted.
#[tokio::test(flavor = "multi_thread")]
async fn t_034_header_and_body_timestamps_are_skew_checked() {
    let harness = harness().await;
    let code = "T034-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    let current_body = to_body(&valid_report_value(device_id, NOW));

    // (a) Header timestamp one second beyond the skew bound is stale.
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW - MAX_SKEW_SECS - 1, &current_body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a stale header timestamp must be refused with 401, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::StaleTimestamp,
        "the refusal must be StaleTimestamp: {response}"
    );

    // (b) Header timestamp exactly at the skew bound is accepted.
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW - MAX_SKEW_SECS, &current_body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a header timestamp exactly at the skew bound must be accepted, got {status}: {response}"
    );

    // (c) Body scanned_at beyond the skew bound in the past is stale.
    let stale_past_body = to_body(&valid_report_value(device_id, NOW - MAX_SKEW_SECS - 1));
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW, &stale_past_body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a stale past scanned_at must be refused with 401, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::StaleTimestamp,
        "the refusal must be StaleTimestamp: {response}"
    );

    // (d) Body scanned_at beyond the skew bound in the future is stale.
    let stale_future_body = to_body(&valid_report_value(device_id, NOW + MAX_SKEW_SECS + 1));
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW, &stale_future_body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a future scanned_at must be refused with 401, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::StaleTimestamp,
        "the refusal must be StaleTimestamp: {response}"
    );

    // (e) Body scanned_at exactly at the skew bound is accepted.
    let boundary_body = to_body(&valid_report_value(device_id, NOW - MAX_SKEW_SECS));
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW, &boundary_body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a scanned_at exactly at the skew bound must be accepted, got {status}: {response}"
    );

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the persisted scan reports");
    assert_eq!(
        reports.len(),
        2,
        "only the two accepted requests must be persisted: {reports:?}"
    );
}

// T-035: a report whose body device_id differs from the authenticated header
// device id is refused as InvalidRequest and nothing is persisted.
#[tokio::test(flavor = "multi_thread")]
async fn t_035_body_device_id_must_match_header() {
    let harness = harness().await;
    let code = "T035-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    let other_device = device_with(0xCD);
    let body = to_body(&valid_report_value(other_device, NOW));
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW, &body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a body device id that differs from the header must be 400, got {status}: {response}"
    );
    assert_eq!(
        parse_error(&response).code,
        ErrorCode::InvalidRequest,
        "the refusal must be InvalidRequest: {response}"
    );

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the scan reports");
    assert!(
        reports.is_empty(),
        "a refused report must not be persisted: {reports:?}"
    );
}

// T-036: payload validation rejects malformed JSON, missing required fields,
// invalid hashes, out-of-range file sizes, rule ids, paths, the suspicious
// verdict, and inconsistent verdict/evidence pairs with InvalidRequest; unknown
// extra JSON fields are accepted.
#[tokio::test(flavor = "multi_thread")]
async fn t_036_payload_validation_rejects_invalid_fields_and_accepts_extras() {
    let harness = harness().await;
    let code = "T036-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    // Malformed JSON is signed over its exact bytes before parsing is tried.
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        "{\"device_id\": ",
        "malformed JSON",
    )
    .await;

    // A missing required field.
    let mut missing_field = valid_report_value(device_id, NOW);
    missing_field
        .as_object_mut()
        .expect("the report is a JSON object")
        .remove("verdict");
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&missing_field),
        "a report missing verdict",
    )
    .await;

    // file_hash must be 64 lowercase hexadecimal characters.
    let invalid_hashes = [
        ("a 63-character hash", "a".repeat(63)),
        (
            "a hash with a non-hex character",
            format!("{}g", "a".repeat(63)),
        ),
        ("an uppercase hash", "A".repeat(64)),
    ];
    for (context, invalid_hash) in invalid_hashes {
        let mut value = valid_report_value(device_id, NOW);
        value["file_hash"] = json!(invalid_hash);
        expect_invalid_request(&harness.app, &keypair, device_id, &to_body(&value), context).await;
    }

    // A hash_match evidence hash must be a valid lowercase hex digest.
    let mut bad_evidence_hash = valid_report_value(device_id, NOW);
    bad_evidence_hash["verdict"] = json!("known_malware");
    bad_evidence_hash["evidence"] = json!({ "kind": "hash_match", "hash": "not-a-hash" });
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&bad_evidence_hash),
        "an invalid hash_match evidence hash",
    )
    .await;

    // A rule_match rule_id must be non-empty, at most 128 characters, and free
    // of control characters.
    let invalid_rule_ids = [
        ("an empty rule id", String::new()),
        ("a 129-character rule id", "a".repeat(129)),
        ("a rule id with a control character", "rule\nid".to_owned()),
    ];
    for (context, invalid_rule_id) in invalid_rule_ids {
        let mut value = valid_report_value(device_id, NOW);
        value["verdict"] = json!("known_malware");
        value["evidence"] = json!({
            "kind": "rule_match",
            "rule_id": invalid_rule_id,
            "offset": 0
        });
        expect_invalid_request(&harness.app, &keypair, device_id, &to_body(&value), context).await;
    }

    // A path must be non-empty, at most 4096 characters, and free of control
    // characters.
    let invalid_paths = [
        ("an empty path", String::new()),
        ("a 4097-character path", "a".repeat(4097)),
        (
            "a path with a control character",
            "artifacts/bad\nname".to_owned(),
        ),
    ];
    for (context, invalid_path) in invalid_paths {
        let mut value = valid_report_value(device_id, NOW);
        value["path"] = json!(invalid_path);
        expect_invalid_request(&harness.app, &keypair, device_id, &to_body(&value), context).await;
    }

    // Verdict and evidence pairs must agree.
    let mut clean_rule_match = valid_report_value(device_id, NOW);
    clean_rule_match["verdict"] = json!("clean");
    clean_rule_match["evidence"] =
        json!({ "kind": "rule_match", "rule_id": "rule-a", "offset": 0 });
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&clean_rule_match),
        "clean with rule_match evidence",
    )
    .await;

    let mut malware_no_match = valid_report_value(device_id, NOW);
    malware_no_match["verdict"] = json!("known_malware");
    malware_no_match["evidence"] = json!({ "kind": "no_match" });
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&malware_no_match),
        "known_malware with no_match evidence",
    )
    .await;

    let mut unknown_hash_match = valid_report_value(device_id, NOW);
    unknown_hash_match["verdict"] = json!("unknown");
    unknown_hash_match["evidence"] = json!({
        "kind": "hash_match",
        "hash": hex_file_hash(HASH_BYTE)
    });
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&unknown_hash_match),
        "unknown with hash_match evidence",
    )
    .await;

    let mut malware_not_evaluated = valid_report_value(device_id, NOW);
    malware_not_evaluated
        .as_object_mut()
        .expect("the report is a JSON object")
        .remove("file_hash");
    malware_not_evaluated["verdict"] = json!("known_malware");
    malware_not_evaluated["evidence"] = json!({ "kind": "not_evaluated", "reason": "size_cap" });
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&malware_not_evaluated),
        "known_malware with not_evaluated evidence",
    )
    .await;

    // KOR-6 never produces `suspicious`; both evidence kinds are rejected.
    let mut suspicious_rule_match = valid_report_value(device_id, NOW);
    suspicious_rule_match["verdict"] = json!("suspicious");
    suspicious_rule_match["evidence"] =
        json!({ "kind": "rule_match", "rule_id": "rule-a", "offset": 0 });
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&suspicious_rule_match),
        "suspicious with rule_match evidence",
    )
    .await;

    let mut suspicious_hash_match = valid_report_value(device_id, NOW);
    suspicious_hash_match["verdict"] = json!("suspicious");
    suspicious_hash_match["evidence"] = json!({
        "kind": "hash_match",
        "hash": hex_file_hash(HASH_BYTE)
    });
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&suspicious_hash_match),
        "suspicious with hash_match evidence",
    )
    .await;

    // file_size must fit in a signed 64-bit integer for persistence.
    let mut oversized_file = valid_report_value(device_id, NOW);
    oversized_file["file_size"] = json!(u64::MAX);
    expect_invalid_request(
        &harness.app,
        &keypair,
        device_id,
        &to_body(&oversized_file),
        "a file_size that exceeds i64::MAX",
    )
    .await;

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 100)
        .await
        .expect("read the scan reports");
    assert!(
        reports.is_empty(),
        "rejected payloads must not be persisted: {reports:?}"
    );

    // Unknown extra JSON fields are tolerated at both levels.
    let mut extra_fields = valid_report_value(device_id, NOW);
    extra_fields["future_field"] = json!({ "anything": [1, 2, 3] });
    extra_fields["evidence"]["future_evidence_field"] = json!(true);
    let (status, response) = call(
        &harness.app,
        signed_scan_report_request(&keypair, device_id, NOW, &to_body(&extra_fields)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unknown extra JSON fields must be accepted, got {status}: {response}"
    );
    let parsed: ScanReportResponse = serde_json::from_str(&response).unwrap_or_else(|error| {
        panic!("the response must be a ScanReportResponse ({error}): {response}")
    });
    assert_eq!(parsed.server_time, NOW);

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 100)
        .await
        .expect("read the persisted scan reports");
    assert_eq!(
        reports.len(),
        1,
        "only the accepted report must be persisted: {reports:?}"
    );
}

// T-037: each required signed-request header is enforced; a missing device,
// timestamp, or signature header is InvalidRequest and nothing is persisted.
#[tokio::test(flavor = "multi_thread")]
async fn t_037_missing_signed_headers_are_invalid() {
    let harness = harness().await;
    let code = "T037-CODE";
    issue_token(&harness.store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&harness.app, code, &keypair).await;

    let body = to_body(&valid_report_value(device_id, NOW));
    let signature = sign_request(
        &keypair,
        SIGNED_METHOD,
        SCAN_REPORT_PATH,
        body.as_bytes(),
        NOW,
        device_id.as_bytes(),
    );
    let device_hex = hex_encode(device_id.as_bytes());

    let missing_headers: [(&str, Vec<(&str, String)>); 3] = [
        (
            "a missing device id header",
            vec![
                (HEADER_TIMESTAMP, NOW.to_string()),
                (HEADER_SIGNATURE, signature.to_hex()),
            ],
        ),
        (
            "a missing timestamp header",
            vec![
                (HEADER_DEVICE_ID, device_hex.clone()),
                (HEADER_SIGNATURE, signature.to_hex()),
            ],
        ),
        (
            "a missing signature header",
            vec![
                (HEADER_DEVICE_ID, device_hex.clone()),
                (HEADER_TIMESTAMP, NOW.to_string()),
            ],
        ),
    ];

    for (context, headers) in missing_headers {
        let (status, response) =
            call(&harness.app, json_post(SCAN_REPORT_PATH, &body, &headers)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{context} must be 400, got {status}: {response}"
        );
        assert_eq!(
            parse_error(&response).code,
            ErrorCode::InvalidRequest,
            "{context} must be InvalidRequest: {response}"
        );
    }

    let reports = harness
        .store
        .recent_scan_reports(household_id(), 10)
        .await
        .expect("read the scan reports");
    assert!(
        reports.is_empty(),
        "a refused report must not be persisted: {reports:?}"
    );
}
