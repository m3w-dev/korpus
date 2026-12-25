//! Behavioural tests for rendering household scan results on the dashboard.
//!
//! Every test drives the real router with [`tower::ServiceExt::oneshot`] against
//! a file-backed SQLite store inside a [`TempDir`]. Time is supplied by
//! [`TestClock`]; the tests never sleep or read the system clock. Scan reports
//! are seeded through the public store API, devices are enrolled through the
//! agent enrollment route, and administrative requests sign in through the
//! browser flow so the tests observe the page a household browser receives.
//!
//! The tests pin household language and the native disclosure structure, not
//! CSS classes or internal model names.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, Response, StatusCode, header};
use korpus_crypto::{DeviceKeyPair, encode_public_key};
use korpus_domain::detection::{Evidence, Match, NotEvaluatedReason, Verdict};
use korpus_domain::shared::{
    ArtifactPath, Clock, DeviceId, FileHash, HouseholdId, RuleId, Timestamp,
};
use korpus_domain::telemetry::ScanReport;
use korpus_proto::v1::{self, EnrollmentRequest};
use korpus_server::app::build_router;
use korpus_server::store::Store;
use password_auth::generate_hash;
use tempfile::TempDir;
use tower::ServiceExt;

/// Fixed instant every test starts from.
const NOW: i64 = 1_000_000;
/// The seeded administrator's username.
const USERNAME: &str = "admin";
/// The seeded administrator's password, with a space to exercise form encoding.
const PASSWORD: &str = "correct horse battery staple";
/// The session cookie the router is contracted to issue.
const SESSION_COOKIE: &str = "korpus_session";
/// The default household-facing device name.
const DEVICE_NAME: &str = "Kitchen Sensor";

/// Internal and banned terms that must never reach the primary dashboard copy.
const BANNED_TERMS: &[&str] = &[
    "Verdict",
    "Evidence",
    "KnownMalware",
    "Suspicious",
    "NotEvaluated",
    "RuleMatch",
    "HashMatch",
    "NoMatch",
    "RuleSet",
    "DetectionSet",
    "YARA",
    "EICAR",
    "ScanReport",
    "Artifact",
    "FileHash",
    "SHA-256",
    "Quarantine",
    "Malware",
    "Hash",
];

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn household_id() -> HouseholdId {
    HouseholdId::from_bytes([1u8; 16])
}

/// Lowercase hexadecimal, matching the wire encoding for device ids and
/// file fingerprints.
fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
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

/// Builds a 32-byte SHA-256 fingerprint filled with `byte`.
fn file_hash(byte: u8) -> FileHash {
    FileHash::from_bytes([byte; 32])
}

/// Builds a rule-match verdict for `rule` at `offset`.
fn rule_match(rule: &str, offset: u64) -> Verdict {
    Verdict::from_evidence(Evidence::RuleMatch(Match {
        rule_id: RuleId::parse(rule).expect("valid rule id"),
        offset,
    }))
}

/// Constructs a domain scan report with the supplied fields.
fn make_report(
    device: DeviceId,
    path: &str,
    file_size: u64,
    hash: Option<FileHash>,
    verdict: Verdict,
    scanned_at: i64,
) -> ScanReport {
    ScanReport::new(
        device,
        ArtifactPath::parse(path).expect("valid artifact path"),
        file_size,
        hash,
        verdict,
        ts(scanned_at),
    )
}

async fn insert_report(store: &Store, report: &ScanReport, received_at: i64) {
    store
        .insert_scan_report(household_id(), report, ts(received_at))
        .await
        .expect("insert the scan report");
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

/// Ensures the household and an Argon2-hashed admin account exist.
async fn seeded_store(dir: &TempDir) -> Store {
    let store = open_store(dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");
    store
        .set_admin_password(household_id(), USERNAME, &generate_hash(PASSWORD), ts(NOW))
        .await
        .expect("seed the admin account");
    store
}

/// Builds the application under test, injecting the test clock.
async fn build_app(store: &Store, clock: &Arc<TestClock>) -> Router {
    let concrete: Arc<TestClock> = Arc::clone(clock);
    let clock: Arc<dyn Clock> = concrete;
    build_router(store.clone(), clock)
        .await
        .expect("build the application router")
}

/// Percent-encodes a value for an `application/x-www-form-urlencoded` body.
fn form_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            b' ' => encoded.push('+'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn sign_in_form(username: &str, password: &str, csrf: &str) -> String {
    format!(
        "username={}&password={}&csrf={}",
        form_encode(username),
        form_encode(password),
        form_encode(csrf)
    )
}

/// Inserts the peer address that `ConnectInfo`-based middleware reads.
fn with_connect_info(mut request: Request<Body>) -> Request<Body> {
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
    request
}

fn get(uri: &str) -> Request<Body> {
    with_connect_info(
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .expect("build a GET request"),
    )
}

fn get_with_cookie(uri: &str, cookie: &str) -> Request<Body> {
    with_connect_info(
        Request::builder()
            .method("GET")
            .uri(uri)
            .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
            .body(Body::empty())
            .expect("build a GET request with a session cookie"),
    )
}

fn post_form(uri: &str, body: String, cookie: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"));
    }
    with_connect_info(
        builder
            .body(Body::from(body))
            .expect("build a POST form request"),
    )
}

fn post_sign_in(username: &str, password: &str, csrf: &str, cookie: Option<&str>) -> Request<Body> {
    post_form("/sign-in", sign_in_form(username, password, csrf), cookie)
}

fn json_post(uri: &str, body: &str) -> Request<Body> {
    with_connect_info(
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("build a JSON POST request"),
    )
}

/// Reads status, headers, and the UTF-8 body out of a response.
async fn read_response(response: Response<Body>) -> (StatusCode, HeaderMap, String) {
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read the response body");
    let body = String::from_utf8(bytes.to_vec()).expect("the response body is UTF-8");
    (status, headers, body)
}

/// Sends `request` through the router and reads the status, headers, and body.
async fn call(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("send the request");
    read_response(response).await
}

/// Returns only the session cookie's value, suitable for replay.
fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| {
            let cookie = value.to_str().ok()?;
            let name = cookie.split('=').next().unwrap_or_default().trim();
            (name == SESSION_COOKIE).then(|| cookie.to_owned())
        })
        .next_back()
        .and_then(|cookie| {
            let pair = cookie.split(';').next().unwrap_or(&cookie);
            let (_, value) = pair.split_once('=')?;
            Some(value.trim().to_owned())
        })
}

/// Extracts the CSRF token from a form's hidden `name="csrf"` input.
fn extract_csrf(html: &str) -> String {
    let name = html
        .find("name=\"csrf\"")
        .expect("the page must contain a csrf field");
    let tag_start = html[..name].rfind('<').unwrap_or(0);
    let tag_end = html[name..]
        .find('>')
        .map_or(html.len(), |offset| name + offset);
    let tag = &html[tag_start..tag_end];
    let marker = "value=\"";
    let start = tag.find(marker).expect("the csrf field must carry a value") + marker.len();
    let end = tag[start..]
        .find('"')
        .expect("the csrf value must be quoted");
    tag[start..start + end].to_owned()
}

/// Fetches the sign-in page, returning its CSRF token and any session cookie it
/// established.
async fn sign_in_page(app: &Router) -> (String, Option<String>) {
    let (status, headers, html) = call(app, get("/sign-in")).await;
    assert_eq!(status, StatusCode::OK, "GET /sign-in must succeed");
    let csrf = extract_csrf(&html);
    assert!(!csrf.is_empty(), "the csrf token must not be empty");
    (csrf, session_cookie(&headers))
}

/// Signs in through the browser flow and returns the authenticated session
/// cookie value.
async fn sign_in(app: &Router, username: &str, password: &str) -> String {
    let (csrf, pre) = sign_in_page(app).await;
    let pre = pre.expect("GET /sign-in must establish the session holding the csrf token");
    let (status, headers, _) = call(app, post_sign_in(username, password, &csrf, Some(&pre))).await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "a valid sign-in must redirect"
    );
    session_cookie(&headers).expect("a valid sign-in must issue korpus_session")
}

/// Issues a single-use enrollment token at [`NOW`] with the given lifetime.
async fn issue_token(store: &Store, code: &str, ttl_secs: i64) {
    store
        .issue_enrollment_token(household_id(), code, ts(NOW), ttl_secs, "admin")
        .await
        .expect("issue the enrollment token");
}

fn enrollment_body(code: &str, keypair: &DeviceKeyPair, name: &str) -> String {
    serde_json::to_string(&EnrollmentRequest {
        version: v1::VERSION,
        setup_code: code.to_owned(),
        device_name: name.to_owned(),
        public_key: encode_public_key(&keypair.public_key_bytes()),
    })
    .expect("serialize the enrollment request")
}

/// Enrolls a device through `/v1/enroll`, asserting success, and returns the
/// parsed device id.
async fn enroll_device(app: &Router, code: &str, name: &str, keypair: &DeviceKeyPair) -> DeviceId {
    let (status, _, body) = call(
        app,
        json_post("/v1/enroll", &enrollment_body(code, keypair, name)),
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

/// Issues a setup token and enrolls a device with a distinct deterministic
/// seed.
async fn enroll_household_device(
    app: &Router,
    store: &Store,
    code: &str,
    name: &str,
    seed_byte: u8,
) -> DeviceId {
    issue_token(store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed([seed_byte; 32]);
    enroll_device(app, code, name, &keypair).await
}

/// Returns the user-visible main content of a rendered page.
fn main_content(html: &str) -> &str {
    let start = html
        .find("<main>")
        .expect("the page must render a main element");
    let content_start = start + "<main>".len();
    let end = content_start
        + html[content_start..]
            .find("</main>")
            .expect("the main element must be closed");
    &html[content_start..end]
}

/// Decodes basic HTML entities that templates emit for escaped visible text.
fn decode_html_entities(text: &str) -> String {
    text.replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&#60;", "<")
        .replace("&lt;", "<")
        .replace("&#62;", ">")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
}

/// Strips tags, decodes basic HTML entities, and collapses whitespace in a
/// small HTML fragment.
fn strip_tags(fragment: &str) -> String {
    let mut text = String::new();
    let mut inside_tag = false;
    for character in fragment.chars() {
        match character {
            '<' => inside_tag = true,
            '>' => inside_tag = false,
            _ if !inside_tag => text.push(character),
            _ => {}
        }
    }
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    decode_html_entities(&collapsed)
}

/// Returns every literal `<details>...</details>` block in document order.
fn details_blocks(html: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<details") {
        let Some(open_rel) = rest[start..].find('>') else {
            break;
        };
        let inner_start = start + open_rel + 1;
        let Some(close_rel) = rest[inner_start..].find("</details>") else {
            break;
        };
        let end = inner_start + close_rel + "</details>".len();
        blocks.push(&rest[start..end]);
        rest = &rest[end..];
    }
    blocks
}

/// Removes every literal `<details>...</details>` block from `html`.
fn strip_details_blocks(html: &str) -> String {
    let mut output = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find("<details") {
        output.push_str(&rest[..start]);
        let Some(open_rel) = rest[start..].find('>') else {
            output.push_str(&rest[start..]);
            return output;
        };
        let inner_start = start + open_rel + 1;
        let Some(close_rel) = rest[inner_start..].find("</details>") else {
            output.push_str(&rest[start..]);
            return output;
        };
        rest = &rest[inner_start + close_rel + "</details>".len()..];
    }
    output.push_str(rest);
    output
}

/// Returns the visible text of a block's `<summary>` element.
fn summary_text(block: &str) -> Option<String> {
    let start = block.find("<summary")?;
    let open_rel = block[start..].find('>')?;
    let content_start = start + open_rel + 1;
    let close_rel = block[content_start..].find("</summary>")?;
    Some(strip_tags(&block[content_start..content_start + close_rel]))
}

/// Returns the first details block whose summary has the expected text.
fn details_block_with_summary(html: &str, expected: &str) -> Option<String> {
    details_blocks(html)
        .into_iter()
        .find(|block| summary_text(block).as_deref() == Some(expected))
        .map(str::to_owned)
}

/// Returns the Details disclosure whose visible text contains `needle`.
fn details_disclosure_containing(html: &str, needle: &str) -> String {
    details_blocks(html)
        .into_iter()
        .filter(|block| summary_text(block).as_deref() == Some("Details"))
        .find(|block| strip_tags(block).contains(needle))
        .unwrap_or_else(|| {
            panic!("expected a Details disclosure containing {needle:?}, got:\n{html}")
        })
        .to_owned()
}

/// Returns the primary visible text: details disclosures removed, then tags.
fn primary_text(html: &str) -> String {
    let content = main_content(html);
    strip_tags(&strip_details_blocks(content))
}

/// Returns whether `html` contains a heading element whose text includes
/// `needle`.
fn has_heading_containing(html: &str, needle: &str) -> bool {
    for level in 1..=6 {
        let open = format!("<h{level}");
        let close = format!("</h{level}>");
        let mut rest = html;
        while let Some(start) = rest.find(&open) {
            let after = &rest[start + open.len()..];
            let boundary = after.as_bytes().first().copied();
            if !matches!(
                boundary,
                Some(b'>') | Some(b' ') | Some(b'\n') | Some(b'\t') | Some(b'\r')
            ) {
                rest = &rest[start + open.len()..];
                continue;
            }
            let Some(open_rel) = after.find('>') else {
                break;
            };
            let content_start = start + open.len() + open_rel + 1;
            let Some(close_rel) = rest[content_start..].find(&close) else {
                break;
            };
            let inner = &rest[content_start..content_start + close_rel];
            if strip_tags(inner).contains(needle) {
                return true;
            }
            rest = &rest[content_start + close_rel + close.len()..];
        }
    }
    false
}

/// Asserts that primary dashboard copy carries no internal or banned term.
fn assert_no_banned_terms(text: &str) {
    let lower = text.to_lowercase();
    for term in BANNED_TERMS {
        let needle = term.to_lowercase();
        assert!(
            !lower.contains(&needle),
            "the primary dashboard copy must not contain the internal term {term:?}:\n{text}"
        );
    }
}

/// Asserts that `label` appears before and labels `value` in `text`.
fn assert_labeled(text: &str, label: &str, value: &str) {
    let label_at = text
        .find(label)
        .unwrap_or_else(|| panic!("the details content must label {label:?}, got:\n{text}"));
    let value_at = text
        .find(value)
        .unwrap_or_else(|| panic!("the details content must show {value:?}, got:\n{text}"));
    assert!(
        value_at > label_at,
        "{label:?} must label the value {value:?}, got:\n{text}"
    );
}

/// Returns the rendered dashboard after signing in.
async fn dashboard_body(app: &Router) -> (StatusCode, String) {
    let session = sign_in(app, USERNAME, PASSWORD).await;
    let (status, _, body) = call(app, get_with_cookie("/admin", &session)).await;
    (status, body)
}

// T-060: the dashboard renders a Scan results area with household verdict
// phrases, plain-language not-evaluated reasons, relative scan times, each
// result's device name, and newest-first ordering.
#[tokio::test(flavor = "multi_thread")]
async fn t_060_scan_results_render_household_phrases_devices_and_order() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let kitchen = enroll_household_device(&app, &store, "T060-A", DEVICE_NAME, 7).await;
    let garage = enroll_household_device(&app, &store, "T060-B", "Garage Sensor", 8).await;

    let clean_hash_hex = hex_encode(&[0xC1u8; 32]);
    let hash_match_bytes = [0xBBu8; 32];
    let hash_match_hex = hex_encode(&hash_match_bytes);
    let hash_match_hash = FileHash::from_bytes(hash_match_bytes);

    let older_clean = make_report(
        garage,
        "artifacts/older-clean.txt",
        64,
        Some(file_hash(0xC1)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW - 300,
    );
    let unknown = make_report(
        kitchen,
        "artifacts/too-big.bin",
        1024,
        None,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::SizeCap)),
        NOW - 200,
    );
    let malicious = make_report(
        kitchen,
        "artifacts/eicar.txt",
        32,
        Some(file_hash(0xAA)),
        rule_match("korpus_eicar_test_file", 0),
        NOW - 100,
    );
    let time_capped = make_report(
        kitchen,
        "artifacts/slow.txt",
        128,
        None,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::TimeCap)),
        NOW - 700,
    );
    let concurrency_capped = make_report(
        kitchen,
        "artifacts/busy.txt",
        128,
        None,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::ConcurrencyCap)),
        NOW - 600,
    );
    let read_error = make_report(
        garage,
        "artifacts/unreadable.txt",
        128,
        None,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::ReadError)),
        NOW - 500,
    );
    let just_now = make_report(
        kitchen,
        "artifacts/just-scanned.txt",
        64,
        Some(file_hash(0xDD)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW,
    );
    let two_hours = make_report(
        garage,
        "artifacts/two-hours.txt",
        64,
        Some(file_hash(0xEE)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW - 7_200,
    );
    let two_days = make_report(
        kitchen,
        "artifacts/two-days.txt",
        64,
        Some(file_hash(0xCC)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW - 2 * 86_400,
    );
    let hash_matched = make_report(
        kitchen,
        "artifacts/hash-match.bin",
        96,
        Some(hash_match_hash),
        Verdict::from_evidence(Evidence::HashMatch(hash_match_hash)),
        NOW - 50,
    );
    insert_report(&store, &older_clean, NOW).await;
    insert_report(&store, &unknown, NOW + 1).await;
    insert_report(&store, &malicious, NOW + 2).await;
    insert_report(&store, &time_capped, NOW + 3).await;
    insert_report(&store, &concurrency_capped, NOW + 4).await;
    insert_report(&store, &read_error, NOW + 5).await;
    insert_report(&store, &just_now, NOW + 6).await;
    insert_report(&store, &two_hours, NOW + 7).await;
    insert_report(&store, &two_days, NOW + 8).await;
    insert_report(&store, &hash_matched, NOW + 9).await;

    let (status, body) = dashboard_body(&app).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated GET /admin must render the dashboard, got {status}: {body}"
    );

    let content = main_content(&body);
    assert!(
        has_heading_containing(content, "Scan results"),
        "the dashboard must render a heading containing \"Scan results\", got:\n{content}"
    );

    let primary = primary_text(&body);
    let scan_start = primary
        .find("Scan results")
        .expect("the primary text must include the Scan results heading");
    let scan_results = &primary[scan_start..];

    assert!(
        scan_results.contains("Dangerous file"),
        "a rule-matched report must use the household phrase \"Dangerous file\", got:\n{scan_results}"
    );
    assert!(
        scan_results.contains("No threats found"),
        "a clean report must use the household phrase \"No threats found\", got:\n{scan_results}"
    );
    assert!(
        scan_results.contains("We couldn't check this file"),
        "an unevaluated report must use the household phrase \"We couldn't check this file\", got:\n{scan_results}"
    );
    assert!(
        scan_results.contains("The file is too large to check."),
        "the size-cap unknown report must show its plain-language reason line, got:\n{scan_results}"
    );
    for expected_reason in [
        "Checking the file took too long.",
        "The device was busy checking other files.",
        "The file could not be read.",
    ] {
        assert!(
            scan_results.contains(expected_reason),
            "each not-evaluated report must show its plain-language reason line {expected_reason:?}, got:\n{scan_results}"
        );
    }
    for expected_time in [
        "Scanned 5 minutes ago",
        "Scanned 3 minutes ago",
        "Scanned 1 minute ago",
    ] {
        assert!(
            scan_results.contains(expected_time),
            "each result row must show its relative scanned time {expected_time:?}, got:\n{scan_results}"
        );
    }
    for expected_time in [
        "Scanned just now",
        "Scanned 2 hours ago",
        "Scanned 2 days ago",
    ] {
        assert!(
            scan_results.contains(expected_time),
            "each result row must show its relative scanned time {expected_time:?}, got:\n{scan_results}"
        );
    }
    assert!(
        scan_results.matches("Dangerous file").count() >= 2,
        "both the rule-matched and hash-matched reports must use \"Dangerous file\", got:\n{scan_results}"
    );

    let hash_match_details = strip_tags(&details_disclosure_containing(
        content,
        "artifacts/hash-match.bin",
    ));
    assert_labeled(&hash_match_details, "File fingerprint", &hash_match_hex);
    assert_labeled(&hash_match_details, "File path", "artifacts/hash-match.bin");
    assert!(
        !hash_match_details.contains("Known threat"),
        "a hash-matched result has no rule to show as a known threat, got:\n{hash_match_details}"
    );

    let clean_details = strip_tags(&details_disclosure_containing(
        content,
        "artifacts/older-clean.txt",
    ));
    assert_labeled(&clean_details, "File fingerprint", &clean_hash_hex);
    assert_labeled(&clean_details, "File path", "artifacts/older-clean.txt");
    assert!(
        !clean_details.contains("Known threat"),
        "a clean result must not show a known threat, got:\n{clean_details}"
    );

    let unknown_details = strip_tags(&details_disclosure_containing(
        content,
        "artifacts/too-big.bin",
    ));
    assert_labeled(&unknown_details, "File path", "artifacts/too-big.bin");
    assert!(
        !unknown_details.contains("File fingerprint"),
        "an unknown result without a fingerprint must not show a file fingerprint, got:\n{unknown_details}"
    );
    assert!(
        !unknown_details.contains("Known threat"),
        "an unknown result must not show a known threat, got:\n{unknown_details}"
    );

    let kitchen_count = scan_results.matches(DEVICE_NAME).count();
    assert!(
        kitchen_count >= 2,
        "each of the two Kitchen Sensor results must show its device name, got {kitchen_count} in:\n{scan_results}"
    );
    let garage_count = scan_results.matches("Garage Sensor").count();
    assert!(
        garage_count >= 1,
        "the Garage Sensor result must show its device name, got {garage_count} in:\n{scan_results}"
    );

    let newer_at = scan_results.find("eicar.txt").unwrap_or_else(|| {
        panic!("the newest result must show its file name, got:\n{scan_results}")
    });
    let older_at = scan_results.find("older-clean.txt").unwrap_or_else(|| {
        panic!("the older result must show its file name, got:\n{scan_results}")
    });
    assert!(
        newer_at < older_at,
        "scan results must be newest first: the newer file name must appear before the older one, got:\n{scan_results}"
    );
}

// T-061: primary dashboard copy uses household language and never leaks
// internal terms, raw fingerprints, raw rule ids, or raw file paths.
#[tokio::test(flavor = "multi_thread")]
async fn t_061_primary_copy_avoids_internal_terms_and_identifiers() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let kitchen = enroll_household_device(&app, &store, "T061-A", DEVICE_NAME, 7).await;
    let garage = enroll_household_device(&app, &store, "T061-B", "Garage Sensor", 8).await;

    let rule_id = "korpus_eicar_test_file";
    let rule_path = "notes/todo.txt";
    let fingerprint_bytes = [0x5Au8; 32];
    let fingerprint = hex_encode(&fingerprint_bytes);
    let rule_report = make_report(
        kitchen,
        rule_path,
        100,
        Some(FileHash::from_bytes(fingerprint_bytes)),
        rule_match(rule_id, 0),
        NOW - 20,
    );
    let clean_report = make_report(
        garage,
        "notes/readme.txt",
        200,
        Some(file_hash(0x6B)),
        Verdict::from_evidence(Evidence::NoMatch),
        NOW - 10,
    );
    let unknown_report = make_report(
        kitchen,
        "notes/large.bin",
        300,
        None,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::SizeCap)),
        NOW,
    );
    insert_report(&store, &rule_report, NOW).await;
    insert_report(&store, &clean_report, NOW + 1).await;
    insert_report(&store, &unknown_report, NOW + 2).await;

    let (status, body) = dashboard_body(&app).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated GET /admin must render the dashboard, got {status}: {body}"
    );

    let content = main_content(&body);
    assert!(
        has_heading_containing(content, "Scan results"),
        "the dashboard must render a heading containing \"Scan results\", got:\n{content}"
    );
    let primary = primary_text(&body);
    assert!(
        primary.contains("Dangerous file")
            && primary.contains("No threats found")
            && primary.contains("We couldn't check this file"),
        "the primary scan-result copy must use household phrases, got:\n{primary}"
    );

    assert_no_banned_terms(&primary);
    assert!(
        !primary.contains(&fingerprint),
        "the primary copy must not show the raw 64-hex fingerprint:\n{primary}"
    );
    assert!(
        !primary.contains(rule_id),
        "the primary copy must not show the raw rule id {rule_id:?}:\n{primary}"
    );
    assert!(
        !primary.contains(rule_path),
        "the primary copy must not show the raw file path {rule_path:?}:\n{primary}"
    );
}

// T-062: a rule-matched result exposes fingerprint, rule id, and path inside a
// native Details disclosure with household labels, and not in primary copy.
#[tokio::test(flavor = "multi_thread")]
async fn t_062_details_disclosure_shows_labeled_technical_fields() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let kitchen = enroll_household_device(&app, &store, "T062-A", DEVICE_NAME, 7).await;

    let rule_id = "korpus_eicar_test_file";
    let path = "documents/letter.txt";
    let fingerprint_bytes = [0x5Au8; 32];
    let fingerprint = hex_encode(&fingerprint_bytes);
    let report = make_report(
        kitchen,
        path,
        128,
        Some(FileHash::from_bytes(fingerprint_bytes)),
        rule_match(rule_id, 0),
        NOW,
    );
    insert_report(&store, &report, NOW).await;

    let (status, body) = dashboard_body(&app).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated GET /admin must render the dashboard, got {status}: {body}"
    );

    let content = main_content(&body);
    let block = details_block_with_summary(content, "Details").unwrap_or_else(|| {
        panic!(
            "a rule-matched scan result must render a native <details> disclosure with a \"Details\" <summary>, got:\n{content}"
        )
    });
    assert!(
        block.contains("<details") && block.contains("<summary"),
        "the disclosure must use native <details>/<summary> elements, got:\n{block}"
    );

    let details_text = strip_tags(&block);
    assert_labeled(&details_text, "File fingerprint", &fingerprint);
    assert_labeled(&details_text, "Known threat", rule_id);
    assert_labeled(&details_text, "File path", path);

    let primary = primary_text(&body);
    assert!(
        !primary.contains(&fingerprint),
        "the raw fingerprint must stay inside the Details disclosure, got:\n{primary}"
    );
    assert!(
        !primary.contains(rule_id),
        "the raw rule id must stay inside the Details disclosure, got:\n{primary}"
    );
    assert!(
        !primary.contains(path),
        "the raw file path must stay inside the Details disclosure, got:\n{primary}"
    );
}

// T-063: hostile path and rule-id markup is escaped, template syntax is literal,
// and injected `</details>` cannot break the disclosure structure.
#[tokio::test(flavor = "multi_thread")]
async fn t_063_scan_result_fields_are_html_escaped() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let kitchen = enroll_household_device(&app, &store, "T063-A", DEVICE_NAME, 7).await;

    let script_path = "artifacts/<script>alert(1)</script>.bin";
    let details_path = "artifacts</details>{{7*7}}.bin";
    let image_rule = "rule\"><img src=x onerror=alert(1)>";
    let script_report = make_report(
        kitchen,
        script_path,
        10,
        Some(file_hash(0xAA)),
        rule_match(image_rule, 0),
        NOW,
    );
    let details_report = make_report(
        kitchen,
        details_path,
        20,
        Some(file_hash(0xBB)),
        rule_match("rule-two", 0),
        NOW + 1,
    );
    insert_report(&store, &script_report, NOW).await;
    insert_report(&store, &details_report, NOW + 1).await;

    let (status, body) = dashboard_body(&app).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated GET /admin must render the dashboard, got {status}: {body}"
    );

    // If hostile data were rendered unescaped, these exact injected elements
    // would appear in the response and trip these assertions.
    assert!(
        !body.contains("<script>alert(1)</script>"),
        "the scan path must not inject a script element:\n{body}"
    );
    assert!(
        !body.contains("<img src=x onerror=alert(1)>"),
        "the rule id must not inject an image element:\n{body}"
    );

    assert!(
        body.contains("&#60;script&#62;alert(1)&#60;/script&#62;")
            || body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "the malicious path must be visible as escaped text:\n{body}"
    );
    assert!(
        body.contains("onerror=alert(1)"),
        "the malicious rule id must still be visible as escaped text:\n{body}"
    );

    assert!(
        !body.contains("artifacts</details>{{7*7}}.bin"),
        "the hostile path must not render a literal </details> closer:\n{body}"
    );
    assert!(
        body.contains("&#60;/details&#62;") || body.contains("&lt;/details&gt;"),
        "the hostile </details> in data must be escaped:\n{body}"
    );

    assert!(
        body.contains("{{7*7}}"),
        "template syntax in scan data must render literally:\n{body}"
    );
    let primary = primary_text(&body);
    assert!(
        !primary.contains("49"),
        "template syntax in scan data must not be evaluated to 49:\n{primary}"
    );

    assert_eq!(
        body.matches("<details").count(),
        body.matches("</details>").count(),
        "escaped data must not unbalance the details elements:\n{body}"
    );

    let content = main_content(&body);
    let matching_blocks: Vec<&str> = details_blocks(content)
        .into_iter()
        .filter(|block| strip_tags(block).contains("{{7*7}}"))
        .collect();
    assert_eq!(
        matching_blocks.len(),
        1,
        "the escaped path must stay inside one intact details block, got:\n{content}"
    );
    let block = matching_blocks[0];
    assert_eq!(
        summary_text(block).as_deref(),
        Some("Details"),
        "the escaped path must remain inside the Details disclosure, got:\n{block}"
    );
}

// T-064: with no scan reports, the dashboard shows the scan-results empty state
// and no scan-result Details disclosure, while devices still render.
#[tokio::test(flavor = "multi_thread")]
async fn t_064_scan_results_empty_state() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    enroll_household_device(&app, &store, "T064-A", DEVICE_NAME, 7).await;

    let (status, body) = dashboard_body(&app).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated GET /admin must render the dashboard, got {status}: {body}"
    );

    let content = main_content(&body);
    assert!(
        has_heading_containing(content, "Scan results"),
        "the dashboard must render a heading containing \"Scan results\", got:\n{content}"
    );
    let primary = primary_text(&body);
    assert!(
        primary.contains("No scans yet."),
        "an empty household must show the scan-results empty state \"No scans yet.\", got:\n{primary}"
    );
    assert!(
        details_block_with_summary(content, "Details").is_none(),
        "a household with no scan reports must not render a Details disclosure, got:\n{content}"
    );
    assert!(
        primary.contains(DEVICE_NAME),
        "the existing device listing must still render, got:\n{primary}"
    );
}
