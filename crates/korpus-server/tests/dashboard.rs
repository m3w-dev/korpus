//! Behavioural tests for the C-007 household device dashboard.
//!
//! Every test drives the real router with [`tower::ServiceExt::oneshot`] against
//! a file-backed SQLite store inside a [`TempDir`]. Time is supplied by
//! [`TestClock`]; the tests never sleep or read the system clock. Administrative
//! requests sign in through the browser flow and replay the `korpus_session`
//! cookie, so the tests observe the same credentials a browser would.
//!
//! Devices are enrolled exactly as an agent would: a setup code is issued, the
//! canonical [`EnrollmentRequest`] is POSTed to `/v1/enroll`, and the returned
//! device id is used for the revoke route. The tests pin the household language
//! the dashboard must render, not an internal model.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, Response, StatusCode, header};
use korpus_crypto::{DeviceKeyPair, encode_public_key};
use korpus_domain::shared::{Clock, DeviceId, HouseholdId, Timestamp};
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
/// Deterministic Ed25519 seed for the enrolling device.
const SEED: [u8; 32] = [7u8; 32];
/// The household-facing device name shown on the dashboard.
const DEVICE_NAME: &str = "Kitchen Sensor";

/// Internal terms that must never reach the household dashboard.
const INTERNAL_TERMS: &[&str] = &[
    "EnrollmentToken",
    "Revocation",
    "Heartbeat",
    "Session",
    "DeviceStatus",
    "Household",
    "Artifact",
    "Verdict",
    "Policy",
    "Bundle",
    "Quarantine",
    "Rule",
    "Evidence",
    "your home",
];

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn household_id() -> HouseholdId {
    HouseholdId::from_bytes([1u8; 16])
}

/// Lowercase hexadecimal, matching the wire encoding for device ids.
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

fn location(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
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

/// Reads the CSRF token bound to an already authenticated session.
///
/// The sign-in page returns the token stored in the current session without
/// rotating it, so the same cookie the browser holds can fetch it.
async fn csrf_for(app: &Router, session: &str) -> String {
    let (status, _, html) = call(app, get_with_cookie("/sign-in", session)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GET /sign-in must succeed for the authenticated session"
    );
    extract_csrf(&html)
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

/// Returns the user-visible content of a rendered page.
///
/// The base template carries a stylesheet whose selectors mention status words
/// (for example `data-status="Needs attention"`), so assertions about copy must
/// look only inside the document body. Everything the household reads lives
/// between `<main>` and `</main>`.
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

/// Returns the dashboard page header's inner content.
fn header_content(html: &str) -> &str {
    let start = html
        .find("<header")
        .expect("the dashboard must render a page header");
    let content_start = start + html[start..].find('>').expect("the header must open") + 1;
    let end = content_start
        + html[content_start..]
            .find("</header>")
            .expect("the header must be closed");
    &html[content_start..end]
}

/// Extracts the issued setup code from its inline code element.
fn extract_issued_code(html: &str) -> String {
    let marker = "class=\"code-inline\">";
    let start = html
        .find(marker)
        .expect("the dashboard must show the issued setup code")
        + marker.len();
    let end = start
        + html[start..]
            .find("</code>")
            .expect("the setup code element must be closed");
    html[start..end].trim().to_owned()
}

/// Strips tags and collapses whitespace in a small HTML fragment.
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
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Returns the text of the table cell carrying `label` in its `data-label`.
fn cell_text(html: &str, label: &str) -> String {
    let marker = format!("data-label=\"{label}\"");
    let label_at = html
        .find(&marker)
        .unwrap_or_else(|| panic!("the device table must render a {label:?} cell"));
    let content_start = label_at + html[label_at..].find('>').expect("the cell must open") + 1;
    let end = content_start
        + html[content_start..]
            .find("</td>")
            .expect("the cell must close");
    strip_tags(&html[content_start..end]).trim().to_owned()
}

/// Asserts the rendered dashboard carries no internal term.
fn assert_no_internal_terms(html: &str) {
    for term in INTERNAL_TERMS {
        assert!(
            !html.contains(term),
            "the dashboard copy must not contain the internal term {term:?}:\n{html}"
        );
    }
}

// T-017: an authenticated dashboard with no devices renders the Devices page
// and its empty state, without a household status badge or internal terms.
#[tokio::test(flavor = "multi_thread")]
async fn t_017_dashboard_copy_and_empty_state() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;
    let session = sign_in(&app, USERNAME, PASSWORD).await;

    let (status, _, body) = call(&app, get_with_cookie("/admin", &session)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated GET /admin must render the dashboard, got {status}: {body}"
    );

    let content = main_content(&body);
    assert_eq!(
        content.matches("<h1>Devices</h1>").count(),
        1,
        "the dashboard must render exactly one Devices heading, got:\n{content}"
    );
    assert!(
        content.contains("No devices yet. Add one with a setup code."),
        "an empty household must show the empty state, got:\n{content}"
    );

    let header = header_content(content);
    assert!(
        !header.contains("class=\"badge\""),
        "a household with no devices must not show a status badge, got:\n{header}"
    );

    assert_no_internal_terms(&body);
}

// T-021: creating a setup code redirects to the dashboard, which shows the
// code and enrollment command once; a later dashboard load no longer shows
// them, and a missing or mismatched CSRF token is refused.
#[tokio::test(flavor = "multi_thread")]
async fn t_021_setup_code_issue_and_csrf() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;
    let session = sign_in(&app, USERNAME, PASSWORD).await;
    let csrf = csrf_for(&app, &session).await;

    let (status, headers, body) = call(
        &app,
        post_form(
            "/setup-codes",
            format!("csrf={}", form_encode(&csrf)),
            Some(&session),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "creating a setup code must redirect to the dashboard, got {status}: {body}"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/admin"),
        "creating a setup code must redirect to /admin"
    );

    let (status, _, body) = call(&app, get_with_cookie("/admin", &session)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the dashboard must render after creating a setup code, got {status}: {body}"
    );

    let code = extract_issued_code(&body);
    assert!(
        !code.is_empty(),
        "the dashboard must show a newly issued setup code, got:\n{body}"
    );
    assert!(
        body.contains("korpus-agent enroll --server "),
        "the dashboard must show the enrollment command, got:\n{body}"
    );
    assert!(
        body.contains(&format!("--code {code}")),
        "the enrollment command must carry the issued code {code:?}, got:\n{body}"
    );
    assert!(
        body.contains("--pin "),
        "the enrollment command must carry the server fingerprint pin, got:\n{body}"
    );
    assert!(
        main_content(&body).contains("This code works once. It expires in 15 minutes."),
        "the dashboard must state the code's one-use, fifteen-minute lifetime, got:\n{body}"
    );

    let (status, _, second_body) = call(&app, get_with_cookie("/admin", &session)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the dashboard must render again after the setup code was shown, got {status}: {second_body}"
    );
    assert!(
        !second_body.contains(&code),
        "a second dashboard load must not show the issued setup code again, got:\n{second_body}"
    );
    assert!(
        !second_body.contains("korpus-agent enroll --server "),
        "a second dashboard load must not show the issued enrollment command again, got:\n{second_body}"
    );

    let (status, _, _) = call(
        &app,
        post_form("/setup-codes", String::new(), Some(&session)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a setup-code request without a csrf field must be 403"
    );

    let (status, _, _) = call(
        &app,
        post_form(
            "/setup-codes",
            format!("csrf={}", form_encode("not-the-issued-token")),
            Some(&session),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a setup-code request with a mismatched csrf token must be 403"
    );
}

// T-040: signing out requires the session's CSRF token; without it the session
// stays authenticated, and with it the session is ended.
#[tokio::test(flavor = "multi_thread")]
async fn t_040_sign_out_requires_csrf_and_ends_the_session() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;
    let session = sign_in(&app, USERNAME, PASSWORD).await;
    let csrf = csrf_for(&app, &session).await;

    let (status, _, _) = call(&app, post_form("/sign-out", String::new(), Some(&session))).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "signing out without a csrf token must be 403"
    );

    let (status, _, _) = call(&app, get_with_cookie("/admin", &session)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a refused sign-out must leave the session authenticated"
    );

    let (status, headers, _) = call(
        &app,
        post_form(
            "/sign-out",
            format!("csrf={}", form_encode(&csrf)),
            Some(&session),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "signing out with the session's csrf token must redirect"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/sign-in"),
        "signing out must redirect to /sign-in"
    );

    let (status, headers, _) = call(&app, get_with_cookie("/admin", &session)).await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "after sign-out /admin must redirect"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/sign-in"),
        "after sign-out /admin must redirect to /sign-in"
    );
}

// T-021b: revoking a device redirects to the dashboard, marks the device
// Removed, drops the remove control, and records an audit entry.
#[tokio::test(flavor = "multi_thread")]
async fn t_021b_revoke_removes_device_and_audits() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let code = "T021B-CODE";
    issue_token(&store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    let device_id = enroll_device(&app, code, DEVICE_NAME, &keypair).await;

    let session = sign_in(&app, USERNAME, PASSWORD).await;
    let csrf = csrf_for(&app, &session).await;
    let path = format!("/devices/{}/revoke", hex_encode(device_id.as_bytes()));
    let (status, headers, body) = call(
        &app,
        post_form(
            &path,
            format!("csrf={}", form_encode(&csrf)),
            Some(&session),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "revoking a device must redirect, got {status}: {body}"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/admin"),
        "revoking a device must redirect back to the dashboard"
    );

    let (status, _, body) = call(&app, get_with_cookie("/admin", &session)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the dashboard must render after a revocation, got {status}: {body}"
    );
    let content = main_content(&body);
    assert!(
        content.contains(DEVICE_NAME),
        "the removed device must stay listed, got:\n{content}"
    );
    assert!(
        content.contains("Removed"),
        "a revoked device must be shown as Removed, got:\n{content}"
    );
    assert!(
        !content.contains("Remove device"),
        "a removed device must not offer the remove control, got:\n{content}"
    );

    let entries = store
        .audit_entries(household_id())
        .await
        .expect("read the audit trail");
    assert!(
        entries.iter().any(|entry| entry.action == "device_revoked"),
        "revocation must be recorded in the audit trail, got: {entries:?}"
    );
}

// T-017b: an enrolled device that has not scanned or received an update is
// projected as Needs attention, with a last-seen phrase, and drives the
// household status.
#[tokio::test(flavor = "multi_thread")]
async fn t_017b_status_projection_for_unscanned_device() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let code = "T017B-CODE";
    issue_token(&store, code, 900).await;
    let keypair = DeviceKeyPair::from_seed(SEED);
    enroll_device(&app, code, DEVICE_NAME, &keypair).await;

    let session = sign_in(&app, USERNAME, PASSWORD).await;
    let (status, _, body) = call(&app, get_with_cookie("/admin", &session)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated GET /admin must render the dashboard, got {status}: {body}"
    );

    let content = main_content(&body);
    assert!(
        content.contains(DEVICE_NAME),
        "the dashboard must list the enrolled device by name, got:\n{content}"
    );
    assert_eq!(
        cell_text(content, "Status"),
        "Needs attention",
        "a device that has not scanned or been updated needs attention, got:\n{content}"
    );

    let last_seen = cell_text(content, "Last seen");
    assert!(
        !last_seen.is_empty(),
        "the dashboard must show a last-seen phrase, got:\n{content}"
    );
    assert!(
        last_seen
            .chars()
            .any(|character| character.is_ascii_alphabetic()),
        "last seen must be a household phrase rather than a raw timestamp, got {last_seen:?}"
    );

    let header = header_content(content);
    assert!(
        header.contains("Needs attention"),
        "the household status badge must show Needs attention, got:\n{header}"
    );
}
