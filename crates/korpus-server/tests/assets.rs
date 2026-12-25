//! Behavioural tests for the C-007 self-hosted asset route.
//!
//! T-065 pins that the router serves each committed runtime asset under
//! `/assets/` without a session, with its exact committed bytes and a sensible
//! media type, while unknown, unserved (`licenses/`, `VENDOR.md`), and
//! traversal paths return 404 without leaking source. T-066 pins that the
//! rendered sign-in and signed-in dashboard pages reference no external URLs
//! and that every `/assets/...` URL they reference resolves to 200 without a
//! session, with the self-hosted stylesheet linked.
//!
//! Every test drives the real router with [`tower::ServiceExt::oneshot`]
//! against a file-backed SQLite store inside a [`TempDir`] and a deterministic
//! [`TestClock`]; the tests never sleep or read the system clock. The tests
//! never use the network: expected asset bytes are read from the committed
//! `assets/` directory at test runtime.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, Response, StatusCode, header};
use korpus_domain::shared::{Clock, HouseholdId, Timestamp};
use korpus_server::app::build_router;
use korpus_server::store::Store;
use password_auth::generate_hash;
use tempfile::TempDir;
use tower::ServiceExt;

/// Fixed instant every test starts from.
const NOW: i64 = 1_000_000;
/// The seeded administrator's username.
const USERNAME: &str = "admin";
/// The seeded administrator's password.
const PASSWORD: &str = "correct horse battery staple";
/// The session cookie the router is contracted to issue.
const SESSION_COOKIE: &str = "korpus_session";

/// Runtime assets the router serves from `/assets/`, with their expected
/// media type. `licenses/` and `VENDOR.md` are deliberately absent.
const SERVED_ASSETS: &[(&str, &str)] = &[
    ("tabler.min.css", "text/css"),
    ("korpus.css", "text/css"),
    ("htmx.min.js", "javascript"),
    ("inter-latin-wght-normal.woff2", "font/woff2"),
    ("icons/alert-triangle.svg", "image/svg+xml"),
    ("icons/device-desktop.svg", "image/svg+xml"),
    ("icons/file-search.svg", "image/svg+xml"),
    ("icons/shield-check.svg", "image/svg+xml"),
];

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn household_id() -> HouseholdId {
    HouseholdId::from_bytes([1u8; 16])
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

/// Reads status, headers, and the raw body bytes out of a response.
async fn read_response_bytes(response: Response<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 24)
        .await
        .expect("read the response body");
    (status, headers, bytes.to_vec())
}

/// Sends `request` through the router and reads the status, headers, and raw
/// body bytes.
async fn call_bytes(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("send the request");
    read_response_bytes(response).await
}

/// Sends `request` through the router and reads the status, headers, and UTF-8
/// body.
async fn call(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let (status, headers, bytes) = call_bytes(app, request).await;
    let body = String::from_utf8(bytes).expect("the response body is UTF-8");
    (status, headers, body)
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

/// Reads the committed bytes for a runtime asset under `assets/`.
fn asset_file_bytes(path: &str) -> Vec<u8> {
    let full = format!("{}/assets/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&full).unwrap_or_else(|error| panic!("read the committed asset {full}: {error}"))
}

/// Asserts the response media type matches the asset's expected kind.
fn assert_content_type(path: &str, expected: &str, content_type: &str) {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    if expected == "javascript" {
        assert!(
            media_type.to_ascii_lowercase().contains("javascript"),
            "GET /assets/{path} must serve a javascript content-type, got {content_type:?}"
        );
    } else {
        assert!(
            media_type.eq_ignore_ascii_case(expected),
            "GET /assets/{path} must serve {expected}, got {content_type:?}"
        );
    }
}

/// Returns the values of every properly bounded `attribute="..."` occurrence
/// in the HTML.
fn attribute_values(html: &str, attribute: &str) -> Vec<String> {
    let marker = format!("{attribute}=\"");
    let mut values = Vec::new();
    let mut offset = 0;
    while let Some(relative) = html[offset..].find(&marker) {
        let start = offset + relative;
        let bounded = html[..start]
            .chars()
            .next_back()
            .is_none_or(|character| character.is_whitespace() || character == '<');
        let value_start = start + marker.len();
        let Some(end_offset) = html[value_start..].find('"') else {
            break;
        };
        let end = value_start + end_offset;
        if bounded {
            values.push(html[value_start..end].to_owned());
        }
        offset = end + 1;
    }
    values
}

/// Returns every `/assets/...` URL referenced by `href` or `src` attributes in
/// the page, sorted and de-duplicated.
fn asset_urls(html: &str) -> Vec<String> {
    let mut urls: Vec<String> = ["href", "src"]
        .into_iter()
        .flat_map(|attribute| attribute_values(html, attribute))
        .filter(|url| url.starts_with("/assets/"))
        .collect();
    urls.sort();
    urls.dedup();
    urls
}

/// Asserts `page` references no external URL and that every `/assets/...` URL
/// it references resolves to 200 without a session, with `korpus.css` linked.
async fn assert_self_hosted_assets(app: &Router, html: &str, page: &str) {
    for attribute in ["href", "src"] {
        for url in attribute_values(html, attribute) {
            let lower = url.to_ascii_lowercase();
            assert!(
                !lower.starts_with("http://") && !lower.starts_with("https://"),
                "{page} must not reference an external URL, found {url:?}"
            );
        }
    }

    let assets = asset_urls(html);
    assert!(
        !assets.is_empty(),
        "{page} must reference at least one self-hosted asset, got:\n{html}"
    );
    assert!(
        assets.iter().any(|url| url == "/assets/korpus.css"),
        "{page} must link the self-hosted /assets/korpus.css stylesheet, got: {assets:?}"
    );

    for asset in assets {
        let (status, _, body) = call_bytes(app, get(&asset)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the asset URL {asset:?} referenced by {page} must load without a session, got {status} with {} bytes",
            body.len()
        );
    }
}

// T-065: every committed runtime asset is served under /assets/ without a
// session, with its exact committed bytes and a sensible content type.
#[tokio::test(flavor = "multi_thread")]
async fn t_065_served_assets_return_committed_bytes_and_content_types() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    for &(path, expected_type) in SERVED_ASSETS {
        let uri = format!("/assets/{path}");
        let (status, headers, body) = call_bytes(&app, get(&uri)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "GET {uri} without a session must return 200, got {status}"
        );

        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_else(|| {
                panic!("GET {uri} must set a content-type header, got headers: {headers:?}")
            });
        assert_content_type(path, expected_type, content_type);

        let expected = asset_file_bytes(path);
        assert!(
            !expected.is_empty(),
            "the committed asset {path} must not be empty"
        );
        assert!(
            body == expected,
            "GET {uri} must serve the committed bytes of assets/{path} ({} bytes), got {} bytes",
            expected.len(),
            body.len()
        );
    }
}

// T-065: unknown assets, unserved repository files, and traversal paths return
// 404 and never leak repository source.
#[tokio::test(flavor = "multi_thread")]
async fn t_065_unknown_and_unserved_asset_paths_return_not_found() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let not_found_paths = [
        "/assets/missing.css",
        "/assets/licenses/Inter-OFL.txt",
        "/assets/licenses/HTMX-0BSD.txt",
        "/assets/licenses/Tabler-MIT.txt",
        "/assets/licenses/Tabler-Icons-MIT.txt",
        "/assets/VENDOR.md",
        "/assets/../src/app.rs",
        "/assets/%2e%2e/Cargo.toml",
    ];

    for uri in not_found_paths {
        let (status, _, body) = call_bytes(&app, get(uri)).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "GET {uri} must be 404; only the runtime assets under /assets/ are served"
        );
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("build_router"),
            "GET {uri} must not leak repository source, got:\n{text}"
        );
        assert!(
            !text.contains("[package]"),
            "GET {uri} must not leak repository source, got:\n{text}"
        );
    }
}

// T-066: the sign-in page (no session) references no external URLs and every
// asset it links loads without a session, with the self-hosted stylesheet.
#[tokio::test(flavor = "multi_thread")]
async fn t_066_sign_in_page_references_only_self_hosted_assets() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let (status, _, html) = call(&app, get("/sign-in")).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GET /sign-in must render without a session, got {status}: {html}"
    );
    assert_self_hosted_assets(&app, &html, "the sign-in page").await;
}

// T-066: the signed-in dashboard references no external URLs and every asset
// it links loads without a session, with the self-hosted stylesheet.
#[tokio::test(flavor = "multi_thread")]
async fn t_066_dashboard_page_references_only_self_hosted_assets() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;
    let session = sign_in(&app, USERNAME, PASSWORD).await;

    let (status, _, html) = call(&app, get_with_cookie("/admin", &session)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated GET /admin must render the dashboard, got {status}: {html}"
    );
    assert_self_hosted_assets(&app, &html, "the dashboard page").await;
}
