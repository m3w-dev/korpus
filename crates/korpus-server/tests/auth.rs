//! Behavioural tests for the C-005a admin authentication layer.
//!
//! Every test drives the real router with [`tower::ServiceExt::oneshot`] against
//! a file-backed SQLite store inside a [`TempDir`]. Time is supplied by
//! [`TestClock`]; the tests never sleep or read the system clock. Session
//! cookies are read from `Set-Cookie` and replayed on the `Cookie` header, so
//! the tests observe the same credentials a browser would.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, Response, StatusCode, header};
use axum_login::AuthnBackend;
use korpus_domain::shared::{Clock, HouseholdId, Timestamp};
use korpus_server::app::{SystemClock, build_router};
use korpus_server::auth::{AdminBackend, Credentials, LOCKOUT_SECS, MAX_FAILED_SIGN_INS};
use korpus_server::store::{Store, StoreError, UserRecord};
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
/// Absolute session lifetime: twelve hours.
const TWELVE_HOURS: i64 = 12 * 60 * 60;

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

    fn advance(&self, secs: i64) {
        self.now.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        ts(self.now.load(Ordering::SeqCst))
    }
}

/// Compile-time proof that `C` satisfies the injected-time port.
fn assert_clock<C: Clock>() {}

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
async fn seed_admin(store: &Store) -> Result<(), StoreError> {
    store.ensure_household(household_id(), ts(NOW)).await?;
    store
        .set_admin_password(household_id(), USERNAME, &generate_hash(PASSWORD), ts(NOW))
        .await
}

async fn seeded_store(dir: &TempDir) -> Store {
    let store = open_store(dir).await;
    seed_admin(&store).await.expect("seed the admin account");
    store
}

/// Builds the application under test, injecting the test clock.
///
/// The session store is awaited rather than driven by an internal runtime, so
/// router construction is asynchronous.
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

/// Inserts the peer address that `ConnectInfo`-based middleware (the per-IP
/// sign-in rate limiter) reads, standing in for the address a real socket
/// supplies.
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

fn location(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// Returns the complete `Set-Cookie` header that issues the session cookie.
///
/// When a response carries more than one `Set-Cookie` for the session (for
/// example an expiry followed by a rotation), the last one wins, matching how
/// a browser applies repeated cookies for the same name.
fn session_set_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| {
            let cookie = value.to_str().ok()?;
            let name = cookie.split('=').next().unwrap_or_default().trim();
            (name == SESSION_COOKIE).then(|| cookie.to_owned())
        })
        .next_back()
}

/// Returns only the session cookie's value, suitable for replay.
fn session_cookie(headers: &HeaderMap) -> Option<String> {
    let cookie = session_set_cookie(headers)?;
    let pair = cookie.split(';').next().unwrap_or(&cookie);
    let (_, value) = pair.split_once('=')?;
    Some(value.trim().to_owned())
}

/// Extracts the CSRF token from the sign-in form's hidden input.
///
/// The value is read from the same tag as `name="csrf"`, so the attribute order
/// (name/value) does not matter.
fn extract_csrf(html: &str) -> String {
    let name = html
        .find("name=\"csrf\"")
        .expect("the sign-in page must contain a csrf field");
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
/// established (the session that holds the token).
async fn sign_in_page(app: &Router) -> (String, Option<String>) {
    let response = app
        .clone()
        .oneshot(get("/sign-in"))
        .await
        .expect("request GET /sign-in");
    let (status, headers, html) = read_response(response).await;
    assert_eq!(status, StatusCode::OK, "GET /sign-in must succeed");
    assert!(
        html.contains("name=\"username\""),
        "the sign-in form must offer a username field"
    );
    assert!(
        html.contains("name=\"password\""),
        "the sign-in form must offer a password field"
    );
    let csrf = extract_csrf(&html);
    assert!(!csrf.is_empty(), "the csrf token must not be empty");
    (csrf, session_cookie(&headers))
}

/// Signs in through the browser flow and returns the authenticated session
/// cookie value.
async fn sign_in(app: &Router, username: &str, password: &str) -> String {
    let (csrf, pre) = sign_in_page(app).await;
    let pre = pre.expect("GET /sign-in must establish the session holding the csrf token");
    let response = app
        .clone()
        .oneshot(post_sign_in(username, password, &csrf, Some(&pre)))
        .await
        .expect("submit the sign-in form");
    let (status, headers, _) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "a valid sign-in must redirect"
    );
    session_cookie(&headers).expect("a valid sign-in must issue korpus_session")
}

// T-030: a valid sign-in issues a hardened session cookie that authenticates
// /admin, and a wrong password does not authenticate.
#[tokio::test(flavor = "multi_thread")]
async fn t_030_sign_in_success_and_wrong_password() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let (csrf, pre) = sign_in_page(&app).await;
    let pre = pre.expect("GET /sign-in must establish the session holding the csrf token");

    let response = app
        .clone()
        .oneshot(post_sign_in(USERNAME, PASSWORD, &csrf, Some(&pre)))
        .await
        .expect("submit valid credentials");
    let (status, headers, _) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "a valid sign-in must be a 303 redirect"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/admin"),
        "a valid sign-in must redirect to /admin"
    );

    let set_cookie =
        session_set_cookie(&headers).expect("a valid sign-in must set the korpus_session cookie");
    let lowered = set_cookie.to_ascii_lowercase();
    assert!(
        lowered.contains("httponly"),
        "the session cookie must be HttpOnly: {set_cookie}"
    );
    assert!(
        lowered.contains("secure"),
        "the session cookie must be Secure: {set_cookie}"
    );
    assert!(
        lowered.contains("samesite=strict"),
        "the session cookie must be SameSite=Strict: {set_cookie}"
    );

    let session = session_cookie(&headers).expect("the session cookie must carry a value");

    let response = app
        .clone()
        .oneshot(get_with_cookie("/admin", &session))
        .await
        .expect("request GET /admin");
    let (status, _, body) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated /admin request must succeed"
    );
    assert!(
        body.contains("Devices"),
        "the dashboard must render the Devices page, got: {body}"
    );
    assert!(
        !body.contains("Signed in as"),
        "the dashboard must not show the retired sign-in phrase, got: {body}"
    );

    let (csrf, pre) = sign_in_page(&app).await;
    let pre = pre.expect("the second sign-in page must also establish a session");
    let response = app
        .clone()
        .oneshot(post_sign_in(USERNAME, "wrong password", &csrf, Some(&pre)))
        .await
        .expect("submit a wrong password");
    let (status, headers, _) = read_response(response).await;
    let redirected_to_sign_in = status == StatusCode::SEE_OTHER
        && location(&headers).is_some_and(|location| location.starts_with("/sign-in"));
    assert!(
        status == StatusCode::UNAUTHORIZED || redirected_to_sign_in,
        "wrong credentials must be refused with 401 or a redirect to /sign-in, got {status}"
    );
}

// T-020a: an unauthenticated dashboard request is redirected to sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn t_020a_admin_requires_authentication() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let response = app
        .oneshot(get("/admin"))
        .await
        .expect("request GET /admin without a cookie");
    let (status, headers, _) = read_response(response).await;

    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "an unauthenticated /admin request must redirect"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/sign-in"),
        "an unauthenticated /admin request must redirect to /sign-in"
    );
}

// T-020b: sign-in rejects a missing or mismatched CSRF token with 403.
#[tokio::test(flavor = "multi_thread")]
async fn t_020b_sign_in_requires_csrf() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let (csrf, pre) = sign_in_page(&app).await;

    let missing = format!(
        "username={}&password={}",
        form_encode(USERNAME),
        form_encode(PASSWORD)
    );
    let response = app
        .clone()
        .oneshot(post_form("/sign-in", missing, pre.as_deref()))
        .await
        .expect("submit a form without csrf");
    let (status, _, _) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a sign-in attempt without a csrf field must be 403"
    );

    let wrong = post_sign_in(USERNAME, PASSWORD, "not-the-issued-token", pre.as_deref());
    let response = app
        .oneshot(wrong)
        .await
        .expect("submit a form with the wrong csrf");
    let (status, _, _) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a sign-in attempt with a mismatched csrf token must be 403 (issued token: {csrf})"
    );
}

// T-025: signing in rotates the session identifier.
#[tokio::test(flavor = "multi_thread")]
async fn t_025_sign_in_rotates_the_session() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let (csrf, pre) = sign_in_page(&app).await;
    let first = pre.expect("GET /sign-in must issue a pre-authentication session cookie");

    let response = app
        .oneshot(post_sign_in(USERNAME, PASSWORD, &csrf, Some(&first)))
        .await
        .expect("submit valid credentials");
    let (status, headers, _) = read_response(response).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let second = session_cookie(&headers).expect("the sign-in response must issue a session");
    assert_ne!(
        first, second,
        "signing in must replace the pre-authentication session id"
    );
}

// T-026: changing the stored password invalidates existing sessions.
#[tokio::test(flavor = "multi_thread")]
async fn t_026_password_change_invalidates_sessions() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let session = sign_in(&app, USERNAME, PASSWORD).await;

    store
        .set_admin_password(
            household_id(),
            USERNAME,
            &generate_hash("a completely different password"),
            ts(NOW + 1),
        )
        .await
        .expect("change the admin password");

    let response = app
        .oneshot(get_with_cookie("/admin", &session))
        .await
        .expect("request GET /admin with the stale session");
    let (status, headers, _) = read_response(response).await;

    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "a session created before a password change must be invalid"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/sign-in"),
        "the invalidated session must be redirected to /sign-in"
    );
}

// T-027: five failed attempts lock the account, a correct password is refused
// while locked, unknown usernames fail identically, and the lock expires.
#[tokio::test(flavor = "multi_thread")]
async fn t_027_lockout_and_no_user_enumeration() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let concrete: Arc<TestClock> = Arc::clone(&clock);
    let injected: Arc<dyn Clock> = concrete;
    let backend = AdminBackend::new(store.clone(), injected);

    assert_eq!(
        MAX_FAILED_SIGN_INS, 5,
        "the contract locks after five failures"
    );
    assert_eq!(LOCKOUT_SECS, 900, "the lockout lasts fifteen minutes");

    let wrong = || Credentials {
        username: USERNAME.to_owned(),
        password: "wrong password".to_owned(),
    };
    let correct = || Credentials {
        username: USERNAME.to_owned(),
        password: PASSWORD.to_owned(),
    };

    for attempt in 1..=MAX_FAILED_SIGN_INS {
        let result = backend
            .authenticate(wrong())
            .await
            .expect("a failed sign-in must not surface an error");
        assert!(
            result.is_none(),
            "wrong password attempt {attempt} must not authenticate"
        );
    }

    let locked = backend
        .authenticate(correct())
        .await
        .expect("a lockout must not surface an error");
    assert!(
        locked.is_none(),
        "the correct password must be refused while the account is locked"
    );
    assert!(
        store
            .is_locked(USERNAME, ts(NOW + 1))
            .await
            .expect("read the lock state"),
        "five failures must lock the account"
    );

    let unknown = backend
        .authenticate(Credentials {
            username: "nobody".to_owned(),
            password: PASSWORD.to_owned(),
        })
        .await
        .expect("an unknown username must not surface an error");
    assert!(
        unknown.is_none(),
        "an unknown username must not authenticate or reveal existence"
    );

    clock.advance(LOCKOUT_SECS + 1);
    let unlocked = backend
        .authenticate(correct())
        .await
        .expect("an expired lockout must not surface an error");
    assert!(
        unlocked.is_some(),
        "the correct password must work once the lockout has elapsed"
    );
}

// T-027b: once a lockout expires, the next wrong password starts a fresh
// failure count and does not immediately re-lock the account; the correct
// password then succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn t_027b_expired_lockout_does_not_relock_on_first_failure() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let concrete: Arc<TestClock> = Arc::clone(&clock);
    let injected: Arc<dyn Clock> = concrete;
    let backend = AdminBackend::new(store.clone(), injected);

    let wrong = || Credentials {
        username: USERNAME.to_owned(),
        password: "wrong password".to_owned(),
    };
    let correct = || Credentials {
        username: USERNAME.to_owned(),
        password: PASSWORD.to_owned(),
    };

    for attempt in 1..=MAX_FAILED_SIGN_INS {
        let result = backend
            .authenticate(wrong())
            .await
            .expect("a failed sign-in must not surface an error");
        assert!(
            result.is_none(),
            "wrong password attempt {attempt} must not authenticate"
        );
    }
    assert!(
        store
            .is_locked(USERNAME, ts(NOW))
            .await
            .expect("read the lock state"),
        "five failures must lock the account"
    );

    clock.advance(LOCKOUT_SECS + 1);
    assert!(
        !store
            .is_locked(USERNAME, ts(NOW + LOCKOUT_SECS + 1))
            .await
            .expect("read the expired lock state"),
        "the lockout must expire after fifteen minutes"
    );

    let after_expiry = backend
        .authenticate(wrong())
        .await
        .expect("a post-expiry failure must not surface an error");
    assert!(
        after_expiry.is_none(),
        "a wrong password after lock expiry must not authenticate"
    );
    assert!(
        !store
            .is_locked(USERNAME, ts(NOW + LOCKOUT_SECS + 1))
            .await
            .expect("read the lock state after one failure"),
        "one wrong attempt after the lock has expired must not immediately re-lock the account"
    );
    let record = store
        .find_user_by_username(USERNAME)
        .await
        .expect("find the admin")
        .expect("the admin exists");
    assert_eq!(
        record.failed_attempts, 1,
        "an expired lockout must reset the failure counter before counting the new failure"
    );

    let success = backend
        .authenticate(correct())
        .await
        .expect("a valid sign-in must not surface an error");
    assert!(
        success.is_some(),
        "the correct password must succeed after one post-expiry failure"
    );
}

// T-039: a locked-out admin and an unknown username both redirect to the
// generic sign-in error, never revealing that the account exists or is locked.
#[tokio::test(flavor = "multi_thread")]
async fn t_039_sign_in_redirect_does_not_reveal_lockout() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;
    let concrete: Arc<TestClock> = Arc::clone(&clock);
    let injected: Arc<dyn Clock> = concrete;
    let backend = AdminBackend::new(store.clone(), injected);

    for attempt in 1..=MAX_FAILED_SIGN_INS {
        let result = backend
            .authenticate(Credentials {
                username: USERNAME.to_owned(),
                password: "wrong password".to_owned(),
            })
            .await
            .expect("a failed sign-in must not surface an error");
        assert!(
            result.is_none(),
            "wrong password attempt {attempt} must not authenticate"
        );
    }
    assert!(
        store
            .is_locked(USERNAME, ts(NOW))
            .await
            .expect("read the lock state"),
        "five failures must lock the known admin"
    );

    let (csrf, pre) = sign_in_page(&app).await;
    let pre = pre.expect("GET /sign-in must establish a session");
    let response = app
        .clone()
        .oneshot(post_sign_in(USERNAME, PASSWORD, &csrf, Some(&pre)))
        .await
        .expect("submit the locked admin's correct password");
    let (status, headers, _) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "a locked-out sign-in must redirect"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/sign-in?error=1"),
        "a locked-out sign-in must redirect to the generic sign-in error"
    );
    assert_ne!(
        location(&headers).as_deref(),
        Some("/sign-in?error=locked"),
        "the sign-in redirect must never reveal lockout state"
    );

    let (csrf, pre) = sign_in_page(&app).await;
    let pre = pre.expect("GET /sign-in must establish a session for the unknown username");
    let response = app
        .clone()
        .oneshot(post_sign_in("nobody", PASSWORD, &csrf, Some(&pre)))
        .await
        .expect("submit an unknown username");
    let (status, headers, _) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "an unknown username sign-in must redirect"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/sign-in?error=1"),
        "an unknown username must redirect to the same generic sign-in error"
    );
}

// T-028: the store persists only the Argon2 PHC string and returns it verbatim.
#[tokio::test(flavor = "multi_thread")]
async fn t_028_password_hash_is_stored_at_rest() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;

    let hash = generate_hash(PASSWORD);
    store
        .set_admin_password(household_id(), USERNAME, &hash, ts(NOW))
        .await
        .expect("store the admin password hash");

    let record: UserRecord = store
        .find_user_by_username(USERNAME)
        .await
        .expect("find the admin")
        .expect("the admin exists");
    assert_eq!(record.username, USERNAME);
    assert_eq!(
        record.password_hash, hash,
        "the PHC string must be stored as-is"
    );
    assert!(
        record.password_hash.starts_with("$argon2"),
        "the stored password must be an Argon2 PHC string, got {}",
        record.password_hash
    );
    assert_ne!(
        record.password_hash, PASSWORD,
        "the plaintext password must never be stored"
    );

    let by_id: UserRecord = store
        .find_user_by_id(record.id)
        .await
        .expect("find the admin by id")
        .expect("the admin exists by id");
    assert_eq!(
        by_id.password_hash, hash,
        "both lookups must return the same stored hash"
    );
}

// T-036: the session expires absolutely twelve hours after authentication.
#[tokio::test(flavor = "multi_thread")]
async fn t_036_session_has_an_absolute_expiry() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = seeded_store(&dir).await;
    let clock = Arc::new(TestClock::new(NOW));
    assert_clock::<SystemClock>();
    let app = build_app(&store, &clock).await;

    let session = sign_in(&app, USERNAME, PASSWORD).await;

    clock.advance(TWELVE_HOURS - 60);
    let response = app
        .clone()
        .oneshot(get_with_cookie("/admin", &session))
        .await
        .expect("request GET /admin at 11h59m");
    let (status, _, body) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a session younger than twelve hours must still authenticate, got: {body}"
    );

    clock.advance(60);
    let response = app
        .oneshot(get_with_cookie("/admin", &session))
        .await
        .expect("request GET /admin at 12h");
    let (status, headers, _) = read_response(response).await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "a session exactly twelve hours old must be refused"
    );
    assert_eq!(
        location(&headers).as_deref(),
        Some("/sign-in"),
        "the expired session must be redirected to /sign-in"
    );
}
