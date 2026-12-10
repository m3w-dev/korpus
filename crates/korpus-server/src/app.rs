//! The HTTP application: device enrollment and heartbeats plus the
//! administrative sign-in, sign-out, and protected dashboard entry.
//!
//! The device routes are unsigned-session public endpoints: enrollment consumes
//! a setup code, and heartbeats authenticate with an Ed25519 request signature.
//! They are registered outside the admin-protected routes and share the injected
//! [`Clock`] with the dashboard.
//!
//! Sessions are persisted in SQLite by `tower-sessions` and carry the
//! `axum-login` user plus an `authenticated_at` instant. Access to every admin
//! route goes through `FreshAdminSession`, which enforces the absolute
//! twelve-hour lifetime in addition to the sliding inactivity cookie. The clock
//! is injected, so both tests and the production shell share one time source.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, State};
use axum::http::{HeaderMap, StatusCode, request::Parts};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use axum_login::AuthManagerLayerBuilder;
use korpus_crypto::{Signature, decode_public_key, verify_request};
use korpus_domain::fleet::Heartbeat;
use korpus_domain::shared::{Clock, DeviceId, Timestamp};
use korpus_proto::PROTOCOL_VERSION;
use korpus_proto::v1::{
    EnrollmentRequest, EnrollmentResponse, ErrorBody, ErrorCode, HEADER_DEVICE_ID,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, HeartbeatRequest, HeartbeatResponse,
};
use serde::Deserialize;
use time::Duration;
use tower_governor::GovernorLayer;
use tower_governor::governor::GovernorConfigBuilder;
use tower_sessions::cookie::SameSite;
use tower_sessions::{Expiry, Session, SessionManagerLayer};
use tower_sessions_sqlx_store::SqliteStore;

use crate::auth::{AdminBackend, AdminSession, AdminUser, Credentials};
use crate::store::{Store, StoreError};

/// Cookie name used for the administrative session.
const SESSION_COOKIE_NAME: &str = "korpus_session";

/// Session key holding the per-session CSRF token.
const CSRF_KEY: &str = "csrf";

/// Session key holding the instant the user authenticated.
const AUTHENTICATED_AT_KEY: &str = "authenticated_at";

/// Absolute session lifetime: twelve hours.
const ABSOLUTE_SESSION_SECS: i64 = 12 * 60 * 60;

/// How long the browser session cookie survives without activity.
const INACTIVITY_MINUTES: i64 = 30;

/// Maximum accepted difference, in seconds, between the server clock and a
/// signed device timestamp.
///
/// A heartbeat whose timestamp is further than this from the server's injected
/// clock is refused as stale before the store is touched. The binary may expose
/// this value as configuration in a later change.
pub const HEARTBEAT_SKEW_SECS: i64 = 300;

/// Sign-in attempts one peer IP may spend immediately before the governor
/// refuses further requests with `429 Too Many Requests`.
const SIGN_IN_BURST: u32 = 5;

/// Seconds until the sign-in governor refunds one attempt to a peer IP.
const SIGN_IN_REFILL_SECS: u64 = 2;

/// The HTTP method bound into every device request signature.
const SIGNED_METHOD: &str = "POST";

/// The request path bound into every heartbeat signature.
const HEARTBEAT_PATH: &str = "/v1/heartbeat";

/// The production [`Clock`], reading the system clock at the edge.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let seconds = i64::try_from(seconds).unwrap_or(i64::MAX);
        Timestamp::from_secs(seconds)
    }
}

/// A failure while building or serving the application.
#[derive(Debug)]
pub struct AppError {
    message: String,
}

impl AppError {
    /// Wraps `error` with a short description of the failed operation.
    fn new(context: &str, error: impl fmt::Display) -> Self {
        Self {
            message: format!("{context}: {error}"),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
    }
}

/// State shared by the handlers: the store and the injected time source.
#[derive(Clone)]
struct AppState {
    store: Store,
    clock: Arc<dyn Clock>,
}

/// Builds the application router, applying the session-store schema first.
///
/// Every administrative route is protected by `FreshAdminSession`, which
/// combines the `axum-login` session with the absolute expiry check. The
/// sign-in endpoint additionally carries a per-peer-IP governor: it allows a
/// burst of five attempts and then refunds one attempt every two seconds. The
/// governor is attached only to the POST handler, so rendering the sign-in page
/// is never throttled.
///
/// # Errors
///
/// Returns [`AppError`] when the session store schema cannot be migrated or the
/// sign-in governor configuration is invalid.
pub async fn build_router(store: Store, clock: Arc<dyn Clock>) -> Result<axum::Router, AppError> {
    let session_store = SqliteStore::new(store.pool().clone());
    session_store
        .migrate()
        .await
        .map_err(|error| AppError::new("migrating the session store failed", error))?;

    let session_layer = SessionManagerLayer::new(session_store)
        .with_name(SESSION_COOKIE_NAME)
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(SameSite::Strict)
        .with_expiry(Expiry::OnInactivity(Duration::minutes(INACTIVITY_MINUTES)));

    let backend = AdminBackend::new(store.clone(), Arc::clone(&clock));
    let auth_layer = AuthManagerLayerBuilder::new(backend, session_layer).build();
    let state = AppState { store, clock };

    let mut governor_builder = GovernorConfigBuilder::default();
    let governor_config = governor_builder
        .per_second(SIGN_IN_REFILL_SECS)
        .burst_size(SIGN_IN_BURST)
        .finish()
        .ok_or_else(|| {
            AppError::new(
                "building the sign-in governor failed",
                "the burst size and refill period must be non-zero",
            )
        })?;
    let sign_in_routes = post(sign_in)
        .layer(GovernorLayer::<_, _, Body>::new(governor_config))
        .merge(get(sign_in_page));

    Ok(Router::new()
        .route("/v1/enroll", post(enroll))
        .route("/v1/heartbeat", post(heartbeat))
        .route("/sign-in", sign_in_routes)
        .route("/sign-out", post(sign_out))
        .route("/admin", get(admin))
        .layer(auth_layer)
        .with_state(state))
}

/// Enrolls a device by consuming a single-use setup code.
///
/// The request must name the current [`PROTOCOL_VERSION`] and carry a base64
/// Ed25519 public key. Every refusal is an [`ErrorBody`]: unknown, expired, and
/// consumed setup codes are `400`, and a store failure is `500`. A device is
/// created only on success.
async fn enroll(State(state): State<AppState>, body: Bytes) -> Response {
    let request: EnrollmentRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return invalid_request("the enrollment request is not valid JSON"),
    };

    if request.version != PROTOCOL_VERSION {
        return invalid_request("the enrollment request names an unsupported protocol version");
    }

    let public_key = match decode_public_key(&request.public_key) {
        Ok(public_key) => public_key,
        Err(_) => return invalid_request("the device public key is not valid base64 for 32 bytes"),
    };

    let now = state.clock.now();
    match state
        .store
        .enroll_with_token(&request.setup_code, &request.device_name, &public_key, now)
        .await
    {
        Ok(device) => {
            let response = EnrollmentResponse {
                device_id: hex::encode(device.id().as_bytes()),
                household_id: hex::encode(device.household_id().as_bytes()),
                server_time: now.as_secs(),
            };
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(StoreError::TokenUnknown) => error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::TokenUnknown,
            "the enrollment code is unknown",
        ),
        Err(StoreError::TokenExpired) => error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::TokenExpired,
            "the enrollment code has expired",
        ),
        Err(StoreError::TokenAlreadyConsumed) => error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::TokenAlreadyConsumed,
            "the enrollment code has already been used",
        ),
        Err(error) => internal_error(&error),
    }
}

/// Records a signed heartbeat from an enrolled device.
///
/// The `x-korpus-device`, `x-korpus-timestamp`, and `x-korpus-signature`
/// headers are parsed before the store is read. The device must exist and not
/// be revoked, the timestamp must be within [`HEARTBEAT_SKEW_SECS`] of the
/// injected clock, and the signature must cover the exact request body. The
/// heartbeat request must then name the same device as the header; a repeated
/// send time is refused as a replay by the store.
async fn heartbeat(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(device_id_hex) = header_value(&headers, HEADER_DEVICE_ID) else {
        return invalid_request("the device id header is missing or not valid UTF-8");
    };
    let mut device_id_bytes = [0u8; 16];
    if hex::decode_to_slice(device_id_hex, &mut device_id_bytes).is_err() {
        return invalid_request("the device id header must be 16 bytes of hexadecimal");
    }
    let device_id = DeviceId::from_bytes(device_id_bytes);

    let Some(timestamp_text) = header_value(&headers, HEADER_TIMESTAMP) else {
        return invalid_request("the timestamp header is missing or not valid UTF-8");
    };
    let Ok(timestamp) = timestamp_text.parse::<i64>() else {
        return invalid_request("the timestamp header must be a decimal integer");
    };

    let Some(signature_hex) = header_value(&headers, HEADER_SIGNATURE) else {
        return invalid_request("the signature header is missing or not valid UTF-8");
    };
    let mut signature_bytes = [0u8; 64];
    if hex::decode_to_slice(signature_hex, &mut signature_bytes).is_err() {
        return invalid_request("the signature header must be 64 bytes of hexadecimal");
    }
    let signature = Signature::from_bytes(signature_bytes);

    let device = match state.store.find_device(device_id).await {
        Ok(Some(device)) => device,
        Ok(None) => return unauthorized(ErrorCode::UnknownDevice, "the device is unknown"),
        Err(error) => return internal_error(&error),
    };
    if device.is_revoked() {
        return unauthorized(ErrorCode::DeviceRevoked, "the device has been revoked");
    }

    let now = state.clock.now();
    let skew = now.as_secs().saturating_sub(timestamp).saturating_abs();
    if skew > HEARTBEAT_SKEW_SECS {
        return unauthorized(
            ErrorCode::StaleTimestamp,
            "the request timestamp is outside the accepted window",
        );
    }

    let verified = verify_request(
        device.key().as_bytes(),
        SIGNED_METHOD,
        HEARTBEAT_PATH,
        &body,
        timestamp,
        &device_id_bytes,
        &signature,
    );
    if !verified {
        return unauthorized(ErrorCode::Unauthorized, "the request signature is invalid");
    }

    let request: HeartbeatRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return invalid_request("the heartbeat request is not valid JSON"),
    };
    if request.device_id != device_id_hex {
        return invalid_request("the heartbeat names a different device");
    }

    let heartbeat = Heartbeat::new(device_id, Timestamp::from_secs(request.sent_at));
    match state
        .store
        .record_heartbeat(device_id, &heartbeat, now)
        .await
    {
        Ok(_) => (
            StatusCode::OK,
            Json(HeartbeatResponse {
                server_time: now.as_secs(),
            }),
        )
            .into_response(),
        Err(StoreError::HeartbeatOutOfOrder) => unauthorized(
            ErrorCode::ReplayedRequest,
            "the heartbeat is not newer than the last accepted heartbeat",
        ),
        Err(StoreError::DeviceRevoked) => {
            unauthorized(ErrorCode::DeviceRevoked, "the device has been revoked")
        }
        Err(StoreError::DeviceUnknown) => {
            unauthorized(ErrorCode::UnknownDevice, "the device is unknown")
        }
        Err(StoreError::HeartbeatDeviceMismatch) => {
            invalid_request("the heartbeat belongs to a different device")
        }
        Err(error) => internal_error(&error),
    }
}

/// Reads a required header as UTF-8 text, treating a missing or non-ASCII value
/// as absent.
fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Builds a `400 Bad Request` [`ErrorBody`] response.
fn invalid_request(message: &str) -> Response {
    error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, message)
}

/// Builds a `401 Unauthorized` [`ErrorBody`] response.
fn unauthorized(code: ErrorCode, message: &str) -> Response {
    error_response(StatusCode::UNAUTHORIZED, code, message)
}

/// Builds a `500 Internal Server Error` [`ErrorBody`] response without leaking
/// the underlying store detail.
fn internal_error(_error: &StoreError) -> Response {
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::Internal,
        "an internal server error occurred",
    )
}

/// Serializes an [`ErrorBody`] with `status`.
fn error_response(status: StatusCode, code: ErrorCode, message: &str) -> Response {
    let body = ErrorBody {
        code,
        message: message.to_owned(),
    };
    (status, Json(body)).into_response()
}

/// The sign-in form as submitted by the browser.
#[derive(Debug, Deserialize)]
struct SignInForm {
    username: String,
    password: String,
    csrf: Option<String>,
}

/// Renders the sign-in page, establishing the CSRF token in the session.
async fn sign_in_page(session: Session) -> Result<Html<String>, AppError> {
    let csrf = match session
        .get::<String>(CSRF_KEY)
        .await
        .map_err(|error| AppError::new("reading the csrf token failed", error))?
    {
        Some(token) => token,
        None => {
            let token = csrf_token()?;
            session
                .insert(CSRF_KEY, token.clone())
                .await
                .map_err(|error| AppError::new("storing the csrf token failed", error))?;
            token
        }
    };

    Ok(Html(render_sign_in(&csrf)))
}

/// Verifies the CSRF token, authenticates the credentials, and rotates the
/// session.
async fn sign_in(
    State(state): State<AppState>,
    auth_session: AdminSession,
    session: Session,
    Form(form): Form<SignInForm>,
) -> Result<Response, AppError> {
    let expected = session
        .get::<String>(CSRF_KEY)
        .await
        .map_err(|error| AppError::new("reading the csrf token failed", error))?;
    if form.csrf.as_deref() != expected.as_deref() {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let credentials = Credentials {
        username: form.username,
        password: form.password,
    };
    let user = auth_session
        .authenticate(credentials)
        .await
        .map_err(|error| AppError::new("authenticating the administrator failed", error))?;

    let Some(user) = user else {
        return Ok(Redirect::to("/sign-in?error=1").into_response());
    };

    auth_session
        .login(&user)
        .await
        .map_err(|error| AppError::new("starting the session failed", error))?;

    session
        .insert(AUTHENTICATED_AT_KEY, state.clock.now().as_secs())
        .await
        .map_err(|error| AppError::new("recording the authentication instant failed", error))?;

    // The pre-authentication token must not survive the privilege change.
    let csrf = csrf_token()?;
    session
        .insert(CSRF_KEY, csrf)
        .await
        .map_err(|error| AppError::new("rotating the csrf token failed", error))?;

    Ok(Redirect::to("/admin").into_response())
}

/// Ends the session and returns to the sign-in page.
async fn sign_out(auth_session: AdminSession) -> Result<Redirect, AppError> {
    auth_session
        .logout()
        .await
        .map_err(|error| AppError::new("ending the session failed", error))?;
    Ok(Redirect::to("/sign-in"))
}

/// The protected dashboard entry point.
async fn admin(fresh: FreshAdminSession) -> Html<String> {
    let username = escape_html(fresh.user.username());
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>Korpus dashboard</title></head><body><main>\
         <p>Signed in as {username}</p>\
         <form method=\"post\" action=\"/sign-out\">\
         <button type=\"submit\">Sign out</button></form>\
         </main></body></html>"
    ))
}

/// An authenticated administrator whose absolute session lifetime has not
/// elapsed.
struct FreshAdminSession {
    user: AdminUser,
}

impl FromRequestParts<AppState> for FreshAdminSession {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth_session = AdminSession::from_request_parts(parts, state)
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("loading the admin session failed: {error:?}"),
                )
                    .into_response()
            })?;
        let session = Session::from_request_parts(parts, state)
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("loading the session failed: {error:?}"),
                )
                    .into_response()
            })?;

        let Some(user) = auth_session.user().await else {
            return Err(Redirect::to("/sign-in").into_response());
        };

        let now = state.clock.now().as_secs();
        let authenticated_at = session
            .get::<i64>(AUTHENTICATED_AT_KEY)
            .await
            .ok()
            .flatten();
        let fresh = authenticated_at
            .is_some_and(|instant| now.saturating_sub(instant) < ABSOLUTE_SESSION_SECS);
        if !fresh {
            // Drop the stale authentication so a missing or expired timestamp
            // cannot be retried against the same user.
            let _ = auth_session.logout().await;
            return Err(Redirect::to("/sign-in").into_response());
        }

        Ok(Self { user })
    }
}

/// Generates a 256-bit hexadecimal CSRF token.
fn csrf_token() -> Result<String, AppError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| AppError::new("generating a csrf token failed", error))?;
    Ok(hex::encode(bytes))
}

/// Renders the minimal sign-in form.
fn render_sign_in(csrf: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>Sign in</title></head><body><main><h1>Sign in</h1>\
         <form method=\"post\" action=\"/sign-in\">\
         <label>Username <input name=\"username\" autocomplete=\"username\"></label>\
         <label>Password <input type=\"password\" name=\"password\" \
         autocomplete=\"current-password\"></label>\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <button type=\"submit\">Sign in</button>\
         </form></main></body></html>"
    )
}

/// Escapes text for inclusion in HTML element content or quoted attributes.
fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}
