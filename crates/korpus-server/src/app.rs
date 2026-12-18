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

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use askama::Template;
use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, request::Parts};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use axum_login::AuthManagerLayerBuilder;
use korpus_crypto::{Signature, decode_public_key, verify_request};
use korpus_domain::fleet::{Device, Heartbeat};
use korpus_domain::shared::{Clock, DeviceId, HouseholdId, Timestamp};
use korpus_domain::telemetry::{
    DeviceSnapshot, DeviceStatus, HouseholdStatus, StatusThresholds, device_status,
    household_status,
};
use korpus_proto::PROTOCOL_VERSION;
use korpus_proto::v1::{
    EnrollmentRequest, EnrollmentResponse, ErrorBody, ErrorCode, HEADER_DEVICE_ID,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, HEARTBEAT_PATH, HeartbeatRequest, HeartbeatResponse,
    SIGNED_METHOD,
};
use serde::Deserialize;
use time::Duration;
use tower_governor::GovernorLayer;
use tower_governor::governor::GovernorConfigBuilder;
use tower_sessions::cookie::SameSite;
use tower_sessions::{ExpiredDeletion, Expiry, Session, SessionManagerLayer};
use tower_sessions_sqlx_store::SqliteStore;

use crate::auth::{AdminBackend, AdminSession, AdminUser, Credentials};
use crate::dashboard::{DashboardView, DeviceCounts, DeviceRow, SignInView};
use crate::store::{Store, StoreError};

/// Cookie name used for the administrative session.
const SESSION_COOKIE_NAME: &str = "korpus_session";

/// Session key holding the per-session CSRF token.
const CSRF_KEY: &str = "csrf";

/// Session key holding a one-shot message for the dashboard.
const FLASH_KEY: &str = "flash";

/// Session key holding the nonce for a newly issued setup code shown once on
/// the dashboard.
const ISSUED_CODE_NONCE_KEY: &str = "issued_code_nonce";

/// How long a setup code stays valid, in seconds.
const SETUP_CODE_TTL_SECS: i64 = 900;

/// Characters in a setup code.
const SETUP_CODE_LEN: usize = 10;

/// Unambiguous alphabet for setup codes: Crockford base32, without `I`, `L`,
/// `O`, or `U`.
const SETUP_CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Session key holding the instant the user authenticated.
const AUTHENTICATED_AT_KEY: &str = "authenticated_at";

/// Absolute session lifetime: twelve hours.
const ABSOLUTE_SESSION_SECS: i64 = 12 * 60 * 60;

/// How long the browser session cookie survives without activity.
const INACTIVITY_MINUTES: i64 = 30;

/// Default maximum accepted difference, in seconds, between the server clock
/// and a signed device timestamp.
///
/// A heartbeat whose timestamp is further than this from the server's injected
/// clock is refused as stale before the store is touched. The server binary may
/// override this default through configuration.
pub const HEARTBEAT_SKEW_SECS: i64 = 300;

/// Sign-in attempts one peer IP may spend immediately before the governor
/// refuses further requests with `429 Too Many Requests`.
const SIGN_IN_BURST: u32 = 5;

/// Seconds until the sign-in governor refunds one attempt to a peer IP.
const SIGN_IN_REFILL_SECS: u64 = 2;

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
        eprintln!("{}", self.message);
        (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
    }
}

/// A setup code held in memory until its one-time dashboard display.
#[derive(Debug, Clone)]
struct IssuedCode {
    code: String,
    expires_at: Timestamp,
}

/// State shared by the handlers: the store, the injected time source, and the
/// household-facing details the dashboard renders.
#[derive(Clone)]
struct AppState {
    store: Store,
    clock: Arc<dyn Clock>,
    household_id: HouseholdId,
    server_address: String,
    server_fingerprint: String,
    heartbeat_skew_secs: i64,
    issued_codes: Arc<Mutex<HashMap<String, IssuedCode>>>,
}

/// Resolves the public base URL agents should use to reach the server.
///
/// An explicit `public_url` wins when it starts with `https://` and names a
/// host without whitespace; surrounding whitespace and trailing slashes are
/// removed. Binding to an unspecified address (`0.0.0.0` or `::`) without one
/// is refused because agents cannot infer a reachable host.
///
/// # Errors
///
/// Returns [`AppError`] when an explicit public URL is not an `https://` URL
/// with a host, or when the bind address is unspecified and no public URL was
/// supplied.
pub fn resolve_public_url(bind: SocketAddr, public_url: Option<&str>) -> Result<String, AppError> {
    if let Some(public_url) = public_url {
        let trimmed = public_url.trim().trim_end_matches('/');
        let Some(rest) = trimmed.strip_prefix("https://") else {
            return Err(AppError::new(
                "resolving the public URL failed",
                "the public URL must start with https://",
            ));
        };
        if rest.is_empty() || trimmed.chars().any(char::is_whitespace) {
            return Err(AppError::new(
                "resolving the public URL failed",
                "the public URL must name a host without whitespace",
            ));
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host = if let Some(bracketed) = host_port.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            return Err(AppError::new(
                "resolving the public URL failed",
                "the public URL must name a host",
            ));
        }
        return Ok(trimmed.to_owned());
    }

    if bind.ip().is_unspecified() {
        return Err(AppError::new(
            "resolving the public URL failed",
            "the bind address is unspecified; --public-url is required",
        ));
    }

    Ok(format!("https://{bind}"))
}

/// Builds the application router with the supplied household details and
/// heartbeat skew.
///
/// This is the general constructor used by the executable, which knows the
/// listener address and the pinned certificate fingerprint. The convenience
/// [`build_router`] delegates here with those values left empty and the default
/// [`HEARTBEAT_SKEW_SECS`], which is what tests need. `heartbeat_skew_secs` is
/// the maximum accepted difference, in seconds, between the server clock and a
/// signed device timestamp.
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
/// Returns [`AppError`] when `heartbeat_skew_secs` is negative, the household
/// cannot be resolved, the session store schema cannot be migrated, or the
/// sign-in governor configuration is invalid.
pub async fn build_router_with_info(
    store: Store,
    clock: Arc<dyn Clock>,
    server_address: String,
    server_fingerprint: String,
    heartbeat_skew_secs: i64,
) -> Result<axum::Router, AppError> {
    if heartbeat_skew_secs < 0 {
        return Err(AppError::new(
            "configuring the heartbeat skew failed",
            "the heartbeat skew must be non-negative",
        ));
    }

    let household_id = store
        .default_household(clock.now())
        .await
        .map_err(|error| AppError::new("resolving the household failed", error))?;

    let session_store = SqliteStore::new(store.pool().clone());
    session_store
        .migrate()
        .await
        .map_err(|error| AppError::new("migrating the session store failed", error))?;

    let sweeper_store = session_store.clone();
    let _sweeper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(error) = sweeper_store.delete_expired().await {
                eprintln!("deleting expired sessions failed: {error}");
            }
        }
    });

    let session_layer = SessionManagerLayer::new(session_store)
        .with_name(SESSION_COOKIE_NAME)
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(SameSite::Strict)
        .with_expiry(Expiry::OnInactivity(Duration::minutes(INACTIVITY_MINUTES)));

    let backend = AdminBackend::new(store.clone(), Arc::clone(&clock));
    let auth_layer = AuthManagerLayerBuilder::new(backend, session_layer).build();
    let state = AppState {
        store,
        clock,
        household_id,
        server_address,
        server_fingerprint,
        heartbeat_skew_secs,
        issued_codes: Arc::new(Mutex::new(HashMap::new())),
    };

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
        .route(HEARTBEAT_PATH, post(heartbeat))
        .route("/sign-in", sign_in_routes)
        .route("/sign-out", post(sign_out))
        .route("/admin", get(admin))
        .route("/setup-codes", post(create_setup_code))
        .route("/devices/{id}/revoke", post(revoke_device_route))
        .layer(auth_layer)
        .with_state(state))
}

/// Builds the application router, applying the session-store schema first.
///
/// This convenience wrapper is what tests and embedders use; it delegates to
/// [`build_router_with_info`] with empty server details.
///
/// # Errors
///
/// Returns [`AppError`] when the household cannot be resolved, the session store
/// schema cannot be migrated, or the sign-in governor configuration is invalid.
pub async fn build_router(store: Store, clock: Arc<dyn Clock>) -> Result<axum::Router, AppError> {
    build_router_with_info(
        store,
        clock,
        String::new(),
        String::new(),
        HEARTBEAT_SKEW_SECS,
    )
    .await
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

    let device_name = request.device_name.trim();
    if device_name.is_empty() {
        return invalid_request("the device name must not be empty");
    }
    if device_name.chars().count() > 64 {
        return invalid_request("the device name must be at most 64 characters");
    }
    if device_name.chars().any(char::is_control) {
        return invalid_request("the device name must not contain control characters");
    }

    let public_key = match decode_public_key(&request.public_key) {
        Ok(public_key) => public_key,
        Err(_) => return invalid_request("the device public key is not valid base64 for 32 bytes"),
    };

    let now = state.clock.now();
    match state
        .store
        .enroll_with_token(&request.setup_code, device_name, &public_key, now)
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
/// be revoked, the timestamp must be within the configured heartbeat skew of
/// the injected clock, and the signature must cover the exact request body. The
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
    if skew > state.heartbeat_skew_secs {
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

    let mut request_device_id_bytes = [0u8; 16];
    if hex::decode_to_slice(&request.device_id, &mut request_device_id_bytes).is_err() {
        return invalid_request("the heartbeat device id must be 16 bytes of hexadecimal");
    }
    if request_device_id_bytes != device_id_bytes {
        return invalid_request("the heartbeat names a different device");
    }

    let body_skew = now
        .as_secs()
        .saturating_sub(request.sent_at)
        .saturating_abs();
    if body_skew > state.heartbeat_skew_secs {
        return unauthorized(
            ErrorCode::StaleTimestamp,
            "the request timestamp is outside the accepted window",
        );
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
fn internal_error(error: &StoreError) -> Response {
    eprintln!("internal server error: {error}");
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

/// A form whose only field is the session's CSRF token.
#[derive(Debug, Deserialize)]
struct CsrfForm {
    csrf: Option<String>,
}

/// The optional error code carried by the sign-in page's query string.
#[derive(Debug, Deserialize)]
struct SignInQuery {
    error: Option<String>,
}

/// Renders the sign-in page, establishing the CSRF token in the session.
async fn sign_in_page(
    session: Session,
    Query(query): Query<SignInQuery>,
) -> Result<Html<String>, AppError> {
    let csrf_token = session_csrf(&session).await?;
    let error = match query.error.as_deref() {
        Some("1") => Some("That username or password didn't work.".to_owned()),
        _ => None,
    };
    let view = SignInView { csrf_token, error };
    render(&view)
}

/// Verifies the CSRF token, authenticates the credentials, and rotates the
/// session.
async fn sign_in(
    State(state): State<AppState>,
    auth_session: AdminSession,
    session: Session,
    Form(form): Form<SignInForm>,
) -> Result<Response, AppError> {
    if !csrf_matches(&session, form.csrf.as_deref()).await? {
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
async fn sign_out(
    State(state): State<AppState>,
    auth_session: AdminSession,
    session: Session,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    if !csrf_matches(&session, form.csrf.as_deref()).await? {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let nonce = session
        .get::<String>(ISSUED_CODE_NONCE_KEY)
        .await
        .map_err(|error| AppError::new("reading the issued setup code nonce failed", error))?;
    if let Some(nonce) = nonce {
        state
            .issued_codes
            .lock()
            .map_err(|_| {
                AppError::new(
                    "discarding the issued setup code failed",
                    "the issued setup code lock is poisoned",
                )
            })?
            .remove(&nonce);
    }

    auth_session
        .logout()
        .await
        .map_err(|error| AppError::new("ending the session failed", error))?;
    Ok(Redirect::to("/sign-in").into_response())
}

/// The protected dashboard entry point.
async fn admin(
    State(state): State<AppState>,
    _fresh: FreshAdminSession,
    session: Session,
) -> Result<Response, AppError> {
    let nonce = session
        .remove::<String>(ISSUED_CODE_NONCE_KEY)
        .await
        .map_err(|error| AppError::new("reading the issued setup code nonce failed", error))?;
    let issued_code = match nonce {
        Some(nonce) => {
            let now = state.clock.now();
            let mut issued_codes = state.issued_codes.lock().map_err(|_| {
                AppError::new(
                    "reading the issued setup code failed",
                    "the issued setup code lock is poisoned",
                )
            })?;
            match issued_codes.remove(&nonce) {
                Some(issued) if issued.expires_at.as_secs() > now.as_secs() => Some(issued.code),
                _ => None,
            }
        }
        None => None,
    };
    render_dashboard(&state, &session, issued_code).await
}

/// Issues a single-use setup code and shows it once on the dashboard.
async fn create_setup_code(
    State(state): State<AppState>,
    fresh: FreshAdminSession,
    session: Session,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    if !csrf_matches(&session, form.csrf.as_deref()).await? {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let code = generate_setup_code()?;
    let now = state.clock.now();
    state
        .store
        .issue_enrollment_token(
            state.household_id,
            &code,
            now,
            SETUP_CODE_TTL_SECS,
            fresh.user.username(),
        )
        .await
        .map_err(|error| AppError::new("issuing the setup code failed", error))?;

    let nonce = csrf_token()?;
    let expires_at = Timestamp::from_secs(now.as_secs().saturating_add(SETUP_CODE_TTL_SECS));
    {
        let mut issued_codes = state.issued_codes.lock().map_err(|_| {
            AppError::new(
                "storing the issued setup code failed",
                "the issued setup code lock is poisoned",
            )
        })?;
        issued_codes.retain(|_, issued| issued.expires_at.as_secs() > now.as_secs());
        issued_codes.insert(nonce.clone(), IssuedCode { code, expires_at });
    }

    session
        .insert(ISSUED_CODE_NONCE_KEY, nonce)
        .await
        .map_err(|error| AppError::new("storing the issued setup code failed", error))?;
    Ok(Redirect::to("/admin").into_response())
}

/// Revokes a device, records a flash message, and returns to the dashboard.
async fn revoke_device_route(
    State(state): State<AppState>,
    fresh: FreshAdminSession,
    session: Session,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    if !csrf_matches(&session, form.csrf.as_deref()).await? {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let Some(device_id) = parse_device_id(&id) else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };

    match state
        .store
        .revoke_device(
            state.household_id,
            device_id,
            state.clock.now(),
            fresh.user.username(),
        )
        .await
    {
        Ok(_) => {
            session
                .insert(FLASH_KEY, "Device removed.")
                .await
                .map_err(|error| AppError::new("storing the flash message failed", error))?;
            Ok(Redirect::to("/admin").into_response())
        }
        Err(StoreError::DeviceUnknown) => Ok(StatusCode::NOT_FOUND.into_response()),
        Err(error) => Err(AppError::new("revoking the device failed", error)),
    }
}

/// Loads the household's devices and renders the dashboard.
async fn render_dashboard(
    state: &AppState,
    session: &Session,
    issued_code: Option<String>,
) -> Result<Response, AppError> {
    let now = state.clock.now();
    let devices = state
        .store
        .list_devices(state.household_id)
        .await
        .map_err(|error| AppError::new("listing the household devices failed", error))?;

    let thresholds = StatusThresholds::default();
    let snapshots: Vec<DeviceSnapshot> = devices.iter().map(snapshot_of).collect();
    let household_status = household_status(&snapshots, now, &thresholds)
        .map(household_phrase)
        .unwrap_or_default()
        .to_owned();

    let mut device_counts = DeviceCounts::default();
    let mut rows = Vec::with_capacity(devices.len());
    for device in &devices {
        let snapshot = snapshot_of(device);
        let status = device_status(&snapshot, now, &thresholds);
        match status {
            Some(DeviceStatus::Protected) => device_counts.protected += 1,
            Some(DeviceStatus::NeedsAttention) => device_counts.needs_attention += 1,
            Some(DeviceStatus::ActionNeeded) => device_counts.action_needed += 1,
            None => {}
        }

        let is_removed = device.is_revoked();
        rows.push(DeviceRow {
            name: device.name().to_owned(),
            status_phrase: status.map_or("Removed", device_phrase).to_owned(),
            last_seen_phrase: last_seen_phrase(device.last_seen_at(), now),
            is_removed,
            revoke_action: (!is_removed)
                .then(|| format!("/devices/{}/revoke", hex::encode(device.id().as_bytes()))),
        });
    }

    let csrf_token = session_csrf(session).await?;
    let flash = session
        .remove::<String>(FLASH_KEY)
        .await
        .map_err(|error| AppError::new("reading the flash message failed", error))?;

    let view = DashboardView {
        household_status,
        device_counts,
        devices: rows,
        issued_code,
        server_address: state.server_address.clone(),
        server_fingerprint: state.server_fingerprint.clone(),
        csrf_token,
        flash,
        error: None,
    };
    Ok(render(&view)?.into_response())
}

/// Builds the status snapshot the domain evaluates for one device.
fn snapshot_of(device: &Device) -> DeviceSnapshot {
    DeviceSnapshot {
        device_id: device.id(),
        name: device.name().to_owned(),
        revoked: device.is_revoked(),
        last_seen_at: device.last_seen_at(),
        last_scan_at: None,
        last_update_at: None,
        has_open_action_needed_alert: false,
        has_open_alert: false,
    }
}

/// Maps a derived device status to the household-facing phrase.
fn device_phrase(status: DeviceStatus) -> &'static str {
    match status {
        DeviceStatus::Protected => "Protected",
        DeviceStatus::NeedsAttention => "Needs attention",
        DeviceStatus::ActionNeeded => "Action needed",
    }
}

/// Maps a derived household status to the household-facing phrase.
fn household_phrase(status: HouseholdStatus) -> &'static str {
    match status {
        HouseholdStatus::Protected => "Protected",
        HouseholdStatus::NeedsAttention => "Needs attention",
        HouseholdStatus::ActionNeeded => "Action needed",
    }
}

/// Describes when a device last reported, in household language.
fn last_seen_phrase(last_seen_at: Option<Timestamp>, now: Timestamp) -> String {
    let Some(last_seen_at) = last_seen_at else {
        return "Not yet".to_owned();
    };
    let age = now.as_secs().saturating_sub(last_seen_at.as_secs());
    match age {
        age if age < 60 => "Last seen just now".to_owned(),
        age if age < 3_600 => {
            let minutes = age / 60;
            if minutes == 1 {
                "Last seen 1 minute ago".to_owned()
            } else {
                format!("Last seen {minutes} minutes ago")
            }
        }
        age if age < 86_400 => {
            let hours = age / 3_600;
            if hours == 1 {
                "Last seen 1 hour ago".to_owned()
            } else {
                format!("Last seen {hours} hours ago")
            }
        }
        age => {
            let days = age / 86_400;
            if days == 1 {
                "Last seen 1 day ago".to_owned()
            } else {
                format!("Last seen {days} days ago")
            }
        }
    }
}

/// Parses a 16-byte hexadecimal device id from a path segment.
fn parse_device_id(encoded: &str) -> Option<DeviceId> {
    let mut bytes = [0u8; 16];
    hex::decode_to_slice(encoded, &mut bytes).ok()?;
    Some(DeviceId::from_bytes(bytes))
}

/// Generates a short setup code from the unambiguous alphabet.
fn generate_setup_code() -> Result<String, AppError> {
    let mut bytes = [0u8; SETUP_CODE_LEN];
    getrandom::fill(&mut bytes)
        .map_err(|error| AppError::new("generating a setup code failed", error))?;
    Ok(bytes
        .iter()
        .map(|byte| char::from(SETUP_CODE_ALPHABET[usize::from(byte & 0x1f)]))
        .collect())
}

/// Returns the session's CSRF token, creating one when absent.
async fn session_csrf(session: &Session) -> Result<String, AppError> {
    if let Some(token) = session
        .get::<String>(CSRF_KEY)
        .await
        .map_err(|error| AppError::new("reading the csrf token failed", error))?
    {
        return Ok(token);
    }

    let token = csrf_token()?;
    session
        .insert(CSRF_KEY, token.clone())
        .await
        .map_err(|error| AppError::new("storing the csrf token failed", error))?;
    Ok(token)
}

/// Returns whether `submitted` matches the session's CSRF token.
async fn csrf_matches(session: &Session, submitted: Option<&str>) -> Result<bool, AppError> {
    let expected = session
        .get::<String>(CSRF_KEY)
        .await
        .map_err(|error| AppError::new("reading the csrf token failed", error))?;
    Ok(matches!(
        (submitted, expected.as_deref()),
        (Some(submitted), Some(expected)) if submitted == expected
    ))
}

/// Renders an askama template, mapping failures to an application error.
fn render<T: Template>(view: &T) -> Result<Html<String>, AppError> {
    view.render()
        .map(Html)
        .map_err(|error| AppError::new("rendering the page failed", error))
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
                eprintln!("loading the admin session failed: {error:?}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "an internal server error occurred",
                )
                    .into_response()
            })?;
        let session = Session::from_request_parts(parts, state)
            .await
            .map_err(|error| {
                eprintln!("loading the session failed: {error:?}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "an internal server error occurred",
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
