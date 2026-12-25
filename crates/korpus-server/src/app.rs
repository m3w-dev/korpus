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
//!
//! The router is composed here; handlers and helpers are split across child
//! modules: authentication routes, device routes, dashboard routes, extractors,
//! and CSRF helpers.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use askama::Template;
use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum_login::AuthManagerLayerBuilder;
use korpus_domain::shared::{Clock, HouseholdId, Timestamp};
use korpus_proto::v1::{HEARTBEAT_PATH, SCAN_REPORT_PATH};
use time::Duration;
use tower_governor::GovernorLayer;
use tower_governor::governor::GovernorConfigBuilder;
use tower_sessions::cookie::SameSite;
use tower_sessions::{ExpiredDeletion, Expiry, SessionManagerLayer};
use tower_sessions_sqlx_store::SqliteStore;

use crate::auth::AdminBackend;
use crate::store::Store;

mod auth_routes;
mod csrf;
mod dashboard_routes;
mod device_routes;
mod extractors;

use auth_routes::{sign_in, sign_in_page, sign_out};
use dashboard_routes::{admin, create_setup_code, revoke_device_route};
use device_routes::{enroll, heartbeat, scan_report};

/// Cookie name used for the administrative session.
const SESSION_COOKIE_NAME: &str = "korpus_session";

/// Session key holding the per-session CSRF token.
const CSRF_KEY: &str = "csrf";

/// Session key holding a one-shot message for the dashboard.
const FLASH_KEY: &str = "flash";

/// Session key holding the nonce for a newly issued setup code shown once on
/// the dashboard.
const ISSUED_CODE_NONCE_KEY: &str = "issued_code_nonce";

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
        .route(SCAN_REPORT_PATH, post(scan_report))
        .route("/sign-in", sign_in_routes)
        .route("/sign-out", post(sign_out))
        .route("/assets/{*path}", get(crate::assets::serve))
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

/// Renders an askama template, mapping failures to an application error.
fn render<T: Template>(view: &T) -> Result<Html<String>, AppError> {
    view.render()
        .map(Html)
        .map_err(|error| AppError::new("rendering the page failed", error))
}
