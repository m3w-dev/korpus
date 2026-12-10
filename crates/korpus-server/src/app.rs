//! The HTTP application: sign-in, sign-out, and the protected dashboard entry.
//!
//! Sessions are persisted in SQLite by `tower-sessions` and carry the
//! `axum-login` user plus an `authenticated_at` instant. Access to every admin
//! route goes through `FreshAdminSession`, which enforces the absolute
//! twelve-hour lifetime in addition to the sliding inactivity cookie. The clock
//! is injected, so both tests and the production shell share one time source.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{FromRequestParts, State};
use axum::http::{StatusCode, request::Parts};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use axum_login::AuthManagerLayerBuilder;
use korpus_domain::shared::{Clock, Timestamp};
use serde::Deserialize;
use time::Duration;
use tower_sessions::cookie::SameSite;
use tower_sessions::{Expiry, Session, SessionManagerLayer};
use tower_sessions_sqlx_store::SqliteStore;

use crate::auth::{AdminBackend, AdminSession, AdminUser, Credentials};
use crate::store::Store;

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

/// State shared by the handlers: the injected time source.
#[derive(Clone)]
struct AppState {
    clock: Arc<dyn Clock>,
}

/// Builds the application router, applying the session-store schema first.
///
/// Every administrative route is protected by `FreshAdminSession`, which
/// combines the `axum-login` session with the absolute expiry check.
///
/// # Errors
///
/// Returns [`AppError`] when the session store schema cannot be migrated.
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

    let backend = AdminBackend::new(store, Arc::clone(&clock));
    let auth_layer = AuthManagerLayerBuilder::new(backend, session_layer).build();
    let state = AppState { clock };

    Ok(Router::new()
        .route("/sign-in", get(sign_in_page).post(sign_in))
        .route("/sign-out", post(sign_out))
        .route("/admin", get(admin))
        .layer(auth_layer)
        .with_state(state))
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
