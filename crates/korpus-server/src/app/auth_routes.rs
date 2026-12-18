//! Administrative sign-in, sign-out, and sign-in page handlers.

use axum::Form;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use tower_sessions::Session;

use crate::auth::{AdminSession, Credentials};
use crate::dashboard::SignInView;

use super::csrf::{CsrfForm, csrf_matches, csrf_token, session_csrf};
use super::dashboard_routes::discard_issued_code;
use super::{AUTHENTICATED_AT_KEY, AppError, AppState, CSRF_KEY, ISSUED_CODE_NONCE_KEY, render};

/// The sign-in form as submitted by the browser.
#[derive(Debug, Deserialize)]
pub(super) struct SignInForm {
    username: String,
    password: String,
    csrf: Option<String>,
}

/// The optional error code carried by the sign-in page's query string.
#[derive(Debug, Deserialize)]
pub(super) struct SignInQuery {
    error: Option<String>,
}

/// Renders the sign-in page, establishing the CSRF token in the session.
pub(super) async fn sign_in_page(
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
pub(super) async fn sign_in(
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
pub(super) async fn sign_out(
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
        discard_issued_code(&state, &nonce)?;
    }

    auth_session
        .logout()
        .await
        .map_err(|error| AppError::new("ending the session failed", error))?;
    Ok(Redirect::to("/sign-in").into_response())
}
