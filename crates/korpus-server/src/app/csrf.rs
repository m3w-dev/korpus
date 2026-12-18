//! Session CSRF helpers and the shared CSRF-only form.

use serde::Deserialize;
use tower_sessions::Session;

use super::{AppError, CSRF_KEY};

/// A form whose only field is the session's CSRF token.
#[derive(Debug, Deserialize)]
pub(super) struct CsrfForm {
    pub(super) csrf: Option<String>,
}

/// Returns the session's CSRF token, creating one when absent.
pub(super) async fn session_csrf(session: &Session) -> Result<String, AppError> {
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
pub(super) async fn csrf_matches(
    session: &Session,
    submitted: Option<&str>,
) -> Result<bool, AppError> {
    let expected = session
        .get::<String>(CSRF_KEY)
        .await
        .map_err(|error| AppError::new("reading the csrf token failed", error))?;
    Ok(matches!(
        (submitted, expected.as_deref()),
        (Some(submitted), Some(expected)) if submitted == expected
    ))
}

/// Generates a 256-bit hexadecimal CSRF token.
pub(super) fn csrf_token() -> Result<String, AppError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| AppError::new("generating a csrf token failed", error))?;
    Ok(hex::encode(bytes))
}
