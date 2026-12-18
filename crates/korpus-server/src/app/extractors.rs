//! The authenticated-administrator extractor with absolute expiry enforcement.

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Redirect, Response};
use tower_sessions::Session;

use crate::auth::{AdminSession, AdminUser};

use super::{ABSOLUTE_SESSION_SECS, AUTHENTICATED_AT_KEY, AppState};

/// An authenticated administrator whose absolute session lifetime has not
/// elapsed.
pub(super) struct FreshAdminSession {
    pub(super) user: AdminUser,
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
