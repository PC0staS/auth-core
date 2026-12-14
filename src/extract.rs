use axum::{extract::FromRequestParts, http::header};

use crate::{crypto, error::AuthError, models::AuthUser, state::AppState};

// FromRequestParts implementation for AuthUser to extract user_id from the Authorization header
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(AuthError::MissingToken)?;

        Ok(AuthUser {
            user_id: crypto::verify_access(token, &state.config)?,
        })
    }
}
