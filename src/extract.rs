use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, header},
};
use uuid::Uuid;

use crate::{config::Config, crypto, db, error::AuthError, models::AuthUser, state::AppState};

/// Decodes the bearer token without checking email verification.
pub(crate) fn user_id_from_bearer(headers: &HeaderMap, config: &Config) -> Result<Uuid, AuthError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(AuthError::MissingToken)?;

    crypto::verify_access(token, config)
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let user_id = user_id_from_bearer(&parts.headers, &state.config)?;

        // Only pay the query when the deployment actually requires verification.
        if state.config.require_verified_email {
            let user = db::find_user_by_id(&state.pool, user_id)
                .await?
                .ok_or(AuthError::UserNotFound)?;

            if user.email_verified_at.is_none() {
                return Err(AuthError::EmailNotVerified);
            }
        }

        Ok(AuthUser { user_id })
    }
}
