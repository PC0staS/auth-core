use axum::{
    extract::{FromRequestParts, OptionalFromRequestParts}, http::{HeaderMap, header},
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

/// Enables `Option<AuthUser>` in handlers for endpoints that are public but can
/// be enriched when a valid session is present. Anything that fails to
/// authenticate (missing, malformed, expired, unverified/deleted user) is simply
/// anonymous; only real infrastructure errors are propagated.
impl OptionalFromRequestParts<AppState> for AuthUser {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        match <AuthUser as FromRequestParts<AppState>>::from_request_parts(parts, state).await {
            Ok(user) => Ok(Some(user)),
            Err(e @ (AuthError::Database(_) | AuthError::Migrate(_))) => Err(e),
            Err(_) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use sqlx::PgPool;
    use time::Duration;

    fn test_state(pool: PgPool) -> AppState {
        let config = Config::new(
            vec![7u8; 32],
            Duration::minutes(15),
            Duration::days(30),
            "refresh_token",
            false,
            false,
            "/auth",
        )
        .expect("valid config");
        AppState {
            pool,
            config,
            mailer: None,
            user_provisioner: None,
        }
    }

    fn parts_with_bearer(token: Option<&str>) -> axum::http::request::Parts {
        let mut builder = Request::builder().uri("/");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[sqlx::test]
    async fn optional_auth_is_anonymous_without_a_valid_token(pool: PgPool) {
        let state = test_state(pool);

        let missing = <AuthUser as OptionalFromRequestParts<AppState>>::from_request_parts(
            &mut parts_with_bearer(None),
            &state,
        )
        .await
        .unwrap();
        assert!(missing.is_none());

        let invalid = <AuthUser as OptionalFromRequestParts<AppState>>::from_request_parts(
            &mut parts_with_bearer(Some("not-a-jwt")),
            &state,
        )
        .await
        .unwrap();
        assert!(invalid.is_none());
    }

    #[sqlx::test]
    async fn optional_auth_identifies_a_valid_bearer(pool: PgPool) {
        let state = test_state(pool);
        let user_id = Uuid::parse_str("8f5b0f1e-1c3a-4b6e-9f0a-2d7c4e5a6b71").unwrap();
        let token = crypto::issue_access(user_id, &state.config).unwrap();

        let extracted = <AuthUser as OptionalFromRequestParts<AppState>>::from_request_parts(
            &mut parts_with_bearer(Some(&token)),
            &state,
        )
        .await
        .unwrap();
        assert_eq!(extracted.map(|u| u.user_id), Some(user_id));
    }
}
