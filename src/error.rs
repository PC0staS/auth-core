use axum::response::IntoResponse;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("email already registered")]
    EmailTaken,
    #[error("username already registered")]
    UsernameTaken,
    #[error("hashing error: {0}")]
    Hash(#[from] argon2::password_hash::Error),
    #[error(transparent)]
    Database(sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("invalid token")]
    InvalidToken(#[from] jsonwebtoken::errors::Error),
    #[error("OS random source failed")]
    Random,
    #[error("user not found")]
    UserNotFound,
    #[error("username or email missing")]
    UsernameOrEmailMissing,
    #[error("email not verified")]
    EmailNotVerified,
    #[error("account disabled")]
    AccountDisabled,
    #[error("refresh token is invalid or expired")]
    InvalidRefreshToken,
    #[error("password reset token is invalid or expired")]
    InvalidPasswordResetToken,
    #[error("missing or malformed authorization header")]
    MissingToken,
    #[error("email verification token is invalid or expired")]
    InvalidEmailVerificationToken,
    #[error("unknown oauth provider")]
    UnknownOAuthProvider,
    #[error("oauth login rejected")]
    OAuthRejected,
    #[error("oauth error: {0}")]
    OAuth(String),
    #[error("invalid oauth callback")]
    OAuthCallbackInvalid,
    #[error("icon must be a supported image (png, jpeg, gif, webp)")]
    InvalidIcon,
    #[error("icon is too large")]
    IconTooLarge,
}

impl From<sqlx::Error> for AuthError {
    fn from(e: sqlx::Error) -> Self {
        if let Some(db) = e.as_database_error() {
            if db.is_unique_violation() {
                match db.constraint() {
                    Some("idx_users_email_lower") => return Self::EmailTaken,
                    Some("idx_users_username_lower") => return Self::UsernameTaken,
                    _ => {}
                }
            }
        }
        Self::Database(e)
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> axum::response::Response {
        let status_code = match &self {
            AuthError::EmailTaken | AuthError::UsernameTaken => axum::http::StatusCode::CONFLICT,
            AuthError::UserNotFound | AuthError::UnknownOAuthProvider => {
                axum::http::StatusCode::NOT_FOUND
            }
            AuthError::UsernameOrEmailMissing => axum::http::StatusCode::BAD_REQUEST,
            AuthError::OAuthCallbackInvalid | AuthError::InvalidIcon => {
                axum::http::StatusCode::BAD_REQUEST
            }
            AuthError::IconTooLarge => axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            AuthError::InvalidEmailVerificationToken
            | AuthError::InvalidRefreshToken
            | AuthError::InvalidPasswordResetToken
            | AuthError::MissingToken
            | AuthError::InvalidToken(_) => axum::http::StatusCode::UNAUTHORIZED,
            AuthError::EmailNotVerified | AuthError::AccountDisabled | AuthError::OAuthRejected => {
                axum::http::StatusCode::FORBIDDEN
            }
            AuthError::Hash(_)
            | AuthError::Database(_)
            | AuthError::Migrate(_)
            | AuthError::Random
            | AuthError::OAuth(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        };

        // Internal detail stays in the server log; the client gets a generic message.
        let body = match &self {
            AuthError::Hash(e) => {
                tracing::error!(error = %e, "password hashing failed");
                "internal error".to_string()
            }
            AuthError::Database(e) => {
                tracing::error!(error = %e, "database error");
                "internal error".to_string()
            }
            AuthError::Migrate(e) => {
                tracing::error!(error = %e, "migration error");
                "internal error".to_string()
            }
            AuthError::InvalidToken(e) => {
                tracing::debug!(error = %e, "invalid access token");
                "invalid token".to_string()
            }
            AuthError::Random => {
                tracing::error!("OS random source failed");
                "internal error".to_string()
            }
            AuthError::OAuth(e) => {
                tracing::error!(error = %e, "oauth error");
                "internal error".to_string()
            }
            AuthError::MissingToken => {
                tracing::debug!("missing or malformed authorization header");
                "missing or malformed authorization header".to_string()
            }
            other => other.to_string(),
        };

        let mut response = (status_code, body).into_response();
        if status_code == axum::http::StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Bearer"),
            );
        }
        response
    }
}
