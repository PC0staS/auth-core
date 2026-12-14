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
    #[error("refresh token is invalid or expired")]
    InvalidRefreshToken,
    #[error("password reset token is invalid or expired")]
    InvalidPasswordResetToken,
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
