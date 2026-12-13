use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("email ya registrado")]
    EmailTaken,
    #[error("username ya registrado")]
    UsernameTaken,
    #[error("error de hasheo: {0}")]
    Hash(#[from] argon2::password_hash::Error),
    #[error(transparent)]
    Database(sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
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
