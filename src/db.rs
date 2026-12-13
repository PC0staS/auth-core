use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{error::AuthError, models::User};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

pub async fn connect(url: &str) -> Result<PgPool, AuthError> {
    let pool = PgPoolOptions::new().max_connections(5).connect(url).await?;
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

pub async fn create_user(
    pool: &PgPool,
    username: &str,
    email: &str,
    password_hash: Option<&str>,
) -> Result<User, AuthError> {
    let mut tx = pool.begin().await?;

    let user = sqlx::query_as::<_, User>(
        "INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING *",
    )
    .bind(username)
    .bind(email)
    .bind(password_hash)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(user)
}

pub async fn find_user_by_email(pool: &PgPool, email: &str) -> Result<Option<User>, AuthError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE lower(email) = lower($1)")
        .bind(email)
        .fetch_optional(pool)
        .await?;

    Ok(user)
}

pub async fn find_user_by_username(
    pool: &PgPool,
    username: &str,
) -> Result<Option<User>, AuthError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE lower(username) = lower($1)")
        .bind(username)
        .fetch_optional(pool)
        .await?;

    Ok(user)
}

pub async fn find_user_by_id(
    pool: &PgPool,
    user_id: sqlx::types::Uuid,
) -> Result<Option<User>, AuthError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;

    Ok(user)
}

pub async fn update_user_email_verified_at(
    pool: &PgPool,
    user_id: sqlx::types::Uuid,
    email_verified_at: sqlx::types::time::OffsetDateTime,
) -> Result<(), AuthError> {
    sqlx::query("UPDATE users SET email_verified_at = $1 WHERE id = $2")
        .bind(email_verified_at)
        .bind(user_id)
        .execute(pool)
        .await?;

    Ok(())
}

pub async fn update_user_password_hash(
    pool: &PgPool,
    user_id: sqlx::types::Uuid,
    password_hash: &str,
) -> Result<(), AuthError> {
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(password_hash)
        .bind(user_id)
        .execute(pool)
        .await?;

    Ok(())
}

pub async fn delete_user(pool: &PgPool, user_id: sqlx::types::Uuid) -> Result<(), AuthError> {
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;

    Ok(())
}

pub(crate) async fn rotate_refresh_token(
    pool: &PgPool,
    presented_hash: &[u8],
    new_hash: &[u8],
    new_expires_at: OffsetDateTime,
) -> Result<Uuid, AuthError> {
    let mut tx = pool.begin().await?;

    let stored = sqlx::query(
        "SELECT user_id, family_id, revoked_at, expires_at
         FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE",
    )
    .bind(presented_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::InvalidRefreshToken)?;

    let user_id: Uuid = stored.try_get("user_id")?;
    let family_id: Uuid = stored.try_get("family_id")?;
    let revoked_at: Option<OffsetDateTime> = stored.try_get("revoked_at")?;
    let expires_at: OffsetDateTime = stored.try_get("expires_at")?;

    if revoked_at.is_some() {
        // If the token has already been revoked, we revoke all tokens in the same family to prevent token reuse.
        sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $1")
            .bind(family_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(AuthError::InvalidRefreshToken);
    }

    if expires_at <= OffsetDateTime::now_utc() {
        tx.commit().await?;
        return Err(AuthError::InvalidRefreshToken);
    }

    sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1")
        .bind(presented_hash)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(new_hash)
    .bind(family_id)
    .bind(new_expires_at)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(user_id)
}
