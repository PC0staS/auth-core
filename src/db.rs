use sqlx::{PgPool, postgres::PgPoolOptions};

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
