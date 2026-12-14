use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{error::AuthError, models::User};

pub async fn connect(url: &str) -> Result<PgPool, AuthError> {
    let pool = PgPoolOptions::new().max_connections(5).connect(url).await?;

    // The host app shares `_sqlx_migrations` with us, so it will have versions we
    // don't know (1001+). Without this, the second start fails with VersionMissing.
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.set_ignore_missing(true);
    migrator.run(&pool).await?;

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
        "INSERT INTO auth.users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING *",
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
    let user = sqlx::query_as::<_, User>("SELECT * FROM auth.users WHERE lower(email) = lower($1)")
        .bind(email)
        .fetch_optional(pool)
        .await?;

    Ok(user)
}

pub async fn find_user_by_username(
    pool: &PgPool,
    username: &str,
) -> Result<Option<User>, AuthError> {
    let user =
        sqlx::query_as::<_, User>("SELECT * FROM auth.users WHERE lower(username) = lower($1)")
            .bind(username)
            .fetch_optional(pool)
            .await?;

    Ok(user)
}

pub async fn find_user_by_id(
    pool: &PgPool,
    user_id: sqlx::types::Uuid,
) -> Result<Option<User>, AuthError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM auth.users WHERE id = $1")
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
    sqlx::query("UPDATE auth.users SET email_verified_at = $1 WHERE id = $2")
        .bind(email_verified_at)
        .bind(user_id)
        .execute(pool)
        .await?;

    Ok(())
}

pub async fn update_user(
    pool: &PgPool,
    user_id: sqlx::types::Uuid,
    username: Option<&str>,
    email: Option<&str>,
    password_hash: Option<&str>,
) -> Result<(), AuthError> {
    sqlx::query(
        "UPDATE auth.users
         SET username = COALESCE($1::text, username),
             email = COALESCE($2::text, email),
             password_hash = COALESCE($3::text, password_hash)
         WHERE id = $4",
    )
    .bind(username)
    .bind(email)
    .bind(password_hash)
    .bind(user_id)
    .execute(pool)
    .await?;

    Ok(())
}

pub async fn delete_user(pool: &PgPool, user_id: sqlx::types::Uuid) -> Result<(), AuthError> {
    sqlx::query("DELETE FROM auth.users WHERE id = $1")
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
        "SELECT rt.user_id, rt.family_id, rt.revoked_at, rt.expires_at, u.disabled_at
         FROM auth.refresh_tokens rt JOIN auth.users u ON u.id = rt.user_id
         WHERE rt.token_hash = $1 FOR UPDATE OF rt",
    )
    .bind(presented_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::InvalidRefreshToken)?;

    let user_id: Uuid = stored.try_get("user_id")?;
    let family_id: Uuid = stored.try_get("family_id")?;
    let revoked_at: Option<OffsetDateTime> = stored.try_get("revoked_at")?;
    let expires_at: OffsetDateTime = stored.try_get("expires_at")?;
    let disabled_at: Option<OffsetDateTime> = stored.try_get("disabled_at")?;

    if disabled_at.is_some() {
        // A disabled account must not be able to extend its session, and whatever
        // it is holding right now dies with the family.
        sqlx::query("UPDATE auth.refresh_tokens SET revoked_at = now() WHERE family_id = $1")
            .bind(family_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(AuthError::AccountDisabled);
    }

    if revoked_at.is_some() {
        // If the token has already been revoked, we revoke all tokens in the same family to prevent token reuse.
        sqlx::query("UPDATE auth.refresh_tokens SET revoked_at = now() WHERE family_id = $1")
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

    sqlx::query("UPDATE auth.refresh_tokens SET revoked_at = now() WHERE token_hash = $1")
        .bind(presented_hash)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO auth.refresh_tokens (user_id, token_hash, family_id, expires_at)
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

pub(crate) async fn create_refresh_token(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &[u8],
    expires_at: OffsetDateTime,
) -> Result<(), AuthError> {
    sqlx::query(
        "INSERT INTO auth.refresh_tokens (user_id, token_hash, family_id, expires_at) VALUES ($1, $2,gen_random_uuid(), $3)",
    ).bind(user_id).bind(token_hash).bind(expires_at).execute(pool).await?;
    Ok(())
}

pub(crate) async fn revoke_refresh_token(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<(), AuthError> {
    sqlx::query("UPDATE auth.refresh_tokens SET revoked_at = now() WHERE token_hash = $1")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub(crate) async fn create_password_reset_token(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &[u8],
    expires_at: OffsetDateTime,
) -> Result<(), AuthError> {
    sqlx::query(
        "INSERT INTO auth.password_reset_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn consume_password_reset_token(
    pool: &PgPool,
    token_hash: &[u8],
    new_password_hash: &str,
) -> Result<Uuid, AuthError> {
    let mut tx = pool.begin().await?;

    let stored = sqlx::query(
        "SELECT expires_at, user_id, used_at FROM auth.password_reset_tokens WHERE token_hash = $1 FOR UPDATE",
    )
    .bind(token_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::InvalidPasswordResetToken)?;

    let expires_at: OffsetDateTime = stored.try_get("expires_at")?;
    let user_id: Uuid = stored.try_get("user_id")?;
    let used_at: Option<OffsetDateTime> = stored.try_get("used_at")?;

    if used_at.is_some() || expires_at <= OffsetDateTime::now_utc() {
        tx.commit().await?;
        return Err(AuthError::InvalidPasswordResetToken);
    }

    sqlx::query("UPDATE auth.password_reset_tokens SET used_at = now() WHERE token_hash = $1")
        .bind(token_hash)
        .execute(&mut *tx)
        .await?;

    sqlx::query("UPDATE auth.users SET password_hash = $1 WHERE id = $2")
        .bind(new_password_hash)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("UPDATE auth.refresh_tokens SET revoked_at = now() WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(user_id)
}

pub(crate) async fn create_email_verification_token(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &[u8],
    expires_at: OffsetDateTime,
) -> Result<(), AuthError> {
    sqlx::query(
        "INSERT INTO auth.email_verification_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn consume_email_verification_token(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Uuid, AuthError> {
    let mut tx = pool.begin().await?;

    let stored = sqlx::query(
        "SELECT expires_at, user_id, used_at FROM auth.email_verification_tokens WHERE token_hash = $1 FOR UPDATE",
    )
    .bind(token_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::InvalidEmailVerificationToken)?;

    let expires_at: OffsetDateTime = stored.try_get("expires_at")?;
    let user_id: Uuid = stored.try_get("user_id")?;
    let used_at: Option<OffsetDateTime> = stored.try_get("used_at")?;

    if used_at.is_some() {
        // Idempotent: link scanners and double clicks must not turn a good
        // verification into an error page. The token already did its job.
        tx.commit().await?;
        return Ok(user_id);
    }

    if expires_at <= OffsetDateTime::now_utc() {
        tx.commit().await?;
        return Err(AuthError::InvalidEmailVerificationToken);
    }

    sqlx::query("UPDATE auth.email_verification_tokens SET used_at = now() WHERE token_hash = $1")
        .bind(token_hash)
        .execute(&mut *tx)
        .await?;

    sqlx::query("UPDATE auth.users SET email_verified_at = now() WHERE id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(user_id)
}

pub(crate) async fn create_oauth_state(
    pool: &PgPool,
    state: &str,
    provider: &str,
    code_verifier: &str,
    expires_at: OffsetDateTime,
) -> Result<(), AuthError> {
    sqlx::query(
        "INSERT INTO auth.oauth_states (state, provider, code_verifier, expires_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(state)
    .bind(provider)
    .bind(code_verifier)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Abandoned flows never reach the callback, so sweep them opportunistically
/// instead of running a background job.
pub(crate) async fn delete_expired_oauth_states(pool: &PgPool) -> Result<(), AuthError> {
    sqlx::query("DELETE FROM auth.oauth_states WHERE expires_at < now()")
        .execute(pool)
        .await?;
    Ok(())
}

/// Single atomic read-and-delete: a replayed callback finds nothing.
pub(crate) async fn consume_oauth_state(
    pool: &PgPool,
    state: &str,
) -> Result<Option<(String, String)>, AuthError> {
    delete_expired_oauth_states(&pool).await?;
    let row = sqlx::query_as::<_, (String, String)>(
        "DELETE FROM auth.oauth_states
         WHERE state = $1 AND expires_at > now()
         RETURNING provider, code_verifier",
    )
    .bind(state)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub(crate) async fn upsert_icon(
    pool: &PgPool,
    user_id: Uuid,
    content_type: &str,
    data: &[u8],
) -> Result<(), AuthError> {
    sqlx::query(
        "INSERT INTO auth.icons (user_id, content_type, data, updated_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (user_id) DO UPDATE
         SET content_type = EXCLUDED.content_type,
             data = EXCLUDED.data,
             updated_at = now()",
    )
    .bind(user_id)
    .bind(content_type)
    .bind(data)
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn get_icon(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Option<(String, Vec<u8>)>, AuthError> {
    let icon = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT content_type, data FROM auth.icons WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(icon)
}

pub(crate) async fn delete_icon(pool: &PgPool, user_id: Uuid) -> Result<(), AuthError> {
    sqlx::query("DELETE FROM auth.icons WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hash_refresh_token;
    use time::Duration;

    fn one_hour_from_now() -> OffsetDateTime {
        OffsetDateTime::now_utc() + Duration::hours(1)
    }

    async fn live_refresh_token_count(pool: &PgPool, user_id: Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM auth.refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count should run")
    }

    #[sqlx::test]
    async fn rotation_revokes_the_old_token_and_keeps_one_live_in_the_family(pool: PgPool) {
        let user = create_user(&pool, "pablo", "pablo@example.com", None)
            .await
            .expect("user should be created");
        let first_token_hash = hash_refresh_token("first token");
        create_refresh_token(&pool, user.id, &first_token_hash, one_hour_from_now())
            .await
            .expect("refresh token should be stored");

        let rotated_user_id = rotate_refresh_token(
            &pool,
            &first_token_hash,
            &hash_refresh_token("second token"),
            one_hour_from_now(),
        )
        .await
        .expect("rotation should succeed");

        assert_eq!(rotated_user_id, user.id);
        assert_eq!(live_refresh_token_count(&pool, user.id).await, 1);
    }

    #[sqlx::test]
    async fn reusing_a_rotated_token_revokes_the_whole_family(pool: PgPool) {
        let user = create_user(&pool, "pablo", "pablo@example.com", None)
            .await
            .expect("user should be created");
        let first_token_hash = hash_refresh_token("first token");
        create_refresh_token(&pool, user.id, &first_token_hash, one_hour_from_now())
            .await
            .expect("refresh token should be stored");
        rotate_refresh_token(
            &pool,
            &first_token_hash,
            &hash_refresh_token("second token"),
            one_hour_from_now(),
        )
        .await
        .expect("first rotation should succeed");

        let reuse_result = rotate_refresh_token(
            &pool,
            &first_token_hash,
            &hash_refresh_token("third token"),
            one_hour_from_now(),
        )
        .await;

        assert!(reuse_result.is_err(), "reused token must be rejected");
        assert_eq!(
            live_refresh_token_count(&pool, user.id).await,
            0,
            "reuse must revoke every token in the family"
        );
    }

    #[sqlx::test]
    async fn rotation_refuses_a_disabled_account_and_kills_its_family(pool: PgPool) {
        let user = create_user(&pool, "pablo", "pablo@example.com", None)
            .await
            .expect("user should be created");
        let token_hash = hash_refresh_token("first token");
        create_refresh_token(&pool, user.id, &token_hash, one_hour_from_now())
            .await
            .expect("refresh token should be stored");
        sqlx::query("UPDATE auth.users SET disabled_at = now() WHERE id = $1")
            .bind(user.id)
            .execute(&pool)
            .await
            .expect("user should be disabled");

        let result = rotate_refresh_token(
            &pool,
            &token_hash,
            &hash_refresh_token("second token"),
            one_hour_from_now(),
        )
        .await;

        assert!(matches!(result, Err(AuthError::AccountDisabled)));
        assert_eq!(
            live_refresh_token_count(&pool, user.id).await,
            0,
            "a disabled account must not keep any live session"
        );
    }

    #[sqlx::test]
    async fn oauth_state_is_consumed_once(pool: PgPool) {
        let expires_at = OffsetDateTime::now_utc() + Duration::minutes(5);
        create_oauth_state(&pool, "state-1", "github", "verifier-1", expires_at)
            .await
            .expect("state should be stored");

        assert_eq!(
            consume_oauth_state(&pool, "state-1").await.unwrap(),
            Some(("github".to_string(), "verifier-1".to_string()))
        );
        assert_eq!(
            consume_oauth_state(&pool, "state-1").await.unwrap(),
            None,
            "a consumed state cannot be replayed"
        );
    }
}
