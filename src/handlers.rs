use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};

use crate::{
    config::Config,
    crypto, db,
    error::AuthError,
    extract::user_id_from_bearer,
    models::{
        AuthUser, ForgotPasswordRequest, ResetPasswordRequest, SessionResponse, UserCreateRequest,
        UserLoginRequest, UserResponse, VerifyEmailQuery,
    },
    state::AppState,
};

fn refresh_cookie(config: &Config, token: &str) -> Cookie<'static> {
    Cookie::build((config.cookie_name.clone(), token.to_string()))
        .path(config.cookie_path.clone())
        .http_only(true)
        .secure(config.cookie_secure)
        .same_site(SameSite::Lax)
        .max_age(config.refresh_ttl)
        .build()
}

fn dead_cookie(config: &Config) -> Cookie<'static> {
    Cookie::build(config.cookie_name.clone())
        .path(config.cookie_path.clone())
        .build()
}

pub async fn handle_register(
    State(state): State<AppState>,
    Json(payload): Json<UserCreateRequest>,
) -> Result<StatusCode, AuthError> {
    let hashed_password = crypto::hash_password(&payload.password)?;

    let user = db::create_user(
        &state.pool,
        &payload.username,
        &payload.email,
        Some(&hashed_password),
    )
    .await?;

    if state.config.require_verified_email {
        let token = crypto::generate_refresh_token()?;
        db::create_email_verification_token(
            &state.pool,
            user.id,
            &crypto::hash_refresh_token(&token),
            time::OffsetDateTime::now_utc() + crypto::VERIFY_TTL,
        )
        .await?;

        match &state.mailer {
            Some(mailer) => mailer.send_email_verification(&user.email, &token),
            None => tracing::warn!(
                email = %user.email,
                token = %token,
                "no mailer configured: logging the verification token"
            ),
        }
    }

    // No session here: a session is what you get for proving you can log in.
    Ok(StatusCode::CREATED)
}

pub async fn handle_verify_email(
    State(state): State<AppState>,
    Query(payload): Query<VerifyEmailQuery>,
) -> Result<StatusCode, AuthError> {
    db::consume_email_verification_token(
        &state.pool,
        &crypto::hash_refresh_token(&payload.token),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Unverified users are the only ones who need this, so it cannot go through
/// `AuthUser`: the extractor rejects exactly them when the flag is on.
pub async fn handle_resend_verification(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, AuthError> {
    let user_id = user_id_from_bearer(&headers, &state.config)?;
    let user = db::find_user_by_id(&state.pool, user_id)
        .await?
        .ok_or(AuthError::UserNotFound)?;

    if user.email_verified_at.is_none() {
        let token = crypto::generate_refresh_token()?;
        db::create_email_verification_token(
            &state.pool,
            user.id,
            &crypto::hash_refresh_token(&token),
            time::OffsetDateTime::now_utc() + crypto::VERIFY_TTL,
        )
        .await?;

        match &state.mailer {
            Some(mailer) => mailer.send_email_verification(&user.email, &token),
            None => tracing::warn!(
                email = %user.email,
                token = %token,
                "no mailer configured: logging the verification token"
            ),
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_login(
    State(state): State<AppState>,
    Json(payload): Json<UserLoginRequest>,
) -> Result<(CookieJar, Json<SessionResponse>), AuthError> {
    if payload.username.is_none() && payload.email.is_none() {
        return Err(AuthError::UsernameOrEmailMissing);
    }

    let user = if let Some(username) = payload.username {
        db::find_user_by_username(&state.pool, &username).await?
    } else if let Some(email) = payload.email {
        db::find_user_by_email(&state.pool, &email).await?
    } else {
        None
    };

    if let Some(user) = user {
        if let Some(ref password_hash) = user.password_hash {
            if !crypto::verify_password(&payload.password, password_hash) {
                return Err(AuthError::UserNotFound);
            }
        } else {
            return Err(AuthError::UserNotFound);
        }

        // Checked after the password: telling an unknown caller "this account is
        // disabled" would confirm the email is registered.
        if user.disabled_at.is_some() {
            return Err(AuthError::AccountDisabled);
        }

        let session = crypto::issue_session(&state.pool, user.id, &state.config).await?;

        let jar = CookieJar::new().add(refresh_cookie(&state.config, &session.refresh_token));
        Ok((jar, Json(SessionResponse::from(session))))
    } else {
        crypto::verify_password(
            &payload.password,
            "$argon2id$v=19$m=4096,t=3,p=1$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=",
        ); // Dummy verification to mitigate timing attacks
        return Err(AuthError::UserNotFound);
    }
}

pub async fn handle_me(
    State(state): State<AppState>,
    AuthUser { user_id }: AuthUser,
) -> Result<Json<UserResponse>, AuthError> {
    let user = db::find_user_by_id(&state.pool, user_id)
        .await?
        .ok_or(AuthError::UserNotFound)?;

    Ok(Json(user.into()))
}

pub async fn handle_refresh(State(state): State<AppState>, jar: CookieJar) -> Response {
    match rotate_session(&state, &jar).await {
        Ok((new_token, body)) => (
            jar.add(refresh_cookie(&state.config, &new_token)),
            Json(body),
        )
            .into_response(),
        // Revoked or reused: the cookie is dead, drop it so the client stops retrying.
        Err(e @ (AuthError::InvalidRefreshToken | AuthError::AccountDisabled)) => {
            (jar.remove(dead_cookie(&state.config)), e).into_response()
        }
        // Transient failure: do NOT sign the user out for a DB hiccup.
        Err(e) => e.into_response(),
    }
}

async fn rotate_session(
    state: &AppState,
    jar: &CookieJar,
) -> Result<(String, SessionResponse), AuthError> {
    let presented = jar
        .get(&state.config.cookie_name)
        .map(|c| c.value().to_owned())
        .ok_or(AuthError::InvalidRefreshToken)?;

    let new_token = crypto::generate_refresh_token()?;
    let user_id = db::rotate_refresh_token(
        &state.pool,
        &crypto::hash_refresh_token(&presented),
        &crypto::hash_refresh_token(&new_token),
        time::OffsetDateTime::now_utc() + state.config.refresh_ttl,
    )
    .await?;

    let body = SessionResponse {
        access_token: crypto::issue_access(user_id, &state.config)?,
        expires_in: state.config.access_ttl.whole_seconds(),
    };
    Ok((new_token, body))
}

pub async fn handle_logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), AuthError> {
    if let Some(token) = jar
        .get(&state.config.cookie_name)
        .map(|c| c.value().to_owned())
    {
        // If it doesn't exist, nothing to revoke: logout stays idempotent.
        db::revoke_refresh_token(&state.pool, &crypto::hash_refresh_token(&token)).await?;
    }
    let jar = jar.remove(dead_cookie(&state.config));
    Ok((jar, StatusCode::NO_CONTENT))
}

pub async fn handle_delete_account(
    State(state): State<AppState>,
    AuthUser { user_id }: AuthUser,
) -> Result<StatusCode, AuthError> {
    db::delete_user(&state.pool, user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_forgot_password(
    State(state): State<AppState>,
    Json(payload): Json<ForgotPasswordRequest>,
) -> Result<StatusCode, AuthError> {
    // Always 204: a 404 here would turn this endpoint into "is this email registered?".
    if let Some(user) = db::find_user_by_email(&state.pool, &payload.email).await? {
        if user.disabled_at.is_none() {
            let token = crypto::generate_refresh_token()?;
            db::create_password_reset_token(
                &state.pool,
                user.id,
                &crypto::hash_refresh_token(&token),
                time::OffsetDateTime::now_utc() + crypto::RESET_TTL,
            )
            .await?;

            match &state.mailer {
                Some(mailer) => mailer.send_password_reset(&user.email, &token),
                None => tracing::warn!(
                    email = %user.email,
                    token = %token,
                    "no mailer configured: logging the reset token"
                ),
            }
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_reset_password(
    State(state): State<AppState>,
    Json(payload): Json<ResetPasswordRequest>,
) -> Result<StatusCode, AuthError> {
    let new_hash = crypto::hash_password(&payload.password)?;

    // Single use, and revokes every refresh token of the user in the same transaction.
    db::consume_password_reset_token(
        &state.pool,
        &crypto::hash_refresh_token(&payload.token),
        &new_hash,
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
