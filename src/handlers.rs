use axum::{Json, extract::State, http::header, response::IntoResponse};

use crate::{
    crypto, db,
    error::AuthError,
    models::{SessionResponse, UserCreateRequest, UserLoginRequest},
    state::AppState,
};

fn build_cookie(state: AppState, session: &crate::models::Session) -> String {
    let cookie = format!(
        "{}={}; HttpOnly; Path=/; SameSite=Lax",
        state.config.cookie_name, session.refresh_token
    );
    cookie
}

pub async fn handle_register(
    State(state): State<AppState>,
    Json(payload): Json<UserCreateRequest>,
) -> Result<impl IntoResponse, AuthError> {
    let hashed_password = crypto::hash_password(&payload.password)?;

    let user = db::create_user(
        &state.pool,
        &payload.username,
        &payload.email,
        Some(&hashed_password),
    )
    .await?;

    let session = crypto::issue_session(&state.pool, user.id, &state.config).await?;

    let cookie = build_cookie(state, &session);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(SessionResponse::from(session)),
    ))
}

pub async fn handle_login(
    State(state): State<AppState>,
    Json(payload): Json<UserLoginRequest>,
) -> Result<impl IntoResponse, AuthError> {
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

        let session = crypto::issue_session(&state.pool, user.id, &state.config).await?;

        let cookie = build_cookie(state, &session);
        Ok((
            [(header::SET_COOKIE, cookie)],
            Json(SessionResponse::from(session)),
        ))
    } else {
        crypto::verify_password(
            &payload.password,
            "$argon2id$v=19$m=4096,t=3,p=1$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=",
        ); // Dummy verification to mitigate timing attacks
        return Err(AuthError::UserNotFound);
    }
}
