use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use oauth2::{
    AuthType, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointNotSet,
    EndpointSet, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse, TokenUrl,
    basic::BasicClient,
};

use crate::{
    config::Config,
    crypto, db,
    error::AuthError,
    extract::user_id_from_bearer,
    models::{
        AuthUser, ForgotPasswordRequest, IconUpload, OAuthCallbackQuery, ResetPasswordRequest,
        SessionResponse, UserCreateRequest, UserLoginRequest, UserResponse, UserUpdateRequest,
        VerifyEmailQuery,
    },
    oauth::{ExternalProfile, Provider, ProviderSettings},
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

pub async fn handle_edit_account(
    State(state): State<AppState>,
    AuthUser { user_id }: AuthUser,
    Json(payload): Json<UserUpdateRequest>,
) -> Result<StatusCode, AuthError> {
    let hashed_password = match payload.password.as_deref() {
        Some(password) => Some(crypto::hash_password(password)?),
        None => None,
    };

    db::update_user(
        &state.pool,
        user_id,
        payload.username.as_deref(),
        payload.email.as_deref(),
        hashed_password.as_deref(),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_verify_email(
    State(state): State<AppState>,
    Query(payload): Query<VerifyEmailQuery>,
) -> Result<StatusCode, AuthError> {
    db::consume_email_verification_token(&state.pool, &crypto::hash_refresh_token(&payload.token))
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

const OAUTH_STATE_COOKIE: &str = "oauth_state";

fn oauth_state_cookie(config: &Config, ttl: time::Duration, state: &str) -> Cookie<'static> {
    Cookie::build((OAUTH_STATE_COOKIE, state.to_string()))
        .path(config.cookie_path.clone())
        .http_only(true)
        .secure(config.cookie_secure)
        .same_site(SameSite::Lax)
        .max_age(ttl)
        .build()
}

pub async fn handle_oauth_authorize(
    State(state): State<AppState>,
    Path(provider_slug): Path<String>,
) -> Result<(CookieJar, Redirect), AuthError> {
    let provider = provider_slug.parse::<Provider>()?;
    let oauth = state
        .config
        .oauth
        .as_ref()
        .ok_or(AuthError::UnknownOAuthProvider)?;
    let settings = oauth
        .settings(provider)
        .ok_or(AuthError::UnknownOAuthProvider)?;

    let client = oauth_client(provider, settings)?;

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

    let mut request = client
        .authorize_url(CsrfToken::new_random)
        .set_pkce_challenge(pkce_challenge);
    for scope in &settings.scopes {
        request = request.add_scope(Scope::new(scope.clone()));
    }
    let (url, csrf) = request.url();

    db::create_oauth_state(
        &state.pool,
        csrf.secret(),
        provider.as_str(),
        pkce_verifier.secret(),
        time::OffsetDateTime::now_utc() + oauth.state_ttl,
    )
    .await?;

    let jar = CookieJar::new().add(oauth_state_cookie(
        &state.config,
        oauth.state_ttl,
        csrf.secret(),
    ));
    Ok((jar, Redirect::to(url.as_str())))
}

fn oauth_client(
    provider: Provider,
    settings: &ProviderSettings,
) -> Result<
    BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>,
    AuthError,
> {
    Ok(BasicClient::new(ClientId::new(settings.client_id.clone()))
        .set_client_secret(ClientSecret::new(settings.client_secret.clone()))
        // Client credentials in the body: both GitHub and Google accept this;
        // HTTP Basic auth is not universally supported on their token endpoints.
        .set_auth_type(AuthType::RequestBody)
        .set_auth_uri(
            AuthUrl::new(provider.auth_url().to_string())
                .map_err(|e| AuthError::OAuth(e.to_string()))?,
        )
        .set_token_uri(
            TokenUrl::new(provider.token_url().to_string())
                .map_err(|e| AuthError::OAuth(e.to_string()))?,
        )
        .set_redirect_uri(
            RedirectUrl::new(settings.redirect_uri.clone())
                .map_err(|e| AuthError::OAuth(e.to_string()))?,
        ))
}

fn dead_oauth_state_cookie(config: &Config) -> Cookie<'static> {
    Cookie::build(OAUTH_STATE_COOKIE)
        .path(config.cookie_path.clone())
        .build()
}

pub async fn handle_oauth_callback(
    State(state): State<AppState>,
    Path(provider_slug): Path<String>,
    Query(query): Query<OAuthCallbackQuery>,
    jar: CookieJar,
) -> Result<Response, AuthError> {
    let provider = provider_slug.parse::<Provider>()?;
    let oauth = state
        .config
        .oauth
        .as_ref()
        .ok_or(AuthError::UnknownOAuthProvider)?;
    let settings = oauth
        .settings(provider)
        .ok_or(AuthError::UnknownOAuthProvider)?;

    if let Some(error) = query.error.as_deref() {
        tracing::debug!(
            %error,
            description = query.error_description.as_deref().unwrap_or(""),
            "oauth provider denied the request"
        );
        return Err(AuthError::OAuthRejected);
    }

    let code = query.code.ok_or(AuthError::OAuthCallbackInvalid)?;
    let state_param = query.state.ok_or(AuthError::OAuthCallbackInvalid)?;

    // Browser binding: a callback replayed in a different browser (login CSRF)
    // carries no matching cookie.
    let cookie_state = jar.get(OAUTH_STATE_COOKIE).map(|c| c.value().to_string());
    if cookie_state.as_deref() != Some(state_param.as_str()) {
        return Err(AuthError::OAuthRejected);
    }

    let (stored_provider, code_verifier) = db::consume_oauth_state(&state.pool, &state_param)
        .await?
        .ok_or(AuthError::OAuthCallbackInvalid)?;
    if stored_provider != provider.as_str() {
        return Err(AuthError::OAuthCallbackInvalid);
    }

    let client = oauth_client(provider, settings)?;
    let http = oauth2::reqwest::Client::new();
    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(PkceCodeVerifier::new(code_verifier))
        .request_async(&http)
        .await
        .map_err(|e| AuthError::OAuth(e.to_string()))?;
    let access_token = token.access_token().secret().to_string();

    let profile = fetch_profile(provider, &http, &access_token).await?;

    let provisioner = state
        .user_provisioner
        .as_ref()
        .ok_or_else(|| AuthError::OAuth("user provisioner not configured".to_string()))?;
    let user_id = provisioner.provision(&profile).await?;

    let session = crypto::issue_session(&state.pool, user_id, &state.config).await?;

    let jar = jar
        .remove(dead_oauth_state_cookie(&state.config))
        .add(refresh_cookie(&state.config, &session.refresh_token));

    let body = match &oauth.success_redirect {
        Some(url) => Redirect::to(url).into_response(),
        None => Json(SessionResponse::from(session)).into_response(),
    };
    Ok((jar, body).into_response())
}

#[derive(serde::Deserialize)]
struct GithubUser {
    id: i64,
    login: String,
    name: Option<String>,
    avatar_url: Option<String>,
}

#[derive(serde::Deserialize)]
struct GithubEmail {
    email: String,
    primary: bool,
    verified: bool,
}

async fn fetch_profile(
    provider: Provider,
    http: &oauth2::reqwest::Client,
    access_token: &str,
) -> Result<ExternalProfile, AuthError> {
    match provider {
        Provider::Github => fetch_github_profile(http, access_token).await,
        Provider::Google => fetch_google_profile(http, access_token).await,
    }
}

async fn fetch_github_profile(
    http: &oauth2::reqwest::Client,
    access_token: &str,
) -> Result<ExternalProfile, AuthError> {
    let user: GithubUser = get_json(http, Provider::Github.user_url(), access_token).await?;
    let emails_url = Provider::Github
        .emails_url()
        .expect("GitHub always exposes an emails endpoint");
    let emails: Vec<GithubEmail> = get_json(http, emails_url, access_token).await?;

    // Only a provider-verified email counts; prefer the primary one.
    let verified = emails
        .iter()
        .filter(|e| e.verified)
        .max_by_key(|e| e.primary);

    Ok(ExternalProfile {
        provider: Provider::Github,
        provider_user_id: user.id.to_string(),
        email: verified.map(|e| e.email.clone()),
        email_verified: verified.is_some(),
        username: Some(user.login),
        name: user.name,
        avatar_url: user.avatar_url,
    })
}

#[derive(serde::Deserialize)]
struct GoogleUser {
    sub: String,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    name: Option<String>,
    picture: Option<String>,
}

async fn fetch_google_profile(
    http: &oauth2::reqwest::Client,
    access_token: &str,
) -> Result<ExternalProfile, AuthError> {
    let user: GoogleUser = get_json(http, Provider::Google.user_url(), access_token).await?;

    // Only expose the email as linking material when Google says it is verified.
    let email = user.email.filter(|_| user.email_verified);
    let email_verified = email.is_some();

    Ok(ExternalProfile {
        provider: Provider::Google,
        provider_user_id: user.sub,
        email,
        email_verified,
        username: None,
        name: user.name,
        avatar_url: user.picture,
    })
}

async fn get_json<T: serde::de::DeserializeOwned>(
    http: &oauth2::reqwest::Client,
    url: &str,
    access_token: &str,
) -> Result<T, AuthError> {
    let response = http
        .get(url)
        .header(oauth2::reqwest::header::USER_AGENT, "auth-core")
        .header(oauth2::reqwest::header::ACCEPT, "application/json")
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| AuthError::OAuth(e.to_string()))?;
    let response = response
        .error_for_status()
        .map_err(|e| AuthError::OAuth(e.to_string()))?;
    let body = response
        .text()
        .await
        .map_err(|e| AuthError::OAuth(e.to_string()))?;
    serde_json::from_str(&body).map_err(|e| AuthError::OAuth(e.to_string()))
}

const MAX_ICON_BYTES: usize = 256 * 1024; // 256 KiB

/// Identifies the image by its magic bytes, never by the client's Content-Type.
fn sniff_image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

pub async fn handle_put_icon(
    State(state): State<AppState>,
    AuthUser { user_id }: AuthUser,
    Json(payload): Json<IconUpload>,
) -> Result<StatusCode, AuthError> {
    let encoded = payload
        .icon
        .split_once("base64,")
        .map(|(_, rest)| rest)
        .unwrap_or(payload.icon.as_str());

    // Reject oversized payloads before decoding, so a huge string cannot allocate.
    let max_encoded = MAX_ICON_BYTES.div_ceil(3) * 4;
    if encoded.len() > max_encoded {
        return Err(AuthError::IconTooLarge);
    }

    let data = STANDARD
        .decode(encoded)
        .map_err(|_| AuthError::InvalidIcon)?;
    if data.len() > MAX_ICON_BYTES {
        return Err(AuthError::IconTooLarge);
    }

    let content_type = sniff_image_type(&data).ok_or(AuthError::InvalidIcon)?;
    db::upsert_icon(&state.pool, user_id, content_type, &data).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_get_icon(
    State(state): State<AppState>,
    AuthUser { user_id }: AuthUser,
) -> Result<Response, AuthError> {
    let (content_type, data) = db::get_icon(&state.pool, user_id)
        .await?
        .ok_or(AuthError::UserNotFound)?;

    let mut response = data.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=300"),
    );
    Ok(response)
}

pub async fn handle_delete_icon(
    State(state): State<AppState>,
    AuthUser { user_id }: AuthUser,
) -> Result<StatusCode, AuthError> {
    db::delete_icon(&state.pool, user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
