use std::sync::{Arc, Mutex};

use auth_core::{
    config::Config,
    mailer::Mailer,
    oauth::{OAuthConfig, ProviderSettings},
    routes::router,
    state::AppState,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::Duration;
use tower::ServiceExt;

const EMAIL: &str = "pablo@example.com";
const PASSWORD: &str = "Secreta123!";

#[derive(Default)]
struct CapturingMailer {
    reset: Mutex<Option<String>>,
    verification: Mutex<Option<String>>,
}

impl Mailer for CapturingMailer {
    fn send_password_reset(&self, _email: &str, token: &str) {
        *self.reset.lock().unwrap() = Some(token.to_string());
    }

    fn send_email_verification(&self, _email: &str, token: &str) {
        *self.verification.lock().unwrap() = Some(token.to_string());
    }
}

impl CapturingMailer {
    fn reset_token(&self) -> String {
        self.reset
            .lock()
            .unwrap()
            .clone()
            .expect("the mailer should have received a reset token")
    }

    fn verification_token(&self) -> String {
        self.verification
            .lock()
            .unwrap()
            .clone()
            .expect("the mailer should have received a verification token")
    }
}

fn app_with(
    pool: PgPool,
    mailer: Option<Arc<dyn Mailer>>,
    require_verified_email: bool,
) -> Router {
    let config = Config::new(
        vec![7u8; 32],
        Duration::minutes(15),
        Duration::days(30),
        "refresh_token",
        false,
        require_verified_email,
        "/auth",
    )
    .expect("test config should be valid");

    router().with_state(AppState {
        pool,
        config,
        mailer,
        user_provisioner: None,
    })
}

fn app(pool: PgPool) -> Router {
    app_with(pool, None, false)
}

fn credentials() -> Value {
    json!({ "username": "pablo", "email": EMAIL, "password": PASSWORD })
}

fn post(uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        // Present so SmartIpKeyExtractor has a key without ConnectInfo.
        .header("x-forwarded-for", "203.0.113.7")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request should build")
}

fn refresh_with(cookie: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/auth/refresh")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("request should build")
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .expect("request should build")
}

fn me_request(access: &str) -> Request<Body> {
    Request::builder()
        .uri("/auth/me")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .expect("request should build")
}

fn post_bearer(uri: &str, access: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("x-forwarded-for", "203.0.113.7")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .expect("request should build")
}

/// `name=value` de la primera cabecera `Set-Cookie`, sin atributos.
fn refresh_cookie(response: &Response) -> String {
    response
        .headers()
        .get(header::SET_COOKIE)
        .expect("response should set a cookie")
        .to_str()
        .expect("cookie should be ascii")
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn body_json(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).expect("body should be json")
}

async fn register(pool: &PgPool) -> Response {
    app(pool.clone())
        .oneshot(post("/auth/register", &credentials()))
        .await
        .expect("router should answer")
}

async fn login(pool: &PgPool) -> Response {
    app(pool.clone())
        .oneshot(post("/auth/login", &credentials()))
        .await
        .expect("router should answer")
}

async fn register_and_login(pool: &PgPool) -> Response {
    assert_eq!(register(pool).await.status(), StatusCode::CREATED);
    let logged_in = login(pool).await;
    assert_eq!(logged_in.status(), StatusCode::OK);
    logged_in
}

async fn access_token(app: Router) -> String {
    body_json(
        app.oneshot(post("/auth/login", &credentials()))
            .await
            .expect("login should answer"),
    )
    .await["access_token"]
        .as_str()
        .expect("login should return an access token")
        .to_string()
}

#[sqlx::test]
async fn register_returns_201_without_a_session_and_me_returns_the_user(pool: PgPool) {
    assert_eq!(register(&pool).await.status(), StatusCode::CREATED);

    let access_token = body_json(login(&pool).await).await["access_token"]
        .as_str()
        .expect("access token should be a string")
        .to_string();

    let me = app(pool)
        .oneshot(
            Request::builder()
                .uri("/auth/me")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(me.status(), StatusCode::OK);
    let user = body_json(me).await;
    assert_eq!(user["email"], EMAIL);
    assert!(user.get("password_hash").is_none());
}

#[sqlx::test]
async fn me_without_a_bearer_token_is_401_and_advertises_bearer(pool: PgPool) {
    let response = app(pool)
        .oneshot(
            Request::builder()
                .uri("/auth/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );
}

#[sqlx::test]
async fn reusing_a_rotated_refresh_token_revokes_the_family(pool: PgPool) {
    let first = refresh_cookie(&register_and_login(&pool).await);

    let rotated = app(pool.clone())
        .oneshot(refresh_with(&first))
        .await
        .unwrap();
    assert_eq!(rotated.status(), StatusCode::OK);
    let second = refresh_cookie(&rotated);
    assert_ne!(first, second, "rotation must issue a new token");

    let reused = app(pool.clone())
        .oneshot(refresh_with(&first))
        .await
        .unwrap();
    assert_eq!(reused.status(), StatusCode::UNAUTHORIZED);
    assert!(
        reused
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0"),
        "reuse must clear the dead cookie"
    );

    let after_reuse = app(pool).oneshot(refresh_with(&second)).await.unwrap();
    assert_eq!(
        after_reuse.status(),
        StatusCode::UNAUTHORIZED,
        "the whole family must be dead, not just the reused token"
    );
}

#[sqlx::test]
async fn disabled_account_cannot_log_in(pool: PgPool) {
    assert_eq!(register(&pool).await.status(), StatusCode::CREATED);

    sqlx::query("UPDATE auth.users SET disabled_at = now() WHERE lower(email) = lower($1)")
        .bind(EMAIL)
        .execute(&pool)
        .await
        .expect("user should be disabled");

    let response = app(pool)
        .oneshot(post(
            "/auth/login",
            &json!({ "email": EMAIL, "password": PASSWORD }),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test]
async fn bursts_above_the_limit_get_429_with_retry_after(pool: PgPool) {
    // A single router, so every request hits the same limiter.
    let app = app(pool);

    let mut throttled = None;
    for _ in 0..10 {
        let response = app
            .clone()
            .oneshot(post(
                "/auth/forgot-password",
                &json!({ "email": "nadie@example.com" }),
            ))
            .await
            .unwrap();
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            throttled = Some(response);
            break;
        }
    }

    let response = throttled.expect("a burst above the limit must be throttled");
    assert!(
        response.headers().contains_key("retry-after"),
        "429 must tell the client how long to wait"
    );

    // Same limiter instance: login is behind it too, not just forgot-password.
    let login = app
        .oneshot(post(
            "/auth/login",
            &json!({ "email": "nadie@example.com", "password": "x" }),
        ))
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test]
async fn forgot_password_mails_an_unknown_address_nothing(pool: PgPool) {
    let mailer = Arc::new(CapturingMailer::default());

    let response = app_with(pool, Some(mailer.clone()), false)
        .oneshot(post(
            "/auth/forgot-password",
            &json!({ "email": "nadie@example.com" }),
        ))
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::NO_CONTENT,
        "same response whether the email exists or not"
    );
    assert!(
        mailer.reset.lock().unwrap().is_none(),
        "no token for ghosts"
    );
}

#[sqlx::test]
async fn reset_password_replaces_the_hash_and_kills_existing_sessions(pool: PgPool) {
    let cookie = refresh_cookie(&register_and_login(&pool).await);
    let mailer = Arc::new(CapturingMailer::default());

    let forgot = app_with(pool.clone(), Some(mailer.clone()), false)
        .oneshot(post("/auth/forgot-password", &json!({ "email": EMAIL })))
        .await
        .unwrap();
    assert_eq!(forgot.status(), StatusCode::NO_CONTENT);
    let token = mailer.reset_token();

    let reset = app(pool.clone())
        .oneshot(post(
            "/auth/reset-password",
            &json!({ "token": token, "password": "NuevaSecreta456!" }),
        ))
        .await
        .unwrap();
    assert_eq!(reset.status(), StatusCode::NO_CONTENT);

    let old_session = app(pool.clone())
        .oneshot(refresh_with(&cookie))
        .await
        .unwrap();
    assert_eq!(
        old_session.status(),
        StatusCode::UNAUTHORIZED,
        "resetting the password must revoke every refresh token"
    );

    let repeated = app(pool.clone())
        .oneshot(post(
            "/auth/reset-password",
            &json!({ "token": token, "password": "OtraMas789!" }),
        ))
        .await
        .unwrap();
    assert_eq!(
        repeated.status(),
        StatusCode::UNAUTHORIZED,
        "a reset token is single use"
    );

    let old_password = app(pool.clone())
        .oneshot(post(
            "/auth/login",
            &json!({ "email": EMAIL, "password": PASSWORD }),
        ))
        .await
        .unwrap();
    assert_eq!(old_password.status(), StatusCode::NOT_FOUND);

    let new_password = app(pool)
        .oneshot(post(
            "/auth/login",
            &json!({ "email": EMAIL, "password": "NuevaSecreta456!" }),
        ))
        .await
        .unwrap();
    assert_eq!(new_password.status(), StatusCode::OK);
}

#[sqlx::test]
async fn unverified_users_are_forbidden_on_protected_routes(pool: PgPool) {
    let app = app_with(pool, Some(Arc::new(CapturingMailer::default())), true);

    let registered = app
        .clone()
        .oneshot(post("/auth/register", &credentials()))
        .await
        .unwrap();
    assert_eq!(registered.status(), StatusCode::CREATED);

    let access = access_token(app.clone()).await;
    let me = app.oneshot(me_request(&access)).await.unwrap();
    assert_eq!(me.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test]
async fn verifying_the_email_unblocks_protected_routes(pool: PgPool) {
    let mailer = Arc::new(CapturingMailer::default());
    let app = app_with(pool, Some(mailer.clone()), true);

    assert_eq!(
        app.clone()
            .oneshot(post("/auth/register", &credentials()))
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    let access = access_token(app.clone()).await;

    let token = mailer.verification_token();
    let verified = app
        .clone()
        .oneshot(get(&format!("/auth/verify-email?token={token}")))
        .await
        .unwrap();
    assert_eq!(verified.status(), StatusCode::NO_CONTENT);

    let me = app.oneshot(me_request(&access)).await.unwrap();
    assert_eq!(me.status(), StatusCode::OK);
}

#[sqlx::test]
async fn verifying_twice_is_idempotent(pool: PgPool) {
    let mailer = Arc::new(CapturingMailer::default());
    let app = app_with(pool, Some(mailer.clone()), true);

    assert_eq!(
        app.clone()
            .oneshot(post("/auth/register", &credentials()))
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    let token = mailer.verification_token();
    let link = get(&format!("/auth/verify-email?token={token}"));

    assert_eq!(
        app.clone().oneshot(link).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    // A link scanner or a double click must not turn a good link into an error page.
    assert_eq!(
        app.oneshot(get(&format!("/auth/verify-email?token={token}")))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
}

#[sqlx::test]
async fn unknown_token_is_401_and_resend_requires_a_bearer(pool: PgPool) {
    let mailer = Arc::new(CapturingMailer::default());
    let app = app_with(pool, Some(mailer.clone()), true);

    let unknown = app
        .clone()
        .oneshot(get("/auth/verify-email?token=nope"))
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);

    assert_eq!(
        app.clone()
            .oneshot(post("/auth/register", &credentials()))
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    let first = mailer.verification_token();
    let access = access_token(app.clone()).await;

    let anonymous = app
        .clone()
        .oneshot(post("/auth/resend-verification", &json!({})))
        .await
        .unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let resent = app
        .clone()
        .oneshot(post_bearer("/auth/resend-verification", &access))
        .await
        .unwrap();
    assert_eq!(resent.status(), StatusCode::NO_CONTENT);
    assert_ne!(
        mailer.verification_token(),
        first,
        "resend must mint a new token"
    );
}

fn app_with_oauth(pool: PgPool) -> Router {
    let oauth = OAuthConfig {
        state_ttl: Duration::minutes(10),
        success_redirect: None,
        github: Some(ProviderSettings {
            client_id: "github-client".to_string(),
            client_secret: "github-secret".to_string(),
            redirect_uri: "https://app.test/auth/oauth/github/callback".to_string(),
            scopes: vec!["read:user".to_string(), "user:email".to_string()],
        }),
        google: Some(ProviderSettings {
            client_id: "google-client".to_string(),
            client_secret: "google-secret".to_string(),
            redirect_uri: "https://app.test/auth/oauth/google/callback".to_string(),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
        }),
    };
    let config = Config::new(
        vec![7u8; 32],
        Duration::minutes(15),
        Duration::days(30),
        "refresh_token",
        false,
        false,
        "/auth",
    )
    .expect("test config should be valid")
    .with_oauth(oauth);

    router().with_state(AppState {
        pool,
        config,
        mailer: None,
        user_provisioner: None,
    })
}

fn get_forwarded(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        // Present so SmartIpKeyExtractor has a key without ConnectInfo.
        .header("x-forwarded-for", "203.0.113.7")
        .body(Body::empty())
        .expect("request should build")
}

#[sqlx::test]
async fn oauth_authorize_redirects_with_pkce_and_stores_the_state(pool: PgPool) {
    let response = app_with_oauth(pool.clone())
        .oneshot(get_forwarded("/auth/oauth/github"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(location.starts_with("https://github.com/login/oauth/authorize?"));
    assert!(location.contains("code_challenge_method=S256"));
    assert!(location.contains("code_challenge="));

    let state_in_url = location
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    let cookie_state = set_cookie
        .split("oauth_state=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert_eq!(
        cookie_state, state_in_url,
        "the cookie must carry the same state as the URL"
    );

    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth.oauth_states WHERE state = $1 AND provider = 'github'",
    )
    .bind(&state_in_url)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 1, "the flow's state must be persisted once");
}

#[sqlx::test]
async fn oauth_authorize_rejects_unknown_providers(pool: PgPool) {
    let response = app_with_oauth(pool)
        .oneshot(get_forwarded("/auth/oauth/gitlab"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

fn get_with_cookie(uri: &str, cookie: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("request should build")
}

#[sqlx::test]
async fn oauth_callback_requires_matching_browser_state(pool: PgPool) {
    let app = app_with_oauth(pool);

    let no_cookie = app
        .clone()
        .oneshot(get("/auth/oauth/github/callback?code=c&state=s"))
        .await
        .unwrap();
    assert_eq!(no_cookie.status(), StatusCode::FORBIDDEN);

    let mismatch = app
        .oneshot(get_with_cookie(
            "/auth/oauth/github/callback?code=c&state=s",
            "oauth_state=other",
        ))
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test]
async fn oauth_callback_rejects_unknown_state(pool: PgPool) {
    let response = app_with_oauth(pool)
        .oneshot(get_with_cookie(
            "/auth/oauth/github/callback?code=c&state=ghost",
            "oauth_state=ghost",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[sqlx::test]
async fn oauth_authorize_redirects_to_google(pool: PgPool) {
    let response = app_with_oauth(pool)
        .oneshot(get_forwarded("/auth/oauth/google"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
    assert!(location.contains("code_challenge_method=S256"));
}

fn put_bearer_json(uri: &str, access: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method("PUT")
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request should build")
}

#[sqlx::test]
async fn put_me_updates_only_the_fields_provided(pool: PgPool) {
    register_and_login(&pool).await;
    let app = app(pool);
    let access = access_token(app.clone()).await;

    let updated = app
        .clone()
        .oneshot(put_bearer_json(
            "/auth/me",
            &access,
            &json!({ "username": "renamed" }),
        ))
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::NO_CONTENT);

    let me = body_json(app.clone().oneshot(me_request(&access)).await.unwrap()).await;
    assert_eq!(me["username"], "renamed");
    assert_eq!(me["email"], EMAIL, "an omitted email must stay unchanged");

    assert_eq!(
        app.clone()
            .oneshot(post(
                "/auth/login",
                &json!({ "email": EMAIL, "password": PASSWORD })
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK,
        "an omitted password must not change it"
    );
    assert_ne!(
        app.oneshot(post(
            "/auth/login",
            &json!({ "email": EMAIL, "password": "" })
        ))
        .await
        .unwrap()
        .status(),
        StatusCode::OK,
        "the password must not be blanked to an empty string"
    );
}

fn get_bearer(uri: &str, access: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .expect("request should build")
}

fn delete_bearer(uri: &str, access: &str) -> Request<Body> {
    Request::builder()
        .method("DELETE")
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .expect("request should build")
}

#[sqlx::test]
async fn icon_upload_roundtrip_and_validation(pool: PgPool) {
    register_and_login(&pool).await;
    let app = app(pool);
    let access = access_token(app.clone()).await;

    // Accepts a data URL and stores the raw PNG bytes.
    let upload = app
        .clone()
        .oneshot(put_bearer_json(
            "/auth/me/icon",
            &access,
            &json!({ "icon": "data:image/png;base64,iVBORw0KGgo=" }),
        ))
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::NO_CONTENT);

    let fetched = app
        .clone()
        .oneshot(get_bearer("/auth/me/icon", &access))
        .await
        .unwrap();
    assert_eq!(fetched.status(), StatusCode::OK);
    assert_eq!(
        fetched.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );
    let bytes = to_bytes(fetched.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&bytes[..], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);

    // Non-image content is rejected.
    let bad = app
        .clone()
        .oneshot(put_bearer_json(
            "/auth/me/icon",
            &access,
            &json!({ "icon": "aGVsbG8=" }),
        ))
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // Reading requires authentication.
    let anonymous = app.clone().oneshot(get("/auth/me/icon")).await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    // Deleting removes it.
    let deleted = app
        .clone()
        .oneshot(delete_bearer("/auth/me/icon", &access))
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let gone = app
        .oneshot(get_bearer("/auth/me/icon", &access))
        .await
        .unwrap();
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
}
