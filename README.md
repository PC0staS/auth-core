# auth-core

A reusable authentication library for [axum](https://github.com/tokio-rs/axum) + PostgreSQL.
It keeps all the auth logic in one place so several services can import it. It is a
**library** (`lib.rs`), not a binary.

What it deliberately does **not** do:

- It does not send email. You implement the `Mailer` trait.
- It does not decide which users to create for OAuth sign-ins. You implement `UserProvisioner`.
- It knows nothing about plans, subscriptions, or billing.
- It puts no business data in JWTs (only `sub`, `exp`, `iat`).

## Requirements

- PostgreSQL.
- An axum **0.8** app on **sqlx 0.9** (the crate hands you `Router<AppState>` and `PgPool`,
  so the major versions must match).
- Serve with `into_make_service_with_connect_info::<SocketAddr>()`. The rate limiter reads the
  client IP from connect info (or `X-Forwarded-For`); without it, throttled endpoints return 500.

## Add it to your project

```toml
[dependencies]
auth-core = { git = "https://github.com/pc0stas/auth-core" }
async-trait = "0.1"                     # needed to implement UserProvisioner
```

## Quick start

### 1. Configure

```rust
let config = auth_core::config::Config::from_env()?;
```

Environment variables:

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `JWT_SECRET` | yes | — | HS256 signing key, at least 32 bytes |
| `ACCESS_TTL_SECS` | yes | — | Access token lifetime (> 0 and ≤ refresh TTL) |
| `REFRESH_TTL_SECS` | yes | — | Refresh session lifetime |
| `COOKIE_NAME` | no | `refresh_token` | Refresh cookie name |
| `COOKIE_PATH` | no | `/auth` | Path of the auth cookies |
| `COOKIE_SECURE` | no | `true` | `Secure` cookie flag (defaults to fail closed) |
| `REQUIRE_VERIFIED_EMAIL` | no | `false` | `AuthUser` refuses unverified users |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` / `GITHUB_REDIRECT_URI` | no | — | Enable GitHub OAuth (all three together) |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` / `GOOGLE_REDIRECT_URI` | no | — | Enable Google OAuth (all three together) |
| `OAUTH_STATE_TTL_SECS` | no | `600` | Lifetime of a started OAuth login |
| `OAUTH_SUCCESS_REDIRECT` | no | — | Where the OAuth callback redirects the browser |

You can also build `Config` in code:

```rust
let config = Config::new(
    secret,                  // impl Into<Vec<u8>>, >= 32 bytes
    access_ttl,              // time::Duration
    refresh_ttl,             // time::Duration
    "refresh_token",         // cookie name
    true,                    // cookie_secure
    false,                   // require_verified_email
    "/auth",                 // cookie_path
)?;
```

To enable OAuth programmatically, build an `auth_core::oauth::OAuthConfig` and call
`config = config.with_oauth(oauth_config);`.

### 2. Connect and migrate

```rust
let pool = auth_core::db::connect(&database_url).await?;
```

`db::connect` opens the pool and runs the crate's embedded migrations into the **`auth`**
schema. Your app is free to use `public` (or any other schema) without collisions.

> **Shared migration table.** sqlx always records migrations in `public._sqlx_migrations`, and
> the crate's migrator uses `set_ignore_missing(true)`. If your app runs its own migrations on
> the same database, number them from **`1001`** and also call `set_ignore_missing(true)`:

```rust
let mut migrator = sqlx::migrate!("./migrations");
migrator.set_ignore_missing(true);
migrator.run(&pool).await?;
```

### 3. Implement the traits

#### `Mailer`

```rust
use auth_core::mailer::Mailer;

struct ConsoleMailer;

impl Mailer for ConsoleMailer {
    fn send_password_reset(&self, email: &str, token: &str) {
        eprintln!("reset token for {email}: {token}");
    }

    fn send_email_verification(&self, email: &str, token: &str) {
        eprintln!("verification token for {email}: {token}");
    }
}
```

The methods are synchronous. If you send over the network, hand the work off to a channel or
`tokio::spawn`. If you pass `mailer: None`, the crate logs the token instead (dev mode).

#### `UserProvisioner`

Called when someone signs in through OAuth and there is **no existing link** in
`auth.oauth_accounts`. You map the external identity to a local user id (creating the user if
needed); the crate then stores the link and issues the session.

```rust
use async_trait::async_trait;
use auth_core::{
    db,
    error::AuthError,
    oauth::{ExternalProfile, UserProvisioner},
};
use sqlx::PgPool;
use uuid::Uuid;

struct MyProvisioner {
    pool: PgPool,
}

#[async_trait]
impl UserProvisioner for MyProvisioner {
    async fn provision(&self, profile: &ExternalProfile) -> Result<Uuid, AuthError> {
        // Link an existing account only when the provider verified the email.
        if profile.email_verified {
            if let Some(email) = profile.email.as_deref() {
                if let Some(user) = db::find_user_by_email(&self.pool, email).await? {
                    return Ok(user.id);
                }
            }
        }

        // No usable email -> refuse the login (403). Adjust to your policy.
        let Some(email) = profile.email.as_deref() else {
            return Err(AuthError::OAuthRejected);
        };

        // Usernames are unique; pick something deterministic or random here.
        let username = profile.username.as_deref().unwrap_or("oauth-user");
        let user = db::create_user(&self.pool, username, email, None).await?;

        if profile.email_verified {
            db::update_user_email_verified_at(
                &self.pool,
                user.id,
                sqlx::types::time::OffsetDateTime::now_utc(),
            )
            .await?;
        }

        Ok(user.id)
    }
}
```

Key points:

- `profile.email_verified` is **true only when the provider verified the email**. The crate never
  sets `email_verified_at` on its own; that is your call here.
- Return `Err(AuthError::OAuthRejected)` to refuse the login (HTTP 403, no session).
- `provider_user_id` is stable per provider; `username`/`name`/`avatar_url` may be `None`.

### 4. Wire the router

```rust
use std::sync::Arc;
use auth_core::{config::Config, db, routes::router, state::AppState};
use axum::{Router, routing::get};
use sqlx::PgPool;

let config = Config::from_env()?;
let pool = db::connect(&std::env::var("DATABASE_URL")?).await?;

let state = AppState {
    pool: pool.clone(),
    config,
    mailer: Some(Arc::new(ConsoleMailer)),
    user_provisioner: Some(Arc::new(MyProvisioner { pool })),
};

let app = Router::new()
    .route("/health", get(|| async { "ok" }))
    .merge(router())          // Router<AppState>; the crate never calls with_state()
    .with_state(state);

let listener = tokio::net::TcpListener::bind("0.0.0.0:3003").await?;
axum::serve(
    listener,
    app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
)
.await?;
```

The crate adds **only** the layers it owns (rate limiting on its own routes). Logging, CORS,
compression, and timeouts are yours. Remember axum applies `.layer()` only to routes already
registered, and outer layers run first — add your layers after `.merge()`.

## Endpoints

| Method | Path | Auth | Success | Notes |
|---|---|---|---|---|
| POST | `/auth/register` | — | `201` (empty) | Body `{username, email, password}`. No session is issued. |
| POST | `/auth/login` | — | `200 {access_token, expires_in}` | Body `{username?, email?, password}`. Sets refresh cookie. |
| POST | `/auth/refresh` | refresh cookie | `200 {access_token, expires_in}` | Rotates the refresh token. |
| POST | `/auth/logout` | refresh cookie | `204` | Revokes the refresh token, clears the cookie. Idempotent. |
| GET | `/auth/me` | Bearer | `200` user | Protected by the `AuthUser` extractor. |
| DELETE | `/auth/me` | Bearer | `204` | Deletes the account (cascades sessions). |
| PUT | `/auth/me` | Bearer | `204` | Body `{username?, email?, password?}`. Only provided fields change. |
| GET | `/auth/me/icon` | Bearer | `200` bytes | Raw image + `Content-Type`. `404` if unset. |
| PUT | `/auth/me/icon` | Bearer | `204` | Body `{icon}` (base64 or `data:` URL). Max 256 KB; png/jpeg/gif/webp only. |
| DELETE | `/auth/me/icon` | Bearer | `204` | Removes the icon. |
| POST | `/auth/forgot-password` | — | `204` | Body `{email}`. Always 204 (no user enumeration). |
| POST | `/auth/reset-password` | — | `204` | Body `{token, password}`. Revokes all refresh tokens. |
| GET | `/auth/verify-email?token=` | — | `204` | Idempotent (safe to prefetch). |
| POST | `/auth/resend-verification` | Bearer | `204` | Sends a fresh verification token. |
| GET | `/auth/oauth/{provider}` | — | `303` | `provider` is `github` or `google`. Rate limited. |
| GET | `/auth/oauth/{provider}/callback` | OAuth state cookie | `303` or `200` | See OAuth below. |

Unauthorized `401` responses include `WWW-Authenticate: Bearer`.

`AuthUser` is an extractor (`FromRequestParts`): put it in any handler to require a valid access
token, and read `user_id`. When `REQUIRE_VERIFIED_EMAIL=true`, it also rejects unverified users.

## Protecting your routes

Add `AuthUser` as an extractor argument to any of your handlers. It implements
`FromRequestParts<AppState>`, so axum runs it before your handler: it reads
`Authorization: Bearer <access token>`, verifies the JWT, and — when
`REQUIRE_VERIFIED_EMAIL=true` — rejects accounts whose email is not verified.

```rust
use auth_core::models::AuthUser;
use axum::Json;

async fn my_handler(AuthUser { user_id }: AuthUser) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "you_are": user_id }))
}
```

- If the token is missing, invalid, or expired you never enter the handler: the
  rejection is `AuthError` → `401` (with `WWW-Authenticate: Bearer`); an unverified
  account gets `403`.
- `AuthUser` carries only `user_id`. Load the rest with
  `auth_core::db::find_user_by_id(&pool, user_id)` if you need it.
- To protect a whole group of routes, apply it as a layer to a sub-router (your
  router shares `AppState`, so the extractor resolves the same state):

```rust
use auth_core::{models::AuthUser, state::AppState};
use axum::{Router, middleware, routing::get};

let protected = Router::new()
    .route("/orders", get(list_orders))
    .route_layer(middleware::from_extractor_with_state::<AuthUser, AppState>(
        state.clone(),
    ));
```

### Optional auth (public but owner-aware)

`AuthUser` also implements `OptionalFromRequestParts`, so a handler can take
`Option<AuthUser>`. It is `Some` when the request carries a valid token, and `None`
when there is no token, the token is invalid/expired, or the user is not eligible
(unverified under `REQUIRE_VERIFIED_EMAIL`). Database errors still fail the request.

```rust
use auth_core::models::AuthUser;
use axum::{extract::Path, response::IntoResponse};
use uuid::Uuid;

async fn get_profile(
    viewer: Option<AuthUser>,
    Path(target_id): Path<Uuid>,
) -> impl IntoResponse {
    let is_owner = viewer.is_some_and(|v| v.user_id == target_id);
    // return private fields when is_owner, public fields otherwise
    let _ = (is_owner, target_id);
}
```

This is the pattern for public profiles that show extra data to the owner, without
maintaining separate public and authenticated routes.

## Tokens and cookies

- **Access token**: JWT HS256, default 15 min, sent as `Authorization: Bearer`. Validated by
  signature only — not stored in the database and not revocable.
- **Refresh token**: opaque 32-byte value, stored as `sha256(token)`. Sent in an
  `HttpOnly; SameSite=Lax; Path=<COOKIE_PATH>; Max-Age=<refresh_ttl>` cookie, `Secure` according
  to `COOKIE_SECURE` (default `true`).
- **Rotation**: each refresh deletes its row and creates another in the same `family_id`.
  Reusing an already-rotated token revokes the whole family (treated as theft) and returns `401`
  with the cookie cleared.
- `POST /auth/register` issues **no** session. A session is created by `login` and renewed by
  `refresh`.

## OAuth (GitHub / Google)

Authorization Code flow with **PKCE (S256)**. Providers are a closed enum
`auth_core::oauth::Provider { Github, Google }`.

1. `GET /auth/oauth/{provider}` generates `state` + `code_verifier`, stores a row in
   `auth.oauth_states`, sets the `oauth_state` cookie, and redirects (303) to the provider.
   Register the provider's redirect URI as `…/auth/oauth/{provider}/callback`.
2. `GET /auth/oauth/{provider}/callback` verifies the cookie matches the `state` query parameter
   (browser binding, blocks login CSRF), consumes the state exactly once, exchanges the `code`
   using the stored verifier, and fetches the profile:
   - **GitHub**: `GET /user` + `GET /user/emails` (scope `user:email`); only a `verified: true`
     email is used, preferring `primary`.
   - **Google**: `GET /userinfo` (scopes `openid email profile`); `email_verified` comes in the
     response.
3. It calls `UserProvisioner::provision`, records `auth.oauth_accounts`, and issues a session:
   - Sets the refresh cookie and redirects (303) to `OAUTH_SUCCESS_REDIRECT`, if set.
   - Otherwise returns `200 {access_token, expires_in}` with the refresh cookie (for
     non-browser clients and tests).

Only a provider-**verified** email is passed to the provisioner as linking material.

## Rate limiting

A single `tower_governor` limiter guards `register`, `login`, `forgot-password`,
`resend-verification`, and `oauth/{provider}`: 4 requests/second sustained, burst of 5. The
counter is **per process** and keyed by `SmartIpKeyExtractor` (`X-Forwarded-For` / `X-Real-IP`
then the peer IP). Behind a proxy, make sure it overwrites those headers; if the service is
exposed directly, callers can spoof them. Exceeding the limit returns `429` with `Retry-After`.

## Database schema

Everything the crate owns lives in the **`auth`** schema:

```sql
auth.users(id uuid pk, username text, email text, password_hash text nullable,
           email_verified_at timestamptz, disabled_at timestamptz, created_at timestamptz)
auth.refresh_tokens(id uuid pk, user_id uuid fk, token_hash bytea,
                    family_id uuid, expires_at timestamptz, revoked_at timestamptz)
auth.password_reset_tokens(id uuid pk, user_id uuid fk, token_hash bytea,
                           expires_at timestamptz, used_at timestamptz)
auth.email_verification_tokens(id uuid pk, user_id uuid fk, token_hash bytea,
                               expires_at timestamptz, used_at timestamptz)
auth.oauth_accounts(id uuid pk, user_id uuid fk, provider text,
                    provider_user_id text, unique(provider, provider_user_id))
auth.oauth_states(state text pk, provider text, code_verifier text,
                  created_at timestamptz, expires_at timestamptz)
auth.icons(user_id uuid pk, content_type text, data bytea, updated_at timestamptz)
```

Icons are stored as raw bytes in their own table (not on `auth.users`, so user lookups
never load the blob). The type is detected from magic bytes (png/jpeg/gif/webp; SVG is
rejected) and the decoded size is capped at 256 KB. `GET /auth/me/icon` uses Bearer auth,
so a plain `<img src>` cannot authenticate — fetch it with the `Authorization` header and
use a blob URL.

- `password_hash` is nullable: OAuth-only users have no password.
- `email` and `username` are unique (case-insensitive) and required.
- To disable an account, set `auth.users.disabled_at` (the crate does not expose this endpoint).
  Disabled users get `403` on login and their refresh family is revoked.

## Errors

Handlers return `auth_core::error::AuthError`, which converts to an HTTP response:

- `409` email/username taken, `404` not found/unknown provider, `400` bad input,
  `401` invalid/expired/missing token, `403` unverified/disabled/oauth rejected,
  `500` internal (details are logged, never returned).
- Login responds identically for "unknown email" and "wrong password".

## Operational notes

- **Argon2 memory**: hashing uses Argon2id (~64 MB per hash). Size your instances accordingly.
- **Per-process state**: rate-limit counters and the OAuth-state table are not shared across
  instances for the limiter; use a shared store if you need a global limit.
- **Cookies**: `COOKIE_SECURE` defaults to `true`. Set it to `false` only for local HTTP dev.
- **Migrations**: `db::connect` runs with `ignore_missing`; deleting a migration file will not
  be detected by the crate.
