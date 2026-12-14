# auth-core

Crate de autenticación reutilizable para proyectos con axum + Postgres.
Aquí vive **toda** la lógica. Es una librería (`lib.rs`), no un binario.

## Idea

Un solo sitio donde está la auth, que distintos servicios importan. Lo que la crate NO hace a propósito:

- No manda correos (define el trait `Mailer`, la app lo implementa).
- No decide qué usuarios crear en OAuth (trait `UserProvisioner`).
- No conoce planes, suscripciones ni Stripe.
- No mete claims de negocio en el JWT (solo `sub`, `exp`, `iat`, `jti`, `typ`).

## Superficie pública

- `Router` — montable con `.merge()` en el router de la app.
- `AuthUser` — extractor `FromRequestParts`; protege handlers.
- `Config` — secreto JWT, TTLs, nombre de cookie.
- `Mailer` / `UserProvisioner` — traits que implementa la app.
- Migraciones SQL (embebidas con `sqlx::migrate!`).

Todo lo demás va `pub(crate)`: `issue_tokens`, `rotate`, `hash_password`, etc.

## Endpoints

```
POST /auth/register             201, sin cuerpo, sin sesión
POST /auth/login
POST /auth/refresh              (cookie)
POST /auth/logout               (cookie)
GET  /auth/me                   (Bearer)
DELETE /auth/me                 (Bearer)
POST /auth/forgot-password
POST /auth/reset-password
GET  /auth/verify-email?token=  idempotente
POST /auth/resend-verification  (Bearer, rate limited)
GET  /auth/oauth/{provider}            303 al proveedor (github | google)
GET  /auth/oauth/{provider}/callback   canje + UserProvisioner + sesión
```

## Modelo de tokens

- **Access token**: JWT HS256, 15 min. Va en `Authorization: Bearer`.
  No se guarda en BD — se valida por firma. No revocable.
- **Refresh token**: string opaco de 32 bytes (OsRng → base64url).
  Se guarda en BD como `sha256(token)`, nunca en claro.
  Cookie `HttpOnly; SameSite=Lax; Path=/auth; Max-Age=refresh_ttl`, y `Secure`
  según `COOKIE_SECURE` (default `true`: falla cerrado). Dura 30 días.
- **Rotación**: cada refresh borra su fila y crea otra con el mismo `family_id`.
  Reutilizar un token ya rotado revoca la familia entera (= robo).

`POST /auth/register` **no** emite sesión: devuelve 201 sin cuerpo. La sesión
nace en `login` (y se renueva en `refresh`). Registrar no es identificarse.

Por qué SHA-256 y no Argon2 en el refresh: el token ya tiene 256 bits de
entropía real; no hay nada que adivinar, así que hashear rápido basta.

## Tablas

```sql
auth.users(id uuid pk, email citext unique, password_hash text nullable,
           email_verified_at timestamptz, disabled_at timestamptz, created_at)
auth.refresh_tokens(id uuid pk, user_id uuid fk, token_hash bytea,
                    family_id uuid, expires_at, revoked_at)
auth.password_reset_tokens(id uuid pk, user_id uuid fk, token_hash bytea,
                           expires_at, used_at)
auth.email_verification_tokens(id uuid pk, user_id uuid fk, token_hash bytea,
                               expires_at, used_at)
auth.oauth_accounts(id uuid pk, user_id uuid fk, provider text,
                    provider_user_id text, unique(provider, provider_user_id))
auth.oauth_states(state text pk, provider text, code_verifier text,
                  created_at timestamptz, expires_at timestamptz)
```

Todo lo de la crate vive en el schema **`auth`**. La app es libre de usar `public`
(o el que quiera) sin colisiones. Ojo: `_sqlx_migrations` lo sigue creando cada
migrador en `public`, así que si la app tiene migraciones propias necesitan
versiones a partir de `1001` y `Migrator::set_ignore_missing(true)`.

`password_hash` es nullable: los usuarios de OAuth no tienen contraseña.

## OAuth (GitHub / Google)

Authorization Code + PKCE (S256). Enum cerrado `Provider { Github, Google }`:
cada variante sabe sus endpoints, así que añadir un proveedor obliga a rellenar
cada `match` (el compilador no deja huecos). Credenciales del cliente en el body
del token endpoint (`client_secret_post`), que ambos aceptan.

- `GET /auth/oauth/{provider}`: genera `state` + `code_verifier`, guarda la fila
  en `auth.oauth_states` (`state` es PK; se consume con un único
  `DELETE … RETURNING`), pone cookie `oauth_state` (`HttpOnly; SameSite=Lax;
  Path=cookie_path`) y responde 303. La ruta va rate-limited.
- `GET …/callback`: exige que la cookie coincida con el `state` de la query
  (binding de navegador → corta login CSRF), consume el state, canjea el `code`
  con el verifier y obtiene el perfil:
  - **GitHub**: `GET /user` + `GET /user/emails` (scope `user:email`); solo cuenta
    un email `verified: true` (prefiere `primary`).
  - **Google**: `GET /userinfo` (scope `openid email profile`); `email_verified`
    viene en la propia respuesta.
  El email llega al provisioner como material de vínculo **solo** si el proveedor
  lo dio verificado; la crate nunca escribe `email_verified_at` por su cuenta.
- `UserProvisioner::provision(&ExternalProfile) -> Result<Uuid, AuthError>`:
  la app crea/vincula el usuario (puede rechazar con `AuthError::OAuthRejected`
  → 403). Después la crate inserta `auth.oauth_accounts` y emite sesión: cookie
  de refresh + 303 a `OAUTH_SUCCESS_REDIRECT`, o JSON `{access_token, expires_in}`
  si no está definido.

Env: `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` / `GITHUB_REDIRECT_URI` y
`GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` / `GOOGLE_REDIRECT_URI` (cada
proveedor todo-o-nada; parcial = error). Opcionales: `OAUTH_STATE_TTL_SECS`
(600) y `OAUTH_SUCCESS_REDIRECT`.

## Plan por fases

### Fase 0 — Esqueleto
- Convertir a librería: `src/lib.rs` con los módulos, `main.rs` fuera o mínimo.
- `Cargo.toml` con: `axum`, `tokio`, `sqlx` (postgres, runtime-tokio-rustls,
  migrate, uuid, time), `serde`, `serde_json`, `argon2`, `jsonwebtoken`,
  `rand`, `sha2`, `base64`, `tracing`, `thiserror`.

  **Fechas: usar `time`, no `chrono`.** chrono está marcado como unmaintained
  en RustSec (RUSTSEC-2026-0543, nov 2026) y su propio README recomienda
  migrar a `jiff` o `time`. sqlx soporta `time` nativamente (feature `time`,
  `sqlx::types::time`), así que `timestamptz` <-> `time::OffsetDateTime` va
  directo. Fijar la versión y correr `cargo audit` en CI: `time` también ha
  tenido advisories puntuales (RUSTSEC-2026-0009, DoS por stack exhaustion,
  ya corregido).
- `config.rs`, `db.rs` (pool + migraciones), `error.rs` (`AppError` →
  `IntoResponse`), `state.rs` (`AppState`).

**Hecho cuando:** `cargo build` compila y `cargo test` corre (sin tests aún).

### Decisión: Postgres, no `AnyPool`

`sqlx::any::AnyPool` elige driver en runtime según la URL, pero **rompe los
macros `query!`/`query_as!`** (se compilan contra un motor concreto y el
driver `Any` no es introspeccionable). Devuelve además `AnyValue` opaco, sin
tipos, y los tipos Postgres-específicos (`citext`, `uuid`, `timestamptz`,
`bytea`) pierden su mapeo. Está pensado para herramientas genéricas, no para
una librería con esquema fijo.

Consecuencia: `PgPool` + `query!` verificados en compilación.

Para dejar la puerta abierta a SQLite sin pagar el precio hoy: el acceso a
datos va detrás de traits internos (`pub(crate) trait UserRepo`, etc.) con una
sola implementación Postgres. Si algún día hace falta portar, la costura ya
existe.

### Fase 1 — Migraciones
- Las 4 tablas de arriba.
- `db::migrate(&pool)` llamada al arrancar.

**Hecho cuando:** levantando Postgres en local, las tablas existen.

### Fase 2 — Register + login (sin tokens)
- `register`: validar email, `argon2` hash, insert. 409 si existe.
- `login`: buscar por email, verificar. De momento devuelve `user_id`.

**Hecho cuando:** `curl` crea usuario y hace login; email duplicado → 409.

### Fase 3 — JWT + extractor + me
- `jsonwebtoken` HS256, secreto ≥32 bytes desde `Config`.
- `login` devuelve `{access_token, expires_in}`.
- `AuthUser` con `FromRequestParts<AppState>`.
- `GET /auth/me` protegido.

**Hecho cuando:** `/auth/me` con Bearer devuelve el usuario; sin él, 401.

### Fase 4 — Refresh con rotación (la fase crítica)
- Tabla `refresh_tokens` con `family_id`.
- `refresh`: `sha256(cookie)` → buscar → borrar fila → crear nueva (misma family).
- Token ya rotado → revocar toda la family.
- `logout`: revocar la fila.

**Hecho cuando:** usar dos veces el mismo refresh da 401 y mata la sesión.

### Fase 5 — Reset password
- Trait `Mailer` + impl de consola para desarrollo.
- `forgot-password`: token de un uso, 15 min, guardado como hash.
- `reset-password`: nuevo hash + revocar todos los refresh del usuario.

**Hecho cuando:** flujo completo leyendo el token en el log.

### Fase 6 — Endurecer

- **Rate limiting con `tower-governor`** (axum NO lo trae; es un layer de Tower,
  algoritmo GCRA). Añadir a Cargo.toml:
  `tower_governor = { version = "0.8", features = ["axum"] }`.

  ```rust
  use std::sync::Arc;
  use tower_governor::{governor::GovernorConfigBuilder, GovernorLayer};

  let login_limiter = Arc::new(
      GovernorConfigBuilder::default()
          .per_second(4)    // 1 token cada 250 ms (ritmo sostenido)
          .burst_size(5)    // tolera 5 seguidos
          .finish().unwrap(),
  );

  Router::new()
      .route("/auth/register", post(register))
      .route("/auth/login", post(login))
      .route("/auth/forgot-password", post(forgot))
      .layer(GovernorLayer { config: login_limiter.clone() })
  ```

  **Las cuatro trampas, obligatorias:**
  - Detrás de nginx/Cloudflare, `PeerIpKeyExtractor` ve la IP del proxy y limita
    a todos como uno → usar **`SmartIpKeyExtractor`** (lee `X-Forwarded-For` /
    `X-Real-IP`).
  - **Cada `GovernorConfigBuilder` nuevo crea un limitador independiente**;
    compartir la config con `Arc` o no comparten estado.
  - `.per_second(n)` = "1 token cada 1/n s", NO "n por segundo". El burst va
    aparte con `.burst_size()`.
  - El límite es **por proceso**: varias instancias = varios contadores. Para
    límite global hace falta Redis.
  - Alternativa sin dependencia extra: `HashMap<IP, Instant>` en `AppState`
    (~40 líneas), con peores garantías.

- Mismo error y mismo tiempo para "email no existe" y "password mal".
- Tests con `sqlx::test`: registro duplicado, token caducado, token reutilizado.
- `tracing` sin datos sensibles.

**Hecho cuando:** ≥8 tests verdes y ráfagas de login por encima del burst
devuelven 429 con `retry-after`.

### Fase 7 — OAuth GitHub
- Crate `oauth2`, Authorization Code + PKCE.
- Tabla `oauth_accounts`.
- Trait `UserProvisioner` para el upsert (lo implementa la app).
- Vincular por email **solo si viene verificado**.

**Hecho cuando:** login con GitHub crea usuario sin password.

### Fase 8 — Google
Copiar GitHub cambiando URLs y scopes. Ojo: GitHub puede devolver
`email: null` → hay que pedir `/user/emails`.

## Notas para más adelante (NO ahora)

- **Billing**: Stripe Checkout + webhook idempotente. Los planes van en la BD
  del servicio, consultados por handler. **Nunca en el JWT**: si el usuario
  cambia de plan, el token viejo mentiría hasta 15 min.
- **No merece crate propia**: Stripe no se abstrae bien; se copia-pega por
  proyecto. Lo único aislable son las ~80 líneas de verificación de firma +
  idempotencia del webhook.
- **Logging**: la crate NO instala subscriber ni emite logs de acceso. El
  binario instala `axum-request-logger::init_logging()` una sola vez y pone
  `RequestLogger` como layer **después** del merge (afecta a todo), con
  `into_make_service_with_connect_info::<SocketAddr>()` en el serve o el log
  sale sin IP.
- **Despliegue**: no es parte de esta crate. Si algún día va a Lambda:
  `cargo-lambda` + `lambda_http`, Neon con endpoint `-pooler`, pool de 1-2
  conexiones, **512 MB mínimo de RAM** (Argon2id usa 64 MB por hash).

## Reglas de diseño

1. Claims estándar solo. Cero negocio en el JWT.
2. Superficie pública mínima. Todo lo demás `pub(crate)`.
3. Nunca inventar criptografía. `argon2` y `jsonwebtoken` hacen el trabajo.
4. Las apps inyectan Mailer y Provisioner; la crate no sabe de SMTP ni de tablas
   ajenas.

## Layers: qué pone la crate y qué no

La crate **sí** aplica los layers de lo que es responsabilidad de auth, sobre sus
propias rutas:

- rate limit en `/auth/register`, `/auth/login` y `/auth/forgot-password`
  (`tower-governor` con `SmartIpKeyExtractor`, para leer `X-Forwarded-For`
  detrás de proxy),
- nada más. **No** pone logger, CORS, compresión ni timeouts: eso es de la app.

Consecuencia obligatoria: el binario debe servir con
`into_make_service_with_connect_info::<SocketAddr>()`. Sin eso, una petición sin
`X-Forwarded-For` no tiene IP que extraer y el layer responde **500**. Y si el
servicio está expuesto directamente a internet, `SmartIpKeyExtractor` se puede
saltar enviando ese header: solo es fiable detrás de un proxy que lo sobrescriba.

Recordatorio de axum: `.layer()` solo afecta a las rutas ya registradas en ese
router cuando se llama, y el orden de ejecución va de fuera hacia dentro (los
layers de la app corren antes que los de la crate).

La crate **nunca** llama a `.with_state()` ni define `fallback`, para poder
componerse con `merge`.

## Dónde nos quedamos (14 dic 2026)

Fases 0–6 cerradas, verificadas contra la API real (`:3003`), no solo compilando.
`cargo test`: **25 verdes** (14 unitarios + 11 de integración en
`tests/auth_flow.rs`, con `Router::oneshot` + `#[sqlx::test]`). `cargo check`
sin warnings.

### Hecho

- **Rutas**: `register` (201, **sin sesión**), `login`, `refresh`, `logout`,
  `me` (GET/DELETE), `forgot-password`, `reset-password`, `verify-email`
  (GET, idempotente), `resend-verification`.
- **Tokens**: access JWT HS256 15 min; refresh opaco 32 B guardado como SHA-256,
  rotación por `family_id`. Reuso → 401, revoca la familia y borra la cookie.
- **Cookie del refresh**: `HttpOnly; SameSite=Lax; Path=/auth; Max-Age=refresh_ttl`
  y `Secure` por `COOKIE_SECURE` (default **true**: falla cerrado).
- **Errores**: `AuthError` → status por variante. Los 401 llevan
  `WWW-Authenticate: Bearer`. "Email no existe" responde igual que "password mal".
- **Rate limit**: `tower_governor` + `SmartIpKeyExtractor`, 4 req/s con burst 5,
  solo en `register`, `login`, `forgot-password` y `resend-verification`, que
  **comparten** limitador. Exige `into_make_service_with_connect_info::<SocketAddr>()`
  en el binario (si no, 500: `UnableToExtractKey`).
- **Cuenta deshabilitada** (`users.disabled_at`, migración 0005): 403 en `login`
  (después de comprobar la contraseña) y dentro de `rotate_refresh_token`, que
  además revoca la familia. El setter es de la app.
- **Verificación de email** (`auth.email_verification_tokens`, 0006): `VERIFY_TTL`
  24 h, enlace `GET /auth/verify-email?token=` **idempotente** (un prefetch no
  rompe el enlace), reenvío autenticado por bearer. El gate vive en `AuthUser` y
  es **condicional** a `require_verified_email`: cuando el flag está apagado no
  se paga la query.
- **Schema**: todo lo de la crate en `auth.*`; la app usa `public` (o lo que
  quiera) sin colisiones.
- **Admin**: fuera de la crate, en auth-service: `public.user_roles`, extractor
  `AdminUser` (sobre `AuthUser`) y `/admin/users/{id}/disable|enable`.

### Migraciones compartidas (importante)

Ambos migradores escriben en `public._sqlx_migrations`, porque sqlx no permite
cambiar el nombre de esa tabla. Consecuencias, ya aplicadas:

- `db::connect` corre su migrador con **`set_ignore_missing(true)`**. Sin eso, el
  **segundo arranque** revienta con `VersionMissing(1001)` en cuanto la app ha
  aplicado sus propias versiones.
- Las migraciones de la app se numeran **desde `1001`** y también con
  `ignore_missing`.

### Pendiente, en orden

1. **`Mailer` real en auth-service** (`ConsoleMailer`). Hoy es `mailer: None` y
   los tokens de reset y verificación solo aparecen en el log del binario.
2. **Conectar `UserProvisioner` en auth-service**: hoy es `None`, así que el
   callback OAuth devuelve 500. Implementarlo con `db::create_user(.., None)` +
   `db::update_user_email_verified_at(..)` y pasarlo en `AppState`.
3. Alinear el README de auth-service: arrastra ejemplos viejos
   (`config.database_url`, `auth_core::router(state)`, puerto 9000).

### Deuda conocida (no bloquea)

- **`ignore_missing` en la crate**: si se borra un fichero de migración por
  error, `db::connect` ya no lo detecta.
- **Rename pendiente**: `generate_refresh_token` / `hash_refresh_token` también
  se usan para reset y verificación; deberían ser `generate_opaque_token` /
  `hash_token` (6 llamadas).
- **Hash dummy de `login`**: usa `m=4096` y `Argon2::default()` usa `m=19456`; el
  timing no está igualado.
- **`disabled_at` no se comprueba en `AuthUser`**: un baneado conserva su access
  hasta 15 min, pero no puede renovarlo.
- **`email_verified_at` no se comprueba en `login`**: el gate es de autorización
  (`AuthUser`). Un no verificado puede loguearse y pedir reenvío; es intencional.
- **Prefijo `__Secure-`** en el nombre de la cookie: una línea, cuando se toquen
  cookies otra vez.
- **Test indirecto**: que el flag apagado deje pasar a un no verificado se prueba
  vía el test de `register` + `/auth/me`, que corre con el flag a `false`; no hay
  un caso explícito.
- Usuarios de prueba en la BD de desarrollo (`v…`, `w…`, `g…`); limpiar con
  `docker compose down -v` antes de una prueba seria.
