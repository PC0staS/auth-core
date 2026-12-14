use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{config::Config, db, error::AuthError, models::Session};

pub(crate) const RESET_TTL: time::Duration = time::Duration::minutes(15);
pub(crate) const VERIFY_TTL: time::Duration = time::Duration::hours(24);

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct AccessClaims {
    pub sub: Uuid, // Subject (user ID)
    pub iat: i64,  // Issued at (timestamp)
    pub exp: i64,  // Expiration time (timestamp)
}

pub fn hash_password(password: &str) -> Result<String, AuthError> {
    let hash: PasswordHash = Argon2::default().hash_password(password.as_bytes())?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), hash)
        .is_ok()
}

pub(crate) fn issue_access(user_id: Uuid, cfg: &Config) -> Result<String, AuthError> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = AccessClaims {
        sub: user_id,
        iat: now,
        exp: now + cfg.access_ttl.whole_seconds(),
    };
    let key = EncodingKey::from_secret(&cfg.jwt_secret)?;
    Ok(jsonwebtoken::encode(&Header::default(), &claims, &key)?)
}

pub(crate) fn verify_access(token: &str, cfg: &Config) -> Result<Uuid, AuthError> {
    let key = DecodingKey::from_secret(&cfg.jwt_secret)?;
    let data =
        jsonwebtoken::decode::<AccessClaims>(token, &key, &Validation::new(Algorithm::HS256))?;
    Ok(data.claims.sub)
}

pub(crate) fn generate_refresh_token() -> Result<String, AuthError> {
    let mut random_bytes = [0u8; 32];
    let mut os_rng = SysRng;
    os_rng
        .try_fill_bytes(&mut random_bytes)
        .map_err(|_| AuthError::Random)?;
    Ok(URL_SAFE_NO_PAD.encode(random_bytes))
}

pub(crate) fn hash_refresh_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub(crate) async fn issue_session(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    cfg: &Config,
) -> Result<Session, AuthError> {
    let access_token = issue_access(user_id, cfg)?;
    let refresh_token = generate_refresh_token()?;
    let refresh_token_hash = hash_refresh_token(&refresh_token);

    db::create_refresh_token(
        pool,
        user_id,
        &refresh_token_hash,
        time::OffsetDateTime::now_utc() + cfg.refresh_ttl,
    )
    .await?;

    Ok(Session {
        access_token,
        expires_in: cfg.access_ttl.whole_seconds(),
        refresh_token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn config_with_secret(secret: &[u8]) -> Config {
        Config::new(
            secret.to_vec(),
            Duration::seconds(900),
            Duration::seconds(3600),
            String::from("refresh_token"),
            false,
            false,
            "/auth".to_string(),
        )
        .expect("test config should be valid")
    }

    #[test]
    fn issued_token_verifies_to_the_same_user_id() {
        let config = config_with_secret(&[7u8; 32]);
        let user_id = Uuid::parse_str("8f5b0f1e-1c3a-4b6e-9f0a-2d7c4e5a6b71").unwrap();

        let token = issue_access(user_id, &config).expect("token should be issued");
        let verified_user_id = verify_access(&token, &config).expect("token should verify");

        assert_eq!(verified_user_id, user_id);
    }

    #[test]
    fn token_signed_with_another_secret_is_rejected() {
        let signing_config = config_with_secret(&[7u8; 32]);
        let verifying_config = config_with_secret(&[8u8; 32]);
        let user_id = Uuid::parse_str("8f5b0f1e-1c3a-4b6e-9f0a-2d7c4e5a6b71").unwrap();

        let token = issue_access(user_id, &signing_config).expect("token should be issued");
        let result = verify_access(&token, &verifying_config);

        assert!(result.is_err());
    }

    #[test]
    fn expired_token_is_rejected() {
        let config = config_with_secret(&[7u8; 32]);
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // Expired one hour ago: well past the 60 s leeway that Validation allows.
        let already_expired_claims = AccessClaims {
            sub: Uuid::parse_str("8f5b0f1e-1c3a-4b6e-9f0a-2d7c4e5a6b71").unwrap(),
            iat: now - 7200,
            exp: now - 3600,
        };
        let signing_key = EncodingKey::from_secret(&config.jwt_secret).unwrap();
        let expired_token =
            jsonwebtoken::encode(&Header::default(), &already_expired_claims, &signing_key)
                .unwrap();

        let result = verify_access(&expired_token, &config);

        assert!(result.is_err());
    }

    #[test]
    fn password_verifies_only_with_the_original_password() {
        let password_hash = hash_password("correct horse battery staple").expect("hashing works");

        assert!(verify_password(
            "correct horse battery staple",
            &password_hash
        ));
        assert!(!verify_password("wrong password", &password_hash));
    }

    #[test]
    fn generated_refresh_tokens_are_unique_and_url_safe() {
        let first_token = generate_refresh_token().expect("OS random source should work");
        let second_token = generate_refresh_token().expect("OS random source should work");

        assert_ne!(first_token, second_token);
        assert_eq!(
            first_token.len(),
            43,
            "32 bytes encode to 43 base64url chars"
        );
        assert!(
            first_token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "token must be URL-safe and unpadded"
        );
    }

    #[test]
    fn hashing_a_refresh_token_is_deterministic_and_32_bytes() {
        let token = "some-refresh-token";
        let hash = hash_refresh_token(token);

        assert_eq!(hash, hash_refresh_token(token));
        assert_eq!(hash.len(), 32, "sha256 output is 32 bytes");
        assert_ne!(hash, hash_refresh_token("another-refresh-token"));
    }
}
