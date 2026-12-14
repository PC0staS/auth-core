#[derive(Clone)]
pub struct Config {
    pub(crate) jwt_secret: Vec<u8>,          // Secret key for signing JWTs
    pub(crate) access_ttl: time::Duration,   // Time-to-live for access tokens
    pub(crate) refresh_ttl: time::Duration,  // Time-to-live for refresh tokens
    pub(crate) cookie_name: String,          // Name of the cookie to store the refresh token
    pub(crate) cookie_secure: bool,          // Whether the cookie should be marked as secure
    pub(crate) require_verified_email: bool, // Whether to require email verification for login
    pub(crate) cookie_path: String,          // endpoint path for authentication cookies
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("JWT secret must be at least 32 bytes")]
    SecretTooShort,
    #[error("cookie name cannot be empty")]
    EmptyCookieName,
    #[error("invalid TTLs: access must be > 0 and <= refresh")]
    InvalidTtl,
    #[error("missing environment variable: {0}")]
    MissingEnv(&'static str),
}

impl Config {
    /// Create a new `Config` instance.
    pub fn new(
        secret: impl Into<Vec<u8>>,
        access_ttl: impl Into<time::Duration>,
        refresh_ttl: impl Into<time::Duration>,
        cookie_name: impl Into<String>,
        cookie_secure: bool,
        require_verified_email: bool,
        cookie_path: impl Into<String>,
    ) -> Result<Self, ConfigError> {
        let jwt_secret = secret.into();
        let access_ttl = access_ttl.into();
        let refresh_ttl = refresh_ttl.into();
        let cookie_name = cookie_name.into();
        let cookie_path = cookie_path.into();

        if jwt_secret.len() < 32 {
            return Err(ConfigError::SecretTooShort);
        }
        if cookie_name.is_empty() {
            return Err(ConfigError::EmptyCookieName);
        }

        if access_ttl <= time::Duration::ZERO || access_ttl > refresh_ttl {
            return Err(ConfigError::InvalidTtl);
        }
        Ok(Self {
            jwt_secret,
            access_ttl,
            refresh_ttl,
            cookie_name,
            cookie_secure,
            require_verified_email,
            cookie_path,
        })
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        let secret =
            std::env::var("JWT_SECRET").map_err(|_| ConfigError::MissingEnv("JWT_SECRET"))?;
        let access_ttl = std::env::var("ACCESS_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .map(time::Duration::seconds)
            .ok_or(ConfigError::InvalidTtl)?;
        let refresh_ttl = std::env::var("REFRESH_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .map(time::Duration::seconds)
            .ok_or(ConfigError::InvalidTtl)?;
        let cookie_name =
            std::env::var("COOKIE_NAME").unwrap_or_else(|_| "refresh_token".to_string());
        let require_verified_email = std::env::var("REQUIRE_VERIFIED_EMAIL")
            .map(|v| v == "true")
            .unwrap_or(false);
        let cookie_secure = std::env::var("COOKIE_SECURE")
            .map(|v| v == "true")
            .unwrap_or(true);
        let cookie_path = std::env::var("COOKIE_PATH").unwrap_or_else(|_| "/auth".to_string());
        Self::new(
            secret,
            access_ttl,
            refresh_ttl,
            cookie_name,
            cookie_secure,
            require_verified_email,
            cookie_path,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn config_with_ttls(access_seconds: i64, refresh_seconds: i64) -> Result<Config, ConfigError> {
        Config::new(
            vec![0u8; 32],
            Duration::seconds(access_seconds),
            Duration::seconds(refresh_seconds),
            String::from("refresh_token"),
            false,
            false,
            "/auth".to_string(),
        )
    }

    #[test]
    fn secret_shorter_than_32_bytes_is_rejected() {
        let too_short_secret = vec![0u8; 31];
        let result = Config::new(
            too_short_secret,
            Duration::seconds(900),
            Duration::seconds(3600),
            String::from("refresh_token"),
            false,
            false,
            "/auth".to_string(),
        );
        assert!(matches!(result, Err(ConfigError::SecretTooShort)));
    }

    #[test]
    fn valid_config_is_accepted() {
        let result = config_with_ttls(900, 3600);
        assert!(result.is_ok());
    }

    #[test]
    fn empty_cookie_name_is_rejected() {
        let result = Config::new(
            vec![0u8; 32],
            Duration::seconds(900),
            Duration::seconds(3600),
            String::new(),
            false,
            false,
            "/auth".to_string(),
        );
        assert!(matches!(result, Err(ConfigError::EmptyCookieName)));
    }

    #[test]
    fn zero_access_ttl_is_rejected() {
        let result = config_with_ttls(0, 3600);
        assert!(matches!(result, Err(ConfigError::InvalidTtl)));
    }

    #[test]
    fn access_ttl_longer_than_refresh_ttl_is_rejected() {
        let result = config_with_ttls(3600, 900);
        assert!(matches!(result, Err(ConfigError::InvalidTtl)));
    }
}
