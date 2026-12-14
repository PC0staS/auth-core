use crate::oauth::{OAuthConfig, ProviderSettings};

#[derive(Clone)]
pub struct Config {
    pub(crate) jwt_secret: Vec<u8>,          // Secret key for signing JWTs
    pub(crate) access_ttl: time::Duration,   // Time-to-live for access tokens
    pub(crate) refresh_ttl: time::Duration,  // Time-to-live for refresh tokens
    pub(crate) cookie_name: String,          // Name of the cookie to store the refresh token
    pub(crate) cookie_secure: bool,          // Whether the cookie should be marked as secure
    pub(crate) require_verified_email: bool, // Whether to require email verification for login
    pub(crate) cookie_path: String,          // endpoint path for authentication cookies
    pub(crate) oauth: Option<OAuthConfig>,   // OAuth providers, None when unconfigured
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
            oauth: None,
        })
    }

    /// Enables OAuth after construction, for apps that build `Config` by hand.
    pub fn with_oauth(mut self, oauth: OAuthConfig) -> Self {
        self.oauth = Some(oauth);
        self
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
        let mut config = Self::new(
            secret,
            access_ttl,
            refresh_ttl,
            cookie_name,
            cookie_secure,
            require_verified_email,
            cookie_path,
        )?;
        config.oauth = oauth_from_env()?;
        Ok(config)
    }
}

/// Reads GitHub credentials from the environment. All or nothing: a partial set
/// is a misconfiguration and fails loudly instead of silently disabling OAuth.
fn oauth_from_env() -> Result<Option<OAuthConfig>, ConfigError> {
    let github = provider_settings_from_env(
        "GITHUB",
        &["read:user", "user:email"],
    )?;
    let google = provider_settings_from_env(
        "GOOGLE",
        &["openid", "email", "profile"],
    )?;

    if github.is_none() && google.is_none() {
        return Ok(None);
    }

    let state_ttl = std::env::var("OAUTH_STATE_TTL_SECS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .map(time::Duration::seconds)
        .unwrap_or(time::Duration::minutes(10));

    let success_redirect = std::env::var("OAUTH_SUCCESS_REDIRECT").ok();

    Ok(Some(OAuthConfig {
        state_ttl,
        success_redirect,
        github,
        google,
    }))
}

/// Reads `{PREFIX}_CLIENT_ID`, `{PREFIX}_CLIENT_SECRET` and `{PREFIX}_REDIRECT_URI`.
/// All or nothing: a partial set is a misconfiguration and fails loudly.
fn provider_settings_from_env(
    prefix: &str,
    scopes: &[&str],
) -> Result<Option<ProviderSettings>, ConfigError> {
    let client_id = std::env::var(format!("{prefix}_CLIENT_ID")).ok();
    let client_secret = std::env::var(format!("{prefix}_CLIENT_SECRET")).ok();
    let redirect_uri = std::env::var(format!("{prefix}_REDIRECT_URI")).ok();

    match (client_id, client_secret, redirect_uri) {
        (None, None, None) => Ok(None),
        (Some(client_id), Some(client_secret), Some(redirect_uri)) => Ok(Some(ProviderSettings {
            client_id,
            client_secret,
            redirect_uri,
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
        })),
        _ => Err(ConfigError::MissingEnv(
            "each provider needs CLIENT_ID, CLIENT_SECRET and REDIRECT_URI together",
        )),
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
