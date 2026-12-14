use std::str::FromStr;

use async_trait::async_trait;
use uuid::Uuid;

use crate::error::AuthError;

/// An OAuth provider we know how to talk to. Closed on purpose: each variant
/// owns its endpoints and response quirks, so the handler matches are exhaustive
/// and adding a provider is a compile error until every site handles it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provider {
    Github,
    Google,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Github => "github",
            Provider::Google => "google",
        }
    }

    pub(crate) fn auth_url(self) -> &'static str {
        match self {
            Provider::Github => "https://github.com/login/oauth/authorize",
            Provider::Google => "https://accounts.google.com/o/oauth2/v2/auth",
        }
    }

    pub(crate) fn token_url(self) -> &'static str {
        match self {
            Provider::Github => "https://github.com/login/oauth/access_token",
            Provider::Google => "https://oauth2.googleapis.com/token",
        }
    }

    pub(crate) fn user_url(self) -> &'static str {
        match self {
            Provider::Github => "https://api.github.com/user",
            Provider::Google => "https://openidconnect.googleapis.com/v1/userinfo",
        }
    }

    pub(crate) fn emails_url(self) -> Option<&'static str> {
        match self {
            Provider::Github => Some("https://api.github.com/user/emails"),
            // Google's userinfo already carries a verified email.
            Provider::Google => None,
        }
    }
}

impl FromStr for Provider {
    type Err = AuthError;

    fn from_str(slug: &str) -> Result<Self, Self::Err> {
        match slug {
            "github" => Ok(Provider::Github),
            "google" => Ok(Provider::Google),
            _ => Err(AuthError::UnknownOAuthProvider),
        }
    }
}

/// What the provider told us about the person who just logged in. `email_verified`
/// is the provider's own claim, propagated as-is: the crate never upgrades it.
#[derive(Debug, Clone)]
pub struct ExternalProfile {
    pub provider: Provider,
    pub provider_user_id: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub username: Option<String>,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
}

/// Implemented by the host app: it decides which local user an external identity
/// maps to, creating it when needed. The crate only links and issues the session.
#[async_trait]
pub trait UserProvisioner: Send + Sync {
    async fn provision(&self, profile: &ExternalProfile) -> Result<Uuid, AuthError>;
}

/// Per-provider credentials. Endpoints are provider constants, not config.
#[derive(Debug, Clone)]
pub struct ProviderSettings {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
}

/// OAuth settings for the whole crate. A provider with no settings is disabled.
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub state_ttl: time::Duration,
    /// Where to send the browser after a successful callback. `None` returns the
    /// session as JSON instead (useful for non-browser clients and tests).
    pub success_redirect: Option<String>,
    pub github: Option<ProviderSettings>,
    pub google: Option<ProviderSettings>,
}

impl OAuthConfig {
    pub fn settings(&self, provider: Provider) -> Option<&ProviderSettings> {
        match provider {
            Provider::Github => self.github.as_ref(),
            Provider::Google => self.google.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn github_settings() -> ProviderSettings {
        ProviderSettings {
            client_id: "id".to_string(),
            client_secret: "secret".to_string(),
            redirect_uri: "https://app/auth/oauth/github/callback".to_string(),
            scopes: vec!["read:user".to_string()],
        }
    }

    #[test]
    fn provider_slug_round_trips_and_rejects_unknown() {
        assert_eq!("github".parse::<Provider>().unwrap(), Provider::Github);
        assert_eq!(Provider::Github.as_str(), "github");
        assert_eq!("google".parse::<Provider>().unwrap(), Provider::Google);
        assert_eq!(Provider::Google.as_str(), "google");
        assert!(matches!(
            "gitlab".parse::<Provider>(),
            Err(AuthError::UnknownOAuthProvider)
        ));
    }

    #[test]
    fn settings_resolve_only_for_configured_providers() {
        let configured = OAuthConfig {
            state_ttl: time::Duration::minutes(10),
            success_redirect: None,
            github: Some(github_settings()),
            google: None,
        };
        assert!(configured.settings(Provider::Github).is_some());
        assert!(configured.settings(Provider::Google).is_none());

        let disabled = OAuthConfig {
            state_ttl: time::Duration::minutes(10),
            success_redirect: None,
            github: None,
            google: None,
        };
        assert!(disabled.settings(Provider::Github).is_none());
    }
}
