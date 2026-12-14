use axum::{
    Router,
    routing::{get, post},
};
use tower_governor::{
    GovernorLayer, governor::GovernorConfigBuilder, key_extractor::SmartIpKeyExtractor,
};

use crate::{handlers, state::AppState};

pub fn router() -> Router<AppState> {
    // 1 token every 250 ms, 5 in a burst. Each call to `router()` builds its own
    // limiter, so the counter is per router instance (and per process).
    let mut config = GovernorConfigBuilder::default();
    config.per_second(4).burst_size(5);
    let mut config = config.key_extractor(SmartIpKeyExtractor);
    let governor = GovernorLayer::new(
        config
            .finish()
            .expect("static governor configuration is valid"),
    );

    // Endpoints where guessing, or generating emails, is the attack.
    let throttled = Router::new()
        .route("/auth/register", post(handlers::handle_register))
        .route("/auth/login", post(handlers::handle_login))
        .route(
            "/auth/forgot-password",
            post(handlers::handle_forgot_password),
        )
        .route(
            "/auth/resend-verification",
            post(handlers::handle_resend_verification),
        )
        // Authorize writes a row per hit, so throttle it against state-table floods.
        .route(
            "/auth/oauth/{provider}",
            get(handlers::handle_oauth_authorize),
        )
        .layer(governor);

    Router::new()
        .route(
            "/auth/me",
            get(handlers::handle_me)
                .delete(handlers::handle_delete_account)
                .put(handlers::handle_edit_account),
        )
        .route(
            "/auth/me/icon",
            get(handlers::handle_get_icon)
                .put(handlers::handle_put_icon)
                .delete(handlers::handle_delete_icon),
        )
        .route("/auth/logout", post(handlers::handle_logout))
        .route("/auth/refresh", post(handlers::handle_refresh))
        .route(
            "/auth/reset-password",
            post(handlers::handle_reset_password),
        )
        .route("/auth/verify-email", get(handlers::handle_verify_email))
        .route(
            "/auth/oauth/{provider}/callback",
            get(handlers::handle_oauth_callback),
        )
        .merge(throttled)
}
