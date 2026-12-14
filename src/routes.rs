use axum::{
    Router,
    routing::{delete, get, post},
};

use crate::{handlers, state::AppState};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(handlers::handle_register))
        .route("/auth/login", post(handlers::handle_login))
        .route(
            "/auth/me",
            get(handlers::handle_me).delete(handlers::handle_delete_account),
        )
        .route("/auth/logout", post(handlers::handle_logout))
        .route("/auth/refresh", post(handlers::handle_refresh))
}
