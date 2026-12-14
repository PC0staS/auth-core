use std::sync::Arc;

use sqlx::PgPool;

use crate::{config::Config, mailer::Mailer};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Config,
    /// `None` in development: handlers log the token instead of sending an email.
    pub mailer: Option<Arc<dyn Mailer>>,
}
