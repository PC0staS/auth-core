pub trait Mailer: Send + Sync {
    fn send_password_reset(&self, email: &str, token: &str);
}
