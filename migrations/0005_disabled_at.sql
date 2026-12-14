-- NULL = active account. The app decides when to set it (no admin endpoint in this crate).
ALTER TABLE auth.users ADD COLUMN disabled_at TIMESTAMPTZ;
