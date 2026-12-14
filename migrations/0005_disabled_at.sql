-- NULL = active account. The app decides when to set it (no admin endpoint in this crate).
ALTER TABLE users ADD COLUMN disabled_at TIMESTAMPTZ;
