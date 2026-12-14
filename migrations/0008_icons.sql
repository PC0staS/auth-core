-- One icon per user, kept out of auth.users so `SELECT * FROM auth.users`
-- (login, /auth/me, AuthUser verification) never drags the blob around.
CREATE TABLE auth.icons (
    user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    content_type TEXT NOT NULL,
    data BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
