-- Short-lived OAuth login state: one row per started authorization flow.
-- `state` is the primary key because the callback consumes it with a single
-- atomic `DELETE ... WHERE state = $1 AND expires_at > now() RETURNING ...`,
-- which makes it impossible to replay. It also doubles as the browser binding:
-- the same value is set in an HttpOnly cookie and must match on return.
CREATE TABLE auth.oauth_states (
    state TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- Lets the opportunistic sweep (`DELETE ... WHERE expires_at < now()`) stay cheap;
-- abandoned flows never reach the callback, so they must not accumulate forever.
CREATE INDEX idx_oauth_states_expires_at ON auth.oauth_states (expires_at);
