-- Anmeldesitzungen der Web-App: Cookie-Token (nur als Hash gespeichert) und WorkOS-Refresh-Token serverseitig.
CREATE TABLE IF NOT EXISTS web_sessions (
    token_hash     text PRIMARY KEY,
    user_id        text NOT NULL,
    workos_sid     text NOT NULL DEFAULT '',
    org_id         text NOT NULL DEFAULT '',
    refresh_token  text NOT NULL,
    access_expires timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used      timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    user_agent     text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS web_sessions_user_idx ON web_sessions (user_id);
