-- Selbstbetrieb (SELF_HOSTED=true): Konten mit E-Mail und Passwort in der eigenen Datenbank statt bei WorkOS.
-- Das Passwort liegt nur als PBKDF2-Hash vor.
CREATE TABLE IF NOT EXISTS local_users (
    user_id    text PRIMARY KEY,
    email      text NOT NULL,
    pw_hash    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS local_users_email_idx ON local_users (lower(email));
