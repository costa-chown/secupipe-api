-- Tokens für CI/CD-Pipelines: dürfen nur SBOMs hochladen (POST /v1/ci/sboms).
-- Gespeichert wird nur der SHA-256 des Tokens; der Klartext wird einmal beim Anlegen angezeigt.
CREATE TABLE ci_tokens (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    name         text NOT NULL,
    token_hash   text NOT NULL UNIQUE,
    prefix       text NOT NULL,          -- erste Zeichen zur Wiedererkennung, z. B. sp_3f9a1c
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at   timestamptz
);
CREATE INDEX ci_tokens_tenant_idx ON ci_tokens (tenant_id) WHERE revoked_at IS NULL;
