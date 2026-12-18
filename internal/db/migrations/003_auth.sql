-- Anmeldung über WorkOS AuthKit. Ein Nutzer (WorkOS user id, Claim »sub«) kann Mitglied mehrerer Firmen sein.

ALTER TABLE tenants ADD COLUMN workos_org_id text UNIQUE;  -- optional: WorkOS-Organisation dieser Firma

CREATE TABLE memberships (
    user_id     text NOT NULL,                               -- WorkOS user id (user_…)
    tenant_id   uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    rolle       text NOT NULL DEFAULT 'admin' CHECK (rolle IN ('admin', 'mitglied', 'pruefer')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, tenant_id)
);

-- Anzeigename und E-Mail für Protokoll und Oberfläche, gemeldet vom angemeldeten Nutzer
CREATE TABLE users (
    id         text PRIMARY KEY,                             -- WorkOS user id
    name       text NOT NULL DEFAULT '',
    email      text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);
