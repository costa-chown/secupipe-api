-- Alarme an Chat-Dienste und Webhooks, Jira-Anbindung, Tickets zu Befunden.
CREATE TABLE IF NOT EXISTS channels (
    tenant_id       uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    art             text NOT NULL CHECK (art IN ('slack', 'teams', 'mattermost', 'discord', 'matrix', 'telegram', 'webhook')),
    name            text NOT NULL,
    ziel            text NOT NULL DEFAULT '',  -- Webhook-URL oder Matrix-Homeserver; enthält oft ein Geheimnis, wird nie ausgeliefert
    geheimnis       text NOT NULL DEFAULT '',  -- Token oder Signaturschlüssel; wird nie ausgeliefert
    chat            text NOT NULL DEFAULT '',  -- Matrix-Raum oder Telegram-Chat
    min_schwere     text NOT NULL DEFAULT 'hoch' CHECK (min_schwere IN ('kritisch', 'hoch', 'mittel', 'niedrig')),
    aktiv           boolean NOT NULL DEFAULT true,
    erstellt        timestamptz NOT NULL DEFAULT now(),
    letzter_versand timestamptz,
    letzter_fehler  text,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS jira (
    tenant_id    uuid PRIMARY KEY REFERENCES tenants ON DELETE CASCADE,
    url          text NOT NULL,
    email        text NOT NULL DEFAULT '',
    token        text NOT NULL,
    projekt      text NOT NULL,
    typ          text NOT NULL DEFAULT 'Task',
    auto_schwere text CHECK (auto_schwere IN ('kritisch', 'hoch', 'mittel', 'niedrig')), -- NULL = nur von Hand
    erstellt     timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE findings ADD COLUMN IF NOT EXISTS jira_key text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS jira_url text;
