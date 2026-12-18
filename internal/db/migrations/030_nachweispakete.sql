-- Nachweispakete als Datei: das ZIP entsteht beim Erstellen und bleibt danach unverändert,
-- damit Prüfer denselben Stand sehen, der im Protokoll steht. Ältere Einträge haben keine Datei.
CREATE TABLE IF NOT EXISTS evidence_files (
    tenant_id uuid NOT NULL,
    id        text NOT NULL,
    name      text NOT NULL,
    sha256    text NOT NULL,
    inhalt    bytea NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, id) REFERENCES evidence (tenant_id, id) ON DELETE CASCADE
);
