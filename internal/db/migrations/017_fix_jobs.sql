-- Fix-Aufträge: Secupipe beschreibt, was zu aktualisieren ist; die Pipeline des Kunden
-- (Vorlage secupipe-autofix) holt den Auftrag ab, hebt die Version an, lässt bei Bedarf
-- einen KI-Agenten den Code anpassen und öffnet einen Pull Request. Code bleibt beim Kunden.
CREATE TABLE IF NOT EXISTS fix_jobs (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    finding_id   text NOT NULL,
    repo         text NOT NULL,                 -- Pipeline aus der SBOM-Herkunft, z. B. acme/shop
    purl         text NOT NULL,
    komponente   text NOT NULL,
    version      text NOT NULL,
    fix_version  text NOT NULL,
    ki           boolean NOT NULL DEFAULT false, -- KI-Agent darf den Code anpassen (Modul KI)
    status       text NOT NULL DEFAULT 'offen'
                 CHECK (status IN ('offen', 'laeuft', 'pr_offen', 'fehlgeschlagen')),
    art          text CHECK (art IN ('update', 'ki')), -- wie der Fix entstanden ist
    pr_url       text,
    log          text,
    erstellt_von text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, id) ON DELETE CASCADE
);

-- höchstens ein laufender Auftrag je Befund und Repository
CREATE UNIQUE INDEX IF NOT EXISTS fix_jobs_aktiv_idx ON fix_jobs (tenant_id, finding_id, repo)
    WHERE status IN ('offen', 'laeuft');
CREATE INDEX IF NOT EXISTS fix_jobs_repo_idx ON fix_jobs (tenant_id, repo, status);
