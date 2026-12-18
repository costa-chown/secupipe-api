-- Architektur nach Projekten: mehrere Repositorys (z. B. shop-api, shop-web, shop-site) gehören zu einem Projekt.
-- Ohne Angabe der Pipeline leitet Secupipe das Projekt aus dem Repository-Namen ab (Endung -api, -web, … fällt weg).
ALTER TABLE architektur_laeufe ADD COLUMN IF NOT EXISTS projekt text;
UPDATE architektur_laeufe SET projekt = lower(regexp_replace(regexp_replace(repo, '^.*/', ''),
    '-(api|web|site|app|frontend|backend|server|client|ui|www|service|worker)$', '')) WHERE projekt IS NULL;
ALTER TABLE architektur_laeufe ALTER COLUMN projekt SET NOT NULL;

-- KI-Fixes für Architektur-Befunde: Secupipe speichert den Auftrag (Befund als Momentaufnahme); die Pipeline des
-- Kunden (secupipe-archfix) holt ihn ab, ein KI-Agent setzt die Empfehlung im Repository um und öffnet einen PR.
CREATE TABLE IF NOT EXISTS architektur_fixes (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    repo         text NOT NULL,
    schluessel   text NOT NULL,                 -- bereich/schluessel des Befunds
    befund       jsonb NOT NULL,
    status       text NOT NULL DEFAULT 'offen'
                 CHECK (status IN ('offen', 'laeuft', 'pr_offen', 'fehlgeschlagen', 'nicht_moeglich')),
    pr_url       text,
    log          text,
    erstellt_von text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
-- höchstens ein offener oder laufender Auftrag je Befund und Repository
CREATE UNIQUE INDEX IF NOT EXISTS architektur_fixes_aktiv_idx ON architektur_fixes (tenant_id, repo, schluessel)
    WHERE status IN ('offen', 'laeuft');
CREATE INDEX IF NOT EXISTS architektur_fixes_repo_idx ON architektur_fixes (tenant_id, repo, status);
