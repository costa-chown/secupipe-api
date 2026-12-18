-- Architektur-Review (Vorlage secupipe-archreview, Modul KI). KI-Agenten beschreiben auf dem Runner des Kunden die
-- Architektur eines Repositorys (Komponenten, Zonen, Datenflüsse) und prüfen sie. Secupipe bekommt keinen Quellcode,
-- nur das Modell, das Diagramm (Mermaid) und die Befunde mit Dateipfaden und Zeilen.
CREATE TABLE IF NOT EXISTS architektur_laeufe (
    id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    repo      text NOT NULL,
    commit    text,
    umfang    text NOT NULL CHECK (umfang IN ('voll', 'diff')),
    modell    jsonb NOT NULL,
    mermaid   text NOT NULL DEFAULT '',
    -- je Befund: bereich, schluessel, titel, …, neu (nicht im vorigen Lauf)
    befunde   jsonb NOT NULL DEFAULT '[]',
    entfallen jsonb NOT NULL DEFAULT '[]',     -- Befunde des vorigen Laufs, die dieser nicht mehr nennt
    erstellt  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS architektur_laeufe_repo_idx ON architektur_laeufe (tenant_id, repo, erstellt DESC);

-- bewusst hingenommene Befunde je Repository; die Agenten melden sie dann nicht mehr
CREATE TABLE IF NOT EXISTS architektur_hingenommen (
    tenant_id   uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    repo        text NOT NULL,
    schluessel  text NOT NULL,                  -- bereich/schluessel
    begruendung text NOT NULL,
    von         text NOT NULL,
    erstellt    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, repo, schluessel)
);
