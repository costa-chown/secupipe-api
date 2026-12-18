-- Gesamtarchitektur je Projekt: ein KI-Agent fasst die Modelle aller Repositorys eines Projekts zusammen
-- (Komponenten über Repository-Grenzen, Datenflüsse zwischen Repositorys) und macht Verbesserungsvorschläge.
-- Grundlage sind nur Modelle und Befunde aus Secupipe, kein Quellcode.
CREATE TABLE IF NOT EXISTS architektur_gesamt (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    projekt     text NOT NULL,
    modell      jsonb NOT NULL,
    mermaid     text NOT NULL DEFAULT '',
    vorschlaege jsonb NOT NULL DEFAULT '[]',
    repos       jsonb NOT NULL DEFAULT '[]',   -- [{repo, commit, erstellt}] der zugrunde liegenden Läufe
    erstellt_in text NOT NULL,                 -- Repository, dessen Pipeline die Zusammenfassung erstellt hat
    erstellt    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS architektur_gesamt_projekt_idx ON architektur_gesamt (tenant_id, projekt, erstellt DESC);
