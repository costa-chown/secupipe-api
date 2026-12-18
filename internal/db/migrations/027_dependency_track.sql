-- Anbindung an OWASP Dependency-Track: Secupipe holt die SBOMs der dortigen Projekte und gleicht sie laufend ab.
CREATE TABLE IF NOT EXISTS dependency_track (
    tenant_id        uuid PRIMARY KEY REFERENCES tenants ON DELETE CASCADE,
    url              text NOT NULL,              -- Adresse der API, ohne /api
    token            text NOT NULL,              -- API-Schlüssel; wird nie ausgeliefert
    erstellt         timestamptz NOT NULL DEFAULT now(),
    laeuft_seit      timestamptz,                -- gesetzt, solange eine Übernahme läuft
    letzter_abgleich timestamptz,
    letzter_fehler   text,
    projekte         int NOT NULL DEFAULT 0,     -- übernommene Projekte beim letzten Lauf
    ausgelassen      int NOT NULL DEFAULT 0      -- wegen des Limits im Plan Free nicht übernommen
);
