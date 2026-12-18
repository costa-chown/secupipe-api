-- Alarm-Kanal E-Mail; laufende SBOMs (z. B. ein Server, dessen Paketliste täglich ersetzt wird).
ALTER TABLE channels DROP CONSTRAINT IF EXISTS channels_art_check;
ALTER TABLE channels ADD CONSTRAINT channels_art_check
    CHECK (art IN ('slack', 'teams', 'mattermost', 'discord', 'matrix', 'telegram', 'webhook', 'email'));

-- laufend: genau eine SBOM je Asset und Version, die bei jedem Upload ersetzt wird.
-- Befunde zu Paketen, die nicht mehr vorkommen oder nicht mehr gemeldet werden, schließt die Prüfung dann selbst.
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS laufend boolean NOT NULL DEFAULT false;
