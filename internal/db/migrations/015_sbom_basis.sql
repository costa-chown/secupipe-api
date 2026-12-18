-- Betriebssystem eines Container-Images (aus der SBOM), z. B. »Debian 13.7«
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS basis text;
