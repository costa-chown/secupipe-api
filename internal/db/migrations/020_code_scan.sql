-- KI-Code-Scan: Befunde im eigenen Quellcode (Modul KI). Der Scan läuft auf dem Runner des Kunden
-- (Vorlage secupipe-codescan); Secupipe bekommt nur Datei, Zeile, CWE und Beschreibung, keinen Quellcode.
--
-- Code-Befunde liegen neben den Paket-Befunden in findings, damit VEX-Bewertung, Fristen, Alarme, Jira
-- und Berichte für beide gelten. art unterscheidet sie:
--   paket  Schwachstelle in einem Paket aus einer SBOM (cve = CVE, purl = Paket)
--   code   Schwachstelle im eigenen Code (cve = CWE, komponente = Datei, purl leer)
ALTER TABLE findings ADD COLUMN IF NOT EXISTS art text NOT NULL DEFAULT 'paket' CHECK (art IN ('paket', 'code'));
ALTER TABLE findings ADD COLUMN IF NOT EXISTS repo text;             -- Repository des Scans, z. B. acme/shop
ALTER TABLE findings ADD COLUMN IF NOT EXISTS datei text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS zeile int;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS funktion text;         -- Funktion oder Symbol, in dem die Stelle liegt
ALTER TABLE findings ADD COLUMN IF NOT EXISTS empfehlung text;       -- wie die Stelle zu beheben ist
ALTER TABLE findings ADD COLUMN IF NOT EXISTS konfidenz numeric(3,2); -- Einschätzung des Agenten, 0 bis 1
-- Kennung über Läufe hinweg: aus CWE, Datei und Funktion, nicht aus Text oder Zeile (beides ändert sich)
ALTER TABLE findings ADD COLUMN IF NOT EXISTS fingerabdruck text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS zuletzt_gesehen timestamptz;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS commit text;           -- Commit des Laufs, der die Stelle zuletzt gesehen hat

-- ein Paket-Befund je Schwachstelle und Paket (wie bisher), ein Code-Befund je Repository und Kennung
DROP INDEX IF EXISTS findings_quelle_purl_idx;
CREATE UNIQUE INDEX findings_quelle_purl_idx ON findings (tenant_id, quelle, purl) WHERE quelle IS NOT NULL AND art = 'paket';
CREATE UNIQUE INDEX IF NOT EXISTS findings_code_idx ON findings (tenant_id, repo, fingerabdruck) WHERE art = 'code';
