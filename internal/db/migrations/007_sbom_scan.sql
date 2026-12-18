-- SBOM-Upload und Abgleich mit OSV.

-- Zeitpunkt des letzten Abgleichs; nur abgeglichene SBOMs werden regelmäßig neu geprüft.
ALTER TABLE sboms ADD COLUMN abgeglichen timestamptz;

-- Herkunft eines automatisch gefundenen Befunds (OSV-Kennung) und Zeitpunkt der Erkennung.
ALTER TABLE findings ADD COLUMN quelle text;
ALTER TABLE findings ADD COLUMN erkannt timestamptz;
-- Nicht jede Schwachstelle hat einen CVSS-3-Vektor oder einen EPSS-Wert.
ALTER TABLE findings ALTER COLUMN cvss DROP NOT NULL;
ALTER TABLE findings ALTER COLUMN epss DROP NOT NULL;
-- EPSS-Werte sind oft sehr klein (z. B. 0,00043)
ALTER TABLE findings ALTER COLUMN epss TYPE numeric(6,5);

-- eine Schwachstelle je Paket nur einmal; weitere betroffene Assets werden ergänzt
CREATE UNIQUE INDEX findings_quelle_purl_idx ON findings (tenant_id, quelle, purl) WHERE quelle IS NOT NULL;
