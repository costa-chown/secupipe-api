-- Startpaket: enthält drei Monate Team. Bis zu diesem Zeitpunkt gilt die Firma als Team, auch ohne Abo.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS team_bis timestamptz;
