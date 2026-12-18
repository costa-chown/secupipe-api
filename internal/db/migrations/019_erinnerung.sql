-- Einmalige Erinnerungs-Mail an neue Firmen, die nach 24 Stunden noch keine SBOM haben.
-- Bestehende Firmen gelten als erledigt, damit nach dem Deploy keine Welle alter Mails rausgeht.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS erinnerung_gesendet timestamptz;
UPDATE tenants SET erinnerung_gesendet = now() WHERE erinnerung_gesendet IS NULL;
