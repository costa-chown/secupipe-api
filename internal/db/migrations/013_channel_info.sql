-- Info-Meldungen: Rückmeldung nach jedem Upload und jeder manuellen Prüfung, auch wenn alles grün ist.
ALTER TABLE channels ADD COLUMN IF NOT EXISTS info boolean NOT NULL DEFAULT false;
-- Tagesbericht: Zusammenfassung der letzten 24 Stunden, morgens um 8 Uhr (Europe/Berlin).
ALTER TABLE channels ADD COLUMN IF NOT EXISTS bericht boolean NOT NULL DEFAULT false;
ALTER TABLE channels ADD COLUMN IF NOT EXISTS letzter_bericht timestamptz;
