-- Wie Fix-PRs entstehen (Einstellungen):
--   update     nur Versions-Update, kein KI-Agent
--   update_ki  Versions-Update; KI-Agent nur, wenn Build oder Tests danach fehlschlagen (Standard)
--   agent      KI-Agent zuerst: prüft die Erreichbarkeit, aktualisiert und passt den Code an,
--              oder schlägt »nicht betroffen« als VEX-Bewertung vor (Freigabe durch einen Menschen)
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS fix_modus text NOT NULL DEFAULT 'update_ki'
    CHECK (fix_modus IN ('update', 'update_ki', 'agent'));

-- neuer Auftragsstatus: Agent hat statt eines PRs eine VEX-Bewertung vorgeschlagen
ALTER TABLE fix_jobs DROP CONSTRAINT IF EXISTS fix_jobs_status_check;
ALTER TABLE fix_jobs ADD CONSTRAINT fix_jobs_status_check
    CHECK (status IN ('offen', 'laeuft', 'pr_offen', 'fehlgeschlagen', 'vex'));
