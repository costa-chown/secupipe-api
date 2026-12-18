-- Preismodell: Free statt Testphase. Ohne bezahltes Abo gelten Limits (1 Projekt, 1 Pipeline, 3 Benutzer, keine Module).
ALTER TABLE tenants DROP CONSTRAINT IF EXISTS tenants_plan_status_check;
ALTER TABLE tenants ADD CONSTRAINT tenants_plan_status_check
    CHECK (plan_status IN ('free', 'trial', 'active', 'past_due', 'canceled'));
UPDATE tenants SET plan_status = 'free', trial_ends_at = NULL WHERE plan_status = 'trial';
