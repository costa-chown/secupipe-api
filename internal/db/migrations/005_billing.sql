-- Abo über Stripe: jede selbst angelegte Firma startet mit 14 Tagen Testphase.
-- Beispielfirmen (ohne created_by) bleiben »active« und werden nie abgerechnet.

ALTER TABLE tenants
    ADD COLUMN plan_status text NOT NULL DEFAULT 'active'
        CHECK (plan_status IN ('trial', 'active', 'past_due', 'canceled')),
    ADD COLUMN trial_ends_at timestamptz,
    ADD COLUMN stripe_customer_id text UNIQUE,
    ADD COLUMN stripe_subscription_id text UNIQUE;
