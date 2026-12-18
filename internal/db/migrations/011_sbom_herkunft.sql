-- Herkunft einer SBOM aus der Pipeline: Commit, Branch und Links zu Commit und Pipeline-Lauf.
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS pipeline text;
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS commit text;
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS ref text;
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS commit_url text;
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS run_url text;
