-- Herkunft neuer Nutzer: UTM-Parameter der Seite, von der die Registrierung kam (z. B. eine Facebook-Anzeige).
-- Wird nur beim ersten Anlegen gesetzt. created_at bleibt bei bestehenden Nutzern leer.
ALTER TABLE users ADD COLUMN IF NOT EXISTS herkunft jsonb;
ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at timestamptz;
ALTER TABLE users ALTER COLUMN created_at SET DEFAULT now();
