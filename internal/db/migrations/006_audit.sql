-- Protokoll: Herkunft jedes Eintrags (Person, KI, System) und Schutz vor nachträglicher Änderung.

ALTER TABLE audit ADD COLUMN art text CHECK (art IN ('person', 'ki', 'system'));

CREATE FUNCTION audit_art() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.art IS NULL THEN
    NEW.art := CASE
      WHEN NEW.ki THEN 'ki'
      WHEN NEW.wer IN ('Secupipe', 'Stripe') OR NEW.wer ~* '(\mCI\M|pipeline|actions|jenkins|agent|scanner)' THEN 'system'
      ELSE 'person'
    END;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER audit_art BEFORE INSERT ON audit FOR EACH ROW EXECUTE FUNCTION audit_art();

UPDATE audit SET art = CASE
  WHEN ki THEN 'ki'
  WHEN wer IN ('Secupipe', 'Stripe') OR wer ~* '(\mCI\M|pipeline|actions|jenkins|agent|scanner)' THEN 'system'
  ELSE 'person'
END;
ALTER TABLE audit ALTER COLUMN art SET NOT NULL;

-- Einträge sind unveränderlich. Löschen bleibt nur über das Löschen der ganzen Firma möglich.
CREATE FUNCTION audit_readonly() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Protokolleinträge können nicht geändert werden';
END $$;

CREATE TRIGGER audit_readonly BEFORE UPDATE ON audit FOR EACH ROW EXECUTE FUNCTION audit_readonly();

CREATE INDEX audit_tenant_art_zeit_idx ON audit (tenant_id, art, zeit DESC);
