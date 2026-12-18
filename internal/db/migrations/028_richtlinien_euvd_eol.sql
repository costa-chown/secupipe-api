-- EUVD-Kennung und Ausnutzung laut ENISA am Befund.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS euvd text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS euvd_ausgenutzt boolean NOT NULL DEFAULT false;

-- Richtlinien mit auswertbaren Bedingungen. Zeilen ohne Bedingungen bleiben reine Beschreibungen
-- (z. B. »Nur signierte Images«), die Secupipe nicht selbst prüft.
--   bedingungen: [{"subjekt": "lizenzgruppe", "operator": "in", "wert": "<id>"}, …]
--   verknuepfung: alle = jede Bedingung muss zutreffen, eine = eine genügt
--   assets: Namen der Produkte oder Systeme, für die die Richtlinie gilt; leer = für alle
ALTER TABLE policies ADD COLUMN IF NOT EXISTS bedingungen jsonb NOT NULL DEFAULT '[]';
ALTER TABLE policies ADD COLUMN IF NOT EXISTS verknuepfung text NOT NULL DEFAULT 'alle' CHECK (verknuepfung IN ('alle', 'eine'));
ALTER TABLE policies ADD COLUMN IF NOT EXISTS assets text[] NOT NULL DEFAULT '{}';
ALTER TABLE policies ADD COLUMN IF NOT EXISTS geprueft timestamptz;

CREATE TABLE IF NOT EXISTS lizenzgruppen (
    tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id        uuid NOT NULL DEFAULT gen_random_uuid(),
    name      text NOT NULL,
    lizenzen  text[] NOT NULL DEFAULT '{}',   -- SPDX-Kennungen
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

-- Verstöße je Richtlinie, SBOM und Komponente; jede Auswertung ersetzt die Zeilen der SBOM.
CREATE TABLE IF NOT EXISTS policy_violations (
    tenant_id  uuid NOT NULL,
    policy_id  text NOT NULL,
    sbom_id    text NOT NULL,
    komponente text NOT NULL,
    version    text NOT NULL DEFAULT '',
    purl       text NOT NULL DEFAULT '',
    grund      text NOT NULL,
    seit       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, policy_id, sbom_id, komponente, version, purl),
    FOREIGN KEY (tenant_id, policy_id) REFERENCES policies (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, sbom_id) REFERENCES sboms (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS policy_violations_sbom_idx ON policy_violations (tenant_id, sbom_id);

-- Vorgaben für Lizenzgruppen: legt fehlende Gruppen an, ändert vorhandene nicht.
CREATE OR REPLACE FUNCTION init_lizenzgruppen(t uuid) RETURNS void LANGUAGE sql AS $$
  INSERT INTO lizenzgruppen (tenant_id, name, lizenzen) VALUES
    (t, 'Starkes Copyleft', ARRAY['GPL-2.0-only','GPL-2.0-or-later','GPL-3.0-only','GPL-3.0-or-later','AGPL-3.0-only','AGPL-3.0-or-later',
        'GPL-2.0','GPL-2.0+','GPL-3.0','GPL-3.0+','AGPL-3.0','AGPL-1.0-only','SSPL-1.0','OSL-3.0','EUPL-1.1','EUPL-1.2','CC-BY-SA-4.0']),
    (t, 'Schwaches Copyleft', ARRAY['LGPL-2.0-only','LGPL-2.0-or-later','LGPL-2.1-only','LGPL-2.1-or-later','LGPL-3.0-only','LGPL-3.0-or-later',
        'LGPL-2.1','LGPL-3.0','MPL-1.1','MPL-2.0','EPL-1.0','EPL-2.0','CDDL-1.0','CDDL-1.1','CPL-1.0']),
    (t, 'Permissiv', ARRAY['MIT','MIT-0','Apache-2.0','BSD-2-Clause','BSD-3-Clause','ISC','0BSD','Unlicense','Zlib','CC0-1.0','BSL-1.0',
        'Python-2.0','PSF-2.0','BlueOak-1.0.0','CC-BY-4.0','WTFPL']),
    (t, 'Eingeschränkte Nutzung', ARRAY['BUSL-1.1','Elastic-2.0','SSPL-1.0','CC-BY-NC-4.0','CC-BY-NC-SA-4.0','CC-BY-NC-ND-4.0','CC-BY-ND-4.0',
        'Commons-Clause','PolyForm-Noncommercial-1.0.0'])
  ON CONFLICT (tenant_id, name) DO NOTHING;
$$;

-- Vorgegebene Richtlinien auswertbar machen (nach seed_tenant und init_tenant aufzurufen): nur die mitgelieferten
-- Zeilen, und nur solange sie noch keine Bedingungen haben.
CREATE OR REPLACE FUNCTION seed_policy_rules(t uuid) RETURNS void LANGUAGE plpgsql AS $$
DECLARE copyleft uuid;
BEGIN
  PERFORM init_lizenzgruppen(t);
  SELECT id INTO copyleft FROM lizenzgruppen WHERE tenant_id = t AND name = 'Starkes Copyleft';
  UPDATE policies SET bedingungen = '[{"subjekt":"schwere","operator":"mindestens","wert":"kritisch"}]', geltung = 'Alle Produkte und Systeme', verstoesse = 0
    WHERE tenant_id = t AND id = 'P-01' AND name = 'Keine kritischen Lücken im Release' AND bedingungen = '[]';
  UPDATE policies SET bedingungen = jsonb_build_array(jsonb_build_object('subjekt', 'lizenzgruppe', 'operator', 'in', 'wert', copyleft::text)),
      geltung = 'Alle Produkte und Systeme', verstoesse = 0
    WHERE tenant_id = t AND id = 'P-03' AND name = 'Lizenzen: keine starke Copyleft in proprietärer Firmware' AND bedingungen = '[]' AND copyleft IS NOT NULL;
  UPDATE policies SET bedingungen = '[{"subjekt":"eol","operator":"ist","wert":"ja"}]', geltung = 'Alle Produkte und Systeme', verstoesse = 0
    WHERE tenant_id = t AND id = 'P-04' AND name = 'End-of-Life-Komponenten' AND bedingungen = '[]';
END $$;

-- Bestehende Firmen: Lizenzgruppen anlegen, Beispiel-Richtlinien auswertbar machen.
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT id FROM tenants LOOP
    PERFORM seed_policy_rules(r.id);
  END LOOP;
END $$;
