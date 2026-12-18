-- Mehrere Firmen: Onboarding, Team-Einladungen und Rollen.

ALTER TABLE tenants ADD COLUMN created_by text;  -- WorkOS user id der Person, die die Firma angelegt hat

-- Einladungen: der Link enthält nur den Token; er gilt einmal und läuft nach 7 Tagen ab.
CREATE TABLE invitations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    email       text NOT NULL,
    rolle       text NOT NULL CHECK (rolle IN ('admin', 'mitglied', 'pruefer')),
    token_hash  text NOT NULL UNIQUE,              -- sha256 des Tokens; der Token selbst wird nicht gespeichert
    invited_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL DEFAULT now() + interval '7 days',
    accepted_by text,
    accepted_at timestamptz
);
CREATE INDEX invitations_tenant_idx ON invitations (tenant_id) WHERE accepted_at IS NULL;

-- Grundausstattung jeder neuen Firma: Regelwerks-Katalog und Standard-Policies, ohne Beispieldaten.
CREATE OR REPLACE FUNCTION init_tenant(t uuid) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO requirements VALUES
  (t,'CRA-I-1','CRA Anhang I','Teil I · Eigenschaften','Ohne bekannte ausnutzbare Schwachstellen ausliefern','Anhang I, Teil I (2) a','{}','nicht_bewertet',true,1),
  (t,'CRA-I-2','CRA Anhang I','Teil I · Eigenschaften','Sichere Standardkonfiguration','Anhang I, Teil I (2) b','{}','nicht_bewertet',false,2),
  (t,'CRA-I-3','CRA Anhang I','Teil I · Eigenschaften','Sicherheitsupdates automatisch und signiert','Anhang I, Teil I (2) c','{}','nicht_bewertet',true,3),
  (t,'CRA-II-1','CRA Anhang I','Teil II · Schwachstellen','SBOM in maschinenlesbarem Format','Anhang I, Teil II (1)','{}','nicht_bewertet',true,4),
  (t,'CRA-II-2','CRA Anhang I','Teil II · Schwachstellen','Schwachstellen unverzüglich beheben','Anhang I, Teil II (2)','{}','nicht_bewertet',true,5),
  (t,'CRA-II-5','CRA Anhang I','Teil II · Schwachstellen','Richtlinie zur koordinierten Offenlegung','Anhang I, Teil II (5)','{}','nicht_bewertet',false,6),
  (t,'CRA-II-8','CRA Anhang I','Teil II · Schwachstellen','Sicherheitsupdates kostenlos verteilen','Anhang I, Teil II (8)','{}','nicht_bewertet',false,7),
  (t,'APP.4.4.A3','BSI IT-Grundschutz','APP.4.4 Kubernetes','Identitäts- und Berechtigungsmanagement','APP.4.4.A3 (B)','{}','nicht_bewertet',true,8),
  (t,'APP.4.4.A5','BSI IT-Grundschutz','APP.4.4 Kubernetes','Datensicherung im Cluster','APP.4.4.A5 (B)','{}','nicht_bewertet',true,9),
  (t,'APP.4.4.A7','BSI IT-Grundschutz','APP.4.4 Kubernetes','Separierung der Netze','APP.4.4.A7 (S)','{}','nicht_bewertet',true,10),
  (t,'SYS.1.6.A6','BSI IT-Grundschutz','SYS.1.6 Containerisierung','Verwendung sicherer Images','SYS.1.6.A6 (B)','{}','nicht_bewertet',true,11),
  (t,'SYS.1.6.A12','BSI IT-Grundschutz','SYS.1.6 Containerisierung','Verteilung sicherer Images','SYS.1.6.A12 (S)','{}','nicht_bewertet',false,12),
  (t,'OPS.1.1.3.A15','BSI IT-Grundschutz','OPS.1.1.3 Patch- und Änderungsmanagement','Regelmäßige Aktualisierung','OPS.1.1.3.A15 (B)','{}','nicht_bewertet',true,13),
  (t,'NIS2-21-2-d','NIS2 Art. 21','Lieferkette','Sicherheit der Lieferkette','Art. 21 Abs. 2 d','{}','nicht_bewertet',true,14),
  (t,'NIS2-21-2-e','NIS2 Art. 21','Beschaffung und Wartung','Behandlung und Offenlegung von Schwachstellen','Art. 21 Abs. 2 e','{}','nicht_bewertet',true,15),
  (t,'NIS2-23','NIS2 Art. 21','Meldewesen','Meldepflichten bei erheblichen Vorfällen','Art. 23','{}','nicht_bewertet',false,16)
  ON CONFLICT DO NOTHING;

  INSERT INTO policies VALUES
  (t,'P-01','Keine kritischen Lücken im Release','Schwere = kritisch UND VEX ≠ nicht betroffen → Release blockieren','Alle Produkte','blockieren',true,0),
  (t,'P-02','Nur signierte Images','cosign-Signatur fehlt → Deployment ablehnen','Alle Cluster','blockieren',false,0),
  (t,'P-04','End-of-Life-Komponenten','Komponente ohne Support → Warnung im Release','Alle Produkte','warnen',true,0),
  (t,'P-05','Fristen nach Schweregrad','kritisch 7 Tage · hoch 30 Tage · mittel 90 Tage','Alle Assets','warnen',true,0)
  ON CONFLICT DO NOTHING;
END;
$$;
