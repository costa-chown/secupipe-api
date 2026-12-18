-- Synthetische Testdaten. Firmen, Produkte und CVE-Nummern sind erfunden.
-- seed_tenant(t, mods) löscht alle Fachdaten eines Mandanten und legt die Beispieldaten
-- der Module mods neu an (produkte, infrastruktur, kundenprojekte, lieferanten, ki). Der Kern ist immer dabei.
-- Alle Zeitpunkte sind relativ zu now(), damit Fristen realistisch laufen.

CREATE OR REPLACE FUNCTION sp_slice(arr jsonb, von int, bis int) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
  SELECT coalesce(jsonb_agg(e ORDER BY i), '[]'::jsonb)
  FROM jsonb_array_elements(arr) WITH ORDINALITY AS x(e, i)
  WHERE i BETWEEN von AND bis
$$;

CREATE OR REPLACE FUNCTION sp_h(n numeric) RETURNS timestamptz LANGUAGE sql STABLE AS $$ SELECT now() + n * interval '1 hour' $$;
CREATE OR REPLACE FUNCTION sp_d(n numeric) RETURNS timestamptz LANGUAGE sql STABLE AS $$ SELECT now() + n * interval '1 day' $$;

CREATE OR REPLACE FUNCTION seed_tenant(t uuid, mods text[]) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  base jsonb := '[
    {"name":"libexpat","version":"2.6.2","purl":"pkg:generic/libexpat@2.6.2","lizenz":"MIT","herkunft":"signiert","eol":false,"befunde":1},
    {"name":"openssl","version":"3.0.13","purl":"pkg:generic/openssl@3.0.13","lizenz":"Apache-2.0","herkunft":"signiert","eol":false,"befunde":1},
    {"name":"curl","version":"8.9.1","purl":"pkg:generic/curl@8.9.1","lizenz":"curl","herkunft":"signiert","eol":false,"befunde":1},
    {"name":"busybox","version":"1.36.1","purl":"pkg:generic/busybox@1.36.1","lizenz":"GPL-2.0-only","herkunft":"unsigniert","eol":false,"befunde":0},
    {"name":"zlib","version":"1.3.1","purl":"pkg:generic/zlib@1.3.1","lizenz":"Zlib","herkunft":"signiert","eol":false,"befunde":0},
    {"name":"nginx","version":"1.26.2","purl":"pkg:generic/nginx@1.26.2","lizenz":"BSD-2-Clause","herkunft":"signiert","eol":false,"befunde":0},
    {"name":"sqlite","version":"3.45.1","purl":"pkg:generic/sqlite@3.45.1","lizenz":"blessing","herkunft":"signiert","eol":false,"befunde":0},
    {"name":"mbedtls","version":"2.28.8","purl":"pkg:generic/mbedtls@2.28.8","lizenz":"Apache-2.0","herkunft":"unbekannt","eol":true,"befunde":0},
    {"name":"lua","version":"5.4.6","purl":"pkg:generic/lua@5.4.6","lizenz":"MIT","herkunft":"signiert","eol":false,"befunde":0},
    {"name":"protobuf-c","version":"1.5.0","purl":"pkg:generic/protobuf-c@1.5.0","lizenz":"BSD-2-Clause","herkunft":"signiert","eol":false,"befunde":0},
    {"name":"libmodbus","version":"3.1.10","purl":"pkg:generic/libmodbus@3.1.10","lizenz":"LGPL-2.1-or-later","herkunft":"signiert","eol":false,"befunde":0},
    {"name":"json-c","version":"0.17","purl":"pkg:generic/json-c@0.17","lizenz":"MIT","herkunft":"signiert","eol":false,"befunde":0}
  ]';
  doc_std jsonb := '["Produktbeschreibung und Verwendungszweck","Risikobewertung Cybersicherheit","SBOM (maschinenlesbar)","Verfahren zur Behandlung von Schwachstellen","Angewandte Normen und Spezifikationen","Prüfberichte","EU-Konformitätserklärung"]';
BEGIN
  DELETE FROM findings WHERE tenant_id = t;
  DELETE FROM reports WHERE tenant_id = t;
  DELETE FROM products WHERE tenant_id = t;
  DELETE FROM infra_assets WHERE tenant_id = t;
  DELETE FROM sboms WHERE tenant_id = t;
  DELETE FROM requirements WHERE tenant_id = t;
  DELETE FROM policies WHERE tenant_id = t;
  DELETE FROM projects WHERE tenant_id = t;
  DELETE FROM suppliers WHERE tenant_id = t;
  DELETE FROM evidence WHERE tenant_id = t;
  DELETE FROM audit WHERE tenant_id = t;

  ---------------------------------------------------------------- Befunde
  -- gemeinsam für Produkte und Infrastruktur
  IF mods && ARRAY['produkte', 'infrastruktur'] THEN
    INSERT INTO findings VALUES
    (t,'F-1038','CVE-2026-3301','Timing-Seitenkanal in RSA-Entschlüsselung','Über Zeitmessungen bei der RSA-Entschlüsselung lassen sich Teile des privaten Schlüssels ableiten.','openssl','3.0.13','3.0.16','pkg:generic/openssl@3.0.13','hoch',7.4,0.12,false,NULL,
      ARRAY['Feldbus-Gateway FG-200 2.0','ControlHub 4.2'],'in_pruefung',NULL,NULL,sp_d(2.25),'Mira Okafor',
      '{"status":"nicht_betroffen","justification":"vulnerable_code_not_in_execute_path","begruendung":"FG-200 nutzt RSA nur für die Signaturprüfung von Updates, nicht für Entschlüsselung. Der betroffene Codepfad RSA_private_decrypt wird im Build nicht aufgerufen. ControlHub 4.2 ist dagegen betroffen (TLS-Server mit RSA-Schlüssel).","konfidenz":0.78,"quellen":["Aufrufgraph Build #1876","TLS-Konfiguration ControlHub"]}'),
    (t,'F-1036','CVE-2026-2217','Use-after-free bei HTTP/2-Verbindungswiederverwendung','Bei bestimmten Verbindungsabbrüchen wird freigegebener Speicher erneut genutzt.','curl','8.9.1','8.11.0','pkg:generic/curl@8.9.1','hoch',8.1,0.31,false,true,
      ARRAY['ControlHub 4.1','scada-gw-01'],'betroffen',NULL,NULL,sp_d(6),'Jonas Brandt',NULL),
    (t,'F-1029','CVE-2026-0942','Unsichere Deserialisierung polymorpher Typen','Bei aktivierter Default-Typisierung können beliebige Klassen instanziiert werden.','jackson-databind','2.15.2','2.15.4','pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2','hoch',8.1,0.09,false,false,
      ARRAY['Portal-Backend 3.4','kw-portal (k8s)'],'nicht_betroffen','vulnerable_code_cannot_be_controlled_by_adversary','Default-Typisierung ist deaktiviert; ObjectMapper wird zentral ohne enableDefaultTyping konfiguriert.',sp_d(9),'Lea Schubert',NULL),
    (t,'F-1024','CVE-2026-0617','Pfadtraversierung im statischen Dateihandler','Kodierte Pfadsegmente umgehen die Prüfung des Wurzelverzeichnisses.','nginx','1.25.3','1.26.2','pkg:generic/nginx@1.25.3','mittel',5.3,0.02,false,true,
      ARRAY['web-dmz-02','ControlHub 4.2'],'behoben',NULL,NULL,sp_d(21),'Lea Schubert',NULL);
  END IF;

  IF 'produkte' = ANY(mods) THEN
    INSERT INTO findings VALUES
    (t,'F-1041','CVE-2026-41873','Heap-Überlauf beim Parsen verschachtelter Entities','Ein präpariertes XML-Dokument löst beim Auflösen verschachtelter Entities einen Heap-Überlauf aus. Ausnutzung erlaubt Codeausführung im Kontext des Dienstes.','libexpat','2.6.2','2.6.4','pkg:generic/libexpat@2.6.2','kritisch',9.8,0.94,true,true,
      ARRAY['ControlHub 4.2','ControlHub 4.1'],'betroffen',NULL,NULL,sp_h(17.7),'Jonas Brandt',
      '{"status":"betroffen","begruendung":"ControlHub lädt Konfigurationsimporte über XML (src/import/config_loader.c, Zeile 212). Der verwundbare Pfad XML_Parse → storeEntity ist aus der Weboberfläche erreichbar. Fix in 2.6.4 verfügbar, kein Breaking Change im Changelog.","konfidenz":0.92,"quellen":["SBOM ControlHub 4.2","Aufrufgraph Build #2291","CISA KEV"]}'),
    (t,'F-1033','CVE-2026-1188','Befehlsinjektion in udhcpc-Skriptaufruf','Manipulierte DHCP-Optionen werden ungefiltert an ein Shell-Skript übergeben.','busybox','1.36.1','1.37.0','pkg:generic/busybox@1.36.1','mittel',6.5,0.04,false,false,
      ARRAY['SensorLink SL-3 1.8'],'in_pruefung',NULL,NULL,sp_d(13),'Mira Okafor',
      '{"status":"nicht_betroffen","justification":"component_not_present","begruendung":"Das Applet udhcpc ist in der BusyBox-Konfiguration von SL-3 deaktiviert (CONFIG_UDHCPC=n). Die Komponente ist im Image nicht vorhanden.","konfidenz":0.97,"quellen":["busybox.config im Repo sensorlink-fw","SBOM SL-3 1.8"]}'),
    (t,'F-1009','CVE-2025-48211','Prototype Pollution in merge-Funktion','Verschachtelte Objekte können Object.prototype überschreiben.','lodash','4.17.20','4.17.21','pkg:npm/lodash@4.17.20','niedrig',3.7,0.01,false,false,
      ARRAY['Portal-Frontend 3.4'],'in_pruefung',NULL,NULL,sp_d(30),'Lea Schubert',NULL);
  END IF;

  IF 'infrastruktur' = ANY(mods) THEN
    INSERT INTO findings VALUES
    (t,'F-1019','CVE-2026-0381','Denial of Service durch übergroße HTTP/2-Header','Speicherverbrauch steigt unbegrenzt bei sehr großen Header-Blöcken.','golang.org/x/net','0.23.0','0.33.0','pkg:golang/golang.org/x/net@0.23.0','mittel',5.9,0.06,false,true,
      ARRAY['ingress-gateway (k8s)','metrics-agent'],'betroffen',NULL,NULL,sp_d(4),'Mira Okafor',NULL),
    (t,'F-1014','CVE-2026-0127','Privilegienerweiterung über fehlerhafte Locale-Verarbeitung','Lokale Angreifer können über manipulierte Umgebungsvariablen Root-Rechte erlangen.','glibc','2.36','2.36-9+deb12u9','pkg:deb/debian/libc6@2.36-9','kritisch',7.8,0.62,true,true,
      ARRAY['scada-gw-01','db-prod-03','web-dmz-02'],'betroffen',NULL,NULL,sp_h(30),'Jonas Brandt',
      '{"status":"betroffen","begruendung":"Alle drei Server laufen mit Debian 12 und dem verwundbaren Paket libc6 2.36-9. Lokale Konten existieren auf scada-gw-01 (Wartungszugang). Patch ist im Debian-Security-Repo verfügbar.","konfidenz":0.95,"quellen":["Paketinventar Agent","CISA KEV","Debian Security Tracker"]}');
  END IF;

  IF 'kundenprojekte' = ANY(mods) THEN
    INSERT INTO findings VALUES
    (t,'F-2007','CVE-2026-1502','Authentifizierungsumgehung in Token-Validierung','Fehlerhafte Prüfung der Signaturalgorithmen erlaubt gefälschte JWTs.','jsonwebtoken','9.0.0','9.0.2','pkg:npm/jsonwebtoken@9.0.0','kritisch',9.1,0.71,true,true,
      ARRAY['Terminportal 2.1.4 · Klinikverbund Mittelland'],'betroffen',NULL,NULL,sp_h(9),'Jonas Brandt',NULL),
    (t,'F-2005','CVE-2026-0942','Unsichere Deserialisierung polymorpher Typen','Bei aktivierter Default-Typisierung können beliebige Klassen instanziiert werden.','jackson-databind','2.15.2','2.15.4','pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2','hoch',8.1,0.09,false,NULL,
      ARRAY['WMS 5.3.0 · Nordhafen Logistik','Shop 3.0.2 · Brauerei Hohenstein'],'in_pruefung',NULL,NULL,sp_d(5),'Lea Schubert',
      '{"status":"nicht_betroffen","justification":"vulnerable_code_cannot_be_controlled_by_adversary","begruendung":"Im WMS ist Default-Typisierung nicht aktiviert (ObjectMapperConfig.java). Im Shop 3.0.2 ist sie für den Import-Endpunkt aktiv: dort betroffen. Vorschlag gilt nur für das WMS.","konfidenz":0.81,"quellen":["Repo wms-backend","Repo shop-erp"]}'),
    (t,'F-2002','CVE-2026-0617','Pfadtraversierung im statischen Dateihandler','Kodierte Pfadsegmente umgehen die Prüfung des Wurzelverzeichnisses.','nginx','1.25.3','1.26.2','pkg:generic/nginx@1.25.3','mittel',5.3,0.02,false,true,
      ARRAY['Antragsstrecke OZG 1.9.0 · Kreisverwaltung Talfeld'],'betroffen',NULL,NULL,sp_d(18),'Mira Okafor',NULL);
  END IF;

  ---------------------------------------------------------------- Meldungen
  IF 'produkte' = ANY(mods) THEN
    INSERT INTO reports VALUES
    (t,'M-2026-007','CRA Art. 14','Aktiv ausgenutzte Schwachstelle','CVE-2026-41873','ControlHub 4.1 / 4.2',sp_h(-6.3),'ENISA-Meldeplattform · CSIRT BSI',
      jsonb_build_array(
        jsonb_build_object('typ','Frühwarnung','label','24 h','frist',sp_h(17.7),'status','aktiv'),
        jsonb_build_object('typ','Meldung','label','72 h','frist',sp_h(65.7),'status','ausstehend'),
        jsonb_build_object('typ','Abschlussbericht','label','14 Tage','frist',sp_d(13.7),'status','ausstehend')),NULL),
    (t,'M-2026-005','CRA Art. 14','Aktiv ausgenutzte Schwachstelle','CVE-2026-0388','Feldbus-Gateway FG-200 1.9',sp_d(-2.4),'ENISA-Meldeplattform · CSIRT BSI',
      jsonb_build_array(
        jsonb_build_object('typ','Frühwarnung','label','24 h','frist',sp_d(-1.4),'status','erledigt','gesendet',sp_d(-2.1)),
        jsonb_build_object('typ','Meldung','label','72 h','frist',sp_d(0.6),'status','aktiv'),
        jsonb_build_object('typ','Abschlussbericht','label','14 Tage','frist',sp_d(11.6),'status','ausstehend')),NULL);
  END IF;
  IF 'infrastruktur' = ANY(mods) THEN
    INSERT INTO reports VALUES
    (t,'M-2026-004','NIS2 Art. 23','Erheblicher Sicherheitsvorfall','CVE-2026-0127','Leitstelle Netzbetrieb',sp_h(-9),'BSI-Meldestelle',
      jsonb_build_array(
        jsonb_build_object('typ','Frühwarnung','label','24 h','frist',sp_h(15),'status','aktiv'),
        jsonb_build_object('typ','Meldung','label','72 h','frist',sp_h(63),'status','ausstehend'),
        jsonb_build_object('typ','Abschlussbericht','label','1 Monat','frist',sp_d(29.6),'status','ausstehend')),NULL),
    (t,'M-2026-002','NIS2 Art. 23','Erheblicher Sicherheitsvorfall',NULL,'Kundenportal',sp_d(-24),'BSI-Meldestelle',
      jsonb_build_array(
        jsonb_build_object('typ','Frühwarnung','label','24 h','frist',sp_d(-23),'status','erledigt','gesendet',sp_d(-23.6)),
        jsonb_build_object('typ','Meldung','label','72 h','frist',sp_d(-21),'status','erledigt','gesendet',sp_d(-21.5)),
        jsonb_build_object('typ','Abschlussbericht','label','1 Monat','frist',sp_d(6),'status','aktiv')),NULL);
  END IF;
  IF 'kundenprojekte' = ANY(mods) THEN
    INSERT INTO reports VALUES
    (t,'K-2026-014','Kundenvertrag','Kritische Lücke in ausgelieferter Software','CVE-2026-1502','Terminportal 2.1.4 · Klinikverbund Mittelland',sp_h(-3),'Klinikverbund Mittelland · IT-Sicherheit',
      jsonb_build_array(
        jsonb_build_object('typ','Frühwarnung','label','12 h','frist',sp_h(9),'status','aktiv'),
        jsonb_build_object('typ','Meldung','label','48 h','frist',sp_h(45),'status','ausstehend'),
        jsonb_build_object('typ','Abschlussbericht','label','7 Tage','frist',sp_d(6.9),'status','ausstehend')),NULL);
  END IF;

  ---------------------------------------------------------------- Modul Produkte
  IF 'produkte' = ANY(mods) THEN
    INSERT INTO products VALUES
    (t,'controlhub','ControlHub','Industrie-Gateway mit Weboberfläche zur Anlagensteuerung','Wichtig I','2031-12-31',
      jsonb_build_array(
        jsonb_build_object('version','4.2.0','release',sp_d(-40),'sbomId','S-311','offene',5,'signiert',true),
        jsonb_build_object('version','4.1.3','release',sp_d(-160),'sbomId','S-287','offene',3,'signiert',true),
        jsonb_build_object('version','3.9.8','release',sp_d(-520),'sbomId','S-190','offene',9,'signiert',false)),
      (SELECT jsonb_agg(jsonb_build_object('punkt',p,'erledigt',i <= 4) ORDER BY i) FROM jsonb_array_elements_text(doc_std) WITH ORDINALITY x(p,i))),
    (t,'fg200','Feldbus-Gateway FG-200','Protokollumsetzer Feldbus ↔ IP','Standard','2030-06-30',
      jsonb_build_array(
        jsonb_build_object('version','2.0.1','release',sp_d(-25),'sbomId','S-305','offene',2,'signiert',true),
        jsonb_build_object('version','1.9.4','release',sp_d(-210),'sbomId','S-262','offene',4,'signiert',true)),
      (SELECT jsonb_agg(jsonb_build_object('punkt',p,'erledigt',i <= 6) ORDER BY i) FROM jsonb_array_elements_text(doc_std) WITH ORDINALITY x(p,i))),
    (t,'sl3','SensorLink SL-3','Funksensor mit Embedded-Linux-Firmware','Standard','2029-03-31',
      jsonb_build_array(jsonb_build_object('version','1.8.0','release',sp_d(-90),'sbomId','S-296','offene',1,'signiert',true)),
      (SELECT jsonb_agg(jsonb_build_object('punkt',CASE WHEN i = 6 THEN 'Prüfberichte (EN 18031)' ELSE p END,'erledigt',i IN (1,3,4)) ORDER BY i) FROM jsonb_array_elements_text(doc_std) WITH ORDINALITY x(p,i))),
    (t,'portal','Kundenportal','Webportal für Fernwartung und Updates','Standard','2028-12-31',
      jsonb_build_array(jsonb_build_object('version','3.4.0','release',sp_d(-12),'sbomId','S-309','offene',2,'signiert',true)),
      (SELECT jsonb_agg(jsonb_build_object('punkt',p,'erledigt',true) ORDER BY i) FROM jsonb_array_elements_text(doc_std) WITH ORDINALITY x(p,i)));
  END IF;

  ---------------------------------------------------------------- Modul Infrastruktur
  IF 'infrastruktur' = ANY(mods) THEN
    INSERT INTO infra_assets VALUES
    (t,'scada-gw-01','scada-gw-01','Server','Rechenzentrum','RZ Nord, Rack B4','Debian 12',612,7,1,41,71,false,ARRAY['SYS.1.1','SYS.1.3']),
    (t,'db-prod-03','db-prod-03','VM','Rechenzentrum','vCenter Cluster PROD','Debian 12',488,4,1,18,84,false,ARRAY['SYS.1.1','SYS.1.3','SYS.1.5']),
    (t,'web-dmz-02','web-dmz-02','VM','Rechenzentrum','Proxmox DMZ','Debian 12',402,5,1,9,88,true,ARRAY['SYS.1.1','SYS.1.3','SYS.1.5']),
    (t,'ad-dc-01','ad-dc-01','Server','Rechenzentrum','RZ Süd, Rack A1','Windows Server 2022',214,2,0,6,91,false,ARRAY['SYS.1.1','SYS.1.2.3']),
    (t,'fw-core-01','fw-core-01','Netzwerk','Rechenzentrum','RZ Nord','OPNsense 24.7',96,0,0,14,93,true,ARRAY['NET.1.1']),
    (t,'stackit-prod','stackit-prod','Cloud-Ressource','Cloud','STACKIT eu01','42 Ressourcen',0,3,0,0,79,true,ARRAY['OPS.2.2']),
    (t,'otc-backup','otc-backup','Cloud-Ressource','Cloud','Open Telekom Cloud eu-de','11 Ressourcen',0,1,0,0,86,false,ARRAY['OPS.2.2','CON.3']),
    (t,'k8s-prod','k8s-prod','Kubernetes','Kubernetes','RZ Nord · 6 Knoten','Kubernetes 1.33',1840,11,0,22,77,true,ARRAY['SYS.1.6','APP.4.4']),
    (t,'k8s-test','k8s-test','Kubernetes','Kubernetes','RZ Süd · 3 Knoten','Kubernetes 1.32',920,6,0,60,62,false,ARRAY['SYS.1.6','APP.4.4']);
  END IF;

  ---------------------------------------------------------------- SBOMs
  IF 'produkte' = ANY(mods) THEN
    INSERT INTO sboms VALUES
    (t,'S-311','ControlHub','4.2.0','CycloneDX 1.6',sp_d(-40),'GitLab CI · Pipeline #2291',true,96,
      sp_slice(base,1,4) || sp_slice(base,6,12) || '[
        {"name":"zlib","version":"1.3.1","purl":"pkg:generic/zlib@1.3.1","lizenz":"Zlib","herkunft":"signiert","eol":false,"befunde":0,"diff":"geaendert","vorher":"1.2.13"},
        {"name":"paho-mqtt-c","version":"1.3.13","purl":"pkg:generic/paho-mqtt-c@1.3.13","lizenz":"EPL-2.0","herkunft":"signiert","eol":false,"befunde":0,"diff":"neu"},
        {"name":"libxml2","version":"2.9.14","purl":"pkg:generic/libxml2@2.9.14","lizenz":"MIT","herkunft":"signiert","eol":true,"befunde":0,"diff":"entfernt"}]'::jsonb),
    (t,'S-309','Kundenportal','3.4.0','CycloneDX 1.6',sp_d(-12),'GitHub Actions · run 88412',true,99,sp_slice(base,5,9)),
    (t,'S-305','Feldbus-Gateway FG-200','2.0.1','SPDX 2.3',sp_d(-25),'Jenkins · fg200-release #57',true,91,sp_slice(base,2,8)),
    (t,'S-296','SensorLink SL-3','1.8.0','CycloneDX 1.6',sp_d(-90),'Firmware-Analyse (EMBA)',true,82,sp_slice(base,4,10));
  END IF;
  IF 'infrastruktur' = ANY(mods) THEN
    INSERT INTO sboms VALUES
    (t,'S-402','scada-gw-01','Paketinventar','CycloneDX 1.6',sp_h(-3),'Server-Agent',false,100,sp_slice(base,1,6)),
    (t,'S-415','k8s-prod · ingress-gateway','ghcr.io/…/ingress:1.12.0','CycloneDX 1.6',sp_h(-1),'Kubernetes-Agent',true,98,sp_slice(base,6,12));
  END IF;
  IF 'kundenprojekte' = ANY(mods) THEN
    INSERT INTO sboms VALUES
    (t,'S-520','Terminportal · Klinikverbund Mittelland','2.1.4','CycloneDX 1.6',sp_d(-33),'GitLab CI · terminportal #418',true,97,sp_slice(base,5,10)),
    (t,'S-517','WMS · Nordhafen Logistik','5.3.0','CycloneDX 1.6',sp_d(-8),'GitHub Actions · wms run 2210',true,99,sp_slice(base,6,12));
  END IF;

  ---------------------------------------------------------------- Anforderungen (Kern)
  INSERT INTO requirements VALUES
  (t,'CRA-I-1','CRA Anhang I','Teil I · Eigenschaften','Ohne bekannte ausnutzbare Schwachstellen ausliefern','Anhang I, Teil I (2) a',ARRAY['SCAN-2291','VEX-311'],'teilweise',true,1),
  (t,'CRA-I-2','CRA Anhang I','Teil I · Eigenschaften','Sichere Standardkonfiguration','Anhang I, Teil I (2) b',ARRAY['CFG-CH-42'],'erfuellt',false,2),
  (t,'CRA-I-3','CRA Anhang I','Teil I · Eigenschaften','Sicherheitsupdates automatisch und signiert','Anhang I, Teil I (2) c',ARRAY['SIG-311','SIG-305'],'erfuellt',true,3),
  (t,'CRA-II-1','CRA Anhang I','Teil II · Schwachstellen','SBOM in maschinenlesbarem Format','Anhang I, Teil II (1)',ARRAY['S-311','S-305','S-296','S-309'],'erfuellt',true,4),
  (t,'CRA-II-2','CRA Anhang I','Teil II · Schwachstellen','Schwachstellen unverzüglich beheben','Anhang I, Teil II (2)',ARRAY['MTTR-Q4'],'teilweise',true,5),
  (t,'CRA-II-5','CRA Anhang I','Teil II · Schwachstellen','Richtlinie zur koordinierten Offenlegung','Anhang I, Teil II (5)','{}','offen',false,6),
  (t,'CRA-II-8','CRA Anhang I','Teil II · Schwachstellen','Sicherheitsupdates kostenlos verteilen','Anhang I, Teil II (8)','{}','nicht_bewertet',false,7),
  (t,'APP.4.4.A3','BSI IT-Grundschutz','APP.4.4 Kubernetes','Identitäts- und Berechtigungsmanagement','APP.4.4.A3 (B)',ARRAY['RBAC-K8S-PROD'],'erfuellt',true,8),
  (t,'APP.4.4.A5','BSI IT-Grundschutz','APP.4.4 Kubernetes','Datensicherung im Cluster','APP.4.4.A5 (B)',ARRAY['VELERO-DAILY'],'erfuellt',true,9),
  (t,'APP.4.4.A7','BSI IT-Grundschutz','APP.4.4 Kubernetes','Separierung der Netze','APP.4.4.A7 (S)',ARRAY['NETPOL-PROD'],'teilweise',true,10),
  (t,'SYS.1.6.A6','BSI IT-Grundschutz','SYS.1.6 Containerisierung','Verwendung sicherer Images','SYS.1.6.A6 (B)',ARRAY['SIG-POLICY','SCAN-K8S'],'erfuellt',true,11),
  (t,'SYS.1.6.A12','BSI IT-Grundschutz','SYS.1.6 Containerisierung','Verteilung sicherer Images','SYS.1.6.A12 (S)','{}','offen',false,12),
  (t,'OPS.1.1.3.A15','BSI IT-Grundschutz','OPS.1.1.3 Patch- und Änderungsmanagement','Regelmäßige Aktualisierung','OPS.1.1.3.A15 (B)',ARRAY['PATCH-REPORT-10'],'teilweise',true,13),
  (t,'NIS2-21-2-d','NIS2 Art. 21','Lieferkette','Sicherheit der Lieferkette','Art. 21 Abs. 2 d',ARRAY['LIEF-AMPEL-Q4'],'teilweise',true,14),
  (t,'NIS2-21-2-e','NIS2 Art. 21','Beschaffung und Wartung','Behandlung und Offenlegung von Schwachstellen','Art. 21 Abs. 2 e',ARRAY['VEX-ALL','MTTR-Q4'],'erfuellt',true,15),
  (t,'NIS2-23','NIS2 Art. 21','Meldewesen','Meldepflichten bei erheblichen Vorfällen','Art. 23',ARRAY['M-2026-002'],'erfuellt',false,16);

  ---------------------------------------------------------------- Policies (Kern)
  INSERT INTO policies VALUES
  (t,'P-01','Keine kritischen Lücken im Release','Schwere = kritisch UND VEX ≠ nicht betroffen → Release blockieren','Alle Produkte','blockieren',true,1),
  (t,'P-02','Nur signierte Images','cosign-Signatur fehlt → Deployment ablehnen','k8s-prod, k8s-test','blockieren',true,0),
  (t,'P-03','Lizenzen: keine starke Copyleft in proprietärer Firmware','Lizenz ∈ {GPL-3.0, AGPL-3.0} → Prüfung erforderlich','ControlHub, FG-200','warnen',true,0),
  (t,'P-04','End-of-Life-Komponenten','Komponente ohne Support → Warnung im Release','Alle Produkte','warnen',true,2),
  (t,'P-05','Fristen nach Schweregrad','kritisch 7 Tage · hoch 30 Tage · mittel 90 Tage','Alle Assets','warnen',true,3),
  (t,'P-06','Basis-Image nicht älter als 30 Tage','Basis-Image-Alter > 30 Tage → Warnung','k8s-prod','warnen',false,4);

  ---------------------------------------------------------------- Modul Kundenprojekte
  IF 'kundenprojekte' = ANY(mods) THEN
    INSERT INTO projects VALUES
    (t,'K-12','Nordhafen Logistik AG','Lagerverwaltung WMS','5.3.0',sp_d(-8),'2028-06-30',2,'bereit'),
    (t,'K-09','Klinikverbund Mittelland','Terminportal','2.1.4',sp_d(-33),'2027-12-31',5,'unvollstaendig'),
    (t,'K-07','Kreisverwaltung Talfeld','Antragsstrecke OZG','1.9.0',sp_d(-61),'2029-03-31',0,'ausgeliefert'),
    (t,'K-04','Brauerei Hohenstein','Shop & ERP-Anbindung','3.0.2',sp_d(-140),sp_d(45),7,'unvollstaendig');
  END IF;

  ---------------------------------------------------------------- Lieferanten
  IF 'lieferanten' = ANY(mods) THEN
  INSERT INTO suppliers VALUES
  (t,'L-01','Alpenrand Software GmbH','Leitsystem-Modul LSM','Software','aktuell',sp_d(-6),1,'gruen','beantwortet',false),
  (t,'L-02','Weserbit IT-Service','Managed Backup','Dienstleistung','fehlt',NULL,0,'gelb','offen',true),
  (t,'L-03','Funkwerk Ostsee','Funkmodul FM-9','Hardware','veraltet',sp_d(-190),4,'rot','angefordert',false),
  (t,'L-04','Datenhaus Rhein-Main','Kunden-CRM (SaaS)','Cloud-Dienst','aktuell',sp_d(-20),0,'gruen','beantwortet',true),
  (t,'L-05','Lindenberg Embedded','RTOS-Board-Support-Package','Software','aktuell',sp_d(-45),2,'gelb','beantwortet',false);
  END IF;

  ---------------------------------------------------------------- Nachweise und Protokoll
  INSERT INTO evidence VALUES
  (t,'SCAN-2291','Schwachstellen-Scan ControlHub 4.2.0','Scan-Bericht','CRA',sp_d(-40),'Grype via GitLab CI'),
  (t,'VEX-311','VEX-Dokument ControlHub 4.2.0','VEX','CRA',sp_d(-2),'Secupipe'),
  (t,'SIG-311','cosign-Signatur und SLSA-Provenance 4.2.0','Signatur','CRA',sp_d(-40),'GitLab CI'),
  (t,'S-311','SBOM ControlHub 4.2.0 (CycloneDX)','SBOM','CRA',sp_d(-40),'Syft'),
  (t,'NETPOL-PROD','NetworkPolicies k8s-prod','Konfiguration','BSI IT-Grundschutz',sp_h(-5),'Kubernetes-Agent'),
  (t,'PATCH-REPORT-10','Patch-Stand Oktober','Dokument','BSI IT-Grundschutz',sp_d(-6),'Secupipe'),
  (t,'LIEF-AMPEL-Q4','Lieferantenbewertung Q4','Dokument','NIS2',sp_d(-3),'Secupipe');

  INSERT INTO audit (tenant_id, zeit, wer, aktion, objekt, ki) VALUES
  (t,sp_h(-26),'Lea Schubert','hat Policy aktiviert','P-04 End-of-Life-Komponenten',false),
  (t,sp_h(-6.3),'Secupipe','hat Meldepflicht eröffnet für','aktiv ausgenutzte Schwachstelle (CISA KEV)',false),
  (t,sp_h(-3),'GitLab CI','hat eine SBOM hochgeladen für','Release-Pipeline',false),
  (t,sp_h(-1.2),'Mira Okafor','hat freigegeben','VEX CVE-2026-0942 · nicht betroffen',false),
  (t,sp_h(-0.4),'KI-Assistent','hat VEX-Bewertungen vorgeschlagen für','offene Befunde',true);
  IF NOT 'ki' = ANY(mods) THEN
    UPDATE findings SET ki = NULL WHERE tenant_id = t;
    DELETE FROM audit WHERE tenant_id = t AND ki;
  END IF;
END;
$$;
