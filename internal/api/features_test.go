package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/costa-chown/secupipe-api/internal/config"
)

// Tests zu CycloneDX-XML, EUVD, End of Life, Komponentensuche, Richtlinien, VEX- und CSAF-Import und CSAF-Export.
// Alle Testdaten tragen Assets mit dem Präfix »ft-«.

const firmaA = "00000000-0000-0000-0000-00000000000a"

func ftAufraeumen(t *testing.T) {
	ctx := context.Background()
	weg := func() {
		testDB.Exec(ctx, `DELETE FROM findings WHERE EXISTS (SELECT 1 FROM unnest(assets) a WHERE a LIKE 'ft-%')`)
		testDB.Exec(ctx, `DELETE FROM findings WHERE quelle = 'GHSA-35jh-r3h4-6jhm' OR quelle LIKE 'CSAF %'`)
		testDB.Exec(ctx, `DELETE FROM sboms WHERE asset LIKE 'ft-%'`)
		testDB.Exec(ctx, `DELETE FROM policies WHERE name LIKE 'Test %'`)
		testDB.Exec(ctx, `DELETE FROM lizenzgruppen WHERE name LIKE 'Test %'`)
		testDB.Exec(ctx, `DELETE FROM memberships WHERE user_id LIKE 'user\_test\_ft%'`)
	}
	weg()
	t.Cleanup(weg)
}

// callRaw schickt einen Body unverändert (z. B. XML) und liest die Antwort als JSON.
func callRaw(t *testing.T, h http.Handler, method, path, token, tenant string, body []byte, out any) (int, http.Header) {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if tenant != "" {
		req.Header.Set("X-Tenant", tenant)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if out != nil && rec.Code < 300 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: %v (%s)", method, path, err, rec.Body.String())
		}
	}
	if out == nil && rec.Code >= 400 {
		t.Logf("%s %s → %d %s", method, path, rec.Code, rec.Body.String())
	}
	return rec.Code, rec.Header()
}

// cdx baut eine CycloneDX-SBOM (JSON) aus Komponenten »name|version|purl|lizenz«.
func cdx(comps ...string) json.RawMessage {
	var cs []string
	for _, c := range comps {
		p := strings.Split(c, "|")
		for len(p) < 4 {
			p = append(p, "")
		}
		m := map[string]any{"type": "library", "name": p[0], "version": p[1]}
		if p[2] != "" {
			m["purl"] = p[2]
		}
		if p[3] != "" {
			m["licenses"] = []any{map[string]any{"expression": p[3]}}
		}
		b, _ := json.Marshal(m)
		cs = append(cs, string(b))
	}
	return json.RawMessage(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + strings.Join(cs, ",") + `]}`)
}

type ftUpload struct {
	ID          string `json:"id"`
	Format      string `json:"format"`
	Komponenten int    `json:"komponenten"`
	Neu         int    `json:"neu"`
	Richtlinien struct {
		Verstoesse  int   `json:"verstoesse"`
		Blockierend int   `json:"blockierend"`
		Bestanden   *bool `json:"bestanden"`
		Liste       []struct {
			Richtlinie, Modus, Komponente, Grund string
		} `json:"liste"`
	} `json:"richtlinien"`
}

func upload(t *testing.T, h http.Handler, query string, bom json.RawMessage) ftUpload {
	t.Helper()
	var u ftUpload
	if code := call(t, h, "POST", "/v1/sboms?"+query, "dev-a", bom, &u); code != 201 {
		t.Fatalf("Upload %s: %d", query, code)
	}
	return u
}

type ftKomp struct {
	Name, Version, Purl, Lizenz               string
	EOL                                       bool `json:"eol"`
	EOLProdukt, EOLZweig, EOLSeit, EOLNeueste string
	Befunde                                   int
}

type ftSbom struct {
	ID          string   `json:"id"`
	Format      string   `json:"format"`
	Basis       *string  `json:"basis"`
	Komponenten []ftKomp `json:"komponenten"`
	Hinweise    []map[string]any
}

func sbomHolen(t *testing.T, h http.Handler, id string) ftSbom {
	t.Helper()
	var s ftSbom
	if code := call(t, h, "GET", "/v1/sboms/"+id, "dev-a", nil, &s); code != 200 {
		t.Fatalf("SBOM %s: %d", id, code)
	}
	return s
}

type ftBefund struct {
	ID, CVE, Vex, Schwere, Komponente, Purl, Quelle string
	Euvd                                            *string
	Justification                                   *string
	VexBegruendung                                  *string `json:"vexBegruendung"`
	CVSS                                            *float64
	Assets                                          []string
}

func befunde(t *testing.T, h http.Handler, token, asset string) []ftBefund {
	t.Helper()
	var all []ftBefund
	if code := call(t, h, "GET", "/v1/findings", token, nil, &all); code != 200 {
		t.Fatalf("Befunde: %d", code)
	}
	var out []ftBefund
	for _, f := range all {
		for _, a := range f.Assets {
			if strings.HasPrefix(a, asset) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func befund(t *testing.T, h http.Handler, asset, cve string) ftBefund {
	t.Helper()
	for _, f := range befunde(t, h, "dev-a", asset) {
		if f.CVE == cve {
			return f
		}
	}
	t.Fatalf("kein Befund %s an %s", cve, asset)
	return ftBefund{}
}

// pruefer legt einen Nutzer mit Lesezugriff in Firma A an.
func pruefer(t *testing.T) string {
	t.Helper()
	sub := "user_test_ft_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	testDB.Exec(context.Background(), `INSERT INTO users (id, name, email) VALUES ($1, 'Prüfer Test', $1 || '@example.org') ON CONFLICT DO NOTHING`, sub)
	if _, err := testDB.Exec(context.Background(), `INSERT INTO memberships (user_id, tenant_id, rolle) VALUES ($1, $2, 'pruefer')`, sub, firmaA); err != nil {
		t.Fatal(err)
	}
	return workosToken(t, sub, config.Config{WorkOSClientID: testClientID}.WorkOSIssuer(), time.Now().Add(5*time.Minute))
}

const lodash = "lodash|4.17.20|pkg:npm/lodash@4.17.20|MIT"

// ---------- CycloneDX-XML, EUVD, End of Life ----------

const ftXML = `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <metadata><component type="application"><name>ft-xml</name><version>1.0</version></component></metadata>
  <components>
    <component type="library"><name>lodash</name><version>4.17.20</version><purl>pkg:npm/lodash@4.17.20</purl>
      <licenses><license><id>MIT</id></license></licenses></component>
    <component type="library"><group>@angular</group><name>core</name><version>14.2.1</version><purl>pkg:npm/%40angular/core@14.2.1</purl></component>
    <component type="operating-system"><name>debian</name><version>10.13</version></component>
  </components>
</bom>`

func TestXMLUploadEUVDUndEndOfLife(t *testing.T) {
	h := newTestServer(t)
	// zweiter Server ohne erreichbaren End-of-Life-Katalog; vor dem Upload starten, weil der Start die Beispieldaten neu anlegt
	h2 := newTestServerWith(t, func(s *Server) { s.scanner.EOL = "http://127.0.0.1:1/eol"; s.scanner.EUVD = "" })
	ftAufraeumen(t)

	var u ftUpload
	if code, _ := callRaw(t, h, "POST", "/v1/sboms?asset=ft-xml&version=1.0", "dev-a", "", []byte(ftXML), &u); code != 201 {
		t.Fatalf("XML-Upload: %d", code)
	}
	if u.Format != "CycloneDX 1.6" || u.Komponenten != 2 || u.Neu != 1 {
		t.Fatalf("Antwort: %+v", u)
	}
	s := sbomHolen(t, h, u.ID)
	if s.Basis == nil || *s.Basis != "Debian 10.13" {
		t.Fatalf("Basis: %v", s.Basis)
	}
	var ng, ld ftKomp
	for _, k := range s.Komponenten {
		switch k.Name {
		case "@angular/core":
			ng = k
		case "lodash":
			ld = k
		}
	}
	if !ng.EOL || ng.EOLProdukt != "Angular" || ng.EOLZweig != "14" || ng.EOLSeit != "2023-11-18" || ng.EOLNeueste != "22" {
		t.Fatalf("Angular 14 ohne Support: %+v", ng)
	}
	if ld.EOL || ld.EOLZweig != "" || ld.Befunde < 1 {
		t.Fatalf("lodash: %+v", ld)
	}
	var sys map[string]any
	for _, hw := range s.Hinweise {
		if hw["art"] == "system_eol" {
			sys = hw
		}
	}
	if sys == nil || sys["produkt"] != "Debian" || sys["zweig"] != "10" || sys["neueste"] != "13" {
		t.Fatalf("Hinweis zum Betriebssystem: %v", s.Hinweise)
	}

	// EUVD-Kennung am Befund
	f := befund(t, h, "ft-xml", "CVE-2021-23337")
	if f.Euvd == nil || *f.Euvd != "EUVD-2021-0912" {
		t.Fatalf("EUVD: %v", f.Euvd)
	}

	// Neuprüfung ohne erreichbaren End-of-Life-Katalog: die bisherigen Angaben bleiben stehen
	if code := call(t, h2, "POST", "/v1/sboms/"+u.ID+"/abgleich", "dev-a", nil, nil); code != 200 {
		t.Fatalf("Neuprüfung: %d", code)
	}
	s = sbomHolen(t, h2, u.ID)
	for _, k := range s.Komponenten {
		if k.Name == "@angular/core" && (!k.EOL || k.EOLZweig != "14") {
			t.Fatalf("EOL-Angabe ging verloren: %+v", k)
		}
	}
	if !slices.ContainsFunc(s.Hinweise, func(m map[string]any) bool { return m["art"] == "system_eol" }) {
		t.Fatalf("Hinweis zum Betriebssystem ging verloren: %v", s.Hinweise)
	}
	if f := befund(t, h2, "ft-xml", "CVE-2021-23337"); f.Euvd == nil || *f.Euvd != "EUVD-2021-0912" {
		t.Fatalf("EUVD-Kennung ging bei Neuprüfung ohne EUVD verloren: %v", f.Euvd)
	}

	// neue Version mit gepflegtem Angular und Debian 13: keine Warnungen mehr
	neu := upload(t, h, "asset=ft-xml&version=1.1", json.RawMessage(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
		{"type":"operating-system","name":"debian","version":"13.7"},
		{"type":"library","group":"@angular","name":"core","version":"22.0.1","purl":"pkg:npm/%40angular/core@22.0.1"}]}`))
	s = sbomHolen(t, h, neu.ID)
	if s.Komponenten[0].EOL || slices.ContainsFunc(s.Hinweise, func(m map[string]any) bool { return m["art"] == "system_eol" }) {
		t.Fatalf("gepflegte Versionen gelten als abgelaufen: %+v %v", s.Komponenten, s.Hinweise)
	}

	// kaputtes XML und fremdes XML werden mit verständlicher Meldung abgelehnt
	for _, bad := range []string{`<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components>`, `<html><body>x</body></html>`} {
		if code, _ := callRaw(t, h, "POST", "/v1/sboms?asset=ft-bad", "dev-a", "", []byte(bad), nil); code != 400 {
			t.Fatalf("%q: erwartet 400, war %d", bad, code)
		}
	}
}

// ---------- Komponentensuche ----------

type ftSuche struct {
	Eintraege []struct {
		Name, Version, Purl, Lizenz, SbomID, Asset, AssetVersion string
		EOL                                                      bool `json:"eol"`
		Befunde                                                  int
	} `json:"eintraege"`
	Gesamt    int `json:"gesamt"`
	Projekte  int `json:"projekte"`
	Versionen []struct {
		Version string
		Anzahl  int
	} `json:"versionen"`
}

func suche(t *testing.T, h http.Handler, token, query string) ftSuche {
	t.Helper()
	var r ftSuche
	if code := call(t, h, "GET", "/v1/komponenten?"+query, token, nil, &r); code != 200 {
		t.Fatalf("Suche %s: %d", query, code)
	}
	return r
}

func nurFt(r ftSuche) ftSuche {
	var out ftSuche
	for _, e := range r.Eintraege {
		if strings.HasPrefix(e.Asset, "ft-") {
			out.Eintraege = append(out.Eintraege, e)
		}
	}
	out.Gesamt = len(out.Eintraege)
	return out
}

func TestKomponentensuche(t *testing.T) {
	h := newTestServer(t)
	ftAufraeumen(t)
	log4j := func(v string) string {
		return "log4j-core|" + v + "|pkg:maven/org.apache.logging.log4j/log4j-core@" + v + "|Apache-2.0"
	}
	upload(t, h, "asset=ft-suche-a&version=1.0", cdx(lodash, log4j("2.14.1")))
	time.Sleep(10 * time.Millisecond)
	upload(t, h, "asset=ft-suche-a&version=1.0", cdx(log4j("2.17.1"))) // neuerer Stand derselben Version
	upload(t, h, "asset=ft-suche-b&version=2.0", cdx("@angular/core|14.2.1|pkg:npm/%40angular/core@14.2.1|MIT", log4j("2.14.1")))

	r := nurFt(suche(t, h, "dev-a", "q=log4j&limit=200"))
	if r.Gesamt != 2 {
		t.Fatalf("log4j: erwartet 2 Treffer im aktuellen Stand (alte SBOM nicht), waren %+v", r.Eintraege)
	}
	versionen := map[string]string{}
	for _, e := range r.Eintraege {
		versionen[e.Asset] = e.Version
	}
	if versionen["ft-suche-a"] != "2.17.1" || versionen["ft-suche-b"] != "2.14.1" {
		t.Fatalf("Versionen: %v", versionen)
	}

	// Name mit Version, auch als Anfang der Version
	for _, q := range []string{"log4j-core@2.14", "log4j-core@2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14"} {
		r = nurFt(suche(t, h, "dev-a", "q="+q))
		if r.Gesamt != 1 || r.Eintraege[0].Asset != "ft-suche-b" {
			t.Fatalf("%s: %+v", q, r.Eintraege)
		}
	}
	// npm-Bereich: @ am Anfang ist kein Versionstrenner, %40 und @ sind gleich
	for _, q := range []string{"%40angular/core", "@angular/core", "pkg:npm/@angular/core@14", "pkg:npm/%2540angular/core"} {
		r = nurFt(suche(t, h, "dev-a", "q="+q))
		if r.Gesamt != 1 || r.Eintraege[0].Name != "@angular/core" {
			t.Fatalf("%s: %+v", q, r.Eintraege)
		}
	}
	// Filter Lizenz und End of Life
	r = nurFt(suche(t, h, "dev-a", "q=ft&lizenz=apache"))
	if r.Gesamt != 0 {
		t.Fatalf("q=ft sucht im Namen der Komponente, nicht im Asset: %+v", r.Eintraege)
	}
	r = nurFt(suche(t, h, "dev-a", "lizenz=apache-2.0&limit=200"))
	if r.Gesamt != 2 {
		t.Fatalf("Lizenzfilter: %+v", r.Eintraege)
	}
	r = nurFt(suche(t, h, "dev-a", "eol=1&limit=200"))
	if r.Gesamt != 1 || r.Eintraege[0].Name != "@angular/core" || !r.Eintraege[0].EOL {
		t.Fatalf("EOL-Filter: %+v", r.Eintraege)
	}
	// Seiten und Kennzahlen
	all := suche(t, h, "dev-a", "q=log4j-core&limit=1")
	if len(all.Eintraege) != 1 || all.Gesamt < 2 || all.Projekte < 2 || len(all.Versionen) == 0 {
		t.Fatalf("Seite: %+v", all)
	}
	// Platzhalter im Suchtext gelten wörtlich
	if r := suche(t, h, "dev-a", "q=%25%25"); r.Gesamt != 0 {
		t.Fatalf("%%%% fand %d Treffer", r.Gesamt)
	}
	if r := suche(t, h, "dev-a", "q=lo_ash"); r.Gesamt != 0 {
		t.Fatalf("_ als Platzhalter: %d Treffer", r.Gesamt)
	}
	// zu kurz und ohne Filter
	for _, q := range []string{"q=a", "", "q=%20%20"} {
		if code := call(t, h, "GET", "/v1/komponenten?"+q, "dev-a", nil, nil); code != 400 {
			t.Fatalf("%q: erwartet 400, war %d", q, code)
		}
	}
	// andere Firmen sehen die Komponenten nicht
	if r := nurFt(suche(t, h, "dev-b", "q=log4j&limit=200")); r.Gesamt != 0 {
		t.Fatalf("Firma B sieht Komponenten von A: %+v", r.Eintraege)
	}
	// Prüfer dürfen suchen
	if code := callT(t, h, "GET", "/v1/komponenten?q=log4j", pruefer(t), firmaA, nil, nil); code != 200 {
		t.Fatalf("Prüfer: %d", code)
	}
}

// ---------- Richtlinien und Lizenzgruppen ----------

type ftVerstoss struct {
	PolicyID, Policy, Modus, SbomID, Asset, Komponente, Version, Grund string
}

func verstoesse(t *testing.T, h http.Handler, query string) []ftVerstoss {
	t.Helper()
	var v []ftVerstoss
	if code := call(t, h, "GET", "/v1/policies/verstoesse?"+query, "dev-a", nil, &v); code != 200 {
		t.Fatalf("Verstöße: %d", code)
	}
	return v
}

func komponentenVon(vs []ftVerstoss) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.Komponente)
	}
	slices.Sort(out)
	return out
}

func neueRichtlinie(t *testing.T, h http.Handler, body map[string]any) string {
	t.Helper()
	var r struct{ ID string }
	if code := call(t, h, "POST", "/v1/policies", "dev-a", body, &r); code != 200 || r.ID == "" {
		t.Fatalf("Richtlinie %v: %d", body["name"], code)
	}
	return r.ID
}

func bed(subjekt, operator, wert string) map[string]string {
	return map[string]string{"subjekt": subjekt, "operator": operator, "wert": wert}
}

func TestRichtlinienUndLizenzgruppen(t *testing.T) {
	h := newTestServer(t)
	ftAufraeumen(t)

	// Vorgaben: Lizenzgruppen sind angelegt, die Beispiel-Richtlinien P-01, P-03, P-04 sind auswertbar
	var gruppen []struct {
		ID, Name    string
		Lizenzen    []string
		Richtlinien int
	}
	call(t, h, "GET", "/v1/lizenzgruppen", "dev-a", nil, &gruppen)
	namen := map[string]bool{}
	for _, g := range gruppen {
		namen[g.Name] = true
	}
	for _, n := range []string{"Starkes Copyleft", "Schwaches Copyleft", "Permissiv", "Eingeschränkte Nutzung"} {
		if !namen[n] {
			t.Fatalf("Lizenzgruppe %q fehlt: %v", n, gruppen)
		}
	}
	var pol []struct {
		ID          string
		Automatisch bool
		Bedingungen []map[string]string
	}
	call(t, h, "GET", "/v1/policies", "dev-a", nil, &pol)
	auto := map[string]bool{}
	for _, p := range pol {
		auto[p.ID] = p.Automatisch
	}
	if !auto["P-01"] || !auto["P-03"] || !auto["P-04"] || auto["P-02"] {
		t.Fatalf("Beispiel-Richtlinien: %v", auto)
	}
	// Beispiel-Richtlinien nicht im Weg: abschalten
	for _, id := range []string{"P-01", "P-03", "P-04"} {
		call(t, h, "POST", "/v1/policies/"+id+"/toggle", "dev-a", nil, nil)
	}

	// Lizenzgruppe anlegen, prüfen, Fehler
	var g struct{ ID string }
	if code := call(t, h, "POST", "/v1/lizenzgruppen", "dev-a", map[string]any{"name": "Test Gruppe", "lizenzen": []string{"GPL-3.0-only", " AGPL-3.0-only ", "gpl-3.0-only", ""}}, &g); code != 200 {
		t.Fatalf("Lizenzgruppe: %d", code)
	}
	for name, body := range map[string]map[string]any{
		"doppelter Name": {"name": "Test Gruppe", "lizenzen": []string{"MIT"}},
		"keine Kennung":  {"name": "Test X", "lizenzen": []string{"MIT; rm -rf"}},
		"leer":           {"name": "Test Y", "lizenzen": []string{}},
		"ohne Namen":     {"name": " ", "lizenzen": []string{"MIT"}},
	} {
		want := 400
		if name == "doppelter Name" {
			want = 409
		}
		if code := call(t, h, "POST", "/v1/lizenzgruppen", "dev-a", body, nil); code != want {
			t.Fatalf("%s: erwartet %d, war %d", name, want, code)
		}
	}

	ld := "lodash|4.17.20|pkg:npm/lodash@4.17.20|MIT"
	komps := cdx("gpl-lib|1.0|pkg:npm/gpl-lib@1.0|GPL-3.0-only", "dual-lib|2.0|pkg:npm/dual-lib@2.0|(MIT OR GPL-3.0-only WITH Classpath-exception-2.0)",
		"mit-lib|1.0|pkg:npm/mit-lib@1.0|MIT", "nolic|1.0|pkg:npm/nolic@1.0|", ld,
		"@angular/core|14.2.1|pkg:npm/%40angular/core@14.2.1|MIT")
	u1 := upload(t, h, "asset=ft-pol&version=1.0", komps)
	upload(t, h, "asset=ft-andere&version=1.0", cdx("nolic|1.0|pkg:npm/nolic@1.0|"))

	copyleft := neueRichtlinie(t, h, map[string]any{"name": "Test Copyleft", "modus": "blockieren",
		"bedingungen": []any{bed("lizenzgruppe", "in", g.ID)}})
	if got := komponentenVon(verstoesse(t, h, "policy="+copyleft+"&sbom="+u1.ID)); !slices.Equal(got, []string{"dual-lib", "gpl-lib"}) {
		t.Fatalf("Copyleft: %v", got)
	}
	v := verstoesse(t, h, "policy="+copyleft+"&sbom="+u1.ID)
	if !strings.Contains(v[0].Grund, "Gruppe »Test Gruppe«") || v[0].Modus != "blockieren" {
		t.Fatalf("Grund: %+v", v[0])
	}

	// Geltung nur für ein Asset
	ohne := neueRichtlinie(t, h, map[string]any{"name": "Test Ohne Lizenz", "modus": "warnen",
		"bedingungen": []any{bed("ohne_lizenz", "ist", "")}, "assets": []string{"ft-pol"}})
	var ohneAssets []string
	for _, x := range verstoesse(t, h, "policy="+ohne) {
		ohneAssets = append(ohneAssets, x.Asset+"/"+x.Komponente)
	}
	if !slices.Equal(ohneAssets, []string{"ft-pol/nolic"}) {
		t.Fatalf("Geltung: %v", ohneAssets)
	}

	// UND und ODER
	und := neueRichtlinie(t, h, map[string]any{"name": "Test Und", "modus": "warnen", "verknuepfung": "alle",
		"bedingungen": []any{bed("schwere", "mindestens", "hoch"), bed("name", "enthaelt", "LODASH")}})
	oder := neueRichtlinie(t, h, map[string]any{"name": "Test Oder", "modus": "warnen", "verknuepfung": "eine",
		"bedingungen": []any{bed("eol", "ist", ""), bed("ohne_lizenz", "ist", "")}})
	epss := neueRichtlinie(t, h, map[string]any{"name": "Test EPSS", "modus": "warnen", "bedingungen": []any{bed("epss", "groesser", "0,01")}})
	cveR := neueRichtlinie(t, h, map[string]any{"name": "Test CVE", "modus": "warnen", "bedingungen": []any{bed("cve", "ist", "cve-2021-23337")}})
	nicht := neueRichtlinie(t, h, map[string]any{"name": "Test Nicht Permissiv", "modus": "warnen", "assets": []string{"ft-pol"},
		"bedingungen": []any{bed("lizenz", "ist_nicht", "MIT")}})
	for id, want := range map[string][]string{
		und: {"lodash"}, oder: {"@angular/core", "nolic"}, epss: {"lodash"}, cveR: {"lodash"},
		// »MIT OR GPL« enthält MIT; nur gpl-lib hat eine andere; ohne Lizenz zählt nicht
		nicht: {"gpl-lib"},
	} {
		if got := komponentenVon(verstoesse(t, h, "policy="+id+"&sbom="+u1.ID)); !slices.Equal(got, want) {
			t.Fatalf("Richtlinie %s: %v, erwartet %v", id, got, want)
		}
	}
	var liste []struct {
		ID, Regel, Geltung string
		Verstoesse         int
	}
	call(t, h, "GET", "/v1/policies", "dev-a", nil, &liste)
	for _, p := range liste {
		if p.ID == und && (p.Regel != "offene Schwachstelle, hoch oder kritisch UND Name enthält »LODASH«" || p.Verstoesse != 1 || p.Geltung != "Alle Produkte und Systeme") {
			t.Fatalf("Regeltext und Zähler: %+v", p)
		}
		if p.ID == ohne && p.Geltung != "ft-pol" {
			t.Fatalf("Geltung: %+v", p)
		}
	}

	// ungültige Richtlinien
	for name, body := range map[string]map[string]any{
		"unbekanntes Subjekt": {"name": "Test X", "modus": "warnen", "bedingungen": []any{bed("wetter", "ist", "x")}},
		"falscher Operator":   {"name": "Test X", "modus": "warnen", "bedingungen": []any{bed("schwere", "ist", "hoch")}},
		"Schwere unbekannt":   {"name": "Test X", "modus": "warnen", "bedingungen": []any{bed("schwere", "mindestens", "sehr")}},
		"EPSS zu groß":        {"name": "Test X", "modus": "warnen", "bedingungen": []any{bed("epss", "groesser", "2")}},
		"Gruppe unbekannt":    {"name": "Test X", "modus": "warnen", "bedingungen": []any{bed("lizenzgruppe", "in", "00000000-0000-0000-0000-000000000000")}},
		"CVE kaputt":          {"name": "Test X", "modus": "warnen", "bedingungen": []any{bed("cve", "ist", "<script>")}},
		"Name leer":           {"name": "Test X", "modus": "warnen", "bedingungen": []any{bed("name", "ist", " ")}},
		"ohne Bedingung":      {"name": "Test X", "modus": "warnen", "bedingungen": []any{}},
		"Modus unbekannt":     {"name": "Test X", "modus": "egal", "bedingungen": []any{bed("eol", "ist", "")}},
		"ohne Namen":          {"name": "", "modus": "warnen", "bedingungen": []any{bed("eol", "ist", "")}},
		"zu viele Bedingungen": {"name": "Test X", "modus": "warnen", "bedingungen": func() []any {
			var b []any
			for range 11 {
				b = append(b, bed("eol", "ist", ""))
			}
			return b
		}()},
	} {
		if code := call(t, h, "POST", "/v1/policies", "dev-a", body, nil); code != 400 {
			t.Fatalf("%s: erwartet 400, war %d", name, code)
		}
	}

	// Pipeline: Verstöße stehen in der Antwort; mit ?richtlinien=1 scheitert sie an der blockierenden Richtlinie
	u2 := upload(t, h, "asset=ft-pol&version=1.0", komps)
	if u2.Richtlinien.Verstoesse == 0 || u2.Richtlinien.Blockierend != 2 || u2.Richtlinien.Bestanden != nil {
		t.Fatalf("Antwort ohne Gate: %+v", u2.Richtlinien)
	}
	var gate ftUpload
	code, _ := callRaw(t, h, "POST", "/v1/sboms?asset=ft-pol&version=1.0&richtlinien=1", "dev-a", "", komps, nil)
	if code != 422 {
		t.Fatalf("Gate mit blockierender Richtlinie: erwartet 422, war %d", code)
	}
	// nur der neueste Stand je Version hat Verstöße
	if n := len(verstoesse(t, h, "sbom="+u1.ID)); n != 0 {
		t.Fatalf("alte SBOM hat noch %d Verstöße", n)
	}
	// ohne blockierende Treffer besteht das Gate
	ok := json.RawMessage(cdx("mit-lib|1.0|pkg:npm/mit-lib@1.0|MIT"))
	if code := call(t, h, "POST", "/v1/sboms?asset=ft-gruen&version=1.0&richtlinien=1", "dev-a", ok, &gate); code != 201 || gate.Richtlinien.Bestanden == nil || !*gate.Richtlinien.Bestanden {
		t.Fatalf("grünes Gate: %d %+v", code, gate.Richtlinien)
	}

	// eine Bewertung »nicht betroffen« nimmt den Befund aus Schwere-Richtlinien
	aktuell := upload(t, h, "asset=ft-pol&version=1.0", komps)
	f := befund(t, h, "ft-pol", "CVE-2021-23337")
	if code := call(t, h, "PUT", "/v1/findings/"+f.ID+"/vex", "dev-a", map[string]any{"status": "nicht_betroffen",
		"justification": "vulnerable_code_not_in_execute_path", "begruendung": "nicht erreichbar"}, nil); code != 204 {
		t.Fatalf("VEX: %d", code)
	}
	if n := len(verstoesse(t, h, "policy="+und+"&sbom="+aktuell.ID)); n != 0 {
		t.Fatalf("Und-Richtlinie trotz »nicht betroffen«: %d", n)
	}

	// abschalten, wieder einschalten, ändern
	call(t, h, "POST", "/v1/policies/"+copyleft+"/toggle", "dev-a", nil, nil)
	if n := len(verstoesse(t, h, "policy="+copyleft)); n != 0 {
		t.Fatalf("abgeschaltet, aber %d Verstöße", n)
	}
	call(t, h, "POST", "/v1/policies/"+copyleft+"/toggle", "dev-a", nil, nil)
	if n := len(verstoesse(t, h, "policy="+copyleft+"&sbom="+aktuell.ID)); n != 2 {
		t.Fatalf("wieder an, aber %d Verstöße", n)
	}
	// Gruppe ändern: ohne GPL keine Treffer mehr
	if code := call(t, h, "PUT", "/v1/lizenzgruppen/"+g.ID, "dev-a", map[string]any{"name": "Test Gruppe", "lizenzen": []string{"AGPL-3.0-only"}}, nil); code != 200 {
		t.Fatalf("Gruppe ändern: %d", code)
	}
	if n := len(verstoesse(t, h, "policy="+copyleft)); n != 0 {
		t.Fatalf("nach Änderung der Gruppe noch %d Verstöße", n)
	}
	if code := call(t, h, "PUT", "/v1/policies/"+copyleft, "dev-a", map[string]any{"name": "Test Copyleft", "modus": "warnen",
		"bedingungen": []any{bed("lizenz", "ist", "gpl-3.0-only")}}, nil); code != 200 {
		t.Fatalf("Richtlinie ändern: %d", code)
	}
	if got := komponentenVon(verstoesse(t, h, "policy="+copyleft+"&sbom="+aktuell.ID)); !slices.Equal(got, []string{"dual-lib", "gpl-lib"}) {
		t.Fatalf("nach Änderung: %v", got)
	}

	// Gruppe in Gebrauch lässt sich nicht löschen
	neueRichtlinie(t, h, map[string]any{"name": "Test Nutzt Gruppe", "modus": "warnen", "bedingungen": []any{bed("lizenzgruppe", "nicht_in", g.ID)}})
	if code := call(t, h, "DELETE", "/v1/lizenzgruppen/"+g.ID, "dev-a", nil, nil); code != 409 {
		t.Fatalf("Gruppe in Gebrauch löschen: erwartet 409, war %d", code)
	}

	// Rechte und Trennung der Firmen
	pr := pruefer(t)
	if code := callT(t, h, "POST", "/v1/policies", pr, firmaA, map[string]any{"name": "Test P", "modus": "warnen", "bedingungen": []any{bed("eol", "ist", "")}}, nil); code != 403 {
		t.Fatalf("Prüfer legt Richtlinie an: %d", code)
	}
	if code := callT(t, h, "POST", "/v1/lizenzgruppen", pr, firmaA, map[string]any{"name": "Test P", "lizenzen": []string{"MIT"}}, nil); code != 403 {
		t.Fatalf("Prüfer legt Gruppe an: %d", code)
	}
	if code := callT(t, h, "GET", "/v1/policies/verstoesse", pr, firmaA, nil, nil); code != 200 {
		t.Fatalf("Prüfer liest Verstöße: %d", code)
	}
	if code := call(t, h, "PUT", "/v1/lizenzgruppen/"+g.ID, "dev-b", map[string]any{"name": "Test Fremd", "lizenzen": []string{"MIT"}}, nil); code != 404 {
		t.Fatalf("fremde Gruppe ändern: erwartet 404, war %d", code)
	}
	if code := call(t, h, "POST", "/v1/policies", "dev-b", map[string]any{"name": "Test Fremd", "modus": "warnen", "bedingungen": []any{bed("lizenzgruppe", "in", g.ID)}}, nil); code != 400 {
		t.Fatalf("Gruppe einer anderen Firma: erwartet 400, war %d", code)
	}
	if code := call(t, h, "DELETE", "/v1/policies/"+copyleft, "dev-b", nil, nil); code != 404 {
		t.Fatalf("fremde Richtlinie löschen: erwartet 404, war %d", code)
	}
	var vb []ftVerstoss
	call(t, h, "GET", "/v1/policies/verstoesse", "dev-b", nil, &vb)
	for _, x := range vb {
		if strings.HasPrefix(x.Asset, "ft-") {
			t.Fatalf("Firma B sieht Verstöße von A: %+v", x)
		}
	}

	// löschen: Verstöße verschwinden mit
	if code := call(t, h, "DELETE", "/v1/policies/"+copyleft, "dev-a", nil, nil); code != 204 {
		t.Fatalf("Richtlinie löschen: %d", code)
	}
	if n := len(verstoesse(t, h, "policy="+copyleft)); n != 0 {
		t.Fatalf("nach dem Löschen %d Verstöße", n)
	}
	var protokoll []struct{ Aktion, Objekt string }
	call(t, h, "GET", "/v1/audit", "dev-a", nil, &protokoll)
	gefunden := 0
	for _, p := range protokoll {
		if strings.Contains(p.Objekt, "Test Copyleft") && (strings.Contains(p.Aktion, "angelegt") || strings.Contains(p.Aktion, "gelöscht") || strings.Contains(p.Aktion, "geändert")) {
			gefunden++
		}
	}
	if gefunden < 3 {
		t.Fatalf("Protokoll: %d Einträge zu Test Copyleft", gefunden)
	}
}

// ---------- VEX-Import (CycloneDX) ----------

type ftVex struct {
	Format          string
	Aussagen        int
	Uebernommen     int
	Neu             int
	Unveraendert    int
	BereitsBewertet int `json:"bereitsBewertet"`
	NichtGefunden   int `json:"nichtGefunden"`
	Hinweise        []string
	Aenderungen     []struct {
		Befund, CVE, Komponente, Von, Nach string
		Neu                                bool
	}
	Vorschau bool
}

func vexImport(t *testing.T, h http.Handler, token, query string, doc string, want int) ftVex {
	t.Helper()
	var r ftVex
	code, _ := callRaw(t, h, "POST", "/v1/vex/import?"+query, token, "", []byte(doc), &r)
	if code != want {
		t.Fatalf("VEX-Import %s: erwartet %d, war %d", query, want, code)
	}
	return r
}

// so exportiert Dependency-Track: Komponenten mit UUID als bom-ref, Bewertung je Schwachstelle
const dtVEX = `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
 "metadata":{"component":{"bom-ref":"projekt-1","name":"ft-vex","version":"1.0"}},
 "components":[{"bom-ref":"0b0e6b2c-0000-4000-8000-000000000001","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}],
 "vulnerabilities":[
  {"id":"CVE-2021-23337","source":{"name":"NVD"},"analysis":{"state":"not_affected","justification":"code_not_reachable","detail":"template() wird nie mit Nutzereingaben aufgerufen"},
   "affects":[{"ref":"0b0e6b2c-0000-4000-8000-000000000001"}]},
  {"id":"CVE-2099-0001","analysis":{"state":"exploitable"},"affects":[{"ref":"pkg:npm/gibtsnicht@1.0"}]},
  {"id":"CVE-2099-0002","analysis":{"state":"irgendwas"},"affects":[]},
  {"id":"CVE-2099-0003","affects":[]}
 ]}`

func TestVEXImportCycloneDX(t *testing.T) {
	h := newTestServer(t)
	ftAufraeumen(t)
	u := upload(t, h, "asset=ft-vex&version=1.0", cdx(lodash))
	f := befund(t, h, "ft-vex", "CVE-2021-23337")
	if f.Vex != "in_pruefung" {
		t.Fatalf("Ausgangslage: %+v", f)
	}

	// Vorschau ändert nichts
	r := vexImport(t, h, "dev-a", "vorschau=1", dtVEX, 200)
	if !r.Vorschau || r.Uebernommen != 1 || len(r.Aenderungen) != 1 || r.Aenderungen[0].Von != "in_pruefung" || r.Aenderungen[0].Nach != "nicht_betroffen" {
		t.Fatalf("Vorschau: %+v", r)
	}
	if befund(t, h, "ft-vex", "CVE-2021-23337").Vex != "in_pruefung" {
		t.Fatal("Vorschau hat den Befund geändert")
	}

	r = vexImport(t, h, "dev-a", "", dtVEX, 200)
	if r.Format != "CycloneDX-VEX 1.5" || r.Aussagen != 2 || r.Uebernommen != 1 || r.NichtGefunden != 1 || len(r.Hinweise) != 2 {
		t.Fatalf("Import: %+v", r)
	}
	f = befund(t, h, "ft-vex", "CVE-2021-23337")
	if f.Vex != "nicht_betroffen" || f.Justification == nil || *f.Justification != "vulnerable_code_not_in_execute_path" ||
		f.VexBegruendung == nil || *f.VexBegruendung != "Aus VEX übernommen: template() wird nie mit Nutzereingaben aufgerufen" {
		t.Fatalf("Befund nach Import: %+v %v %v", f, deref(f.Justification), deref(f.VexBegruendung))
	}
	var protokoll []struct{ Aktion, Objekt string }
	call(t, h, "GET", "/v1/audit", "dev-a", nil, &protokoll)
	if len(protokoll) == 0 || protokoll[0].Aktion != "hat ein VEX-Dokument übernommen:" || !strings.Contains(protokoll[0].Objekt, "1 Bewertungen") {
		t.Fatalf("Protokoll: %+v", protokoll[:min(3, len(protokoll))])
	}

	// zweimal derselbe Import: nichts zu tun
	if r = vexImport(t, h, "dev-a", "", dtVEX, 200); r.Unveraendert != 1 || r.Uebernommen != 0 {
		t.Fatalf("zweiter Import: %+v", r)
	}

	// von Hand bewertet: bleibt, außer mit ueberschreiben=1
	call(t, h, "PUT", "/v1/findings/"+f.ID+"/vex", "dev-a", map[string]any{"status": "betroffen", "begruendung": "doch erreichbar"}, nil)
	if r = vexImport(t, h, "dev-a", "", dtVEX, 200); r.BereitsBewertet != 1 || r.Uebernommen != 0 {
		t.Fatalf("bereits bewertet: %+v", r)
	}
	if befund(t, h, "ft-vex", "CVE-2021-23337").Vex != "betroffen" {
		t.Fatal("Import hat eine Bewertung von Hand überschrieben")
	}
	if r = vexImport(t, h, "dev-a", "ueberschreiben=1", dtVEX, 200); r.Uebernommen != 1 {
		t.Fatalf("überschreiben: %+v", r)
	}

	// Verweis ohne Paket-URL: nur mit gewählter SBOM
	ohneRef := `{"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"id":"CVE-2021-23337","analysis":{"state":"in_triage"},"affects":[{"ref":"unbekannt"}]}]}`
	if r = vexImport(t, h, "dev-a", "", ohneRef, 200); r.Uebernommen != 0 || r.NichtGefunden != 1 || !strings.Contains(strings.Join(r.Hinweise, " "), "nicht zuzuordnen") {
		t.Fatalf("ohne SBOM: %+v", r)
	}
	if r = vexImport(t, h, "dev-a", "sbom="+u.ID, ohneRef, 200); r.Uebernommen != 1 {
		t.Fatalf("mit SBOM: %+v", r)
	}
	if befund(t, h, "ft-vex", "CVE-2021-23337").Vex != "in_pruefung" {
		t.Fatal("in_triage nicht übernommen")
	}
	// »nicht betroffen« ohne jede Begründung wird übergangen
	ohneGrund := `{"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"id":"CVE-2021-23337","analysis":{"state":"not_affected"},"affects":[{"ref":"pkg:npm/lodash@4.17.20"}]}]}`
	if r = vexImport(t, h, "dev-a", "", ohneGrund, 200); r.Uebernommen != 0 || !strings.Contains(strings.Join(r.Hinweise, " "), "ohne Begründung") {
		t.Fatalf("ohne Begründung: %+v", r)
	}
	// false_positive mit Paket-URL ohne Version gilt für alle Versionen
	fp := `{"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"id":"GHSA-35JH-R3H4-6JHM","analysis":{"state":"false_positive","detail":"Fehlalarm"},"affects":[{"ref":"pkg:npm/lodash"}]}]}`
	if r = vexImport(t, h, "dev-a", "", fp, 200); r.Uebernommen != 1 {
		t.Fatalf("false_positive über OSV-Kennung: %+v", r)
	}
	if f := befund(t, h, "ft-vex", "CVE-2021-23337"); f.Vex != "nicht_betroffen" || deref(f.Justification) != "vulnerable_code_not_present" {
		t.Fatalf("false_positive: %+v", f)
	}

	// Rundweg: der eigene VEX-Export lässt sich wieder einlesen und ändert nichts
	req := httptest.NewRequest("GET", "/v1/sboms/"+u.ID+"/vex", nil)
	req.Header.Set("Authorization", "Bearer dev-a")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("VEX-Export: %d", rec.Code)
	}
	// (der Export enthält auch Befunde der Beispieldaten zu lodash; auch die bleiben unverändert)
	if r = vexImport(t, h, "dev-a", "", rec.Body.String(), 200); r.Uebernommen != 0 || r.Unveraendert < 1 || r.NichtGefunden != 0 {
		t.Fatalf("eigener Export erneut eingelesen: %+v", r)
	}

	// Fehler
	vexImport(t, h, "dev-a", "", "kein json", 400)
	vexImport(t, h, "dev-a", "", `{"foo":1}`, 400)
	vexImport(t, h, "dev-a", "", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`, 400)
	vexImport(t, h, "dev-a", "sbom=S-999999", dtVEX, 404)
	if code, _ := callRaw(t, h, "POST", "/v1/vex/import", pruefer(t), firmaA, []byte(dtVEX), nil); code != 403 {
		t.Fatalf("Prüfer: erwartet 403, war %d", code)
	}
	// eine andere Firma ändert die Befunde von A nicht
	vor := befund(t, h, "ft-vex", "CVE-2021-23337")
	vexImport(t, h, "dev-b", "ueberschreiben=1", dtVEX, 200)
	if nach := befund(t, h, "ft-vex", "CVE-2021-23337"); nach.Vex != vor.Vex || deref(nach.VexBegruendung) != deref(vor.VexBegruendung) {
		t.Fatalf("Firma B hat den Befund von A geändert: %+v", nach)
	}
}

// ---------- CSAF: Import und Export ----------

const ftCSAF = `{
 "document":{"category":"csaf_vex","csaf_version":"2.0","title":"ACME Steuerung: Sicherheitshinweis","lang":"de",
  "publisher":{"category":"vendor","name":"ACME GmbH","namespace":"https://acme.example"},
  "tracking":{"id":"ACME-SA-2026-001","status":"final","version":"1","initial_release_date":"2026-11-01T00:00:00Z","current_release_date":"2026-11-01T00:00:00Z",
   "revision_history":[{"number":"1","date":"2026-11-01T00:00:00Z","summary":"Erstausgabe"}]}},
 "product_tree":{
  "branches":[{"category":"vendor","name":"ACME","branches":[{"category":"product_name","name":"firmware-lib","branches":[{"category":"product_version","name":"3.1.0",
   "product":{"product_id":"CSAFPID-1","name":"firmware-lib 3.1.0","product_identification_helper":{"purl":"pkg:maven/de.acme/firmware-lib@3.1.0"}}}]}]}],
  "full_product_names":[{"product_id":"CSAFPID-2","name":"lodash","product_identification_helper":{"purl":"pkg:npm/lodash"}},
   {"product_id":"CSAFPID-3","name":"ACME Controller"},{"product_id":"CSAFPID-4","name":"ohne Paket-URL"}],
  "relationships":[{"category":"default_component_of","product_reference":"CSAFPID-2","relates_to_product_reference":"CSAFPID-3",
   "full_product_name":{"product_id":"CSAFPID-2-IN-3","name":"lodash als Teil von ACME Controller"}}]},
 "vulnerabilities":[
  {"cve":"CVE-2026-1111","title":"Pufferüberlauf in firmware-lib","notes":[{"category":"description","text":"Ein langer Header führt zum Überlauf."}],
   "product_status":{"known_affected":["CSAFPID-1","CSAFPID-4"]},
   "remediations":[{"category":"vendor_fix","details":"Auf 3.1.1 aktualisieren","product_ids":["CSAFPID-1"]}],
   "scores":[{"products":["CSAFPID-1"],"cvss_v3":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
  {"cve":"CVE-2021-23337","notes":[{"category":"description","text":"lodash template"}],
   "product_status":{"known_not_affected":["CSAFPID-2-IN-3"]},
   "flags":[{"label":"vulnerable_code_not_in_execute_path","product_ids":["CSAFPID-2-IN-3"]}],
   "threats":[{"category":"impact","details":"template() wird nicht verwendet","product_ids":["CSAFPID-2-IN-3"]}]}
 ]}`

type csafDoc struct {
	Document struct {
		Category, CSAFVersion string
		Lang                  string
		Title                 string
		Publisher             map[string]string
		Tracking              struct {
			ID, Status, Version string
		}
	}
	ProductTree struct {
		FullProductNames []struct {
			ProductID string `json:"product_id"`
			Name      string
			Helper    *struct{ Purl string } `json:"product_identification_helper"`
		} `json:"full_product_names"`
		Relationships []struct {
			Category                  string
			ProductReference          string `json:"product_reference"`
			RelatesToProductReference string `json:"relates_to_product_reference"`
			FullProductName           struct {
				ProductID string `json:"product_id"`
			} `json:"full_product_name"`
		}
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE           string
		IDs           []map[string]string
		Notes         []map[string]string
		ProductStatus map[string][]string `json:"product_status"`
		Flags         []struct {
			Label      string
			ProductIDs []string `json:"product_ids"`
		}
		Threats      []map[string]any
		Remediations []map[string]any
	}
}

func TestCSAFImportUndExport(t *testing.T) {
	h := newTestServer(t)
	ftAufraeumen(t)
	u := upload(t, h, "asset=ft-csaf&version=1.0", cdx(lodash, "firmware-lib|3.1.0|pkg:maven/de.acme/firmware-lib@3.1.0|Proprietary"))
	upload(t, h, "asset=ft-csaf-alt&version=1.0", cdx("firmware-lib|3.0.9|pkg:maven/de.acme/firmware-lib@3.0.9|")) // andere Version: nicht betroffen

	r := vexImport(t, h, "dev-a", "", ftCSAF, 200)
	if r.Format != "CSAF 2.0 (csaf_vex)" || r.Neu != 1 || r.Uebernommen != 1 {
		t.Fatalf("CSAF-Import: %+v", r)
	}
	neu := befund(t, h, "ft-csaf", "CVE-2026-1111")
	if neu.Vex != "betroffen" || neu.Schwere != "kritisch" || neu.CVSS == nil || *neu.CVSS != 9.8 || neu.Quelle != "CSAF ACME-SA-2026-001 CVE-2026-1111" ||
		!strings.HasPrefix(deref(neu.VexBegruendung), "Laut CSAF-Hinweis ACME-SA-2026-001 betroffen. Abhilfe: Auf 3.1.1 aktualisieren") ||
		neu.Purl != "pkg:maven/de.acme/firmware-lib@3.1.0" || !slices.Equal(neu.Assets, []string{"ft-csaf 1.0"}) {
		t.Fatalf("neuer Befund: %+v %s", neu, deref(neu.VexBegruendung))
	}
	for _, f := range befunde(t, h, "dev-a", "ft-csaf-alt") {
		if f.CVE == "CVE-2026-1111" {
			t.Fatalf("Version 3.0.9 ist laut Hinweis nicht betroffen: %+v", f)
		}
	}
	ld := befund(t, h, "ft-csaf", "CVE-2021-23337")
	if ld.Vex != "nicht_betroffen" || deref(ld.Justification) != "vulnerable_code_not_in_execute_path" ||
		deref(ld.VexBegruendung) != "Aus CSAF übernommen (CSAF ACME-SA-2026-001 von ACME GmbH): template() wird nicht verwendet" {
		t.Fatalf("lodash: %+v %s", ld, deref(ld.VexBegruendung))
	}
	// derselbe Hinweis noch einmal: keine doppelten Befunde
	if r = vexImport(t, h, "dev-a", "", ftCSAF, 200); r.Neu != 0 || r.Uebernommen != 0 {
		t.Fatalf("zweiter CSAF-Import: %+v", r)
	}
	if n := len(befunde(t, h, "dev-a", "ft-csaf 1.0")); n != 2 {
		t.Fatalf("Befunde an ft-csaf: %d", n)
	}

	// laufende SBOM: der Abgleich schließt Befunde aus CSAF nicht, nur weil OSV sie nicht kennt
	srv := json.RawMessage(cdx("firmware-lib|3.1.0|pkg:maven/de.acme/firmware-lib@3.1.0|"))
	var lauf ftUpload
	if code := call(t, h, "POST", "/v1/sboms?asset=ft-csaf-srv&laufend=1", "dev-a", srv, &lauf); code != 202 {
		t.Fatalf("laufende SBOM: %d", code)
	}
	time.Sleep(300 * time.Millisecond)
	vexImport(t, h, "dev-a", "sbom="+lauf.ID, ftCSAF, 200)
	call(t, h, "POST", "/v1/sboms?asset=ft-csaf-srv&laufend=1", "dev-a", srv, nil)
	time.Sleep(500 * time.Millisecond)
	var offenSrv bool
	for _, f := range befunde(t, h, "dev-a", "ft-csaf-srv") {
		offenSrv = offenSrv || (f.CVE == "CVE-2026-1111" && f.Vex == "betroffen")
	}
	if !offenSrv {
		t.Fatalf("CSAF-Befund an laufender SBOM wurde geschlossen: %+v", befunde(t, h, "dev-a", "ft-csaf-srv"))
	}

	// Fehler im Dokument
	for name, doc := range map[string]string{
		"ohne Kennung": `{"document":{"category":"csaf_vex","csaf_version":"2.0","tracking":{}},"vulnerabilities":[]}`,
		"CSAF 1":       `{"document":{"category":"csaf_vex","csaf_version":"1.2","tracking":{"id":"X"}}}`,
		"ohne Purl":    `{"document":{"category":"csaf_vex","csaf_version":"2.0","tracking":{"id":"X-1"}},"product_tree":{"full_product_names":[{"product_id":"A","name":"a"}]},"vulnerabilities":[{"cve":"CVE-2026-1","product_status":{"known_affected":["A"]}}]}`,
	} {
		if code, _ := callRaw(t, h, "POST", "/v1/vex/import", "dev-a", "", []byte(doc), nil); code != 400 {
			t.Fatalf("%s: erwartet 400, war %d", name, code)
		}
	}

	// Export als CSAF 2.0 (VEX-Profil)
	req := httptest.NewRequest("GET", "/v1/sboms/"+u.ID+"/csaf", nil)
	req.Header.Set("Authorization", "Bearer dev-a")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), `filename="secupipe-`+strings.ToLower(u.ID)) {
		t.Fatalf("Export: %d %v", rec.Code, rec.Header())
	}
	if p := os.Getenv("CSAF_OUT"); p != "" {
		os.WriteFile(p, rec.Body.Bytes(), 0o644) // für die Prüfung gegen das offizielle JSON-Schema
	}
	var d csafDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Document.Category != "csaf_vex" || d.Document.Tracking.Status != "final" || d.Document.Publisher["category"] != "vendor" ||
		d.Document.Publisher["name"] != "Mustermann Steuerungstechnik GmbH" || d.Document.Publisher["namespace"] != "https://app.example" ||
		!strings.HasPrefix(d.Document.Tracking.ID, "SECUPIPE-"+u.ID+"-") {
		t.Fatalf("Kopf: %+v", d.Document)
	}
	ids := map[string]bool{}
	for _, p := range d.ProductTree.FullProductNames {
		ids[p.ProductID] = true
	}
	for _, rel := range d.ProductTree.Relationships {
		if rel.Category != "default_component_of" || !ids[rel.ProductReference] || !ids[rel.RelatesToProductReference] {
			t.Fatalf("Beziehung: %+v", rel)
		}
		ids[rel.FullProductName.ProductID] = true
	}
	// neben den beiden Schwachstellen aus diesem Test enthält der Export Befunde der Beispieldaten zu lodash
	gesehen := map[string]bool{}
	for _, v := range d.Vulnerabilities {
		gesehen[v.CVE] = true
	}
	if !gesehen["CVE-2021-23337"] || !gesehen["CVE-2026-1111"] {
		t.Fatalf("Schwachstellen: %+v", d.Vulnerabilities)
	}
	for _, v := range d.Vulnerabilities {
		seen := map[string]string{}
		for gruppe, pids := range v.ProductStatus {
			for _, pid := range pids {
				if !ids[pid] {
					t.Fatalf("%s: Produkt %s fehlt im Produktbaum", v.CVE, pid)
				}
				if alt, ok := seen[pid]; ok {
					t.Fatalf("%s: Produkt %s in %s und %s", v.CVE, pid, alt, gruppe)
				}
				seen[pid] = gruppe
			}
		}
		if len(v.Notes) == 0 {
			t.Fatalf("%s: Notes fehlen (VEX-Profil)", v.CVE)
		}
		switch v.CVE {
		case "CVE-2021-23337":
			if len(v.ProductStatus["known_not_affected"]) != 1 || len(v.Flags) != 1 || v.Flags[0].Label != "vulnerable_code_not_in_execute_path" || len(v.Threats) != 1 {
				t.Fatalf("nicht betroffen: %+v", v)
			}
		case "CVE-2026-1111":
			if len(v.ProductStatus["known_affected"]) != 1 || len(v.Remediations) != 1 {
				t.Fatalf("betroffen braucht eine Abhilfe (VEX-Profil): %+v", v)
			}
		}
	}
	// Rundweg: der Export lässt sich wieder einlesen und ändert nichts
	if r = vexImport(t, h, "dev-a", "", rec.Body.String(), 200); r.Uebernommen != 0 || r.Neu != 0 {
		t.Fatalf("eigener CSAF-Export erneut eingelesen: %+v", r)
	}
	// englische Fassung
	req = httptest.NewRequest("GET", "/v1/sboms/"+u.ID+"/csaf?lang=en", nil)
	req.Header.Set("Authorization", "Bearer dev-a")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"lang": "en"`) || !strings.Contains(rec.Body.String(), "as part of") {
		t.Fatalf("englischer Export: %s", rec.Body.String()[:300])
	}
	// fremde SBOM
	if code := call(t, h, "GET", "/v1/sboms/"+u.ID+"/csaf", "dev-b", nil, nil); code != 404 {
		t.Fatalf("fremde SBOM als CSAF: %d", code)
	}
}

func TestPurlNorm(t *testing.T) {
	for _, c := range []struct {
		wer, komp string
		ok        bool
	}{
		{"pkg:npm/lodash", "pkg:npm/lodash@4.17.20", true},
		{"pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.20?foo=bar", true},
		{"pkg:npm/lodash@4.17.21", "pkg:npm/lodash@4.17.20", false},
		{"pkg:npm/%40angular/core@14.2.1", "pkg:npm/@angular/core@14.2.1", true},
		{"pkg:NPM/lodash", "pkg:npm/lodash@1", true},
		{"pkg:npm/lodash-es", "pkg:npm/lodash@1", false},
		{"lodash", "pkg:npm/lodash@1", false},
		{"pkg:maven/org.x/y@1.0", "pkg:maven/org.x/y@1.0?type=jar", true},
	} {
		if got := purlTrifft(c.wer, c.komp); got != c.ok {
			t.Errorf("purlTrifft(%q, %q) = %v", c.wer, c.komp, got)
		}
	}
}

func TestLizenzTeileUndRegeln(t *testing.T) {
	for in, want := range map[string][]string{
		"MIT":                                  {"MIT"},
		"MIT OR (Apache-2.0 AND BSD-3-Clause)": {"MIT", "APACHE-2.0", "BSD-3-CLAUSE"},
		"GPL-2.0-only WITH Classpath-exception-2.0": {"GPL-2.0-ONLY"},
		"NOASSERTION": nil,
		"":            nil,
	} {
		if got := lizenzTeile(in); !slices.Equal(got, want) {
			t.Errorf("lizenzTeile(%q) = %v, erwartet %v", in, got, want)
		}
	}
	gruppen := map[string]lizenzgruppe{"g": {ID: "g", Name: "Copyleft", Lizenzen: []string{"GPL-3.0-only"}}}
	k := polKomponente{Name: "x", Lizenz: "MIT OR GPL-3.0-only", Befunde: []polBefund{{CVE: "CVE-1", Schwere: "mittel", EPSS: 0.2}}}
	for _, c := range []struct {
		b  []bedingung
		v  string
		ok bool
	}{
		{[]bedingung{{"lizenzgruppe", "in", "g"}}, "alle", true},
		{[]bedingung{{"lizenzgruppe", "in", "weg"}}, "alle", false}, // gelöschte Gruppe greift nicht
		{[]bedingung{{"schwere", "mindestens", "hoch"}}, "alle", false},
		{[]bedingung{{"schwere", "mindestens", "mittel"}}, "alle", true},
		{[]bedingung{{"epss", "groesser", "0.2"}}, "alle", false},
		{[]bedingung{{"epss", "groesser", "0,1"}}, "alle", true},
		{[]bedingung{{"schwere", "mindestens", "hoch"}, {"lizenzgruppe", "in", "g"}}, "alle", false},
		{[]bedingung{{"schwere", "mindestens", "hoch"}, {"lizenzgruppe", "in", "g"}}, "eine", true},
		{[]bedingung{{"ausgenutzt", "ist", "ja"}}, "alle", false},
		{nil, "alle", false},
	} {
		if ok, _ := verstoss(c.b, c.v, k, gruppen); ok != c.ok {
			t.Errorf("%+v (%s): %v", c.b, c.v, ok)
		}
	}
	ok, grund := verstoss([]bedingung{{"epss", "groesser", "0.1"}}, "alle", k, gruppen)
	if !ok || grund != "CVE-1 hat EPSS 0,2 (Grenze 0,1)" {
		t.Errorf("Grund: %q", grund)
	}
}
