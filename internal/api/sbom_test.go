package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/costa-chown/secupipe-api/internal/scan"
)

// fakeScanner bildet OSV, EPSS und KEV nach: lodash 4.17.20 hat eine bekannte Lücke.
func fakeScanner(t *testing.T) *scan.Client {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Purl string `json:"purl"`
				} `json:"package"`
			} `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		res := []map[string]any{}
		for _, q := range req.Queries {
			ids := []map[string]string{}
			if q.Package.Purl == "pkg:npm/lodash@4.17.20" {
				ids = append(ids, map[string]string{"id": "GHSA-35jh-r3h4-6jhm"})
			}
			res = append(res, map[string]any{"vulns": ids})
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	mux.HandleFunc("GET /v1/vulns/GHSA-35jh-r3h4-6jhm", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection in lodash","details":"lodash vor 4.17.21","aliases":["CVE-2021-23337"],
			"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"ecosystem":"npm","name":"lodash","purl":"pkg:npm/lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`))
	})
	mux.HandleFunc("GET /epss", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[{"cve":"CVE-2021-23337","epss":"0.0123"}]}`))
	})
	mux.HandleFunc("GET /kev", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"vulnerabilities":[]}`))
	})
	mux.HandleFunc("GET /euvd/search", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("text") != "CVE-2021-23337" {
			w.Write([]byte(`{"items":[],"total":0}`))
			return
		}
		// der erste Eintrag erwähnt die CVE nur; es zählt der, der sie als Alias führt
		w.Write([]byte(`{"items":[{"id":"EUVD-2099-0001","aliases":"CVE-2099-1\n"},
			{"id":"EUVD-2021-0912","aliases":"GHSA-35jh-r3h4-6jhm\nCVE-2021-23337\n"}],"total":2}`))
	})
	mux.HandleFunc("GET /eol", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"result":[
			{"name":"angular","label":"Angular","identifiers":[{"type":"purl","id":"pkg:npm/%40angular/core"},{"type":"purl","id":"pkg:github/angular/angular"}],
			 "releases":[{"name":"22","isEol":false,"eolFrom":"2028-06-30"},{"name":"14","isEol":true,"eolFrom":"2023-11-18"}]},
			{"name":"log4j","label":"Apache Log4j","identifiers":[{"type":"purl","id":"pkg:maven/org.apache.logging.log4j/log4j-core"}],
			 "releases":[{"name":"2","isEol":false,"eolFrom":null},{"name":"2.12","isEol":true,"eolFrom":"2021-12-14"},{"name":"1","isEol":true,"eolFrom":null}]},
			{"name":"nginx","label":"nginx","identifiers":[{"type":"purl","id":"pkg:deb/debian/nginx"}],"releases":[{"name":"1.18","isEol":true,"eolFrom":"2021-04-20"}]},
			{"name":"go","label":"Go","identifiers":[{"type":"purl","id":"pkg:generic/go"}],"releases":[{"name":"1.27","isEol":false,"eolFrom":null},{"name":"1.2","isEol":true,"eolFrom":"2014-12-10"},{"name":"1.21","isEol":true,"eolFrom":"2024-08-13"}]},
			{"name":"debian","label":"Debian","identifiers":[],"releases":[{"name":"13","isEol":false,"eolFrom":"2030-06-30"},{"name":"10","isEol":true,"eolFrom":"2022-09-10"}]}]}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := scan.NewClient()
	c.OSV, c.EPSS, c.KEV, c.Nginx, c.GoIndex = srv.URL, srv.URL+"/epss", srv.URL+"/kev", "", ""
	c.EUVD, c.EOL = srv.URL+"/euvd", srv.URL+"/eol"
	return c
}

const testBom = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"shop","version":"2.0"}},
	"components":[
	  {"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"license":{"id":"MIT"}}]},
	  {"name":"react","version":"18.2.0","purl":"pkg:npm/react@18.2.0"}]}`

func TestSbomUpload(t *testing.T) {
	h := newTestServer(t)
	type upload struct {
		ID          string `json:"id"`
		Asset       string `json:"asset"`
		Version     string `json:"version"`
		Komponenten int    `json:"komponenten"`
		Abgleichbar int    `json:"abgleichbar"`
		Neu         int    `json:"neu"`
		Gesamt      int    `json:"gesamt"`
		Fehler      string `json:"fehler"`
	}

	// Name und Version aus der SBOM, sofort abgeglichen
	var u upload
	if code := call(t, h, "POST", "/v1/sboms", "dev-a", json.RawMessage(testBom), &u); code != 201 {
		t.Fatalf("Upload: %d", code)
	}
	if u.Asset != "shop" || u.Version != "2.0" || u.Komponenten != 2 || u.Abgleichbar != 2 || u.Neu != 1 || u.Gesamt != 1 || u.Fehler != "" {
		t.Fatalf("Upload: %+v", u)
	}
	var findings []map[string]any
	call(t, h, "GET", "/v1/findings", "dev-a", nil, &findings)
	var f map[string]any
	for _, x := range findings {
		if x["quelle"] == "GHSA-35jh-r3h4-6jhm" {
			f = x
		}
	}
	if f == nil || f["cve"] != "CVE-2021-23337" || f["fixVersion"] != "4.17.21" || f["cvss"] != 7.2 || f["schwere"] != "hoch" ||
		f["vex"] != "in_pruefung" || f["epss"] != 0.0123 {
		t.Fatalf("Befund: %v", f)
	}
	var sbom struct {
		Komponenten []map[string]any `json:"komponenten"`
		Abgeglichen *string          `json:"abgeglichen"`
	}
	call(t, h, "GET", "/v1/sboms/"+u.ID, "dev-a", nil, &sbom)
	// lodash: der gefundene Befund und F-1009 aus den Beispieldaten
	if sbom.Abgeglichen == nil || sbom.Komponenten[0]["befunde"] != 2.0 || sbom.Komponenten[1]["befunde"] != 0.0 {
		t.Fatalf("SBOM nach Abgleich: %+v", sbom)
	}

	// erneuter Abgleich legt nichts doppelt an
	var res scanResult
	if code := call(t, h, "POST", "/v1/sboms/"+u.ID+"/abgleich", "dev-a", nil, &res); code != 200 || res.Neu != 0 || res.Gesamt != 1 {
		t.Fatalf("Neuabgleich: %d %+v", code, res)
	}

	// zweite SBOM für ein Produkt: gleicher Befund, zusätzliches Asset, neue Produktversion
	var u2 upload
	if code := call(t, h, "POST", "/v1/sboms?produkt=controlhub&version=4.3.0", "dev-a", json.RawMessage(testBom), &u2); code != 201 || u2.Asset != "ControlHub" || u2.Neu != 0 {
		t.Fatalf("Produkt-Upload: %d %+v", code, u2)
	}
	findings = nil
	call(t, h, "GET", "/v1/findings", "dev-a", nil, &findings)
	for _, x := range findings {
		if x["quelle"] == "GHSA-35jh-r3h4-6jhm" {
			if a := x["assets"].([]any); len(a) != 2 {
				t.Fatalf("Assets: %v", a)
			}
		}
	}
	// Herkunft: Commit und https-Links werden gespeichert, andere Schemata und ungültige Commits verworfen
	var u3 upload
	if code := call(t, h, "POST", "/v1/sboms?asset=shop&version=2.1&commit=ABCDEF1234567&ref=main"+
		"&commit_url=https://github.com/acme/shop/commit/abcdef1234567&run_url=javascript:alert(1)", "dev-a", json.RawMessage(testBom), &u3); code != 201 {
		t.Fatalf("Upload mit Herkunft: %d", code)
	}
	var sb map[string]any
	call(t, h, "GET", "/v1/sboms/"+u3.ID, "dev-a", nil, &sb)
	if sb["commit"] != "abcdef1234567" || sb["ref"] != "main" || sb["commitUrl"] != "https://github.com/acme/shop/commit/abcdef1234567" || sb["runUrl"] != nil {
		t.Fatalf("Herkunft: %v %v %v %v", sb["commit"], sb["ref"], sb["commitUrl"], sb["runUrl"])
	}
	if c := commitID("xyz1234"); c != "" {
		t.Fatalf("ungültiger Commit akzeptiert: %q", c)
	}
	var products []struct {
		ID        string           `json:"id"`
		Versionen []map[string]any `json:"versionen"`
	}
	call(t, h, "GET", "/v1/products", "dev-a", nil, &products)
	for _, p := range products {
		if p.ID == "controlhub" && (p.Versionen[0]["version"] != "4.3.0" || p.Versionen[0]["sbomId"] != u2.ID || p.Versionen[0]["offene"] != 1.0) {
			t.Fatalf("Produktversion: %v", p.Versionen[0])
		}
	}

	// Protokoll: Upload durch Person, Fund durch System
	var audit struct {
		Eintraege []map[string]any `json:"eintraege"`
	}
	call(t, h, "GET", "/v1/audit/suche?q=shop", "dev-a", nil, &audit)
	arten := map[string]bool{}
	for _, e := range audit.Eintraege {
		arten[e["art"].(string)] = true
	}
	if !arten["person"] || !arten["system"] {
		t.Fatalf("Protokoll: %v", audit.Eintraege)
	}

	// Fehler: falsches Format, fremde SBOM, unbekanntes Produkt
	var e map[string]string
	if code := call(t, h, "POST", "/v1/sboms", "dev-a", json.RawMessage(`{"foo":1}`), nil); code != 400 {
		t.Fatalf("falsches Format: %d", code)
	}
	if code := call(t, h, "POST", "/v1/sboms/"+u.ID+"/abgleich", "dev-b", nil, &e); code != 404 {
		t.Fatalf("fremde SBOM: %d", code)
	}
	if code := call(t, h, "POST", "/v1/sboms?produkt=gibtsnicht", "dev-a", json.RawMessage(testBom), nil); code != 400 {
		t.Fatalf("unbekanntes Produkt: %d", code)
	}
	if !strings.HasPrefix(u.ID, "S-") {
		t.Fatalf("ID %s", u.ID)
	}
}

func TestCIToken(t *testing.T) {
	h := newTestServer(t)
	// Admin legt ein Pipeline-Token an; der Klartext kommt nur einmal
	var tok struct {
		ID, Token string
	}
	if code := call(t, h, "POST", "/v1/ci-tokens", "dev-a", map[string]string{"name": "GitHub Actions"}, &tok); code != 201 || !strings.HasPrefix(tok.Token, "sp_") {
		t.Fatalf("Token anlegen: %d %+v", code, tok)
	}
	var list []map[string]any
	call(t, h, "GET", "/v1/ci-tokens", "dev-a", nil, &list)
	if len(list) == 0 || list[0]["token"] != nil || list[0]["name"] != "GitHub Actions" {
		t.Fatalf("Liste: %v", list)
	}

	// Upload aus der Pipeline mit Gate: lodash hat einen hohen Befund
	var res struct {
		ID    string         `json:"id"`
		Offen map[string]int `json:"offen"`
		Gate  struct {
			FailOn    string `json:"failOn"`
			Bestanden bool   `json:"bestanden"`
		} `json:"gate"`
	}
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=shop-ci&version=1.0&fail_on=critical", tok.Token, json.RawMessage(testBom), &res); code != 201 || !res.Gate.Bestanden || res.Offen["hoch"] != 1 {
		t.Fatalf("Gate kritisch: %d %+v", code, res)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/ci/sboms?asset=shop-ci&version=1.1&fail_on=hoch", strings.NewReader(testBom))
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	h.ServeHTTP(rec, req)
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), `"bestanden":false`) {
		t.Fatalf("Gate hoch: %d %s", rec.Code, rec.Body.String())
	}

	// Token gilt nur für den Upload, nicht für andere Daten
	if code := call(t, h, "GET", "/v1/findings", tok.Token, nil, nil); code != 401 {
		t.Fatalf("Token auf /findings: %d", code)
	}
	// Protokoll: Upload durch die Pipeline erscheint als System
	var audit struct {
		Eintraege []map[string]any `json:"eintraege"`
	}
	// Name der Pipeline statt Token-Name
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=shop-ci&version=2.0&pipeline=acme/shop", tok.Token, json.RawMessage(testBom), nil); code != 201 {
		t.Fatalf("Upload mit Pipeline-Name: %d", code)
	}
	call(t, h, "GET", "/v1/audit/suche?q=shop-ci", "dev-a", nil, &audit)
	found, named := false, false
	for _, e := range audit.Eintraege {
		if e["wer"] == "Pipeline · acme/shop" && e["art"] == "system" {
			named = true
		}
		if e["wer"] == "Pipeline · GitHub Actions" && e["art"] == "system" {
			found = true
		}
	}
	if !found || !named {
		t.Fatalf("Protokoll: %v", audit.Eintraege)
	}

	// widerrufen → abgelehnt; Prüfer dürfen keine Tokens anlegen
	if code := call(t, h, "DELETE", "/v1/ci-tokens/"+tok.ID, "dev-a", nil, nil); code != 204 {
		t.Fatalf("widerrufen: %d", code)
	}
	if code := call(t, h, "POST", "/v1/ci/sboms", tok.Token, json.RawMessage(testBom), nil); code != 401 {
		t.Fatalf("nach Widerruf: %d", code)
	}
	if code := call(t, h, "POST", "/v1/ci/sboms", "sp_falsch", json.RawMessage(testBom), nil); code != 401 {
		t.Fatalf("falsches Token: %d", code)
	}
}
