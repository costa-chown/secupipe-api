package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCVSS3(t *testing.T) {
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
		"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": 5.4,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		got, ok := CVSS3(vec)
		if !ok || got != want {
			t.Errorf("%s = %v (%v), erwartet %v", vec, got, ok, want)
		}
	}
	if _, ok := CVSS3("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"); ok {
		t.Error("CVSS 4 darf nicht als 3.x gerechnet werden")
	}
}

func TestQueryPurl(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:npm/lodash@4.17.20":                       "pkg:npm/lodash@4.17.20",
		"pkg:deb/debian/libc6@2.36-9?arch=amd64":       "pkg:deb/debian/libc6@2.36-9",
		"pkg:maven/org.x/y@1.0#sub":                    "pkg:maven/org.x/y@1.0",
		"pkg:npm/lodash":                               "",
		"pkg:npm/%40angular/core@17.0.0":               "pkg:npm/%40angular/core@17.0.0",
		"pkg:generic/openssl@3.0.13":                   "",
		"cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*": "",
	} {
		if got := QueryPurl(in); got != want {
			t.Errorf("QueryPurl(%q) = %q, erwartet %q", in, got, want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.10", "1.2.9", 1}, {"2.15.4", "2.15.4", 0}, {"v1.0.0", "1.0.1", -1},
		{"4.17.21", "4.17.20", 1}, {"1.0", "1.0.1", -1}, {"0.33.0", "0.23.0", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, erwartet %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParseCycloneDX(t *testing.T) {
	doc, err := Parse([]byte("\xef\xbb\xbf" + `{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"name":"shop","version":"2.0"},"tools":{"components":[{"name":"syft","version":"1.18.0"}]}},
		"components":[
		  {"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"license":{"id":"MIT"}}],"hashes":[{"alg":"SHA-256","content":"x"}],
		   "components":[{"group":"org.x","name":"inner","version":"1"}]},
		  {"name":"","version":"1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != "CycloneDX 1.6" || doc.Name != "shop" || doc.Version != "2.0" || doc.Werkzeug != "syft 1.18.0" {
		t.Fatalf("Kopfdaten: %+v", doc)
	}
	if len(doc.Komponenten) != 2 || doc.Komponenten[0].Lizenz != "MIT" || doc.Komponenten[1].Name != "org.x/inner" {
		t.Fatalf("Komponenten: %+v", doc.Komponenten)
	}
	// lodash: 4 von 4 Angaben, inner: nur Version → 5 von 8
	if v := doc.Vollstaendigkeit(); v != 62 {
		t.Fatalf("Vollständigkeit %d", v)
	}
}

func TestParseCycloneDXEvidenceAndReferences(t *testing.T) {
	// cyclonedx-gomod: Lizenz unter evidence; cyclonedx-npm: Prüfsumme an der Download-Referenz
	doc, err := Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	  {"name":"github.com/go-chi/chi/v5","version":"v5.2.0","purl":"pkg:golang/github.com/go-chi/chi/v5@v5.2.0",
	   "hashes":[{"alg":"SHA-256","content":"x"}],"evidence":{"licenses":[{"license":{"id":"MIT"}}]}},
	  {"name":"rxjs","version":"7.8.1","purl":"pkg:npm/rxjs@7.8.1","licenses":[{"license":{"id":"Apache-2.0"}}],
	   "externalReferences":[{"type":"distribution","url":"https://registry.npmjs.org/rxjs/-/rxjs-7.8.1.tgz","hashes":[{"alg":"SHA-512","content":"y"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Komponenten[0].Lizenz != "MIT" || !doc.Komponenten[1].Hash || doc.Vollstaendigkeit() != 100 ||
		doc.Komponenten[0].Pruefsumme != "SHA-256:x" || doc.Komponenten[1].Pruefsumme != "SHA-512:y" {
		t.Fatalf("%+v %d", doc.Komponenten, doc.Vollstaendigkeit())
	}
}

func TestParseCycloneDXSyftImage(t *testing.T) {
	// Syft auf ein Container-Image: Betriebssystem und Dateien sind keine Pakete,
	// »UNKNOWN« ist keine Version, die h1-Prüfsumme der Go-Module zählt als Prüfsumme
	doc, err := Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	  {"type":"operating-system","name":"debian","version":"13.7"},
	  {"type":"file","name":"/etc/passwd"},
	  {"type":"library","name":"github.com/x/app","version":"UNKNOWN","purl":"pkg:golang/github.com/x/app"},
	  {"type":"library","name":"github.com/go-chi/chi/v5","version":"v5.5.0","purl":"pkg:golang/github.com/go-chi/chi/v5@v5.5.0",
	   "licenses":[{"license":{"id":"MIT"}},{"license":{"name":"sha256:4b90"}}],
	   "properties":[{"name":"syft:metadata:h1Digest","value":"h1:abc="}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Komponenten) != 2 || doc.Komponenten[0].Version != "" || !doc.Komponenten[1].Hash || doc.Komponenten[1].Lizenz != "MIT" || doc.System != "Debian 13.7" || doc.Komponenten[1].Pruefsumme != "h1:abc=" {
		t.Fatalf("%+v", doc.Komponenten)
	}
}

func TestParseSPDX(t *testing.T) {
	doc, err := Parse([]byte(`{"spdxVersion":"SPDX-2.3","name":"img","creationInfo":{"creators":["Tool: syft-1.18.0"]},
		"documentDescribes":["SPDXRef-root"],
		"packages":[
		  {"SPDXID":"SPDXRef-root","name":"img","versionInfo":"1.0"},
		  {"SPDXID":"SPDXRef-a","name":"zlib","versionInfo":"1.2.13","licenseConcluded":"NOASSERTION","licenseDeclared":"Zlib",
		   "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:deb/debian/zlib1g@1.2.13"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != "SPDX 2.3" || doc.Version != "1.0" || len(doc.Komponenten) != 1 || doc.Komponenten[0].Lizenz != "Zlib" {
		t.Fatalf("%+v", doc)
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{`<bom/>`, `{"foo":1}`, `{"bomFormat":"CycloneDX","components":[]}`, `kein json`} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%q: Fehler erwartet", in)
		}
	}
}

// FakeOSV bildet die benötigten Endpunkte von OSV, EPSS und KEV nach.
func fakeOSV(t *testing.T) *httptest.Server {
	vulns := map[string]string{
		"GHSA-35jh-r3h4-6jhm": `{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection in lodash","details":"lodash vor 4.17.21 …","aliases":["CVE-2021-23337"],
			"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"ecosystem":"npm","name":"lodash","purl":"pkg:npm/lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`,
		"GHSA-old": `{"id":"GHSA-old","summary":"zurückgezogen","withdrawn":"2024-01-01T00:00:00Z"}`,
	}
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
		var res []map[string]any
		for _, q := range req.Queries {
			var ids []map[string]string
			if q.Package.Purl == "pkg:npm/lodash@4.17.20" {
				ids = []map[string]string{{"id": "GHSA-35jh-r3h4-6jhm"}, {"id": "GHSA-old"}}
			}
			res = append(res, map[string]any{"vulns": ids})
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		v, ok := vulns[r.PathValue("id")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(v))
	})
	mux.HandleFunc("GET /epss", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Query().Get("cve"), "CVE-2021-23337") {
			t.Errorf("EPSS-Abfrage ohne CVE: %s", r.URL.RawQuery)
		}
		w.Write([]byte(`{"data":[{"cve":"CVE-2021-23337","epss":"0.012300000"}]}`))
	})
	mux.HandleFunc("GET /kev", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2021-23337"}]}`))
	})
	mux.HandleFunc("GET /euvd/search", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("text") != "CVE-2021-23337" {
			w.Write([]byte(`{"items":[],"total":0}`))
			return
		}
		// der erste Eintrag erwähnt die CVE nur; es zählt der, der sie als Alias führt
		w.Write([]byte(`{"items":[{"id":"EUVD-2099-0001","aliases":"CVE-2099-1\n"},
			{"id":"EUVD-2021-0912","aliases":"GHSA-35jh-r3h4-6jhm\nCVE-2021-23337\n","exploitedSince":"Dec 10, 2021, 12:00:00 AM"}],"total":2}`))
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
	return srv
}

// FakeClient liefert einen Client gegen die nachgebildeten Dienste.
func FakeClient(t *testing.T) *Client {
	srv := fakeOSV(t)
	c := NewClient()
	c.OSV, c.EPSS, c.KEV, c.Nginx, c.GoIndex = srv.URL, srv.URL+"/epss", srv.URL+"/kev", "", ""
	c.EUVD, c.EOL = srv.URL+"/euvd", srv.URL+"/eol"
	return c
}

func TestMatch(t *testing.T) {
	c := FakeClient(t)
	hits, err := c.Match(context.Background(), []Component{
		{Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"},
		{Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"},
		{Name: "react", Version: "18.2.0", Purl: "pkg:npm/react@18.2.0"},
		{Name: "openssl", Version: "3.0.13", Purl: "pkg:generic/openssl@3.0.13"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("%d Treffer, erwartet 2 (zurückgezogene Meldung ignoriert)", len(hits))
	}
	h := hits[0]
	if h.Vuln.CVE != "CVE-2021-23337" || h.Fix != "4.17.21" || h.Vuln.CVSS == nil || *h.Vuln.CVSS != 7.2 ||
		h.Vuln.Schwere != "hoch" || !h.Vuln.KEV || h.Vuln.EPSS == nil || *h.Vuln.EPSS != 0.0123 {
		t.Fatalf("%+v %+v", h, *h.Vuln)
	}
}

func TestParseSPDX3(t *testing.T) {
	doc, err := Parse([]byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[
	 {"type":"CreationInfo","@id":"_:c","specVersion":"3.0.1","created":"2026-12-01T00:00:00Z","createdBy":["urn:x:org"],"createdUsing":["urn:x:tool"]},
	 {"type":"Tool","spdxId":"urn:x:tool","creationInfo":"_:c","name":"OpenEmbedded Core create-spdx"},
	 {"type":"SpdxDocument","spdxId":"urn:x:doc","creationInfo":"_:c","name":"img","rootElement":["urn:x:bom"]},
	 {"type":"software_Sbom","spdxId":"urn:x:bom","creationInfo":"_:c","rootElement":["urn:x:app"]},
	 {"type":"software_Package","spdxId":"urn:x:app","creationInfo":"_:c","name":"firmware","software_packageVersion":"2.1"},
	 {"type":"software_Package","spdxId":"urn:x:zlib","creationInfo":"_:c","name":"zlib","software_packageVersion":"1.3.1",
	  "software_packageUrl":"pkg:generic/zlib@1.3.1",
	  "verifiedUsing":[{"type":"Hash","algorithm":"sha1","hashValue":"aa"},{"type":"Hash","algorithm":"sha256","hashValue":"bb"},{"type":"PackageVerificationCode","algorithm":"sha512","hashValue":"dd"}]},
	 {"type":"software_Package","spdxId":"urn:x:ssl","creationInfo":"_:c","name":"openssl","software_packageVersion":"3.3.0",
	  "externalIdentifier":[{"type":"ExternalIdentifier","externalIdentifierType":"cpe23","identifier":"cpe:2.3:a:openssl:openssl:3.3.0"},
	   {"type":"ExternalIdentifier","externalIdentifierType":"packageUrl","identifier":"pkg:generic/openssl@3.3.0"}]},
	 {"type":"software_Package","spdxId":"urn:x:busy","creationInfo":"_:c","name":"busybox"},
	 {"type":"software_File","spdxId":"urn:x:f","creationInfo":"_:c","name":"libz.so"},
	 {"type":"simplelicensing_LicenseExpression","spdxId":"urn:x:l1","creationInfo":"_:c","simplelicensing_licenseExpression":"Zlib"},
	 {"type":"simplelicensing_LicenseExpression","spdxId":"urn:x:l2","creationInfo":"_:c","simplelicensing_licenseExpression":"NOASSERTION"},
	 {"type":"Relationship","spdxId":"urn:x:r1","creationInfo":"_:c","from":"urn:x:zlib","relationshipType":"hasDeclaredLicense","to":["urn:x:l1"]},
	 {"type":"Relationship","spdxId":"urn:x:r2","creationInfo":"_:c","from":"urn:x:zlib","relationshipType":"hasConcludedLicense","to":["urn:x:l2"]},
	 {"type":"Relationship","spdxId":"urn:x:r3","creationInfo":"_:c","from":"urn:x:ssl","relationshipType":"hasConcludedLicense","to":["https://spdx.org/licenses/Apache-2.0"]},
	 {"type":"Relationship","spdxId":"urn:x:r4","creationInfo":"_:c","from":"urn:x:app","relationshipType":"contains","to":["urn:x:zlib","urn:x:ssl"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != "SPDX 3.0.1" || doc.Name != "firmware" || doc.Version != "2.1" || doc.Werkzeug != "OpenEmbedded Core create-spdx" || len(doc.Komponenten) != 3 {
		t.Fatalf("%+v", doc)
	}
	z, s, b := doc.Komponenten[0], doc.Komponenten[1], doc.Komponenten[2]
	if z.Name != "zlib" || z.Version != "1.3.1" || z.Purl != "pkg:generic/zlib@1.3.1" || z.Lizenz != "Zlib" || z.Pruefsumme != "SHA-256:bb" {
		t.Fatalf("zlib: %+v", z)
	}
	if s.Purl != "pkg:generic/openssl@3.3.0" || s.Lizenz != "Apache-2.0" || s.Hash {
		t.Fatalf("openssl: %+v", s)
	}
	if b.Name != "busybox" || b.Version != "" || b.Purl != "" || b.Lizenz != "" {
		t.Fatalf("busybox: %+v", b)
	}
}

func TestParseSPDX3Grenzen(t *testing.T) {
	// fremdes JSON-LD mit @graph ist keine SBOM; SPDX 3 ohne Pakete auch nicht
	for _, in := range []string{
		`{"@context":"https://schema.org","@graph":[{"@type":"Person","name":"x"}]}`,
		`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"software_File","spdxId":"urn:x:f","name":"a"}]}`,
		`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":"kaputt"}`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("kein Fehler für %s", in)
		}
	}
	// eingebettete Erstellungsangaben, Kontext als Liste, einzelne Wurzel ohne Liste
	doc, err := Parse([]byte(`{"@context":["https://spdx.org/rdf/3.0.1/spdx-context.jsonld",{"x":"urn:x"}],"@graph":[
	 {"type":"SpdxDocument","spdxId":"urn:x:doc","creationInfo":{"type":"CreationInfo","specVersion":"3.0.1"},"rootElement":"urn:x:app"},
	 {"type":"software_Package","spdxId":"urn:x:app","name":"app","software_packageVersion":"1.0"},
	 {"type":"software_Package","spdxId":"urn:x:lib","name":"lodash","software_packageVersion":"4.17.20","software_packageUrl":"pkg:npm/lodash@4.17.20",
	  "verifiedUsing":[{"type":"Hash","algorithm":"sha3_256","hashValue":"cc"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != "SPDX 3.0.1" || doc.Name != "app" || len(doc.Komponenten) != 1 || doc.Komponenten[0].Pruefsumme != "SHA3-256:cc" {
		t.Fatalf("%+v", doc)
	}
}
