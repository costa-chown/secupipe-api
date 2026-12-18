package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Ubuntu meldet für golang-1.26 CVEs ohne korrigierte Version. Es bleiben nur die, die Go 1.26.8 laut Go-Datenbank betreffen.
func TestGoFilter(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		res := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			var ids []map[string]string
			switch {
			case q.Package.Purl == "pkg:deb/ubuntu/golang-1.26@1.26.8-1~ubuntu0.26.04.2":
				for _, id := range []string{"UBUNTU-CVE-2026-1", "UBUNTU-CVE-2026-2", "UBUNTU-CVE-2026-3", "UBUNTU-CVE-2026-4", "UBUNTU-CVE-2026-5"} {
					ids = append(ids, map[string]string{"id": id})
				}
			case q.Package.Ecosystem == "Go" && q.Package.Name == "stdlib" && q.Version == "1.26.8":
				ids = append(ids, map[string]string{"id": "GO-2026-0002"})
			case q.Package.Purl == "pkg:deb/ubuntu/curl@8.0-1":
				ids = append(ids, map[string]string{"id": "UBUNTU-CVE-2026-1"})
			}
			res[i] = map[string]any{"vulns": ids}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		cve := "CVE" + id[len("UBUNTU-CVE"):]
		fixed := ""
		if id == "UBUNTU-CVE-2026-5" { // Ubuntu hat selbst gepatcht: die Angabe der Distribution gilt
			fixed = `,{"fixed":"1.26.8-1~ubuntu0.26.04.3"}`
		}
		w.Write([]byte(`{"id":"` + id + `","summary":"x","upstream":["` + cve + `"],"aliases":["` + cve + `"],
			"affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"golang-1.26"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}` + fixed + `]}]}]}`))
	})
	mux.HandleFunc("GET /go", func(w http.ResponseWriter, r *http.Request) {
		// CVE-1: in 1.26.1 behoben; CVE-2: betrifft 1.26.8; CVE-3: nur golang.org/x/crypto; CVE-4: der Go-Datenbank unbekannt
		w.Write([]byte(`[{"id":"GO-2026-0001","aliases":["CVE-2026-1"]},{"id":"GO-2026-0002","aliases":["CVE-2026-2"]},
			{"id":"GO-2026-0003","aliases":["CVE-2026-3"]},{"id":"GO-2026-0005","aliases":["CVE-2026-5"]}]`))
	})
	mux.HandleFunc("GET /epss", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"data":[]}`)) })
	mux.HandleFunc("GET /kev", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"vulnerabilities":[]}`)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewClient()
	c.EUVD, c.EOL = "", ""
	c.OSV, c.EPSS, c.KEV, c.KEVMirror, c.Nginx, c.GoIndex = srv.URL, srv.URL+"/epss", srv.URL+"/kev", "", "", srv.URL+"/go"

	hits, err := c.Match(context.Background(), []Component{
		{Name: "golang-1.26-go", Version: "1.26.8-1~ubuntu0.26.04.2", Purl: "pkg:deb/ubuntu/golang-1.26-go@1.26.8-1~ubuntu0.26.04.2?distro=ubuntu-26.04&upstream=golang-1.26%401.26.8-1~ubuntu0.26.04.2"},
		{Name: "curl", Version: "8.0-1", Purl: "pkg:deb/ubuntu/curl@8.0-1?distro=ubuntu-26.04"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range hits {
		got[h.Komponente.Name+" "+h.Vuln.CVE] = true
	}
	want := []string{"golang-1.26-go CVE-2026-2", "golang-1.26-go CVE-2026-4", "golang-1.26-go CVE-2026-5", "curl CVE-2026-1"}
	if len(got) != len(want) {
		t.Fatalf("Treffer: %v", got)
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("%s fehlt: %v", w, got)
		}
	}
}
