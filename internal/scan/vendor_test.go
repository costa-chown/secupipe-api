package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const nginxSeite = `<ul>
<li><p>Memory corruption in HTTP/2 flow control<br>Severity: <b>major</b><br><a href="https://my.f5.com/manage/s/article/K000163926">Advisory</a><br><a href="https://www.cve.org/CVERecord?id=CVE-2026-123007">CVE-2026-123007</a><br>Not vulnerable: 1.31.9+, 1.30.7+<br>Vulnerable: 1.9.5-1.31.8</p></li>
<li><p>Use-after-free in HTTP/2<br>Severity: medium<br><a href="https://my.f5.com/manage/s/article/K000163928">Advisory</a><br><a href="https://www.cve.org/CVERecord?id=CVE-2026-123633">CVE-2026-123633</a><br>Not vulnerable: 1.31.9+, 1.30.7+<br>Vulnerable: 1.19.7-1.31.8</p></li>
<li><p>Old bug<br>Severity: medium<br><a href="https://www.cve.org/CVERecord?id=CVE-2013-2028">CVE-2013-2028</a><br>Not vulnerable: 1.5.0+, 1.4.1+<br>Vulnerable: 1.3.9-1.4.0</p></li>
<li><p>Windows only<br>Severity: medium<br><a href="x">CVE-2010-2263</a><br>Not vulnerable: 0.8.40+<br>Vulnerable: nginx/Windows 0.7.52-0.8.39</p></li>
</ul>`

func TestParseNginxAdvisories(t *testing.T) {
	list := parseNginxAdvisories(nginxSeite)
	if len(list) != 3 {
		t.Fatalf("%d Hinweise, erwartet 3 (Windows-Hinweis ausgelassen): %+v", len(list), list)
	}
	a := list[0]
	if a.CVE != "CVE-2026-123007" || a.Schwere != "hoch" || a.Titel != "Memory corruption in HTTP/2 flow control" ||
		a.Link != "https://my.f5.com/manage/s/article/K000163926" || len(a.Bereiche) != 1 || len(a.Behoben) != 2 {
		t.Fatalf("%+v", a)
	}
	for version, want := range map[string]string{
		"1.28.3": "1.30.7", // kein Fix im Zweig 1.28: nächste korrigierte Version
		"1.30.6": "1.30.7",
		"1.31.8": "1.31.9",
		"1.30.7": "-", "1.31.9": "-", "1.32.0": "-", "1.9.4": "-",
	} {
		ok, fix := a.affects(version)
		if got := map[bool]string{true: fix, false: "-"}[ok]; got != want {
			t.Errorf("affects(%s) = %q, erwartet %q", version, got, want)
		}
	}
}

func TestQueryFor(t *testing.T) {
	q := queryFor("pkg:apk/alpine/nginx@1.24.0-r6?arch=x86_64&distro=alpine-3.19.1")
	if q.Package.Purl != "" || q.Package.Ecosystem != "Alpine:v3.19" || q.Package.Name != "nginx" || q.Version != "1.24.0-r6" {
		t.Errorf("Alpine: %+v", q)
	}
	if q := queryFor("pkg:apk/alpine/nginx@1.24.0-r6"); q.Package.Purl != "pkg:apk/alpine/nginx@1.24.0-r6" {
		t.Errorf("Alpine ohne Release: %+v", q)
	}
	if q := queryFor("pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.10?arch=amd64&upstream=openssl&distro=ubuntu-22.04"); q.Package.Purl != "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10" {
		t.Errorf("Quellpaket: %+v", q)
	}
	if q := queryFor("pkg:deb/debian/libc6@2.36-9?upstream=glibc%402.36-9%2Bdeb12u4"); q.Package.Purl != "pkg:deb/debian/glibc@2.36-9+deb12u4" {
		t.Errorf("Quellpaket mit Version: %+v", q)
	}
	if q := queryFor("pkg:npm/lodash@4.17.20"); q.Package.Purl != "pkg:npm/lodash@4.17.20" || q.Package.Ecosystem != "" {
		t.Errorf("npm: %+v", q)
	}
}

// Hersteller-Abgleich: Ubuntu führt die CVE noch nicht → Befund; Debian führt sie → kein Befund aus dem Hersteller-Hinweis.
func TestVendorHits(t *testing.T) {
	var abfragen []osvQuery
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		abfragen = append(abfragen, req.Queries...)
		res := make([]map[string]any, len(req.Queries))
		for i := range res {
			res[i] = map[string]any{}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.PathValue("id"), "DEBIAN-") || r.PathValue("id") == "UBUNTU-CVE-2026-123633" {
			w.Write([]byte(`{"id":"x"}`))
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /nginx", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(nginxSeite)) })
	mux.HandleFunc("GET /epss", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"data":[]}`)) })
	mux.HandleFunc("GET /kev", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-123007"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewClient()
	c.EUVD, c.EOL = "", ""
	c.OSV, c.EPSS, c.KEV, c.KEVMirror, c.Nginx = srv.URL, srv.URL+"/epss", srv.URL+"/kev", "", srv.URL+"/nginx"
	c.GoIndex = ""

	hits, err := c.Match(context.Background(), []Component{
		{Name: "nginx", Version: "1.28.3-0ubuntu1", Purl: "pkg:deb/ubuntu/nginx@1.28.3-0ubuntu1?arch=amd64&distro=ubuntu-26.04"},
		{Name: "nginx-common", Version: "1.28.3-0ubuntu1", Purl: "pkg:deb/ubuntu/nginx-common@1.28.3-0ubuntu1?upstream=nginx"},
		{Name: "nginx", Version: "1.26.3-3", Purl: "pkg:deb/debian/nginx@1.26.3-3"},
		{Name: "nginx", Version: "1.27.0", Purl: "pkg:generic/nginx@1.27.0"},
		{Name: "nginx", Version: "1.31.9-r0", Purl: "pkg:apk/alpine/nginx@1.31.9-r0?distro=alpine-3.23.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, h := range hits {
		got[h.Komponente.Purl+" "+h.Vuln.ID] = h.Fix
		if h.Vuln.CVE == "CVE-2026-123007" && (!h.Vuln.KEV || h.Vuln.Schwere != "hoch") {
			t.Errorf("KEV/Schwere fehlt: %+v", *h.Vuln)
		}
	}
	want := map[string]string{
		"pkg:deb/ubuntu/nginx@1.28.3-0ubuntu1?arch=amd64&distro=ubuntu-26.04 NGINX-CVE-2026-123007": "1.30.7",
		"pkg:generic/nginx@1.27.0 NGINX-CVE-2026-123007":                                            "1.30.7",
		"pkg:generic/nginx@1.27.0 NGINX-CVE-2026-123633":                                            "1.30.7",
	}
	if len(got) != len(want) {
		t.Fatalf("Treffer: %v", got)
	}
	for k, fix := range want {
		if got[k] != fix {
			t.Errorf("%s: Fix %q, erwartet %q (alle: %v)", k, got[k], fix, got)
		}
	}
	var alpine bool
	for _, q := range abfragen {
		if q.Package.Ecosystem == "Alpine:v3.23" && q.Package.Name == "nginx" && q.Version == "1.31.9-r0" {
			alpine = true
		}
	}
	if !alpine {
		t.Errorf("Alpine nicht über das Ökosystem abgefragt: %+v", abfragen)
	}
}
