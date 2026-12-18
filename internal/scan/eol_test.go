package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestEolKey(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:npm/%40angular/core@14.2.1":                                "npm/@angular/core",
		"pkg:npm/@angular/core@14.2.1":                                  "npm/@angular/core",
		"pkg:npm/%40angular/core":                                       "npm/@angular/core",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.12.1?type=jar": "maven/org.apache.logging.log4j/log4j-core",
		"pkg:PyPI/Django@4.2":                                           "",
		"pkg:pypi/Django@4.2":                                           "pypi/django",
		"pkg:golang/stdlib@1.21.3":                                      "golang/stdlib",
		"pkg:deb/debian/nginx@1.18.0-6?distro=debian-11":                "", // Distributionspakete ordnen wir nicht zu
		"pkg:rpm/redhat/httpd@2.4":                                      "",
		"kein purl":                                                     "",
		"":                                                              "",
	} {
		if got := eolKey(in); got != want {
			t.Errorf("eolKey(%q) = %q, erwartet %q", in, got, want)
		}
	}
}

func TestEolZweig(t *testing.T) {
	p := &eolProduct{Releases: []eolRelease{{Name: "2"}, {Name: "2.12"}, {Name: "1"}, {Name: "1.2"}, {Name: "1.21"}}}
	for v, want := range map[string]string{
		"2.14.1": "2", "2.12.4": "2.12", "2.12": "2.12", "2.120.0": "2", "v1.21.3": "1.21", "1.2.17": "1.2", "1.20.1": "1",
		"1": "1", "3.0": "", "": "", "21.0": "", "2-beta": "2", "1:2.12.1-3": "2.12",
	} {
		got := ""
		if r := eolZweig(p, v); r != nil {
			got = r.Name
		}
		if got != want {
			t.Errorf("Zweig zu %q = %q, erwartet %q", v, got, want)
		}
	}
}

func TestEndOfLife(t *testing.T) {
	c := FakeClient(t)
	comps := []Component{
		{Name: "@angular/core", Version: "14.2.1", Purl: "pkg:npm/%40angular/core@14.2.1"},
		{Name: "@angular/core", Version: "22.0.0", Purl: "pkg:npm/%40angular/core@22.0.0"},
		{Name: "log4j-core", Version: "2.12.1", Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.12.1"},
		{Name: "log4j-core", Version: "2.14.1", Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{Name: "log4j-core", Version: "1.2.17", Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@1.2.17"},
		{Name: "stdlib", Version: "1.21.3", Purl: "pkg:golang/stdlib@1.21.3"},
		{Name: "nginx", Version: "1.18.0-6", Purl: "pkg:deb/debian/nginx@1.18.0-6?distro=debian-11"},
		{Name: "ohne-version", Purl: "pkg:npm/%40angular/core"},
		{Name: "unbekannt", Version: "1.0", Purl: "pkg:npm/left-pad@1.0"},
	}
	eol, sys := c.EndOfLife(context.Background(), comps, "Debian 10.13")
	if len(eol) != 4 {
		t.Fatalf("erwartet 4 Komponenten ohne Support, waren %d: %+v", len(eol), eol)
	}
	if e := eol["pkg:npm/%40angular/core@14.2.1"]; e != (EOL{Produkt: "Angular", Zweig: "14", Seit: "2023-11-18", Neueste: "22"}) {
		t.Fatalf("Angular 14: %+v", e)
	}
	if e := eol["pkg:maven/org.apache.logging.log4j/log4j-core@2.12.1"]; e.Zweig != "2.12" || e.Seit != "2021-12-14" || e.Neueste != "2" {
		t.Fatalf("Log4j 2.12: %+v", e)
	}
	if e := eol["pkg:maven/org.apache.logging.log4j/log4j-core@1.2.17"]; e.Zweig != "1" || e.Seit != "" {
		t.Fatalf("Log4j 1 (ohne Datum): %+v", e)
	}
	if e := eol["pkg:golang/stdlib@1.21.3"]; e.Produkt != "Go" || e.Zweig != "1.21" {
		t.Fatalf("Go-Standardbibliothek: %+v", e)
	}
	if sys == nil || sys.Produkt != "Debian" || sys.Zweig != "10" || sys.Seit != "2022-09-10" || sys.Neueste != "13" {
		t.Fatalf("Betriebssystem: %+v", sys)
	}
	for _, s := range []string{"Debian 13.7", "Unbekannt 1.0", "Debian", ""} {
		if _, sys := c.EndOfLife(context.Background(), nil, s); sys != nil {
			t.Errorf("System %q gilt als abgelaufen: %+v", s, sys)
		}
	}
}

// Der Katalog wird einmal geladen; fällt die Quelle aus, läuft der Abgleich ohne Angaben weiter und fragt nicht dauernd nach.
func TestEndOfLifeAusfall(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	c := NewClient()
	c.EUVD, c.EOL = "", srv.URL
	for range 3 {
		if eol, sys := c.EndOfLife(context.Background(), []Component{{Version: "14.0", Purl: "pkg:npm/%40angular/core@14.0"}}, "Debian 10"); len(eol) != 0 || sys != nil {
			t.Fatalf("Angaben trotz Ausfall: %v %v", eol, sys)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("erwartet eine Anfrage nach dem Fehlversuch, waren %d", hits.Load())
	}
	c.EOL = ""
	if eol, _ := c.EndOfLife(context.Background(), nil, ""); eol != nil {
		t.Fatal("ohne Adresse darf nichts geprüft werden")
	}

	ok := FakeClient(t)
	ok.EndOfLife(context.Background(), nil, "")
	ok.EOL = srv.URL // danach käme nur noch 503: der geladene Stand muss bleiben
	if eol, _ := ok.EndOfLife(context.Background(), []Component{{Version: "14.0", Purl: "pkg:npm/%40angular/core@14.0"}}, ""); len(eol) != 1 {
		t.Fatalf("geladener Katalog verloren: %v", eol)
	}
}

func TestEUVD(t *testing.T) {
	c := FakeClient(t)
	hits, err := c.Match(context.Background(), []Component{{Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"}})
	if err != nil || len(hits) != 1 {
		t.Fatalf("Treffer: %v %v", hits, err)
	}
	if v := hits[0].Vuln; v.EUVD != "EUVD-2021-0912" || !v.EUVDAusgenutzt {
		t.Fatalf("EUVD-Angaben: %q ausgenutzt=%v", v.EUVD, v.EUVDAusgenutzt)
	}
	// zweiter Abgleich aus dem Zwischenspeicher, auch wenn die Schnittstelle weg ist
	c.EUVD = "http://127.0.0.1:1"
	hits, err = c.Match(context.Background(), []Component{{Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"}})
	if err != nil || len(hits) != 1 || hits[0].Vuln.EUVD != "EUVD-2021-0912" {
		t.Fatalf("zweiter Abgleich: %v %v", hits, err)
	}
}

// Fällt die EUVD aus, liefert der Abgleich trotzdem Treffer, nur ohne europäische Kennung.
func TestEUVDAusfall(t *testing.T) {
	c := FakeClient(t)
	c.EUVD = "http://127.0.0.1:1"
	hits, err := c.Match(context.Background(), []Component{{Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"}})
	if err != nil || len(hits) != 1 {
		t.Fatalf("Treffer: %v %v", hits, err)
	}
	if v := hits[0].Vuln; v.EUVD != "" || v.EUVDAusgenutzt || v.EPSS == nil || !v.KEV {
		t.Fatalf("Angaben bei Ausfall: %+v", v)
	}
}
