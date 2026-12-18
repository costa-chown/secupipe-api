package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/costa-chown/secupipe-api/internal/config"
)

// Der öffentliche SBOM-Check braucht keine Datenbank: nichts wird gespeichert.
func TestPublicCheck(t *testing.T) {
	s := New(config.Config{PublicOrigins: []string{"https://site.example"}}, nil)
	s.SetScanner(fakeScanner(t))
	post := func(body, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/public/sbom-check", strings.NewReader(body))
		r.Header.Set("Content-Type", "text/plain")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		s.publicCheck(w, r)
		return w
	}

	w := post(testBom, "https://site.example")
	if w.Code != 200 {
		t.Fatalf("Status %d: %s", w.Code, w.Body)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://site.example" {
		t.Errorf("Origin der Website nicht erlaubt: %q", got)
	}
	var res checkResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Komponenten != 2 || res.Abgleichbar != 2 || res.Befunde != 1 || res.Schwere["hoch"] != 1 || res.MitFix != 1 {
		t.Errorf("Zusammenfassung: %+v", res)
	}
	if len(res.Top) != 1 || res.Top[0].CVE != "CVE-2021-23337" || res.Top[0].Komponente != "lodash" || res.Top[0].Fix != "4.17.21" {
		t.Errorf("Befund: %+v", res.Top)
	}

	// fremde Seiten bekommen keine CORS-Freigabe
	if got := post(testBom, "https://evil.example").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("fremde Origin erlaubt: %q", got)
	}
	// kein SBOM-Format
	if w := post(`{"hallo":1}`, ""); w.Code != 400 {
		t.Errorf("unbekanntes Format: %d", w.Code)
	}
	// Begrenzung je Adresse: nach fünf Prüfungen ist Schluss
	for i := 4; i <= checkPerIP; i++ {
		if w := post(testBom, ""); w.Code != 200 {
			t.Errorf("Prüfung %d: %d", i, w.Code)
		}
	}
	if w := post(testBom, ""); w.Code != http.StatusTooManyRequests {
		t.Errorf("sechste Prüfung: %d", w.Code)
	}
}

func TestCheckLimiterWindow(t *testing.T) {
	l := newCheckLimiter()
	now := time.Now()
	for i := range checkPerIP {
		if !l.allow("1.2.3.4", now) {
			t.Fatalf("Prüfung %d abgelehnt", i+1)
		}
	}
	if l.allow("1.2.3.4", now) {
		t.Error("über dem Limit erlaubt")
	}
	if !l.allow("5.6.7.8", now) {
		t.Error("andere Adresse abgelehnt")
	}
	if !l.allow("1.2.3.4", now.Add(checkWindow+time.Second)) {
		t.Error("nach Ablauf des Zeitraums nicht wieder erlaubt")
	}
}
