package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// Das Zugriffsprotokoll darf keine Geheimnisse aus dem Pfad enthalten (Einladungs-Token).
func TestRequestLogOhneGeheimnisse(t *testing.T) {
	var buf bytes.Buffer
	alt := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(alt) })

	r := chi.NewRouter()
	r.Use(requestLog)
	ok := func(w http.ResponseWriter, r *http.Request) {}
	r.Route("/v1", func(r chi.Router) {
		r.Get("/invite/{token}", ok)
		r.Post("/invite/{token}/accept", ok)
		r.Get("/findings/{id}", ok)
	})
	const token = "3f9c2a7d5b1e4c6f8a0b2d4e6f8091a2b3c4d5e6f708192a3b4c5d6e7f809a1b"
	for _, c := range []struct{ method, path, want string }{
		{"GET", "/v1/invite/" + token, "path=/v1/invite/{token} "},
		{"POST", "/v1/invite/" + token + "/accept", "path=/v1/invite/{token}/accept "},
		{"GET", "/v1/findings/F-1042", "path=/v1/findings/{id} "},
		// keine Route trifft zu (Tippfehler): Pfad bleibt lesbar, lange Kennungen sind maskiert
		{"GET", "/v1/invite/" + token + "/acept", "path=/v1/invite/…/acept "},
		{"GET", "/v1/gibtsnicht", "path=/v1/gibtsnicht "},
	} {
		buf.Reset()
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(c.method, c.path, nil))
		if got := buf.String(); !strings.Contains(got, c.want) || strings.Contains(got, token) {
			t.Errorf("%s %s: Log %q, erwartet %q ohne Token", c.method, c.path, got, c.want)
		}
	}
}

// Die Adresse des Aufrufers kommt nur vom Proxy auf demselben Rechner, nie aus Headern des Aufrufers.
func TestProxyIP(t *testing.T) {
	var got string
	h := proxyIP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = clientIP(r) }))
	for _, c := range []struct {
		peer string
		hdr  map[string]string
		want string
	}{
		{"127.0.0.1:5000", map[string]string{"X-Real-IP": "198.51.100.4"}, "198.51.100.4"},
		{"[::1]:5000", map[string]string{"X-Real-IP": "2001:db8::1"}, "2001:db8::1"},
		// gefälschte Header des Aufrufers zählen nicht, auch nicht hinter dem Proxy
		{"127.0.0.1:5000", map[string]string{"X-Real-IP": "198.51.100.4", "True-Client-IP": "203.0.113.7", "X-Forwarded-For": "203.0.113.9"}, "198.51.100.4"},
		{"127.0.0.1:5000", map[string]string{"True-Client-IP": "203.0.113.7"}, "127.0.0.1"},
		{"127.0.0.1:5000", map[string]string{"X-Real-IP": "kaputt"}, "127.0.0.1"},
		// direkter Zugriff ohne Proxy: kein Header wird geglaubt
		{"203.0.113.50:5000", map[string]string{"X-Real-IP": "198.51.100.4"}, "203.0.113.50"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got != c.want {
			t.Errorf("%s %v: Adresse %q, erwartet %q", c.peer, c.hdr, got, c.want)
		}
	}
}
