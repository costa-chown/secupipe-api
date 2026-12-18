package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/costa-chown/secupipe-api/internal/config"
	"github.com/costa-chown/secupipe-api/internal/db"
)

func TestPasswordHash(t *testing.T) {
	h, err := hashPassword("richtig-langes-passwort")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "pbkdf2-sha256$600000$") {
		t.Fatalf("Format: %s", h)
	}
	if !checkPassword(h, "richtig-langes-passwort") || checkPassword(h, "falsch") || checkPassword("kaputt", "x") {
		t.Fatal("Prüfung stimmt nicht")
	}
	h2, _ := hashPassword("richtig-langes-passwort")
	if h == h2 {
		t.Fatal("gleiches Salz")
	}
}

func TestLoginSperre(t *testing.T) {
	now := time.Now()
	for range loginFails {
		loginFailed("sperre@example.com", now)
	}
	if !loginBlocked("sperre@example.com", now) || loginBlocked("andere@example.com", now) {
		t.Fatal("Sperre greift nicht oder zu weit")
	}
	// viele andere Adressen löschen den Zähler nicht
	for i := range 10_100 {
		loginFailed(fmt.Sprintf("flut%d@example.com", i), now)
	}
	if !loginBlocked("sperre@example.com", now) {
		t.Fatal("Sperre durch Fluten aufgehoben")
	}
	// Abgelaufenes verschwindet wieder
	loginFailed("spaeter@example.com", now.Add(loginWindow+time.Second))
	if len(loginTries) > 10 {
		t.Fatalf("%d Einträge nach Ablauf", len(loginTries))
	}
	if loginBlocked("sperre@example.com", now.Add(loginWindow+time.Second)) {
		t.Fatal("Sperre läuft nicht ab")
	}
}

// Selbstbetrieb: erstes Konto richtet ein, danach nur Anmeldung oder Konto mit Einladung.
func TestSelbstbetriebAnmeldung(t *testing.T) {
	dbURL := testDatabaseURL(t)
	ctx := context.Background()
	pool, err := db.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	// die Tabelle der lokalen Konten gehört diesem Test allein
	var vorher int
	pool.QueryRow(ctx, `SELECT count(*) FROM local_users`).Scan(&vorher)
	if vorher > 0 {
		t.Skip("local_users ist nicht leer")
	}
	cleanup := func() {
		pool.Exec(ctx, `DELETE FROM tenants WHERE created_by LIKE 'local\_%'`)
		pool.Exec(ctx, `DELETE FROM memberships WHERE user_id LIKE 'local\_%'`)
		pool.Exec(ctx, `DELETE FROM web_sessions WHERE user_id LIKE 'local\_%'`)
		pool.Exec(ctx, `DELETE FROM users WHERE id LIKE 'local\_%'`)
		pool.Exec(ctx, `DELETE FROM local_users`)
		pool.Exec(ctx, `DELETE FROM invitations WHERE email = 'bob@example.org'`)
	}
	cleanup()
	t.Cleanup(cleanup)

	s := New(config.Config{SelfHosted: true, AppURL: "http://localhost:8080", PublicAPIURL: "http://localhost:8080",
		AllowedOrigins: []string{"http://localhost:8080"}}, pool)
	h := s.Routes()
	const origin = "http://localhost:8080"

	post := func(form url.Values, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", origin+"/v1/auth/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	get := func(path, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", origin+path, nil)
		req.Header.Set("Accept-Language", "de-DE")
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	sessionOf := func(w *httptest.ResponseRecorder) string {
		for _, c := range w.Result().Cookies() {
			if c.Name == sessionCookie && c.Value != "" {
				return c.Name + "=" + c.Value
			}
		}
		return ""
	}

	// ohne Konto: Einrichtungsseite
	if w := get("/v1/auth/login", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "Secupipe einrichten") {
		t.Fatalf("Einrichtung: %d %s", w.Code, w.Body.String())
	}
	// fremde Seite darf kein Konto anlegen
	req := httptest.NewRequest("POST", origin+"/v1/auth/login", strings.NewReader("mode=setup&name=X&email=x%40example.com&password=0123456789"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://boese.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("fremde Herkunft: %d", w.Code)
	}
	// zu kurzes Passwort
	if w := post(url.Values{"mode": {"setup"}, "name": {"Anna"}, "email": {"anna@example.com"}, "password": {"kurz"}}, ""); w.Code != 400 {
		t.Fatalf("kurzes Passwort: %d", w.Code)
	}
	// erstes Konto
	w = post(url.Values{"mode": {"setup"}, "name": {"Anna"}, "email": {"Anna@Example.com"}, "password": {"anna-passwort-1"}, "return": {"/onboarding"}}, "")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/onboarding" {
		t.Fatalf("Einrichtung: %d %s", w.Code, w.Header().Get("Location"))
	}
	anna := sessionOf(w)
	if anna == "" {
		t.Fatal("kein Sitzungs-Cookie")
	}
	if w := get("/v1/me", anna); w.Code != 200 || !strings.Contains(w.Body.String(), "anna@example.com") {
		t.Fatalf("/me: %d %s", w.Code, w.Body.String())
	}
	// Firma anlegen: alle Module an, keine Limits
	req = httptest.NewRequest("POST", origin+"/v1/tenants", strings.NewReader(`{"name":"Anna GmbH"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	req.Header.Set("Cookie", anna)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 201 && w.Code != 200 {
		t.Fatalf("Firma anlegen: %d %s", w.Code, w.Body.String())
	}
	var firma struct {
		ID      string   `json:"id"`
		Modules []string `json:"modules"`
	}
	json.Unmarshal(w.Body.Bytes(), &firma)
	if len(firma.Modules) != len(Modules) {
		t.Fatalf("Module: %v", firma.Modules)
	}

	// jetzt gibt es ein Konto: Anmeldeseite, kein zweites »erstes Konto«
	if w := get("/v1/auth/login", ""); !strings.Contains(w.Body.String(), ">Anmelden</h1>") {
		t.Fatal("Anmeldeseite erwartet")
	}
	if w := post(url.Values{"mode": {"setup"}, "name": {"Eve"}, "email": {"eve@example.com"}, "password": {"eve-passwort-1"}}, ""); w.Code != 403 {
		t.Fatalf("zweite Einrichtung: %d", w.Code)
	}
	// Registrierung ohne Einladung abgelehnt
	if w := post(url.Values{"mode": {"register"}, "name": {"Bob"}, "email": {"bob@example.org"}, "password": {"bob-passwort-1"}}, ""); w.Code != 403 {
		t.Fatalf("ohne Einladung: %d", w.Code)
	}
	// mit Einladung erlaubt
	if _, err := pool.Exec(ctx, `INSERT INTO invitations (tenant_id, email, rolle, token_hash, invited_by) VALUES ($1, 'bob@example.org', 'mitglied', $2, 'test')`,
		firma.ID, hashToken("einladung-bob")); err != nil {
		t.Fatal(err)
	}
	// die eingeladene Adresse zu kennen genügt nicht, es braucht den Link
	for _, ret := range []string{"", "/", "/einladung/", "/einladung/geraten"} {
		if w := post(url.Values{"mode": {"register"}, "name": {"Eve"}, "email": {"bob@example.org"}, "password": {"eve-passwort-1"}, "return": {ret}}, ""); w.Code != 403 {
			t.Fatalf("Registrierung ohne Link (%q): %d", ret, w.Code)
		}
	}
	w = post(url.Values{"mode": {"register"}, "name": {"Bob"}, "email": {"bob@example.org"}, "password": {"bob-passwort-1"}, "return": {"/einladung/einladung-bob"}}, "")
	if w.Code != http.StatusSeeOther || sessionOf(w) == "" {
		t.Fatalf("mit Einladung: %d %s", w.Code, w.Body.String())
	}
	// falsches Passwort, dann richtiges
	if w := post(url.Values{"email": {"anna@example.com"}, "password": {"falsch-falsch"}}, ""); w.Code != 401 {
		t.Fatalf("falsches Passwort: %d", w.Code)
	}
	if w := post(url.Values{"email": {"nobody@example.com"}, "password": {"falsch-falsch"}}, ""); w.Code != 401 {
		t.Fatalf("unbekannte Adresse: %d", w.Code)
	}
	w = post(url.Values{"email": {"anna@example.com"}, "password": {"anna-passwort-1"}, "return": {"//boese.example"}}, "")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("Anmeldung: %d %s", w.Code, w.Header().Get("Location"))
	}
	anna2 := sessionOf(w)

	// Abmelden beendet die Sitzung
	req = httptest.NewRequest("POST", origin+"/v1/auth/logout", nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Cookie", anna2)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "/login?abgemeldet=1") {
		t.Fatalf("Abmelden: %d %s", w.Code, w.Body.String())
	}
	if w := get("/v1/me", anna2); w.Code != 401 {
		t.Fatalf("nach Abmelden: %d", w.Code)
	}

	// Passwort über die Kommandozeile zurücksetzen beendet alle Sitzungen
	pw, err := ResetLocalPassword(ctx, pool, "ANNA@example.com")
	if err != nil || len(pw) < 20 {
		t.Fatalf("zurücksetzen: %v", err)
	}
	if w := get("/v1/me", anna); w.Code != 401 {
		t.Fatalf("alte Sitzung nach Zurücksetzen: %d", w.Code)
	}
	if w := post(url.Values{"email": {"anna@example.com"}, "password": {pw}}, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("neues Passwort: %d", w.Code)
	}
}

func testDatabaseURL(t *testing.T) string {
	u := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if u == "" {
		t.Skip("TEST_DATABASE_URL nicht gesetzt")
	}
	return u
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{"/sboms/S-1?x=1": "/sboms/S-1?x=1", "": "/", "//boese.example": "/", "/\t/boese.example": "/",
		"/\n/boese.example": "/", "/\\boese.example": "/", "https://boese.example": "/", "/\x00/boese.example": "/"} {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q, erwartet %q", in, got, want)
		}
	}
}
