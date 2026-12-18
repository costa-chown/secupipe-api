package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stripe/stripe-go/v87/webhook"

	"github.com/costa-chown/secupipe-api/internal/config"
	"github.com/costa-chown/secupipe-api/internal/db"
)

// Integrationstests gegen eine echte Datenbank. Sie laufen nur, wenn TEST_DATABASE_URL gesetzt ist,
// und setzen die Beispieldaten der drei Mandanten vorher zurück:
//
//	TEST_DATABASE_URL=postgres://secupipe:secupipe@127.0.0.1:5433/secupipe?sslmode=disable go test ./...
func newTestServer(t *testing.T) http.Handler { return newTestServerWith(t, nil) }

// newTestServerWith erlaubt, den Server vor dem Start anzupassen (z. B. einen anderen Scanner).
func newTestServerWith(t *testing.T, anpassen func(*Server)) http.Handler {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL nicht gesetzt")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	testDB = pool
	s := New(config.Config{AllowPrivateTargets: true, Scan: config.ScanIntervals{Free: 6 * time.Hour, Team: 3 * time.Hour, Enterprise: 5 * time.Minute}, AllowDevTokens: true, Seed: true, SampleAccess: true, AppURL: "https://app.example", WorkOSClientID: testClientID, StripeWebhookSecret: testWebhookSecret,
		WorkOSAPIKey: "sk_test_fake", WorkOSBaseURL: fakeWorkOS(t), PublicAPIURL: "https://api.example", SignupNotifyTo: []string{"team@example.com"}, AllowedOrigins: []string{"https://app.example"}}, pool)
	if err := s.Seed(ctx); err != nil {
		t.Fatal(err)
	}
	s.SetKeyfunc(func(*jwt.Token) (any, error) { return &testKey.PublicKey, nil })
	s.SetScanner(fakeScanner(t))
	s.SetMailer(testMails)
	if anpassen != nil {
		anpassen(s)
	}
	t.Cleanup(func() {
		// Testnutzer und ihre Firmen entfernen, Beispieldaten wiederherstellen
		pool.Exec(ctx, `DELETE FROM tenants WHERE created_by LIKE 'user\_test%' OR created_by LIKE 'user\_alice\_%'`)
		pool.Exec(ctx, `DELETE FROM ci_tokens WHERE created_by LIKE 'dev:%'`)
		pool.Exec(ctx, `DELETE FROM memberships WHERE user_id LIKE 'user\_test%' OR user_id ~ '^user_(alice|bob|eve)_'`)
		s.Seed(ctx)
	})
	return s.Routes()
}

const (
	testClientID      = "client_test"
	testWebhookSecret = "whsec_test"
)

var testDB *pgxpool.Pool

var testKey, _ = rsa.GenerateKey(rand.Reader, 2048)

// workosToken erzeugt ein Access-Token wie von WorkOS AuthKit, signiert mit dem Testschlüssel.
func workosToken(t *testing.T, sub, issuer string, exp time.Time) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": sub, "iss": issuer, "exp": exp.Unix(), "sid": "session_test"})
	s, err := tok.SignedString(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func callH(t *testing.T, h http.Handler, method, path, token, tenant string, out any) int {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if tenant != "" {
		req.Header.Set("X-Tenant", tenant)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if out != nil && rec.Code < 300 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code
}

func TestWorkOSLogin(t *testing.T) {
	h := newTestServer(t)
	iss := config.Config{WorkOSClientID: testClientID}.WorkOSIssuer()
	tok := workosToken(t, "user_test_1", iss, time.Now().Add(5*time.Minute))

	// neuer Nutzer wird den Beispielfirmen zugeordnet
	var tenants []map[string]any
	if code := callH(t, h, "GET", "/v1/tenants", tok, "", &tenants); code != 200 || len(tenants) != len(SeedTenants) {
		t.Fatalf("Firmen: %d, %d Einträge", code, len(tenants))
	}
	// Firma per Header wählen
	var me struct {
		Tenant tenantInfo `json:"tenant"`
	}
	if code := callH(t, h, "GET", "/v1/me", tok, SeedTenants[2].ID, &me); code != 200 || me.Tenant.Name != SeedTenants[2].Name {
		t.Fatalf("Firma wählen: %d %v", code, me.Tenant.Name)
	}
	var projects []map[string]any
	if code := callH(t, h, "GET", "/v1/projects", tok, SeedTenants[2].ID, &projects); code != 200 || len(projects) != 4 {
		t.Fatalf("Daten der gewählten Firma: %d, %d", code, len(projects))
	}
	// fremde Firma, abgelaufenes Token, falscher Aussteller
	if code := callH(t, h, "GET", "/v1/findings", tok, "00000000-0000-0000-0000-0000000000ff", nil); code != 403 {
		t.Fatalf("fremde Firma: erwartet 403, war %d", code)
	}
	if code := callH(t, h, "GET", "/v1/findings", workosToken(t, "user_test_1", iss, time.Now().Add(-time.Minute)), "", nil); code != 401 {
		t.Fatalf("abgelaufen: erwartet 401, war %d", code)
	}
	if code := callH(t, h, "GET", "/v1/findings", workosToken(t, "user_test_1", "https://evil.example", time.Now().Add(time.Minute)), "", nil); code != 401 {
		t.Fatalf("falscher Aussteller: erwartet 401, war %d", code)
	}
}

func call(t *testing.T, h http.Handler, method, path, token string, body any, out any) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if out != nil && rec.Code < 300 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: %v (%s)", method, path, err, rec.Body.String())
		}
	}
	return rec.Code
}

func TestSeedData(t *testing.T) {
	h := newTestServer(t)
	want := map[string]map[string]int{
		"dev-a": {"findings": 7, "reports": 2, "products": 4, "infra": 0, "sboms": 4, "projects": 0},
		"dev-b": {"findings": 6, "reports": 2, "products": 0, "infra": 9, "sboms": 2, "projects": 0},
		"dev-c": {"findings": 3, "reports": 1, "products": 0, "infra": 0, "sboms": 2, "projects": 4},
		// Firma mit zwei Fachmodulen bekommt die Daten beider
		"dev-d": {"findings": 9, "reports": 4, "products": 4, "infra": 9, "sboms": 6, "projects": 0},
	}
	for tok, lists := range want {
		for path, n := range lists {
			var got []map[string]any
			if code := call(t, h, "GET", "/v1/"+path, tok, nil, &got); code != 200 {
				t.Fatalf("%s %s: %d", tok, path, code)
			}
			if len(got) != n {
				t.Errorf("%s /%s: %d Einträge, erwartet %d", tok, path, len(got), n)
			}
		}
	}
}

func TestWorkflows(t *testing.T) {
	h := newTestServer(t)
	for _, tok := range []string{"dev-a", "dev-b", "dev-c", "dev-d"} {
		t.Run(tok, func(t *testing.T) {
			var findings []map[string]any
			call(t, h, "GET", "/v1/findings", tok, nil, &findings)
			id := findings[0]["id"].(string)

			// »nicht betroffen« ohne CISA-Begründung wird abgelehnt
			if code := call(t, h, "PUT", "/v1/findings/"+id+"/vex", tok, map[string]any{"status": "nicht_betroffen", "begruendung": "x"}, nil); code != 400 {
				t.Fatalf("erwartet 400, war %d", code)
			}
			if code := call(t, h, "PUT", "/v1/findings/"+id+"/vex", tok, map[string]any{"status": "betroffen", "begruendung": "geprüft"}, nil); code != 204 {
				t.Fatalf("VEX setzen: %d", code)
			}
			var audit []map[string]any
			call(t, h, "GET", "/v1/audit", tok, nil, &audit)
			if len(audit) == 0 || audit[0]["wer"] != "Jonas Brandt" || audit[0]["aktion"] != "hat eine VEX-Bewertung freigegeben für" {
				t.Fatalf("Protokoll fehlt: %v", audit[0])
			}

			// erste aktive Meldestufe senden; ein zweiter Versuch ist ein Konflikt
			var reports []struct {
				ID     string           `json:"id"`
				Stufen []map[string]any `json:"stufen"`
			}
			call(t, h, "GET", "/v1/reports", tok, nil, &reports)
			for _, r := range reports {
				for i, s := range r.Stufen {
					if s["status"] != "aktiv" {
						continue
					}
					path := "/v1/reports/" + r.ID + "/stages/" + strconv.Itoa(i) + "/send"
					if code := call(t, h, "POST", path, tok, nil, nil); code != 204 {
						t.Fatalf("Stufe senden: %d", code)
					}
					if code := call(t, h, "POST", path, tok, nil, nil); code != 409 {
						t.Fatalf("erneut senden: erwartet 409, war %d", code)
					}
					return
				}
			}
			t.Fatal("keine aktive Meldestufe in den Beispieldaten")
		})
	}
}

func TestTenantIsolation(t *testing.T) {
	h := newTestServer(t)
	// Daten eines anderen Mandanten sind weder lesbar noch änderbar
	if code := call(t, h, "POST", "/v1/projects/K-12/deliver", "dev-a", nil, nil); code != 404 {
		t.Fatalf("fremdes Projekt ausliefern: erwartet 404, war %d", code)
	}
	if code := call(t, h, "GET", "/v1/sboms/S-311", "dev-b", nil, nil); code != 404 {
		t.Fatalf("fremde SBOM lesen: erwartet 404, war %d", code)
	}
	if code := call(t, h, "POST", "/v1/projects/K-09/deliver", "dev-c", nil, nil); code != 409 {
		t.Fatalf("unvollständiges Paket: erwartet 409, war %d", code)
	}
}

func TestUnauthorized(t *testing.T) {
	h := newTestServer(t)
	for _, tok := range []string{"", "falsch"} {
		if code := call(t, h, "GET", "/v1/findings", tok, nil, nil); code != 401 {
			t.Fatalf("Token %q: erwartet 401, war %d", tok, code)
		}
	}
}

func TestModules(t *testing.T) {
	h := newTestServer(t)
	var me struct {
		Tenant tenantInfo `json:"tenant"`
	}
	call(t, h, "GET", "/v1/me", "dev-a", nil, &me)
	if !slices.Equal(me.Tenant.Modules, []string{"produkte", "lieferanten", "ki"}) {
		t.Fatalf("Module dev-a: %v", me.Tenant.Modules)
	}
	if code := call(t, h, "PUT", "/v1/modules", "dev-a", map[string]any{"modules": []string{"produkte", "gibtsnicht"}}, nil); code != 400 {
		t.Fatalf("unbekanntes Modul: erwartet 400, war %d", code)
	}
	var res struct {
		Modules []string `json:"modules"`
	}
	if code := call(t, h, "PUT", "/v1/modules", "dev-a", map[string]any{"modules": []string{"ki", "infrastruktur", "produkte", "produkte"}}, &res); code != 200 {
		t.Fatalf("Module setzen: %d", code)
	}
	if !slices.Equal(res.Modules, []string{"produkte", "infrastruktur", "ki"}) {
		t.Fatalf("Module nicht normalisiert: %v", res.Modules)
	}
	var audit []map[string]any
	call(t, h, "GET", "/v1/audit", "dev-a", nil, &audit)
	got := []string{audit[0]["objekt"].(string), audit[1]["objekt"].(string)}
	slices.Sort(got)
	if !slices.Equal(got, []string{"Infrastruktur", "Lieferanten"}) {
		t.Fatalf("Protokoll der Moduländerung: %v", got)
	}
}

// callT ruft die API mit Token, gewählter Firma und JSON-Body auf.
func callT(t *testing.T, h http.Handler, method, path, token, tenant string, body, out any) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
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
	return rec.Code
}

func TestOnboardingInvitesAndRoles(t *testing.T) {
	h := newTestServer(t)
	iss := config.Config{WorkOSClientID: testClientID}.WorkOSIssuer()
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	alice := workosToken(t, "user_alice_"+run, iss, time.Now().Add(5*time.Minute))
	bob := workosToken(t, "user_bob_"+run, iss, time.Now().Add(5*time.Minute))

	// Onboarding: Alice legt eine leere Firma an und ist dort Administratorin
	var firma tenantInfo
	if code := callT(t, h, "POST", "/v1/tenants", alice, "", map[string]any{"name": "Test Anlagen AG", "rolle": "Hersteller", "modules": []string{"produkte", "ki"}}, &firma); code != 201 {
		t.Fatalf("Firma anlegen: %d", code)
	}
	// Plan Free: Module gibt es erst ab Team
	if firma.Kurz != "TA" || len(firma.Modules) != 0 {
		t.Fatalf("Firma: %+v", firma)
	}
	var findings, reqs []map[string]any
	callT(t, h, "GET", "/v1/findings", alice, firma.ID, nil, &findings)
	callT(t, h, "GET", "/v1/requirements", alice, firma.ID, nil, &reqs)
	if len(findings) != 0 || len(reqs) != 16 {
		t.Fatalf("neue Firma: %d Befunde (erwartet 0), %d Anforderungen (erwartet 16)", len(findings), len(reqs))
	}
	if code := callT(t, h, "POST", "/v1/tenants", "dev-a", "", map[string]any{"name": "X GmbH"}, nil); code != 403 {
		t.Fatalf("Firma mit Dev-Token: erwartet 403, war %d", code)
	}

	// Einladung als Prüfer
	var inv struct {
		Link string `json:"link"`
	}
	if code := callT(t, h, "POST", "/v1/invitations", alice, firma.ID, map[string]string{"email": "Bob@Example.org", "rolle": "pruefer"}, &inv); code != 201 {
		t.Fatalf("einladen: %d", code)
	}
	token := inv.Link[strings.LastIndex(inv.Link, "/")+1:]
	if !strings.HasPrefix(inv.Link, "https://app.example/einladung/") || len(token) != 64 {
		t.Fatalf("Einladungslink: %s", inv.Link)
	}
	var preview map[string]string
	if code := callT(t, h, "GET", "/v1/invite/"+token, "", "", nil, &preview); code != 200 || preview["firma"] != "Test Anlagen AG" || preview["email"] != "bob@example.org" {
		t.Fatalf("Vorschau: %d %v", code, preview)
	}
	if code := callT(t, h, "POST", "/v1/invite/"+token+"/accept", bob, "", nil, nil); code != 200 {
		t.Fatalf("annehmen: %d", code)
	}
	if code := callT(t, h, "POST", "/v1/invite/"+token+"/accept", bob, "", nil, nil); code != 404 {
		t.Fatalf("zweimal annehmen: erwartet 404, war %d", code)
	}

	// Prüfer liest, schreibt aber nicht und verwaltet kein Team
	if code := callT(t, h, "GET", "/v1/policies", bob, firma.ID, nil, nil); code != 200 {
		t.Fatalf("Prüfer lesen: %d", code)
	}
	if code := callT(t, h, "POST", "/v1/policies/P-01/toggle", bob, firma.ID, nil, nil); code != 403 {
		t.Fatalf("Prüfer schreiben: erwartet 403, war %d", code)
	}
	if code := callT(t, h, "POST", "/v1/invitations", bob, firma.ID, map[string]string{"email": "c@example.org", "rolle": "admin"}, nil); code != 403 {
		t.Fatalf("Prüfer einladen: erwartet 403, war %d", code)
	}

	// Team: letzte Administratorin bleibt, Bob wird Mitglied und darf dann arbeiten
	if code := callT(t, h, "DELETE", "/v1/members/user_alice_"+run, alice, firma.ID, nil, nil); code != 409 {
		t.Fatalf("letzte Admin entfernen: erwartet 409, war %d", code)
	}
	if code := callT(t, h, "PUT", "/v1/members/user_bob_"+run, alice, firma.ID, map[string]string{"rolle": "mitglied"}, nil); code != 204 {
		t.Fatalf("Rolle ändern: %d", code)
	}
	if code := callT(t, h, "POST", "/v1/policies/P-01/toggle", bob, firma.ID, nil, nil); code != 204 {
		t.Fatalf("Mitglied schreiben: %d", code)
	}
	var members []map[string]any
	callT(t, h, "GET", "/v1/members", bob, firma.ID, nil, &members)
	if len(members) != 2 {
		t.Fatalf("Team: %d Mitglieder, erwartet 2", len(members))
	}

	// Bob sieht die Firma nur, weil er eingeladen wurde; ein Dritter nicht
	eve := workosToken(t, "user_eve_"+run, iss, time.Now().Add(5*time.Minute))
	if code := callT(t, h, "GET", "/v1/findings", eve, firma.ID, nil, nil); code != 403 {
		t.Fatalf("fremde Person: erwartet 403, war %d", code)
	}
}

func TestFreePlanAndStripeWebhook(t *testing.T) {
	h := newTestServer(t)
	ctx := context.Background()
	iss := config.Config{WorkOSClientID: testClientID}.WorkOSIssuer()
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	alice := workosToken(t, "user_alice_"+run, iss, time.Now().Add(5*time.Minute))

	var firma tenantInfo
	callT(t, h, "POST", "/v1/tenants", alice, "", map[string]any{"name": "Abo Test GmbH", "modules": []string{"produkte", "ki"}}, &firma)
	if len(firma.Modules) != 0 {
		t.Fatalf("Free startet ohne Module: %v", firma.Modules)
	}

	// neue Firma: Plan Free, ohne Ablauf, schreibbar
	var b struct {
		Status     string         `json:"status"`
		Plan       string         `json:"plan"`
		Writable   bool           `json:"writable"`
		TotalCents int64          `json:"totalCents"`
		Seats      int64          `json:"seats"`
		Nutzung    map[string]int `json:"nutzung"`
		Pruefung   float64        `json:"pruefung"`
		Install    *time.Time     `json:"installation"`
		TeamBis    *time.Time     `json:"teamBis"`
	}
	callT(t, h, "GET", "/v1/billing", alice, firma.ID, nil, &b)
	if b.Status != "free" || b.Plan != "free" || !b.Writable || b.Nutzung["benutzer"] != 1 {
		t.Fatalf("Free: %+v", b)
	}
	// Preis für Team: Kern + ein Benutzer
	if b.Seats != 1 || b.TotalCents != 9900+900 {
		t.Fatalf("Monatspreis: %d bei %d Benutzern", b.TotalCents, b.Seats)
	}

	// Limits: eine Pipeline, ein Projekt, drei Benutzer (Prüfer frei), keine Module
	var tok struct{ Token string }
	if code := callT(t, h, "POST", "/v1/ci-tokens", alice, firma.ID, map[string]string{"name": "CI"}, &tok); code != 201 {
		t.Fatalf("erstes Token: %d", code)
	}
	if code := callT(t, h, "POST", "/v1/ci-tokens", alice, firma.ID, map[string]string{"name": "CI 2"}, nil); code != 402 {
		t.Fatalf("zweites Token im Free: erwartet 402, war %d", code)
	}
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=app-a&version=1", tok.Token, json.RawMessage(testBom), nil); code != 201 {
		t.Fatalf("erstes Projekt: %d", code)
	}
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=app-a&version=2", tok.Token, json.RawMessage(testBom), nil); code != 201 {
		t.Fatalf("neue Version desselben Projekts: %d", code)
	}
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=app-b&version=1", tok.Token, json.RawMessage(testBom), nil); code != 402 {
		t.Fatalf("zweites Projekt im Free: erwartet 402, war %d", code)
	}
	for i, want := range []int{201, 201, 402} {
		code := callT(t, h, "POST", "/v1/invitations", alice, firma.ID, map[string]string{"email": "m" + strconv.Itoa(i) + "@example.com", "rolle": "mitglied"}, nil)
		if code != want {
			t.Fatalf("Einladung %d: erwartet %d, war %d", i+1, want, code)
		}
	}
	if code := callT(t, h, "POST", "/v1/invitations", alice, firma.ID, map[string]string{"email": "audit@example.com", "rolle": "pruefer"}, nil); code != 201 {
		t.Fatalf("Prüfer im Free: %d", code)
	}
	if code := callT(t, h, "PUT", "/v1/modules", alice, firma.ID, map[string]any{"modules": []string{"produkte"}}, nil); code != 402 {
		t.Fatalf("Modul im Free: erwartet 402, war %d", code)
	}
	// Mitglieder zahlen, Prüfer nicht
	testDB.Exec(ctx, `INSERT INTO memberships (user_id, tenant_id, rolle) VALUES ($1, $3, 'mitglied'), ($2, $3, 'pruefer')`,
		"user_test_m_"+run, "user_test_p_"+run, firma.ID)
	callT(t, h, "GET", "/v1/billing", alice, firma.ID, nil, &b)
	if b.Seats != 2 || b.TotalCents != 9900+2*900 {
		t.Fatalf("mit Mitglied und Prüfer: %d bei %d Benutzern", b.TotalCents, b.Seats)
	}
	if b.Pruefung != 6*60 || b.Install != nil {
		t.Fatalf("Free: Prüfung %v Minuten, Installation %v", b.Pruefung, b.Install)
	}
	// Integrationen nur mit bezahltem Plan
	if code := callT(t, h, "POST", "/v1/channels", alice, firma.ID, map[string]string{"art": "slack", "name": "x", "ziel": "https://hooks.slack.com/services/x"}, nil); code != 402 {
		t.Fatalf("Kanal im Plan Free: erwartet 402, war %d", code)
	}
	if code := callT(t, h, "PUT", "/v1/jira", alice, firma.ID, map[string]string{"url": "https://x.atlassian.net", "token": "t", "projekt": "X"}, nil); code != 402 {
		t.Fatalf("Jira im Plan Free: erwartet 402, war %d", code)
	}
	if code := callT(t, h, "POST", "/v1/billing/installation", alice, firma.ID, nil, nil); code != 503 {
		t.Fatalf("Installationspaket ohne Stripe-Schlüssel: erwartet 503, war %d", code)
	}
	// Installationspaket bezahlt (auch im Plan Free); doppeltes Event zählt einmal
	for range 2 {
		if code := stripeEvent(t, h, "checkout.session.completed", map[string]any{
			"id": "cs_inst", "object": "checkout.session", "mode": "payment", "payment_status": "paid",
			"metadata": map[string]string{"tenant_id": firma.ID, "kind": "installation"},
		}, testWebhookSecret); code != 200 {
			t.Fatalf("Webhook Installation: %d", code)
		}
	}
	callT(t, h, "GET", "/v1/billing", alice, firma.ID, nil, &b)
	// im Startpaket sind drei Monate Team enthalten, auch ohne Abo
	if b.Install == nil || b.Plan != "team" || b.Status != "free" || b.TeamBis == nil ||
		b.TeamBis.Before(time.Now().AddDate(0, 3, -2)) || b.TeamBis.After(time.Now().AddDate(0, 3, 2)) {
		t.Fatalf("nach Startpaket: %+v", b)
	}
	if code := callT(t, h, "POST", "/v1/billing/checkout", alice, firma.ID, nil, nil); code != 503 {
		t.Fatalf("Checkout ohne Stripe-Schlüssel: erwartet 503, war %d", code)
	}

	// Stripe meldet ein abgeschlossenes Abo → Team ohne Limits
	if code := stripeEvent(t, h, "checkout.session.completed", map[string]any{
		"id": "cs_test", "object": "checkout.session", "customer": "cus_test_" + run, "subscription": "sub_test_" + run,
		"metadata": map[string]string{"tenant_id": firma.ID},
	}, testWebhookSecret); code != 200 {
		t.Fatalf("Webhook: %d", code)
	}
	callT(t, h, "GET", "/v1/billing", alice, firma.ID, nil, &b)
	if b.Status != "active" || b.Plan != "team" || b.Pruefung != 3*60 {
		t.Fatalf("nach Checkout: %+v", b)
	}
	if code := callT(t, h, "POST", "/v1/ci-tokens", alice, firma.ID, map[string]string{"name": "CI 2"}, nil); code != 201 {
		t.Fatalf("zweites Token mit Team: %d", code)
	}
	if code := callT(t, h, "PUT", "/v1/modules", alice, firma.ID, map[string]any{"modules": []string{"produkte"}}, nil); code != 200 && code != 204 {
		t.Fatalf("Modul mit Team: %d", code)
	}

	// Kündigung → zurück auf Free (schreibbar mit Limits); gefälschte Signatur wird abgelehnt
	stripeEvent(t, h, "customer.subscription.deleted", map[string]any{
		"id": "sub_test_" + run, "object": "subscription", "status": "canceled", "metadata": map[string]string{"tenant_id": firma.ID},
	}, testWebhookSecret)
	// solange die Team-Monate aus dem Startpaket laufen, bleibt die Firma Team
	callT(t, h, "GET", "/v1/billing", alice, firma.ID, nil, &b)
	if b.Status != "canceled" || b.Plan != "team" {
		t.Fatalf("nach Kündigung mit laufendem Startpaket: %+v", b)
	}
	if _, err := testDB.Exec(context.Background(), `UPDATE tenants SET team_bis = now() - interval '1 day' WHERE id::text = $1`, firma.ID); err != nil {
		t.Fatal(err)
	}
	callT(t, h, "GET", "/v1/billing", alice, firma.ID, nil, &b)
	if b.Status != "canceled" || b.Plan != "free" || !b.Writable {
		t.Fatalf("nach Kündigung: %+v", b)
	}
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=app-c&version=1", tok.Token, json.RawMessage(testBom), nil); code != 402 {
		t.Fatalf("nach Kündigung neues Projekt: erwartet 402, war %d", code)
	}
	if code := stripeEvent(t, h, "checkout.session.completed", map[string]any{"metadata": map[string]string{"tenant_id": firma.ID}}, "whsec_falsch"); code != 400 {
		t.Fatalf("falsche Signatur: erwartet 400, war %d", code)
	}
}

// stripeEvent schickt ein signiertes Stripe-Event an den Webhook.
func stripeEvent(t *testing.T, h http.Handler, typ string, object map[string]any, secret string) int {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"id": "evt_test", "object": "event", "type": typ, "api_version": "2025-01-01", "data": map[string]any{"object": object}})
	signed := webhook.GenerateTestSignedPayload(&webhook.UnsignedPayload{Payload: payload, Secret: secret})
	req := httptest.NewRequest("POST", "/v1/stripe/webhook", bytes.NewReader(signed.Payload))
	req.Header.Set("Stripe-Signature", signed.Header)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestAuditLog(t *testing.T) {
	h := newTestServer(t)
	type page struct {
		Eintraege []map[string]any `json:"eintraege"`
		Gesamt    int              `json:"gesamt"`
	}
	var alle page
	if code := call(t, h, "GET", "/v1/audit/suche", "dev-a", nil, &alle); code != 200 || alle.Gesamt == 0 {
		t.Fatalf("Suche: Status %d, %d Einträge", code, alle.Gesamt)
	}
	arten := map[string]int{}
	for _, art := range []string{"person", "ki", "system"} {
		var p page
		call(t, h, "GET", "/v1/audit/suche?art="+art, "dev-a", nil, &p)
		for _, e := range p.Eintraege {
			if e["art"] != art {
				t.Fatalf("Filter %s lieferte %v", art, e["art"])
			}
		}
		arten[art] = p.Gesamt
	}
	if arten["person"] == 0 || arten["ki"] == 0 || arten["system"] == 0 || arten["person"]+arten["ki"]+arten["system"] != alle.Gesamt {
		t.Fatalf("Herkunft falsch zugeordnet: %v von %d", arten, alle.Gesamt)
	}
	var gitlab page
	call(t, h, "GET", "/v1/audit/suche?q=gitlab", "dev-a", nil, &gitlab)
	if gitlab.Gesamt == 0 || gitlab.Eintraege[0]["art"] != "system" {
		t.Fatalf("Suche nach GitLab: %+v", gitlab)
	}
	var keins page
	call(t, h, "GET", "/v1/audit/suche?q=%25", "dev-a", nil, &keins)
	if keins.Gesamt != 0 {
		t.Fatalf("%% muss wörtlich gesucht werden, %d Treffer", keins.Gesamt)
	}

	req := httptest.NewRequest("GET", "/v1/audit/export.csv?art=system", nil)
	req.Header.Set("Authorization", "Bearer dev-a")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.HasPrefix(body, "\uFEFFID;Zeitpunkt") || !strings.Contains(body, ";System;") || strings.Contains(body, ";Person;") {
		t.Fatalf("CSV-Export: %d\n%s", rec.Code, body)
	}

	pool, err := db.Connect(context.Background(), os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(context.Background(), `UPDATE audit SET aktion = 'manipuliert' WHERE id = (SELECT min(id) FROM audit)`); err == nil {
		t.Fatal("Protokolleinträge dürfen nicht änderbar sein")
	}
}
