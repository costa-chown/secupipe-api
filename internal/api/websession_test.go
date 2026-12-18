package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/costa-chown/secupipe-api/internal/config"
)

var (
	fakeWorkOSOnce sync.Once
	fakeWorkOSURL  string
	refreshCalls   int
	refreshMu      sync.Mutex
)

// fakeWorkOS bildet den Authenticate-Endpunkt von WorkOS nach.
// Code "good": Nutzer web@example.com (bestätigt), Code "short": Access-Token läuft in 10 s ab.
func fakeWorkOS(t *testing.T) string {
	fakeWorkOSOnce.Do(func() {
		iss := config.Config{WorkOSClientID: testClientID}.WorkOSIssuer()
		sign := func(sub string, exp time.Time) string {
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": sub, "iss": iss, "exp": exp.Unix(), "sid": "session_web"})
			s, _ := tok.SignedString(testKey)
			return s
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req map[string]string
			json.NewDecoder(r.Body).Decode(&req)
			if r.URL.Path != "/user_management/authenticate" || req["client_secret"] != "sk_test_fake" {
				http.Error(w, "nein", 401)
				return
			}
			user := map[string]any{"id": "user_web_1", "email": "web@example.com", "first_name": "Web", "last_name": "Nutzer", "email_verified": true}
			exp := time.Now().Add(5 * time.Minute)
			switch {
			case req["grant_type"] == "authorization_code" && (req["code"] == "good" || req["code"] == "short"):
				if req["code"] == "short" {
					exp = time.Now().Add(10 * time.Second)
				}
				json.NewEncoder(w).Encode(map[string]any{"user": user, "access_token": sign("user_web_1", exp), "refresh_token": "r1"})
			case req["grant_type"] == "refresh_token" && req["refresh_token"] == "r1":
				refreshMu.Lock()
				refreshCalls++
				refreshMu.Unlock()
				json.NewEncoder(w).Encode(map[string]any{"user": user, "access_token": sign("user_web_1", exp), "refresh_token": "r2"})
			default:
				http.Error(w, `{"error":"invalid_grant"}`, 400)
			}
		}))
		fakeWorkOSURL = srv.URL // läuft bis zum Ende des Testprozesses
	})
	return fakeWorkOSURL
}

func TestCookieLogin(t *testing.T) {
	h := newTestServer(t)
	t.Cleanup(func() {
		testDB.Exec(context.Background(), `DELETE FROM web_sessions WHERE user_id = 'user_web_1'`)
		testDB.Exec(context.Background(), `DELETE FROM memberships WHERE user_id = 'user_web_1'`)
		testDB.Exec(context.Background(), `DELETE FROM users WHERE id = 'user_web_1'`)
	})
	do := func(method, path string, cookies []*http.Cookie, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	cookie := func(rec *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range rec.Result().Cookies() {
			if c.Name == name {
				return c
			}
		}
		return nil
	}

	// 1. Login leitet zu WorkOS, mit State-Cookie
	rec := do("GET", "/v1/auth/login?return=/sboms/S-1&utm_source=facebook&utm_campaign=secupipe_cra&utm_content=meldepflicht&utm_term=%3Cscript%3E", nil, nil)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	st := cookie(rec, stateCookie)
	if rec.Code != 302 || loc.Query().Get("client_id") != testClientID || loc.Query().Get("redirect_uri") != "https://api.example/v1/auth/callback" || st == nil || !st.HttpOnly {
		t.Fatalf("Login: %d %s %+v", rec.Code, loc, st)
	}
	state := loc.Query().Get("state")

	// 2. falscher State wird abgewiesen
	if rec := do("GET", "/v1/auth/callback?code=good&state=falsch", []*http.Cookie{st}, nil); !strings.Contains(rec.Header().Get("Location"), "/login?fehler=") {
		t.Fatalf("falscher State: %s", rec.Header().Get("Location"))
	}

	// 3. Rückkehr: Sitzung, Cookie, zurück zur gewünschten Seite der App
	rec = do("GET", "/v1/auth/callback?code=good&state="+state, []*http.Cookie{st}, nil)
	sc := cookie(rec, sessionCookie)
	if rec.Code != 302 || rec.Header().Get("Location") != "https://app.example/sboms/S-1" || sc == nil || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("Callback: %d %s %+v", rec.Code, rec.Header().Get("Location"), sc)
	}
	var stored int
	testDB.QueryRow(t.Context(), `SELECT count(*) FROM web_sessions WHERE token_hash = $1`, sc.Value).Scan(&stored)
	if stored != 0 {
		t.Fatal("Sitzungs-Token darf nicht im Klartext gespeichert sein")
	}

	// Herkunft aus der Anzeige gespeichert, unbrauchbare Werte verworfen
	var herkunft map[string]string
	testDB.QueryRow(t.Context(), `SELECT herkunft FROM users WHERE id = 'user_web_1'`).Scan(&herkunft)
	if herkunft["source"] != "facebook" || herkunft["campaign"] != "secupipe_cra" || herkunft["content"] != "meldepflicht" || herkunft["term"] != "" {
		t.Fatalf("Herkunft: %v", herkunft)
	}

	// Mail an uns über den neuen Nutzer, mit Herkunft
	if m := testMails.wait(t); !strings.Contains(m.subject, "web@example.com") || !strings.Contains(m.body, "source=facebook, campaign=secupipe_cra") || m.to[0] != "team@example.com" {
		t.Fatalf("Mail neuer Nutzer: %+v", m)
	}

	// Auswertung der Herkunft nur für die eigene Firma (INTERNAL_TENANTS), sonst unsichtbar
	if code := call(t, h, "GET", "/v1/herkunft", "dev-a", nil, nil); code != 404 {
		t.Fatalf("/herkunft für fremde Firma: erwartet 404, war %d", code)
	}

	// 4. mit Cookie: /me
	var me struct {
		Tenant tenantInfo        `json:"tenant"`
		User   map[string]string `json:"user"`
	}
	rec = do("GET", "/v1/me", []*http.Cookie{sc}, nil)
	json.Unmarshal(rec.Body.Bytes(), &me)
	if rec.Code != 200 || me.User["email"] != "web@example.com" {
		t.Fatalf("/me: %d %s", rec.Code, rec.Body)
	}
	// Änderungen nur mit passender Herkunft (Schutz vor fremden Seiten)
	if rec := do("PUT", "/v1/modules", []*http.Cookie{sc}, map[string]string{"Origin": "https://evil.example"}); rec.Code != 403 {
		t.Fatalf("fremde Herkunft: erwartet 403, war %d", rec.Code)
	}

	// Profil: Name änderbar, die E-Mail-Adresse kommt nur aus der Anmeldung
	req := httptest.NewRequest("PUT", "/v1/me/profile", strings.NewReader(`{"name":"Neuer Name","email":"chef@fremde-firma.example"}`))
	req.AddCookie(sc)
	req.Header.Set("Origin", "https://app.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	userRow := func() (name, email string) {
		testDB.QueryRow(t.Context(), `SELECT name, email FROM users WHERE id = 'user_web_1'`).Scan(&name, &email)
		return
	}
	if n, e := userRow(); rec.Code != 204 || n != "Neuer Name" || e != "web@example.com" {
		t.Fatalf("Profil: %d %q %q", rec.Code, n, e)
	}

	// 5. kurzlebiges Token wird bei WorkOS erneuert, auch bei parallelen Anfragen nur einmal
	st2 := cookie(do("GET", "/v1/auth/login", nil, nil), stateCookie)
	state2 := strings.SplitN(st2.Value, "|", 2)[0]
	sc2 := cookie(do("GET", "/v1/auth/callback?code=short&state="+state2, []*http.Cookie{st2}, nil), sessionCookie)
	// zweite Anmeldung ohne UTM lässt die Herkunft stehen
	herkunft = nil
	testDB.QueryRow(t.Context(), `SELECT herkunft FROM users WHERE id = 'user_web_1'`).Scan(&herkunft)
	if herkunft["source"] != "facebook" {
		t.Fatalf("Herkunft nach zweiter Anmeldung: %v", herkunft)
	}
	// zweite Anmeldung desselben Nutzers: keine weitere Mail
	if n := testMails.count(); n != 0 {
		t.Fatalf("Mail bei wiederholter Anmeldung: %d", n)
	}
	// früher selbst gesetzte Adresse: das Erneuern stellt die aus der Anmeldung wieder her
	testDB.Exec(t.Context(), `UPDATE users SET email = 'chef@fremde-firma.example' WHERE id = 'user_web_1'`)
	refreshMu.Lock()
	refreshCalls = 0
	refreshMu.Unlock()
	var wg sync.WaitGroup
	codes := make([]int, 5)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = do("GET", "/v1/tenants", []*http.Cookie{sc2}, nil).Code
		}(i)
	}
	wg.Wait()
	for _, c := range codes {
		if c != 200 {
			t.Fatalf("parallele Anfragen beim Erneuern: %v", codes)
		}
	}
	if refreshCalls != 1 {
		t.Fatalf("Refresh-Token %d-mal benutzt, erwartet 1", refreshCalls)
	}

	if _, e := userRow(); e != "web@example.com" {
		t.Fatalf("Adresse nach dem Erneuern: %q", e)
	}

	// 6. Abmelden: Sitzung weg, Abmelde-Adresse von WorkOS
	rec = do("POST", "/v1/auth/logout", []*http.Cookie{sc}, map[string]string{"Origin": "https://app.example"})
	var out map[string]string
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 || !strings.Contains(out["url"], "/user_management/sessions/logout?") || !strings.Contains(out["url"], "session_web") {
		t.Fatalf("Logout: %d %v", rec.Code, out)
	}
	if rec := do("GET", "/v1/me", []*http.Cookie{sc}, nil); rec.Code != 401 {
		t.Fatalf("nach Logout: erwartet 401, war %d", rec.Code)
	}
	// 7. Sitzung bei WorkOS schon beendet: nicht zur Abmelde-Adresse von WorkOS (zeigt dann nur eine leere Seite),
	// sondern direkt zur Anmeldeseite der App
	testDB.Exec(t.Context(), `UPDATE web_sessions SET refresh_token = 'beendet', expires_at = now() - interval '1 minute' WHERE token_hash = $1`, hashToken(sc2.Value))
	rec = do("POST", "/v1/auth/logout", []*http.Cookie{sc2}, map[string]string{"Origin": "https://app.example"})
	out = nil
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 || out["url"] != "https://app.example/login?abgemeldet=1" {
		t.Fatalf("Logout nach Sitzungsende: %d %v", rec.Code, out)
	}
	// ohne Cookie ebenso
	rec = do("POST", "/v1/auth/logout", nil, map[string]string{"Origin": "https://app.example"})
	out = nil
	json.Unmarshal(rec.Body.Bytes(), &out)
	if out["url"] != "https://app.example/login?abgemeldet=1" {
		t.Fatalf("Logout ohne Cookie: %v", out)
	}
	// Rücksprung nur innerhalb der App
	for in, want := range map[string]string{"//evil.example": "/", "https://evil.example": "/", "/ok?x=1": "/ok?x=1", "": "/"} {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q", in, got)
		}
	}
}
