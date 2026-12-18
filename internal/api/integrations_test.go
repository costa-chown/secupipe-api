package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/costa-chown/secupipe-api/internal/notify"
)

// recorder nimmt Anfragen an Chat-Dienste, Webhooks und Jira entgegen.
type recorder struct {
	mu   sync.Mutex
	hits []recorded
}

type recorded struct {
	Path, Auth, Sig string
	Body            []byte
}

func (rc *recorder) server(t *testing.T, handle func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		rc.hits = append(rc.hits, recorded{r.Method + " " + r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Secupipe-Signature"), b})
		rc.mu.Unlock()
		if handle != nil {
			handle(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (rc *recorder) wait(t *testing.T, n int) []recorded {
	t.Helper()
	for range 50 {
		rc.mu.Lock()
		if len(rc.hits) >= n {
			out := append([]recorded(nil), rc.hits...)
			rc.mu.Unlock()
			return out
		}
		rc.mu.Unlock()
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("erwartet %d Anfragen, erhalten %d", n, len(rc.hits))
	return nil
}

func TestAlertsJiraExports(t *testing.T) {
	h := newTestServer(t)
	ctx := context.Background()
	t.Cleanup(func() {
		testDB.Exec(ctx, `DELETE FROM channels WHERE name LIKE 'Test %'`)
		testDB.Exec(ctx, `DELETE FROM jira WHERE projekt = 'SEC'`)
	})
	// frischer Stand: der lodash-Befund soll beim Upload neu entstehen
	testDB.Exec(ctx, `DELETE FROM findings WHERE quelle = 'GHSA-35jh-r3h4-6jhm'`)

	var slack recorder
	slackSrv := slack.server(t, nil)
	var hook recorder
	hookSrv := hook.server(t, nil)

	// ungültige Ziele werden abgelehnt
	if code := call(t, h, "POST", "/v1/channels", "dev-a", map[string]string{"art": "slack", "name": "Test X", "ziel": "javascript:alert(1)"}, nil); code != 400 {
		t.Fatalf("javascript-Ziel: erwartet 400, war %d", code)
	}
	if code := call(t, h, "POST", "/v1/channels", "dev-a", map[string]string{"art": "telegram", "name": "Test T"}, nil); code != 400 {
		t.Fatalf("Telegram ohne Token: erwartet 400, war %d", code)
	}

	var sl struct{ ID string }
	if code := call(t, h, "POST", "/v1/channels", "dev-a", map[string]string{"art": "slack", "name": "Test Slack", "ziel": slackSrv.URL + "/services/T000/B000/geheim", "minSchwere": "kritisch"}, &sl); code != 201 {
		t.Fatalf("Slack anlegen: %d", code)
	}
	var hk struct{ ID string }
	if code := call(t, h, "POST", "/v1/channels", "dev-a", map[string]string{"art": "webhook", "name": "Test Hook", "ziel": hookSrv.URL + "/hook", "geheimnis": "s3cret", "minSchwere": "hoch"}, &hk); code != 201 {
		t.Fatalf("Webhook anlegen: %d", code)
	}
	var list []map[string]any
	call(t, h, "GET", "/v1/channels", "dev-a", nil, &list)
	for _, c := range list {
		if strings.Contains(c["ziel"].(string), "geheim") || c["geheimnis"] != nil {
			t.Fatalf("Geheimnis wird ausgeliefert: %v", c)
		}
	}
	// Prüfer dürfen Kanäle nicht ändern
	if code := call(t, h, "POST", "/v1/channels/"+sl.ID+"/test", "dev-a", nil, nil); code != 200 {
		t.Fatalf("Testnachricht: %d", code)
	}
	if got := slack.wait(t, 1); !strings.Contains(string(got[0].Body), "Testnachricht") || got[0].Path != "POST /services/T000/B000/geheim" {
		t.Fatalf("Slack erhielt: %+v", got[0])
	}

	// neue Schwachstelle (hoch) beim Upload → Webhook ja, Slack (nur kritisch) nein
	var u struct {
		ID  string `json:"id"`
		Neu int    `json:"neu"`
	}
	if code := call(t, h, "POST", "/v1/sboms?asset=alarm-shop&version=1.0&commit=abcdef1234567", "dev-a", json.RawMessage(testBom), &u); code != 201 || u.Neu != 1 {
		t.Fatalf("Upload: %d %+v", code, u)
	}
	got := hook.wait(t, 1)[0]
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(got.Body)
	if got.Sig != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("Signatur falsch: %q", got.Sig)
	}
	var payload struct {
		Ereignis string         `json:"ereignis"`
		Daten    notify.Message `json:"daten"`
	}
	json.Unmarshal(got.Body, &payload)
	if payload.Ereignis != "neue_schwachstellen" || len(payload.Daten.Items) != 1 || payload.Daten.Items[0].CVE != "CVE-2021-23337" ||
		payload.Daten.Artefakt != "alarm-shop 1.0" || !strings.HasSuffix(payload.Daten.Link, "/sboms/"+u.ID) {
		t.Fatalf("Webhook-Inhalt: %s", got.Body)
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(slack.wait(t, 1)); n != 1 {
		t.Fatalf("Slack darf bei Schwere hoch nicht benachrichtigt werden (min kritisch), %d Nachrichten", n)
	}

	// Info-Meldung: nach einem Upload ohne neue Befunde kommt nur mit eingeschalteter Option eine Rückmeldung
	cleanBom := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"react","version":"18.2.0","purl":"pkg:npm/react@18.2.0"}]}`
	if code := call(t, h, "POST", "/v1/sboms?asset=gruen-shop&version=1.0", "dev-a", json.RawMessage(cleanBom), nil); code != 201 {
		t.Fatalf("Upload grün: %d", code)
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(hook.wait(t, 1)); n != 1 {
		t.Fatalf("ohne Info-Option keine Rückmeldung erwartet, %d Anfragen", n)
	}
	if code := call(t, h, "PUT", "/v1/channels/"+hk.ID, "dev-a", map[string]any{"info": true}, nil); code != 204 {
		t.Fatalf("Info einschalten: %d", code)
	}
	if code := call(t, h, "POST", "/v1/sboms?asset=gruen-shop&version=1.1", "dev-a", json.RawMessage(cleanBom), nil); code != 201 {
		t.Fatalf("Upload grün: %d", code)
	}
	json.Unmarshal(hook.wait(t, 2)[1].Body, &payload)
	if payload.Ereignis != "geprueft" || payload.Daten.Artefakt != "gruen-shop 1.1" || !payload.Daten.Gruen() {
		t.Fatalf("Info-Meldung: %+v", payload)
	}
	// Tagesbericht auf Knopfdruck: drei Läufe in 24 Stunden, einer davon mit offenem Befund
	var tb notify.Tagesbericht
	if code := call(t, h, "POST", "/v1/channels/"+hk.ID+"/bericht", "dev-a", nil, &tb); code != 200 || tb.Laeufe < 3 || tb.Gruen < 2 || len(tb.Probleme) == 0 {
		t.Fatalf("Tagesbericht: %d %+v", code, tb)
	}
	json.Unmarshal(hook.wait(t, 3)[2].Body, &payload)
	if payload.Ereignis != "tagesbericht" {
		t.Fatalf("Tagesbericht-Ereignis: %s", payload.Ereignis)
	}

	// Jira: Verbindung prüfen, Ticket anlegen, kein zweites Ticket
	var jr recorder
	jiraSrv := jr.server(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/rest/api/3/project/SEC":
			w.Write([]byte(`{"key":"SEC"}`))
		case r.Method == "POST" && r.URL.Path == "/rest/api/3/issue":
			w.WriteHeader(201)
			w.Write([]byte(`{"id":"10001","key":"SEC-1"}`))
		default:
			http.NotFound(w, r)
		}
	})
	if code := call(t, h, "PUT", "/v1/jira", "dev-a", map[string]string{"url": jiraSrv.URL, "email": "ops@example.com", "token": "tok", "projekt": "XYZ"}, nil); code != 400 {
		t.Fatalf("falsches Projekt: erwartet 400, war %d", code)
	}
	if code := call(t, h, "PUT", "/v1/jira", "dev-a", map[string]string{"url": jiraSrv.URL, "email": "ops@example.com", "token": "tok", "projekt": "sec"}, nil); code != 204 {
		t.Fatalf("Jira verbinden: %d", code)
	}
	var jc map[string]any
	call(t, h, "GET", "/v1/jira", "dev-a", nil, &jc)
	if jc["verbunden"] != true || jc["projekt"] != "SEC" || jc["token"] != nil {
		t.Fatalf("Jira-Status: %v", jc)
	}
	// ohne Token: das gespeicherte gilt nur für die gespeicherte Adresse und geht nicht an einen anderen Server
	var fremd recorder
	fremdSrv := fremd.server(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"key":"SEC"}`)) })
	if code := call(t, h, "PUT", "/v1/jira", "dev-a", map[string]string{"url": fremdSrv.URL, "email": "ops@example.com", "projekt": "sec"}, nil); code != 400 {
		t.Fatalf("neue Adresse ohne Token: erwartet 400, war %d", code)
	}
	if len(fremd.hits) != 0 {
		t.Fatalf("gespeichertes Token an fremde Adresse gesendet: %+v", fremd.hits)
	}
	if code := call(t, h, "PUT", "/v1/jira", "dev-a", map[string]string{"url": jiraSrv.URL, "email": "ops@example.com", "projekt": "sec"}, nil); code != 204 {
		t.Fatalf("gleiche Adresse ohne Token: %d", code)
	}
	var findings []map[string]any
	call(t, h, "GET", "/v1/findings", "dev-a", nil, &findings)
	var fid string
	for _, f := range findings {
		if f["cve"] == "CVE-2021-23337" {
			fid = f["id"].(string)
		}
	}
	var issue struct{ Key, URL string }
	if code := call(t, h, "POST", "/v1/findings/"+fid+"/jira", "dev-a", nil, &issue); code != 201 || issue.Key != "SEC-1" || issue.URL != jiraSrv.URL+"/browse/SEC-1" {
		t.Fatalf("Ticket: %d %+v", code, issue)
	}
	hits := jr.wait(t, 3)
	last := hits[len(hits)-1]
	if !strings.HasPrefix(last.Auth, "Basic ") || !strings.Contains(string(last.Body), `"CVE-2021-23337 in lodash 4.17.20"`) {
		t.Fatalf("Jira-Anfrage: %+v %s", last, last.Body)
	}
	if code := call(t, h, "POST", "/v1/findings/"+fid+"/jira", "dev-a", nil, nil); code != 409 {
		t.Fatalf("zweites Ticket: erwartet 409, war %d", code)
	}

	// Exporte
	raw := func(path string) (int, string) {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer dev-a")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := raw("/v1/sboms/" + u.ID + "/vex"); code != 200 || !strings.Contains(body, `"state": "in_triage"`) || !strings.Contains(body, "CVE-2021-23337") {
		t.Fatalf("VEX: %d %s", code, body)
	}
	if code, body := raw("/v1/sboms/" + u.ID + "/cyclonedx"); code != 200 || !strings.Contains(body, `"purl": "pkg:npm/lodash@4.17.20"`) {
		t.Fatalf("CycloneDX: %d %s", code, body)
	}
	if code, body := raw("/v1/sboms/" + u.ID + "/bericht?lang=en"); code != 200 || !strings.Contains(body, "Security report") || !strings.Contains(body, "SEC-1") || !strings.Contains(body, "abcdef1234567") {
		t.Fatalf("Bericht: %d", code)
	}
	if code, _ := raw("/v1/sboms/S-999999/bericht"); code != 404 {
		t.Fatalf("Bericht unbekannt: %d", code)
	}
}

func TestNotifyBlocksPrivateTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	s := notify.New(false)
	if _, err := s.CheckURL(srv.URL); err == nil {
		t.Fatal("http-Ziel darf ohne Testbetrieb nicht erlaubt sein")
	}
	err := s.Send(context.Background(), notify.Channel{Art: notify.Slack, Ziel: strings.Replace(srv.URL, "http://", "https://", 1)}, notify.Message{Test: true})
	if err == nil || !strings.Contains(err.Error(), "keine öffentliche Adresse") {
		t.Fatalf("lokales Ziel nicht blockiert: %v", err)
	}
}

func TestBerichtFaellig(t *testing.T) {
	d := berichtFaellig(time.Date(2026, 11, 7, 6, 30, 0, 0, time.UTC)) // 7:30 in Berlin (Winterzeit)
	if d.UTC().Hour() != 7 || d.UTC().Day() != 7 {
		t.Fatalf("Tagesbericht fällig um %v, erwartet 07:00 UTC", d.UTC())
	}
}
