package mail

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGraphSend(t *testing.T) {
	tokens := 0
	var sent map[string]any
	var path, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			r.ParseForm()
			if r.URL.Path != "/tenant-1/oauth2/v2.0/token" || r.Form.Get("client_secret") != "geheim" || r.Form.Get("grant_type") != "client_credentials" {
				w.WriteHeader(400)
				return
			}
			tokens++
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		default:
			path, auth = r.URL.Path, r.Header.Get("Authorization")
			json.NewDecoder(r.Body).Decode(&sent)
			w.WriteHeader(202)
		}
	}))
	defer srv.Close()
	g := &Graph{TenantID: "tenant-1", ClientID: "c", ClientSecret: "geheim", From: "noreply@example.com", LoginURL: srv.URL, GraphURL: srv.URL}
	for range 2 {
		if err := g.Send(context.Background(), []string{"a@example.com"}, "Neuer Nutzer", "Hallo"); err != nil {
			t.Fatal(err)
		}
	}
	if tokens != 1 {
		t.Fatalf("Token muss zwischengespeichert werden, geholt: %d", tokens)
	}
	if path != "/v1.0/users/noreply@example.com/sendMail" || auth != "Bearer tok" {
		t.Fatalf("Aufruf: %s %s", path, auth)
	}
	msg := sent["message"].(map[string]any)
	to := msg["toRecipients"].([]any)[0].(map[string]any)["emailAddress"].(map[string]any)["address"]
	if msg["subject"] != "Neuer Nutzer" || to != "a@example.com" || sent["saveToSentItems"] != false {
		t.Fatalf("Nachricht: %v", sent)
	}
}

func TestGraphError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		w.WriteHeader(403)
		w.Write([]byte(`{"error":{"code":"ErrorAccessDenied"}}`))
	}))
	defer srv.Close()
	g := &Graph{TenantID: "t", ClientSecret: "s", From: "x@example.com", LoginURL: srv.URL, GraphURL: srv.URL}
	if err := g.Send(context.Background(), []string{"a@example.com"}, "s", "b"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("Fehler erwartet, war %v", err)
	}
}
