package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/costa-chown/secupipe-api/internal/config"
)

// Der Link zum Zurücksetzen geht an die Adresse, die WorkOS für den Nutzer kennt, mit dem API-Schlüssel.
func TestWorkosPasswordReset(t *testing.T) {
	var sent map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_test_fake" {
			http.Error(w, "nein", 401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/user_management/users/user_1":
			json.NewEncoder(w).Encode(map[string]string{"id": "user_1", "email": "anna@example.com"})
		case r.Method == "POST" && r.URL.Path == "/user_management/password_reset":
			json.NewDecoder(r.Body).Decode(&sent)
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]string{"id": "password_reset_1"})
		default:
			http.Error(w, "unbekannt", 404)
		}
	}))
	defer srv.Close()
	s := &Server{cfg: config.Config{WorkOSBaseURL: srv.URL, WorkOSAPIKey: "sk_test_fake"}}

	email, err := s.workosPasswordReset(t.Context(), "user_1", "de")
	if err != nil || email != "anna@example.com" || sent["email"] != "anna@example.com" || sent["locale"] != "de" {
		t.Fatalf("Zurücksetzen: %v %q %v", err, email, sent)
	}
	if _, err := s.workosPasswordReset(t.Context(), "user_unbekannt", ""); err == nil {
		t.Fatal("unbekannter Nutzer: Fehler erwartet")
	}
	s.cfg.WorkOSAPIKey = "falsch"
	if _, err := s.workosPasswordReset(t.Context(), "user_1", ""); err == nil {
		t.Fatal("falscher Schlüssel: Fehler erwartet")
	}
}

func TestPasswordResetCooldown(t *testing.T) {
	now := time.Now()
	if !passwordResetAllowed("user_cd", now) || passwordResetAllowed("user_cd", now.Add(time.Minute)) {
		t.Fatal("zweite Anforderung innerhalb der Sperrzeit zugelassen")
	}
	if !passwordResetAllowed("user_cd", now.Add(passwordResetCooldown+time.Second)) {
		t.Fatal("Anforderung nach der Sperrzeit abgelehnt")
	}
}
