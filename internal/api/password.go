package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Passwort ändern: Secupipe kennt keine Passwörter, die Anmeldung liegt bei WorkOS. Die App fordert hier
// für den angemeldeten Nutzer einen Link zum Zurücksetzen an; WorkOS schickt ihn an die bei WorkOS
// hinterlegte Adresse. Die Adresse kommt von WorkOS, nicht aus unserer Datenbank (dort kann sie der
// Nutzer selbst setzen).

const passwordResetCooldown = 2 * time.Minute

var (
	passwordResetMu   sync.Mutex
	passwordResetLast = map[string]time.Time{}
)

// passwordResetAllowed lässt je Nutzer eine Anforderung in passwordResetCooldown zu.
func passwordResetAllowed(userID string, now time.Time) bool {
	passwordResetMu.Lock()
	defer passwordResetMu.Unlock()
	for id, t := range passwordResetLast { // klein halten
		if now.Sub(t) > passwordResetCooldown {
			delete(passwordResetLast, id)
		}
	}
	if _, recent := passwordResetLast[userID]; recent {
		return false
	}
	passwordResetLast[userID] = now
	return true
}

// workosDo ruft die WorkOS-API mit dem API-Schlüssel auf und liest die Antwort in out.
func (s *Server) workosDo(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(s.cfg.WorkOSBaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.WorkOSAPIKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("WorkOS antwortet mit %d", res.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// workosPasswordReset fordert bei WorkOS den Link zum Zurücksetzen für den Nutzer an und gibt die
// Adresse zurück, an die er geht.
func (s *Server) workosPasswordReset(ctx context.Context, userID, locale string) (string, error) {
	var user struct {
		Email string `json:"email"`
	}
	if err := s.workosDo(ctx, http.MethodGet, "/user_management/users/"+url.PathEscape(userID), nil, &user); err != nil {
		return "", err
	}
	if user.Email == "" {
		return "", fmt.Errorf("WorkOS kennt keine E-Mail-Adresse für %s", userID)
	}
	body := map[string]string{"email": user.Email}
	if locale == "de" || locale == "en" {
		body["locale"] = locale
	}
	return user.Email, s.workosDo(ctx, http.MethodPost, "/user_management/password_reset", body, nil)
}

// requestPasswordReset schickt dem angemeldeten Nutzer den Link zum Ändern des Passworts.
func (s *Server) requestPasswordReset(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	if s.cfg.WorkOSAPIKey == "" || strings.HasPrefix(se.UserID, "dev:") {
		writeErr(w, &HTTPError{503, "Passwort ändern ist hier nicht verfügbar"})
		return
	}
	if !passwordResetAllowed(se.UserID, time.Now()) {
		writeErr(w, &HTTPError{429, "Die E-Mail ist schon unterwegs. Bitte warten Sie zwei Minuten, bevor Sie eine neue anfordern."})
		return
	}
	var req struct {
		Locale string `json:"locale"`
	}
	readJSON(r, &req) // optional
	email, err := s.workosPasswordReset(r.Context(), se.UserID, req.Locale)
	if err != nil {
		passwordResetMu.Lock()
		delete(passwordResetLast, se.UserID)
		passwordResetMu.Unlock()
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"email": email})
}
