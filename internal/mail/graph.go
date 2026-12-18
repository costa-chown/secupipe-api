// Package mail verschickt Mails an uns selbst über Microsoft 365.
package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Graph verschickt Mails über Microsoft 365 (Microsoft Graph sendMail) mit einer App-Registrierung
// (Client-Credentials, Anwendungsberechtigung Mail.Send). SMTP mit Passwort ist bei Exchange Online abgeschaltet.
type Graph struct {
	TenantID     string
	ClientID     string
	ClientSecret string
	From         string // Postfach, in dessen Namen gesendet wird

	LoginURL string // Standard https://login.microsoftonline.com (Tests: Fake)
	GraphURL string // Standard https://graph.microsoft.com
	HTTP     *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (g *Graph) client() *http.Client {
	if g.HTTP != nil {
		return g.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (g *Graph) accessToken(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token != "" && time.Now().Before(g.expires) {
		return g.token, nil
	}
	login := g.LoginURL
	if login == "" {
		login = "https://login.microsoftonline.com"
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {g.ClientID},
		"client_secret": {g.ClientSecret},
		"scope":         {"https://graph.microsoft.com/.default"},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(login, "/")+"/"+url.PathEscape(g.TenantID)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := g.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("mail: Token: %w", err)
	}
	defer res.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out)
	if res.StatusCode != 200 || out.AccessToken == "" {
		return "", fmt.Errorf("mail: Token: %d %s %s", res.StatusCode, out.Error, firstLine(out.Description))
	}
	g.token = out.AccessToken
	g.expires = time.Now().Add(time.Duration(out.ExpiresIn)*time.Second - time.Minute)
	return g.token, nil
}

// Send verschickt eine Text-Mail.
func (g *Graph) Send(ctx context.Context, to []string, subject, body string) error {
	if g == nil || g.From == "" || len(to) == 0 {
		return errors.New("mail: nicht eingerichtet")
	}
	tok, err := g.accessToken(ctx)
	if err != nil {
		return err
	}
	type addr struct {
		EmailAddress struct {
			Address string `json:"address"`
		} `json:"emailAddress"`
	}
	rcpts := make([]addr, len(to))
	for i, a := range to {
		rcpts[i].EmailAddress.Address = a
	}
	msg := map[string]any{
		"message": map[string]any{
			"subject":      subject,
			"body":         map[string]string{"contentType": "Text", "content": body},
			"toRecipients": rcpts,
		},
		"saveToSentItems": false,
	}
	b, _ := json.Marshal(msg)
	api := g.GraphURL
	if api == "" {
		api = "https://graph.microsoft.com"
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(api, "/")+"/v1.0/users/"+url.PathEscape(g.From)+"/sendMail", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	res, err := g.client().Do(req)
	if err != nil {
		return fmt.Errorf("mail: senden: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		e, _ := io.ReadAll(io.LimitReader(res.Body, 2000))
		if res.StatusCode == 401 {
			g.mu.Lock()
			g.token = ""
			g.mu.Unlock()
		}
		return fmt.Errorf("mail: senden: %d %s", res.StatusCode, firstLine(string(e)))
	}
	return nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
