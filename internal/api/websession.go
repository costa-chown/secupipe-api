package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
)

// Anmeldung über die eigene API: Die API tauscht den Code von WorkOS gegen Tokens und hält die Sitzung
// serverseitig. Der Browser bekommt nur ein zufälliges, für Skripte unlesbares Cookie auf api.secupipe.com
// (gleiche Site wie die App). So bleiben Nutzer auch in Safari und Firefox angemeldet, und kein Token
// liegt im Browser.

const (
	sessionCookie = "sp_session"
	stateCookie   = "sp_auth_state"
	sessionMaxAge = 30 * 24 * time.Hour
)

type workosAuth struct {
	User struct {
		ID        string `json:"id"`
		Email     string `json:"email"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	} `json:"user"`
	OrganizationID string `json:"organization_id"`
	AccessToken    string `json:"access_token"`
	RefreshToken   string `json:"refresh_token"`
}

type sessionClaims struct {
	SID   string `json:"sid"`
	OrgID string `json:"org_id"`
	jwt.RegisteredClaims
}

// safeReturn lässt nur Pfade innerhalb der App zu.
func safeReturn(p string) string {
	// Browser entfernen Tabs und Zeilenumbrüche aus Adressen: aus »/<Tab>/boese.example« würde »//boese.example«
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "\\") || strings.ContainsFunc(p, unicode.IsControl) {
		return "/"
	}
	return p
}

func (s *Server) cookieSecure() bool { return strings.HasPrefix(s.cfg.PublicAPIURL, "https://") }

func (s *Server) setCookie(w http.ResponseWriter, name, value, path string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: int(maxAge.Seconds()),
		HttpOnly: true, Secure: s.cookieSecure(), SameSite: http.SameSiteLaxMode})
}

func (s *Server) clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: s.cookieSecure(), SameSite: http.SameSiteLaxMode})
}

// authLogin leitet zur gehosteten Anmeldung von WorkOS weiter (?signup=1 öffnet die Registrierung).
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	if s.cfg.WorkOSClientID == "" || s.cfg.WorkOSAPIKey == "" {
		writeErr(w, &HTTPError{503, "Anmeldung über WorkOS ist nicht konfiguriert"})
		return
	}
	state := randomToken()
	ret := safeReturn(r.URL.Query().Get("return"))
	// UTM-Parameter (z. B. aus einer Anzeige) bis zur Rückkehr merken, damit neue Nutzer ihre Herkunft behalten
	s.setCookie(w, stateCookie, state+"|"+url.QueryEscape(ret)+"|"+url.QueryEscape(utmFrom(r.URL.Query()).Encode()), "/v1/auth", 10*time.Minute)
	q := url.Values{
		"client_id":     {s.cfg.WorkOSClientID},
		"redirect_uri":  {strings.TrimRight(s.cfg.PublicAPIURL, "/") + "/v1/auth/callback"},
		"response_type": {"code"},
		"provider":      {"authkit"},
		"state":         {state},
	}
	if r.URL.Query().Get("signup") == "1" {
		q.Set("screen_hint", "sign-up")
	}
	http.Redirect(w, r, strings.TrimRight(s.cfg.WorkOSBaseURL, "/")+"/user_management/authorize?"+q.Encode(), http.StatusFound)
}

// authCallback nimmt den Code von WorkOS entgegen, legt die Sitzung an und kehrt zur App zurück.
func (s *Server) authCallback(w http.ResponseWriter, r *http.Request) {
	app := strings.TrimRight(s.cfg.AppURL, "/")
	fail := func(reason string, err error) {
		slog.Warn("anmeldung", "grund", reason, "err", err)
		http.Redirect(w, r, app+"/login?fehler="+url.QueryEscape(reason), http.StatusFound)
	}
	c, err := r.Cookie(stateCookie)
	state, rest, _ := strings.Cut(func() string {
		if c != nil {
			return c.Value
		}
		return ""
	}(), "|")
	retEnc, utmEnc, _ := strings.Cut(rest, "|")
	utm, _ := url.QueryUnescape(utmEnc)
	utmQ, _ := url.ParseQuery(utm)
	herkunft := utmJSON(utmFrom(utmQ))
	s.clearCookie(w, stateCookie, "/v1/auth")
	if err != nil || state == "" || r.URL.Query().Get("state") != state {
		fail("sitzung", errors.New("state passt nicht"))
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		fail("abgebrochen", errors.New(r.URL.Query().Get("error")))
		return
	}
	auth, err := s.workosAuthenticate(r.Context(), map[string]string{"grant_type": "authorization_code", "code": code})
	if err != nil {
		fail("workos", err)
		return
	}
	claims, err := s.parseAccessToken(auth.AccessToken)
	if err != nil {
		fail("token", err)
		return
	}
	u := auth.User
	name := strings.TrimSpace(u.FirstName + " " + u.LastName)
	token := randomToken()
	neu := false
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		// Herkunft nur beim ersten Anlegen, spätere Anmeldungen ändern sie nicht; xmax = 0 heißt: neu angelegt
		if err := tx.QueryRow(r.Context(), `INSERT INTO users (id, name, email, herkunft) VALUES ($1, $2, $3, $4)
			ON CONFLICT (id) DO UPDATE SET name = coalesce(nullif(excluded.name, ''), users.name), email = excluded.email, updated_at = now()
			RETURNING xmax = 0`,
			u.ID, clean(name, 120), clean(u.Email, 200), herkunft).Scan(&neu); err != nil {
			return err
		}
		_, err := tx.Exec(r.Context(), `INSERT INTO web_sessions (token_hash, user_id, workos_sid, org_id, refresh_token, access_expires, expires_at, user_agent)
			VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7), $8)`,
			hashToken(token), u.ID, claims.SID, claims.OrgID, auth.RefreshToken, claims.ExpiresAt.Time,
			sessionMaxAge.Seconds(), clean(r.UserAgent(), 300))
		return err
	})
	if err != nil {
		fail("speichern", err)
		return
	}
	if neu {
		s.notifySignup(clean(name, 120), clean(u.Email, 200), utmFrom(utmQ))
	}
	s.setCookie(w, sessionCookie, token, "/v1", sessionMaxAge)
	ret, _ := url.QueryUnescape(retEnc)
	http.Redirect(w, r, app+safeReturn(ret), http.StatusFound)
}

// authLogout beendet die Sitzung und liefert die Abmelde-Adresse von WorkOS.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		writeErr(w, &HTTPError{403, "Anfrage nicht erlaubt"})
		return
	}
	app := strings.TrimRight(s.cfg.AppURL, "/")
	// ohne laufende WorkOS-Sitzung direkt zur Anmeldeseite der App, mit Hinweis »abgemeldet«
	out := app + "/login?abgemeldet=1"
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		var sid, refresh string
		s.db.QueryRow(r.Context(), `DELETE FROM web_sessions WHERE token_hash = $1 RETURNING workos_sid, refresh_token`, hashToken(c.Value)).
			Scan(&sid, &refresh)
		// Die Abmelde-Adresse von WorkOS zeigt bei beendeter Sitzung nur eine leere Seite statt
		// zurückzuleiten. Deshalb nur dorthin, wenn die Sitzung bei WorkOS noch gilt.
		if sid != "" && refresh != "" {
			if _, err := s.workosAuthenticate(r.Context(), map[string]string{"grant_type": "refresh_token", "refresh_token": refresh}); err == nil {
				out = strings.TrimRight(s.cfg.WorkOSBaseURL, "/") + "/user_management/sessions/logout?" +
					url.Values{"session_id": {sid}, "return_to": {app}}.Encode()
			}
		}
	}
	s.clearCookie(w, sessionCookie, "/v1")
	writeJSON(w, 200, map[string]string{"url": out})
}

// sameOrigin schützt Änderungen per Cookie vor fremden Seiten (zusätzlich zu SameSite=Lax).
func (s *Server) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o != "" && slices.Contains(s.cfg.AllowedOrigins, o)
}

// cookieSession prüft das Sitzungs-Cookie und erneuert die WorkOS-Sitzung, wenn das Access-Token abläuft.
func (s *Server) cookieSession(r *http.Request, raw string) (session, error) {
	ctx := r.Context()
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.sameOrigin(r) {
		return session{}, &HTTPError{403, "Anfrage nicht erlaubt"}
	}
	h := hashToken(raw)
	var userID, orgID string
	var accessExp time.Time
	err := s.db.QueryRow(ctx, `UPDATE web_sessions SET last_used = now() WHERE token_hash = $1 AND expires_at > now()
		RETURNING user_id, org_id, access_expires`, h).Scan(&userID, &orgID, &accessExp)
	if errors.Is(err, pgx.ErrNoRows) {
		return session{}, &HTTPError{401, "Sitzung abgelaufen"}
	}
	if err != nil {
		return session{}, err
	}
	if time.Until(accessExp) < 30*time.Second {
		if orgID, err = s.refreshWebSession(ctx, h); err != nil {
			return session{}, err
		}
	}
	return s.userSession(r, userID, orgID)
}

// refreshWebSession erneuert die Sitzung bei WorkOS; die Zeile ist gesperrt, damit parallele Anfragen
// das (nur einmal gültige) Refresh-Token nicht doppelt verwenden.
func (s *Server) refreshWebSession(ctx context.Context, h string) (string, error) {
	var orgID string
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var refresh string
		var accessExp time.Time
		if err := tx.QueryRow(ctx, `SELECT refresh_token, access_expires, org_id FROM web_sessions WHERE token_hash = $1 FOR UPDATE`, h).
			Scan(&refresh, &accessExp, &orgID); err != nil {
			return err
		}
		if time.Until(accessExp) >= 30*time.Second {
			return nil // eine parallele Anfrage hat schon erneuert
		}
		auth, err := s.workosAuthenticate(ctx, map[string]string{"grant_type": "refresh_token", "refresh_token": refresh})
		if err != nil {
			tx.Exec(ctx, `DELETE FROM web_sessions WHERE token_hash = $1`, h)
			return &HTTPError{401, "Sitzung abgelaufen"}
		}
		claims, err := s.parseAccessToken(auth.AccessToken)
		if err != nil {
			return &HTTPError{401, "Sitzung abgelaufen"}
		}
		orgID = claims.OrgID
		_, err = tx.Exec(ctx, `UPDATE web_sessions SET refresh_token = $2, access_expires = $3, org_id = $4, workos_sid = $5 WHERE token_hash = $1`,
			h, auth.RefreshToken, claims.ExpiresAt.Time, claims.OrgID, claims.SID)
		if err != nil || auth.User.Email == "" {
			return err
		}
		// Adresse aus der Anmeldung nachführen: geändert bei WorkOS oder früher über das Profil selbst gesetzt
		_, err = tx.Exec(ctx, `UPDATE users SET email = $2, updated_at = now() WHERE id = $1 AND email IS DISTINCT FROM $2`,
			auth.User.ID, clean(auth.User.Email, 200))
		return err
	})
	var he *HTTPError
	if errors.As(err, &he) {
		return "", he
	}
	return orgID, err
}

func (s *Server) parseAccessToken(raw string) (sessionClaims, error) {
	var c sessionClaims
	if s.keyfunc == nil {
		return c, errors.New("keine WorkOS-Schlüssel")
	}
	_, err := jwt.ParseWithClaims(raw, &c, s.keyfunc, jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(s.cfg.WorkOSIssuer()), jwt.WithExpirationRequired())
	if err != nil || c.Subject == "" || c.ExpiresAt == nil {
		return c, fmt.Errorf("access token: %v", err)
	}
	return c, nil
}

// workosAuthenticate ruft den Authenticate-Endpunkt von WorkOS (Code oder Refresh-Token) mit dem API-Schlüssel auf.
func (s *Server) workosAuthenticate(ctx context.Context, params map[string]string) (workosAuth, error) {
	var out workosAuth
	body := map[string]string{"client_id": s.cfg.WorkOSClientID, "client_secret": s.cfg.WorkOSAPIKey}
	for k, v := range params {
		body[k] = v
	}
	b, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.cfg.WorkOSBaseURL, "/")+"/user_management/authenticate", bytes.NewReader(b))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != 200 {
		return out, fmt.Errorf("WorkOS antwortet mit %d", res.StatusCode)
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, err
	}
	if out.User.ID == "" || out.AccessToken == "" || out.RefreshToken == "" {
		return out, errors.New("unvollständige Antwort von WorkOS")
	}
	return out, nil
}

// CleanWebSessions löscht abgelaufene Sitzungen (vom Janitor aufgerufen).
func (s *Server) cleanWebSessions(ctx context.Context) {
	s.db.Exec(ctx, `DELETE FROM web_sessions WHERE expires_at < now()`)
}
