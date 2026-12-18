package api

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Selbstbetrieb (SELF_HOSTED=true): Secupipe läuft ohne WorkOS und ohne Stripe. Konten liegen mit E-Mail
// und Passwort in der eigenen Datenbank, die Anmeldeseite liefert die API selbst aus. Das erste Konto
// richtet die Installation ein; weitere Personen kommen über eine Einladung dazu. App und API liegen
// hinter derselben Adresse (Proxy leitet /v1 an die API), deshalb sind alle Weiterleitungen relativ.

const (
	pwIter      = 600_000
	pwMinLength = 10
	loginFails  = 10 // Fehlversuche je Adresse in loginWindow
	loginWindow = 15 * time.Minute
)

// hashPassword liefert »pbkdf2-sha256$Runden$Salz$Hash«.
func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, pwIter, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pwIter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func checkPassword(hash, pw string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(p[1])
	if err != nil || iter < 1 || iter > 10_000_000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(p[2])
	want, err2 := base64.RawStdEncoding.DecodeString(p[3])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash gleicht die Antwortzeit bei unbekannter Adresse an die bei falschem Passwort an.
var dummyHash = sync.OnceValue(func() string { h, _ := hashPassword("kein-konto"); return h })

var (
	loginMu    sync.Mutex
	loginTries = map[string][]time.Time{}
	// letztes Aufräumen abgelaufener Einträge
	loginPruned time.Time
)

// loginBlocked sagt, ob für die Adresse zu viele Fehlversuche vorliegen.
func loginBlocked(email string, now time.Time) bool {
	loginMu.Lock()
	defer loginMu.Unlock()
	var keep []time.Time
	for _, t := range loginTries[email] {
		if now.Sub(t) < loginWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(loginTries, email)
	} else {
		loginTries[email] = keep
	}
	return len(keep) >= loginFails
}

func loginFailed(email string, now time.Time) {
	loginMu.Lock()
	defer loginMu.Unlock()
	// Klein halten, aber nur Abgelaufenes entfernen: sonst ließe sich der Zähler einer Adresse durch Anfragen mit
	// vielen erfundenen Adressen löschen. Mehr Einträge begrenzt die Rechenzeit für das Passwort je Versuch.
	if len(loginTries) > 10_000 && now.Sub(loginPruned) > time.Minute {
		loginPruned = now
		for k, ts := range loginTries {
			if now.Sub(ts[len(ts)-1]) >= loginWindow {
				delete(loginTries, k)
			}
		}
	}
	loginTries[email] = append(loginTries[email], now)
}

// sameHost: die Anfrage kommt von einer Seite unter derselben Adresse (Schutz vor fremden Formularen).
func sameHost(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && u.Host != "" && u.Host == r.Host
}

type loginText struct {
	Lang, Title, Setup, SetupHint, SignIn, Register, RegisterHint, Name, Email, Password, PasswordHint string
	ToRegister, ToSignIn, Submit, SubmitSetup, SubmitRegister                                          string
}

var loginTexts = map[string]loginText{
	"de": {"de", "Anmelden · Secupipe", "Secupipe einrichten", "Legen Sie das erste Konto an. Es verwaltet diese Installation.",
		"Anmelden", "Konto anlegen", "Ein Konto können Sie anlegen, wenn Sie eine Einladung für Ihre E-Mail-Adresse erhalten haben.",
		"Name", "E-Mail", "Passwort", "mindestens 10 Zeichen", "Mit Einladung ein Konto anlegen", "Zur Anmeldung",
		"Anmelden", "Konto anlegen und starten", "Konto anlegen"},
	"en": {"en", "Sign in · Secupipe", "Set up Secupipe", "Create the first account. It manages this installation.",
		"Sign in", "Create account", "You can create an account if you have received an invitation for your email address.",
		"Name", "Email", "Password", "at least 10 characters", "Create an account with an invitation", "Back to sign in",
		"Sign in", "Create account and start", "Create account"},
}

var loginErrors = map[string][2]string{
	"login":    {"E-Mail oder Passwort stimmen nicht.", "Email or password is incorrect."},
	"gesperrt": {"Zu viele Fehlversuche. Bitte warten Sie 15 Minuten.", "Too many failed attempts. Please wait 15 minutes."},
	"email":    {"Bitte geben Sie eine gültige E-Mail-Adresse an.", "Please enter a valid email address."},
	"passwort": {"Das Passwort braucht mindestens 10 Zeichen.", "The password needs at least 10 characters."},
	"einladung": {"Für diese Adresse gibt es keine offene Einladung. Bitten Sie eine Administratorin oder einen Administrator um eine Einladung.",
		"There is no open invitation for this address. Ask an administrator for an invitation."},
	"vorhanden": {"Für diese Adresse gibt es schon ein Konto. Bitte melden Sie sich an.", "An account already exists for this address. Please sign in."},
	"anfrage":   {"Die Anfrage war nicht erlaubt. Bitte laden Sie die Seite neu.", "The request was not allowed. Please reload the page."},
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="{{.T.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>{{.T.Title}}</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f3f4f8;
font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1d2433;padding:24px}
main{width:100%;max-width:400px;background:#fff;border:1px solid #e3e6ee;border-radius:16px;padding:32px}
.logo{display:flex;align-items:center;gap:10px;font-size:22px;font-weight:600;margin-bottom:24px}.logo b{font-weight:800}
.logo svg{width:36px;height:36px}h1{font-size:20px;margin:0 0 6px}p{margin:0 0 18px;color:#5b6475;font-size:14px}
label{display:block;font-size:14px;font-weight:600;margin:14px 0 6px}
input{width:100%;padding:11px 12px;border:1px solid #cfd4e0;border-radius:10px;font:inherit}
input:focus{outline:2px solid #465fff;outline-offset:1px;border-color:#465fff}
small{color:#5b6475;font-size:12px}
button{width:100%;margin-top:22px;padding:12px;border:0;border-radius:10px;background:#465fff;color:#fff;font:inherit;font-weight:600;cursor:pointer}
button:hover{background:#3548d8}.err{background:#fdecec;border:1px solid #f5b5b5;color:#8f1d1d;border-radius:10px;padding:10px 12px;font-size:14px;margin-bottom:6px}
.alt{margin:18px 0 0;text-align:center}.alt a{color:#465fff}
</style></head><body><main>
<div class="logo"><svg viewBox="0 0 48 48" aria-hidden="true"><rect width="48" height="48" rx="12" fill="#465fff"/><path d="M24 8.5 37 13.5v9.5c0 8-5.6 13.6-13 16.5C16.6 36.6 11 31 11 23v-9.5z" fill="none" stroke="#fff" stroke-width="3.2" stroke-linejoin="round"/><path d="M4 24h13" stroke="#fff" stroke-width="3.2" stroke-linecap="round" opacity=".7"/><path d="m18.5 24 4 4 7.5-8" fill="none" stroke="#fff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg><span>secu<b>pipe</b></span></div>
{{if eq .Mode "setup"}}<h1>{{.T.Setup}}</h1><p>{{.T.SetupHint}}</p>{{else if eq .Mode "register"}}<h1>{{.T.Register}}</h1><p>{{.T.RegisterHint}}</p>{{else}}<h1>{{.T.SignIn}}</h1>{{end}}
{{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
<form method="post" action="/v1/auth/login">
<input type="hidden" name="mode" value="{{.Mode}}"><input type="hidden" name="return" value="{{.Return}}">
{{if ne .Mode "login"}}<label for="name">{{.T.Name}}</label><input id="name" name="name" autocomplete="name" maxlength="120" value="{{.Name}}" required>{{end}}
<label for="email">{{.T.Email}}</label><input id="email" name="email" type="email" autocomplete="username" maxlength="200" value="{{.Email}}" required {{if eq .Mode "login"}}autofocus{{end}}>
<label for="password">{{.T.Password}}</label><input id="password" name="password" type="password" maxlength="200" required
 {{if eq .Mode "login"}}autocomplete="current-password"{{else}}autocomplete="new-password" minlength="10"{{end}}>
{{if ne .Mode "login"}}<small>{{.T.PasswordHint}}</small>{{end}}
<button type="submit">{{if eq .Mode "setup"}}{{.T.SubmitSetup}}{{else if eq .Mode "register"}}{{.T.SubmitRegister}}{{else}}{{.T.Submit}}{{end}}</button>
</form>
{{if eq .Mode "login"}}<p class="alt"><a href="/v1/auth/login?signup=1&amp;return={{.Return}}">{{.T.ToRegister}}</a></p>{{end}}
{{if eq .Mode "register"}}<p class="alt"><a href="/v1/auth/login?return={{.Return}}">{{.T.ToSignIn}}</a></p>{{end}}
</main></body></html>`))

func loginLang(r *http.Request) string {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "de") {
		return "de"
	}
	return "en"
}

func (s *Server) localUserCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM local_users`).Scan(&n)
	return n, err
}

// renderLogin zeigt Anmeldung, Einrichtung (noch kein Konto) oder Registrierung mit Einladung.
func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, mode, fehler, name, email, ret string) {
	lang := loginLang(r)
	msg := ""
	if e, ok := loginErrors[fehler]; ok {
		msg = e[0]
		if lang == "en" {
			msg = e[1]
		}
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	loginPage.Execute(w, map[string]any{"T": loginTexts[lang], "Mode": mode, "Error": msg, "Name": name, "Email": email, "Return": ret})
}

// localLoginPage: GET /v1/auth/login im Selbstbetrieb.
func (s *Server) localLoginPage(w http.ResponseWriter, r *http.Request) {
	n, err := s.localUserCount(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	mode := "login"
	switch {
	case n == 0:
		mode = "setup"
	case r.URL.Query().Get("signup") == "1":
		mode = "register"
	}
	s.renderLogin(w, r, 200, mode, "", "", "", safeReturn(r.URL.Query().Get("return")))
}

// localLogin: POST /v1/auth/login im Selbstbetrieb. Meldet an oder legt ein Konto an (erstes Konto oder mit Einladung).
func (s *Server) localLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeErr(w, &HTTPError{400, "Formular nicht lesbar"})
		return
	}
	mode, ret := r.PostFormValue("mode"), safeReturn(r.PostFormValue("return"))
	name := clean(r.PostFormValue("name"), 120)
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	pw := r.PostFormValue("password")
	if mode != "setup" && mode != "register" {
		mode = "login"
	}
	fail := func(status int, grund string) { s.renderLogin(w, r, status, mode, grund, name, email, ret) }
	if !sameHost(r) {
		fail(403, "anfrage")
		return
	}
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email || len(email) > 200 {
		fail(400, "email")
		return
	}
	now := time.Now()
	if loginBlocked(email, now) {
		fail(429, "gesperrt")
		return
	}
	ctx := r.Context()
	var userID string
	if mode == "login" {
		var hash string
		err := s.db.QueryRow(ctx, `SELECT user_id, pw_hash FROM local_users WHERE lower(email) = $1`, email).Scan(&userID, &hash)
		if errors.Is(err, pgx.ErrNoRows) {
			hash, err = dummyHash(), nil
		}
		if err != nil {
			writeErr(w, err)
			return
		}
		if !checkPassword(hash, pw) || userID == "" {
			loginFailed(email, now)
			fail(401, "login")
			return
		}
	} else {
		if len([]rune(pw)) < pwMinLength {
			fail(400, "passwort")
			return
		}
		hash, err := hashPassword(pw)
		if err != nil {
			writeErr(w, err)
			return
		}
		userID = "local_" + randomToken()[:24]
		// Die Einladung belegt nur ihr Link (Rückkehr nach /einladung/<Token>); die Adresse allein kann jeder eintippen
		einladung, _ := strings.CutPrefix(ret, "/einladung/")
		grund := ""
		err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			// Sperre: zwei gleichzeitige Einrichtungen dürfen nicht beide das »erste Konto« werden
			if _, err := tx.Exec(ctx, `LOCK TABLE local_users IN EXCLUSIVE MODE`); err != nil {
				return err
			}
			var n int
			var vorhanden, eingeladen bool
			if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM local_users),
				EXISTS (SELECT 1 FROM local_users WHERE lower(email) = $1),
				EXISTS (SELECT 1 FROM invitations WHERE lower(email) = $1 AND token_hash = $2 AND accepted_at IS NULL AND expires_at > now())`,
				email, hashToken(einladung)).
				Scan(&n, &vorhanden, &eingeladen); err != nil {
				return err
			}
			switch {
			case vorhanden:
				grund = "vorhanden"
			case n > 0 && !eingeladen:
				grund = "einladung"
			}
			if grund != "" {
				return nil
			}
			if _, err := tx.Exec(ctx, `INSERT INTO local_users (user_id, email, pw_hash) VALUES ($1, $2, $3)`, userID, email, hash); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO users (id, name, email) VALUES ($1, $2, $3)`, userID, name, email)
			return err
		})
		if err != nil {
			writeErr(w, err)
			return
		}
		if grund != "" {
			if grund == "einladung" {
				loginFailed(email, now) // Ausprobieren von Adressen bremsen
			}
			fail(403, grund)
			return
		}
		slog.Info("lokales Konto angelegt", "user", userID, "erstes", mode == "setup")
	}
	token := randomToken()
	if _, err := s.db.Exec(ctx, `INSERT INTO web_sessions (token_hash, user_id, refresh_token, access_expires, expires_at, user_agent)
		VALUES ($1, $2, '', now() + make_interval(secs => $3), now() + make_interval(secs => $3), $4)`,
		hashToken(token), userID, sessionMaxAge.Seconds(), clean(r.UserAgent(), 300)); err != nil {
		writeErr(w, err)
		return
	}
	s.setCookie(w, sessionCookie, token, "/v1", sessionMaxAge)
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// localLogout beendet die Sitzung im Selbstbetrieb.
func (s *Server) localLogout(w http.ResponseWriter, r *http.Request) {
	if !sameHost(r) && !s.sameOrigin(r) {
		writeErr(w, &HTTPError{403, "Anfrage nicht erlaubt"})
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		s.db.Exec(r.Context(), `DELETE FROM web_sessions WHERE token_hash = $1`, hashToken(c.Value))
	}
	s.clearCookie(w, sessionCookie, "/v1")
	writeJSON(w, 200, map[string]string{"url": "/login?abgemeldet=1"})
}

// ResetLocalPassword setzt für ein lokales Konto ein neues, zufälliges Passwort und beendet dessen Sitzungen.
// Aufruf über die Kommandozeile: secupipe-api reset-password <E-Mail>.
func ResetLocalPassword(ctx context.Context, pool *pgxpool.Pool, email string) (string, error) {
	pw := randomToken()[:20]
	hash, err := hashPassword(pw)
	if err != nil {
		return "", err
	}
	var userID string
	err = pool.QueryRow(ctx, `UPDATE local_users SET pw_hash = $2 WHERE lower(email) = lower($1) RETURNING user_id`, strings.TrimSpace(email), hash).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("kein Konto mit der Adresse %s", email)
	}
	if err != nil {
		return "", err
	}
	_, err = pool.Exec(ctx, `DELETE FROM web_sessions WHERE user_id = $1`, userID)
	return pw, err
}
