package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
)

// workosClaims sind die Felder des WorkOS-AuthKit-Access-Tokens, die wir nutzen.
type workosClaims struct {
	OrgID string `json:"org_id"`
	jwt.RegisteredClaims
}

// NewWorkOSKeyfunc lädt die öffentlichen Schlüssel der WorkOS-Anwendung (JWKS) und hält sie aktuell.
func NewWorkOSKeyfunc(ctx context.Context, clientID string) (jwt.Keyfunc, error) {
	k, err := keyfunc.NewDefaultCtx(ctx, []string{"https://api.workos.com/sso/jwks/" + clientID})
	if err != nil {
		return nil, err
	}
	return k.Keyfunc, nil
}

// SetKeyfunc setzt die Schlüsselquelle für WorkOS-Tokens (in Tests ein lokaler Schlüssel).
func (s *Server) SetKeyfunc(kf jwt.Keyfunc) { s.keyfunc = kf }

const tenantHeader = "X-Tenant"

// requireSession akzeptiert ein WorkOS-Access-Token (JWT) und, nur wenn erlaubt, die festen Tokens
// der Beispielfirmen. Die Firma wählt der Client per Header X-Tenant; sie muss zu den Mitgliedschaften passen.
func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			// Web-App: Sitzung per Cookie (Anmeldung über die API)
			if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
				se, err := s.cookieSession(r, c.Value)
				if err != nil {
					writeErr(w, err)
					return
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, se)))
				return
			}
			writeErr(w, &HTTPError{401, "Anmeldung erforderlich"})
			return
		}
		var (
			se  session
			err error
		)
		if strings.Count(token, ".") == 2 {
			se, err = s.workosSession(r, token)
		} else if s.cfg.AllowDevTokens {
			se, err = s.devSession(r.Context(), token)
		} else {
			err = &HTTPError{401, "Anmeldung erforderlich"}
		}
		if err != nil {
			writeErr(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, se)))
	})
}

func (s *Server) devSession(ctx context.Context, token string) (session, error) {
	var se session
	err := s.db.QueryRow(ctx, `
		SELECT t.id::text, s.user_name FROM sessions s JOIN tenants t ON t.id = s.tenant_id
		WHERE s.token = $1 AND s.expires_at > now()`, token).Scan(&se.TenantID, &se.UserName)
	if errors.Is(err, pgx.ErrNoRows) {
		return se, &HTTPError{401, "Sitzung abgelaufen"}
	}
	se.Token, se.UserID, se.Rolle = token, "dev:"+token, "admin"
	return se, err
}

func (s *Server) workosSession(r *http.Request, raw string) (session, error) {
	var se session
	if s.keyfunc == nil {
		return se, &HTTPError{503, "Anmeldung über WorkOS ist nicht konfiguriert"}
	}
	var c workosClaims
	_, err := jwt.ParseWithClaims(raw, &c, s.keyfunc,
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(s.cfg.WorkOSIssuer()),
		jwt.WithExpirationRequired(),
	)
	if err != nil || c.Subject == "" {
		return se, &HTTPError{401, "Token ungültig oder abgelaufen"}
	}
	return s.userSession(r, c.Subject, c.OrgID)
}

// userSession bestimmt Firma und Rolle eines angemeldeten Nutzers (gewählt per Header X-Tenant).
func (s *Server) userSession(r *http.Request, userID, orgID string) (session, error) {
	var se session
	ctx := r.Context()
	se.UserID = userID
	c := struct{ Subject, OrgID string }{userID, orgID}
	var err error

	if s.cfg.SampleAccess {
		// Lokal und in Demos: jeder Nutzer sieht zusätzlich die Beispielfirmen.
		if err := s.joinSampleTenants(ctx, c.Subject); err != nil {
			return se, err
		}
	}

	want := r.Header.Get(tenantHeader)
	err = s.db.QueryRow(ctx, `
		SELECT m.tenant_id::text, m.rolle, coalesce(nullif(u.name, ''), nullif(u.email, ''), 'Unbekannt')
		FROM memberships m
		JOIN tenants t ON t.id = m.tenant_id
		LEFT JOIN users u ON u.id = m.user_id
		WHERE m.user_id = $1
		  AND ($2 = '' OR m.tenant_id::text = $2)
		  AND ($3 = '' OR t.workos_org_id IS NULL OR t.workos_org_id = $3)
		ORDER BY t.name LIMIT 1`, c.Subject, want, c.OrgID).Scan(&se.TenantID, &se.Rolle, &se.UserName)
	if errors.Is(err, pgx.ErrNoRows) {
		if want != "" {
			return se, &HTTPError{403, "Kein Zugriff auf diese Firma"}
		}
		// Angemeldet, aber noch keiner Firma zugeordnet: nur /me und /tenants sind sinnvoll.
		se.UserName = "Unbekannt"
		return se, nil
	}
	return se, err
}

func (s *Server) joinSampleTenants(ctx context.Context, userID string) error {
	ids := make([]string, len(SeedTenants))
	for i, t := range SeedTenants {
		ids[i] = t.ID
	}
	tag, err := s.db.Exec(ctx, `INSERT INTO memberships (user_id, tenant_id)
		SELECT $1, id FROM tenants WHERE id = ANY($2::uuid[]) ON CONFLICT DO NOTHING`, userID, ids)
	if err == nil && tag.RowsAffected() > 0 {
		slog.Info("neuer Nutzer den Beispielfirmen zugeordnet", "user", userID)
	}
	return err
}

// requireTenant schützt alle fachlichen Endpunkte: ohne zugeordnete Firma gibt es keine Daten.
func requireTenant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sess(r.Context()).TenantID == "" {
			writeErr(w, &HTTPError{403, "Diesem Konto ist noch keine Firma zugeordnet"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// listTenants liefert die Firmen, auf die der angemeldete Nutzer Zugriff hat.
func (s *Server) listTenants(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	if strings.HasPrefix(se.UserID, "dev:") {
		s.list(w, r, `SELECT id::text, name, kurz, rolle, modules, 'admin' AS "meineRolle" FROM tenants WHERE id = $1`)
		return
	}
	var body []byte
	if err := s.db.QueryRow(r.Context(), `
		SELECT coalesce(json_agg(x ORDER BY x.name), '[]')::text FROM (
			SELECT t.id::text, t.name, t.kurz, t.rolle, t.modules, m.rolle AS "meineRolle"
			FROM memberships m JOIN tenants t ON t.id = m.tenant_id WHERE m.user_id = $1) x`, se.UserID).Scan(&body); err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// putProfile speichert den Anzeigenamen des angemeldeten Nutzers (für Protokoll und Oberfläche). Die E-Mail-Adresse
// kommt nur aus der Anmeldung: An ihr hängt, wohin Alarme gehen dürfen (alarmAdresse), selbst gesetzt wäre sie unbelegt.
func (s *Server) putProfile(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	var req struct {
		Name  string `json:"name"`
		Email string `json:"email"` // ältere Web-App schickt sie mit; wird nicht übernommen
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if strings.HasPrefix(se.UserID, "dev:") {
		w.WriteHeader(204)
		return
	}
	if _, err := s.db.Exec(r.Context(), `INSERT INTO users (id, name, email) VALUES ($1,$2,'')
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, updated_at = now()`,
		se.UserID, clean(req.Name, 120)); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}
