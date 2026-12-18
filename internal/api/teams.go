package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// Rollen innerhalb einer Firma.
//
//	admin    – alles, inkl. Module, Team und Einladungen
//	mitglied – fachliche Arbeit (Bewertungen, Meldungen, Policies …)
//	pruefer  – nur lesen (z. B. Auditoren)
var roles = []string{"admin", "mitglied", "pruefer"}

const maxOwnTenants = 10

// requireWriter lässt schreibende Requests nur für admin und mitglied zu.
func requireWriter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && sess(r.Context()).Rolle == "pruefer" {
			writeErr(w, &HTTPError{403, "Prüfer haben nur Lesezugriff"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdmin schützt Team, Einladungen und Module.
func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sess(r.Context()).Rolle != "admin" {
			writeErr(w, &HTTPError{403, "Nur Administratoren dürfen das"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- Onboarding: neue Firma ----------

type createTenantRequest struct {
	Name          string   `json:"name"`
	Rolle         string   `json:"rolle"`   // Beschreibung, z. B. »Hersteller«
	Modules       []string `json:"modules"` // zubuchbare Module
	Beispieldaten bool     `json:"beispieldaten"`
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	if strings.HasPrefix(se.UserID, "dev:") {
		writeErr(w, &HTTPError{403, "Firmen anlegen geht nur mit einem eigenen Konto"})
		return
	}
	var req createTenantRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	name := clean(req.Name, 80)
	if len([]rune(name)) < 2 {
		writeErr(w, &HTTPError{400, "Firmenname fehlt"})
		return
	}
	mods := []string{}
	for _, m := range Modules {
		if slices.Contains(req.Modules, m) {
			mods = append(mods, m)
		}
	}
	for _, m := range req.Modules {
		if !slices.Contains(Modules, m) {
			writeErr(w, &HTTPError{400, "unbekanntes Modul: " + m})
			return
		}
	}
	rolle := clean(req.Rolle, 60)
	if rolle == "" {
		rolle = "Firma"
	}
	// neue Firmen starten im Plan Free: Module gibt es ab Team, außer zum Ausprobieren mit Beispieldaten
	// Im Selbstbetrieb gibt es keine Pläne: die gewählten Module gelten, ohne Auswahl alle.
	if s.cfg.SelfHosted {
		if len(mods) == 0 {
			mods = slices.Clone(Modules)
		}
	} else if !req.Beispieldaten {
		mods = []string{}
	}

	var t tenantInfo
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var own int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM tenants WHERE created_by = $1`, se.UserID).Scan(&own); err != nil {
			return err
		}
		if own >= maxOwnTenants {
			return &HTTPError{429, "Maximal 10 eigene Firmen pro Konto"}
		}
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO tenants (name, kurz, rolle, modules, created_by, plan_status)
			VALUES ($1,$2,$3,$4,$5,'free')
			RETURNING id::text, name, kurz, rolle, modules`, name, initials(name), rolle, mods, se.UserID).
			Scan(&t.ID, &t.Name, &t.Kurz, &t.Rolle, &t.Modules); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO memberships (user_id, tenant_id, rolle) VALUES ($1,$2,'admin')`, se.UserID, t.ID); err != nil {
			return err
		}
		if req.Beispieldaten {
			if _, err := tx.Exec(r.Context(), `SELECT seed_tenant($1, $2::text[])`, t.ID, mods); err != nil {
				return err
			}
		} else if _, err := tx.Exec(r.Context(), `SELECT init_tenant($1)`, t.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `SELECT seed_policy_rules($1)`, t.ID); err != nil {
			return err
		}
		_, err := tx.Exec(r.Context(), `INSERT INTO audit (tenant_id, wer, aktion, objekt) VALUES ($1,$2,'hat die Firma angelegt',$3)`, t.ID, userLabel(r, tx, se), name)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, t)
}

// userLabel liefert den Anzeigenamen des Nutzers für das Protokoll.
func userLabel(r *http.Request, tx pgx.Tx, se session) string {
	var n string
	tx.QueryRow(r.Context(), `SELECT coalesce(nullif(name,''), nullif(email,''), 'Unbekannt') FROM users WHERE id = $1`, se.UserID).Scan(&n)
	if n == "" {
		return "Unbekannt"
	}
	return n
}

// ---------- Team ----------

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `
		SELECT m.user_id AS "userId", coalesce(u.name, '') AS name, coalesce(u.email, '') AS email, m.rolle,
		       m.created_at AS "seit", m.user_id = $2 AS ich
		FROM memberships m LEFT JOIN users u ON u.id = m.user_id
		WHERE m.tenant_id = $1 ORDER BY m.rolle, u.name`, sess(r.Context()).UserID)
}

func (s *Server) updateMember(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rolle string `json:"rolle"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if !slices.Contains(roles, req.Rolle) {
		writeErr(w, &HTTPError{400, "unbekannte Rolle"})
		return
	}

	s.changeMember(w, r, func(tx pgx.Tx, target, label string) error {
		if req.Rolle != "admin" {
			if err := lastAdminGuard(r, tx, target); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE memberships SET rolle = $3 WHERE tenant_id = $1 AND user_id = $2`,
			sess(r.Context()).TenantID, target, req.Rolle); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat die Rolle geändert für", label+" · "+req.Rolle, false)
	})
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request) {
	s.changeMember(w, r, func(tx pgx.Tx, target, label string) error {
		if err := lastAdminGuard(r, tx, target); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM memberships WHERE tenant_id = $1 AND user_id = $2`, sess(r.Context()).TenantID, target); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat aus dem Team entfernt", label, false)
	})
}

func (s *Server) changeMember(w http.ResponseWriter, r *http.Request, fn func(tx pgx.Tx, target, label string) error) {
	target := chi.URLParam(r, "userId")
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var label string
		if err := tx.QueryRow(r.Context(), `
			SELECT coalesce(nullif(u.name,''), nullif(u.email,''), m.user_id) FROM memberships m LEFT JOIN users u ON u.id = m.user_id
			WHERE m.tenant_id = $1 AND m.user_id = $2 FOR UPDATE OF m`, sess(r.Context()).TenantID, target).Scan(&label); err != nil {
			return err
		}
		return fn(tx, target, label)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	// Rolle oder Teamgröße geändert: Benutzerzahl im Abo anpassen
	go s.syncSubscription(context.WithoutCancel(r.Context()), sess(r.Context()).TenantID)
	w.WriteHeader(204)
}

// lastAdminGuard verhindert, dass eine Firma ohne Administrator zurückbleibt.
func lastAdminGuard(r *http.Request, tx pgx.Tx, target string) error {
	var admins int
	var isAdmin bool
	if err := tx.QueryRow(r.Context(), `
		SELECT count(*) FILTER (WHERE rolle = 'admin'), bool_or(user_id = $2 AND rolle = 'admin')
		FROM memberships WHERE tenant_id = $1`, sess(r.Context()).TenantID, target).Scan(&admins, &isAdmin); err != nil {
		return err
	}
	if isAdmin && admins <= 1 {
		return &HTTPError{409, "Die Firma braucht mindestens einen Administrator"}
	}
	return nil
}

// ---------- Einladungen ----------

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func (s *Server) listInvitations(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id::text, email, rolle, created_at AS "erstellt", expires_at AS "gueltigBis"
		FROM invitations WHERE tenant_id = $1 AND accepted_at IS NULL AND expires_at > now() ORDER BY created_at DESC`)
}

func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
		Rolle string `json:"rolle"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(req.Email))
	if err != nil || len(addr.Address) > 200 {
		writeErr(w, &HTTPError{400, "E-Mail-Adresse ungültig"})
		return
	}
	if !slices.Contains(roles, req.Rolle) {
		writeErr(w, &HTTPError{400, "unbekannte Rolle"})
		return
	}
	// Prüfer sind unbegrenzt; Administratoren und Mitglieder zählen gegen das Limit im Plan Free
	if req.Rolle != "pruefer" {
		if err := s.checkFree(r.Context(), sess(r.Context()).TenantID, "benutzer"); err != nil {
			writeErr(w, err)
			return
		}
	}
	token := randomToken()
	var id string
	var expires time.Time
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var open int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM invitations WHERE tenant_id = $1 AND accepted_at IS NULL AND expires_at > now()`,
			sess(r.Context()).TenantID).Scan(&open); err != nil {
			return err
		}
		if open >= 50 {
			return &HTTPError{429, "Zu viele offene Einladungen"}
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO invitations (tenant_id, email, rolle, token_hash, invited_by) VALUES ($1,$2,$3,$4,$5)
			RETURNING id::text, expires_at`, sess(r.Context()).TenantID, strings.ToLower(addr.Address), req.Rolle, hashToken(token), sess(r.Context()).UserID).Scan(&id, &expires); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat eingeladen", strings.ToLower(addr.Address)+" · "+req.Rolle, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{
		"id": id, "gueltigBis": expires,
		"link": strings.TrimRight(s.cfg.AppURL, "/") + "/einladung/" + token,
	})
}

func (s *Server) revokeInvitation(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var email string
		if err := tx.QueryRow(r.Context(), `DELETE FROM invitations WHERE tenant_id = $1 AND id::text = $2 AND accepted_at IS NULL RETURNING email`,
			sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&email); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat die Einladung zurückgezogen für", email, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// previewInvitation zeigt vor der Anmeldung, zu welcher Firma eine Einladung gehört.
func (s *Server) previewInvitation(w http.ResponseWriter, r *http.Request) {
	var firma, email, rolle string
	err := s.db.QueryRow(r.Context(), `
		SELECT t.name, i.email, i.rolle FROM invitations i JOIN tenants t ON t.id = i.tenant_id
		WHERE i.token_hash = $1 AND i.accepted_at IS NULL AND i.expires_at > now()`, hashToken(chi.URLParam(r, "token"))).Scan(&firma, &email, &rolle)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, &HTTPError{404, "Einladung ungültig, abgelaufen oder schon angenommen"})
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"firma": firma, "email": email, "rolle": rolle})
}

// acceptInvitation macht den angemeldeten Nutzer zum Mitglied der Firma. Der Link gilt genau einmal.
func (s *Server) acceptInvitation(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	if strings.HasPrefix(se.UserID, "dev:") {
		writeErr(w, &HTTPError{403, "Einladungen annehmen geht nur mit einem eigenen Konto"})
		return
	}
	var t tenantInfo
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var id, rolle, email string
		err := tx.QueryRow(r.Context(), `
			SELECT id::text, tenant_id::text, rolle, email FROM invitations
			WHERE token_hash = $1 AND accepted_at IS NULL AND expires_at > now() FOR UPDATE`, hashToken(chi.URLParam(r, "token"))).
			Scan(&id, &t.ID, &rolle, &email)
		if errors.Is(err, pgx.ErrNoRows) {
			return &HTTPError{404, "Einladung ungültig, abgelaufen oder schon angenommen"}
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE invitations SET accepted_by = $2, accepted_at = now() WHERE id::text = $1`, id, se.UserID); err != nil {
			return err
		}
		// Bestehende Mitgliedschaft behalten, aber nie durch eine Einladung herabstufen
		if _, err := tx.Exec(r.Context(), `INSERT INTO memberships (user_id, tenant_id, rolle) VALUES ($1,$2,$3)
			ON CONFLICT (user_id, tenant_id) DO UPDATE SET rolle = CASE WHEN memberships.rolle = 'admin' THEN 'admin' ELSE excluded.rolle END`,
			se.UserID, t.ID, rolle); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO audit (tenant_id, wer, aktion, objekt) VALUES ($1,$2,'hat die Einladung angenommen',$3)`,
			t.ID, userLabel(r, tx, se), email+" · "+rolle); err != nil {
			return err
		}
		return tx.QueryRow(r.Context(), `SELECT name, kurz, rolle, modules FROM tenants WHERE id::text = $1`, t.ID).Scan(&t.Name, &t.Kurz, &t.Rolle, &t.Modules)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	go s.syncSubscription(context.WithoutCancel(r.Context()), t.ID)
	writeJSON(w, 200, t)
}

// initials bildet das Kürzel einer Firma aus den ersten beiden Wörtern.
func initials(s string) string {
	var out []rune
	for _, f := range strings.Fields(s) {
		r := []rune(f)
		if unicode.IsLetter(r[0]) || unicode.IsDigit(r[0]) {
			out = append(out, unicode.ToUpper(r[0]))
		}
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return "SP"
	}
	return string(out)
}
