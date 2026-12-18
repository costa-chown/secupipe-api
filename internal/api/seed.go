package api

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Modules sind die zubuchbaren Module. Der Kern (Schwachstellen, SBOMs, Policies, Anforderungen,
// Nachweise, Protokoll) ist immer aktiv.
var Modules = []string{"produkte", "infrastruktur", "kundenprojekte", "lieferanten", "ki"}

var moduleLabel = map[string]string{
	"produkte": "Produkte & CRA", "infrastruktur": "Infrastruktur", "kundenprojekte": "Kundenprojekte",
	"lieferanten": "Lieferanten", "ki": "KI-Assistenz",
}

type tenantInfo struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Kurz    string   `json:"kurz"`
	Rolle   string   `json:"rolle"`
	Modules []string `json:"modules"`
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	var email, uname string
	s.db.QueryRow(r.Context(), `SELECT email, name FROM users WHERE id = $1`, se.UserID).Scan(&email, &uname)
	if se.TenantID == "" {
		writeJSON(w, 200, map[string]any{"tenant": nil, "user": map[string]string{"id": se.UserID, "name": uname, "email": email}})
		return
	}
	var t tenantInfo
	if err := s.db.QueryRow(r.Context(), `SELECT id::text, name, kurz, rolle, modules FROM tenants WHERE id = $1`, se.TenantID).
		Scan(&t.ID, &t.Name, &t.Kurz, &t.Rolle, &t.Modules); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"tenant": t, "user": map[string]string{"id": se.UserID, "name": se.UserName, "rolle": se.Rolle, "email": email}})
}

// setModules schaltet Module für den Mandanten an oder ab. Daten bleiben beim Abschalten erhalten.
func (s *Server) setModules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Modules []string `json:"modules"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	mods := []string{}
	for _, m := range Modules { // feste Reihenfolge, keine Duplikate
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
	if err := s.checkModules(r.Context(), sess(r.Context()).TenantID, mods); err != nil {
		writeErr(w, err)
		return
	}
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var before []string
		if err := tx.QueryRow(r.Context(), `SELECT modules FROM tenants WHERE id = $1 FOR UPDATE`, sess(r.Context()).TenantID).Scan(&before); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE tenants SET modules = $2 WHERE id = $1`, sess(r.Context()).TenantID, mods); err != nil {
			return err
		}
		for _, m := range Modules {
			was, is := slices.Contains(before, m), slices.Contains(mods, m)
			if was != is {
				aktion := "hat ein Modul abgeschaltet"
				if is {
					aktion = "hat ein Modul freigeschaltet"
				}
				if err := s.logAudit(r.Context(), tx, aktion, moduleLabel[m], false); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	go s.syncSubscription(context.WithoutCancel(r.Context()), sess(r.Context()).TenantID)
	writeJSON(w, 200, map[string]any{"modules": mods})
}

// endSession meldet ab. Bei WorkOS beendet der Client die Sitzung selbst (AuthKit signOut).
func (s *Server) endSession(w http.ResponseWriter, r *http.Request) {
	if _, err := s.db.Exec(r.Context(), `DELETE FROM sessions WHERE token = $1`, sess(r.Context()).Token); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// Janitor löscht abgelaufene Sitzungen.
func (s *Server) Janitor(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if _, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`); err != nil {
			slog.Error("janitor", "err", err)
		}
		s.cleanWebSessions(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

type seedTenant struct {
	ID, Token, Name, Kurz, Rolle string
	Modules                      []string
}

// SeedTenants sind die Beispielfirmen. Alle Namen sind erfunden.
var SeedTenants = []seedTenant{
	{"00000000-0000-0000-0000-00000000000a", "dev-a", "Mustermann Steuerungstechnik GmbH", "MS", "Hersteller",
		[]string{"produkte", "lieferanten", "ki"}},
	{"00000000-0000-0000-0000-00000000000b", "dev-b", "Stadtwerke Beispielstadt", "SB", "Betreiber · KRITIS",
		[]string{"infrastruktur", "lieferanten", "ki"}},
	{"00000000-0000-0000-0000-00000000000c", "dev-c", "Codewerk Nord GmbH", "CN", "Software-Dienstleister",
		[]string{"kundenprojekte", "lieferanten", "ki"}},
	{"00000000-0000-0000-0000-00000000000d", "dev-d", "Nordstern Anlagenbau AG", "NA", "Hersteller · Betreiber",
		[]string{"produkte", "infrastruktur", "lieferanten", "ki"}},
}

// Seed legt die Beispielfirmen an und füllt sie mit frischen Beispieldaten ihrer Module (seed_tenant).
// Freigeschaltete Module werden dabei auf den Ausgangszustand zurückgesetzt.
func (s *Server) Seed(ctx context.Context) error {
	var tokens []string
	for _, t := range SeedTenants {
		err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO tenants (id, name, kurz, rolle, modules) VALUES ($1,$2,$3,$4,$5)
				ON CONFLICT (id) DO UPDATE SET name = excluded.name, kurz = excluded.kurz, rolle = excluded.rolle, modules = excluded.modules`,
				t.ID, t.Name, t.Kurz, t.Rolle, t.Modules); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT seed_tenant($1, $2::text[])`, t.ID, t.Modules); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT seed_policy_rules($1)`, t.ID); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO sessions (token, tenant_id, user_name, expires_at) VALUES ($1,$2,'Jonas Brandt', now() + interval '10 years')
				ON CONFLICT (token) DO NOTHING`, t.Token, t.ID)
			return err
		})
		if err != nil {
			return err
		}
		tokens = append(tokens, t.Token+" ("+t.Name+")")
	}
	slog.Info("Beispieldaten angelegt", "tokens", strings.Join(tokens, ", "))
	return nil
}
