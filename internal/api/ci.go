package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// Pipeline-Tokens: CI/CD-Systeme laden damit SBOMs hoch, ohne Benutzeranmeldung.
// Ein Token gehört zu genau einer Firma und gilt nur für /v1/ci/… (SBOM-Upload, Fix-Aufträge).

const ciTokenPrefix = "sp_"

// requireCIToken prüft ein Pipeline-Token und setzt eine Sitzung »Pipeline · Name« für die Firma.
func (s *Server) requireCIToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !strings.HasPrefix(token, ciTokenPrefix) {
			writeErr(w, &HTTPError{401, "Pipeline-Token fehlt (Authorization: Bearer sp_…)"})
			return
		}
		var se session
		var id, name string
		err := s.db.QueryRow(r.Context(), `
			UPDATE ci_tokens SET last_used_at = now()
			WHERE token_hash = $1 AND revoked_at IS NULL
			RETURNING id::text, tenant_id::text, name`, hashToken(token)).Scan(&id, &se.TenantID, &name)
		if errors.Is(err, pgx.ErrNoRows) {
			writeErr(w, &HTTPError{401, "Pipeline-Token ungültig oder widerrufen"})
			return
		}
		if err != nil {
			writeErr(w, err)
			return
		}
		se.UserID, se.UserName, se.Rolle = "token:"+id, "Pipeline · "+name, "mitglied"
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, se)))
	})
}

func (s *Server) listCITokens(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, name, prefix, created_at AS "erstellt", last_used_at AS "zuletztGenutzt"
		FROM ci_tokens WHERE tenant_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC`)
}

func (s *Server) createCIToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	name := clean(req.Name, 80)
	if name == "" {
		writeErr(w, &HTTPError{400, "Bitte einen Namen angeben, z. B. »GitHub Actions«."})
		return
	}
	se := sess(r.Context())
	if err := s.checkFree(r.Context(), se.TenantID, "pipeline"); err != nil {
		writeErr(w, err)
		return
	}
	token := ciTokenPrefix + randomToken()[:40]
	var id string
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM ci_tokens WHERE tenant_id = $1 AND revoked_at IS NULL`, se.TenantID).Scan(&n); err != nil {
			return err
		}
		if n >= 50 {
			return &HTTPError{409, "Höchstens 50 aktive Pipeline-Tokens je Firma"}
		}
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO ci_tokens (tenant_id, name, token_hash, prefix, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING id::text`,
			se.TenantID, name, hashToken(token), token[:9], se.UserID).Scan(&id); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat ein Pipeline-Token angelegt", name, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	// Der Klartext wird nur dieses eine Mal ausgeliefert
	writeJSON(w, 201, map[string]string{"id": id, "name": name, "token": token})
}

func (s *Server) revokeCIToken(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(r.Context(), `
			UPDATE ci_tokens SET revoked_at = now() WHERE tenant_id = $1 AND id::text = $2 AND revoked_at IS NULL RETURNING name`,
			sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&name); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat ein Pipeline-Token widerrufen", name, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

var schwereRang = map[string]int{"niedrig": 1, "mittel": 2, "hoch": 3, "kritisch": 4}

// offeneBefunde zählt offene Befunde (in Prüfung oder betroffen) eines Assets nach Schweregrad.
func (s *Server) offeneBefunde(ctx context.Context, tenantID, label string) (map[string]int, error) {
	out := map[string]int{"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}
	rows, err := s.db.Query(ctx, `SELECT schwere, count(*) FROM findings
		WHERE tenant_id = $1 AND $2 = ANY(assets) AND vex IN ('in_pruefung', 'betroffen') GROUP BY schwere`, tenantID, label)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// gate prüft, ob offene Befunde ab dem Schweregrad failOn vorliegen.
func gate(offen map[string]int, failOn string) (bestanden bool, grund string) {
	min, ok := schwereRang[failOn]
	if !ok {
		return true, ""
	}
	n := 0
	for k, c := range offen {
		if schwereRang[k] >= min {
			n += c
		}
	}
	if n == 0 {
		return true, ""
	}
	return false, failOn
}
