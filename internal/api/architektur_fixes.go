package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// KI-Fixes für Architektur-Befunde (Modul KI, ab Team). Wie bei den Fix-PRs für Pakete speichert Secupipe nur
// den Auftrag; die Pipeline des Kunden (secupipe-archfix im Image secupipe-autofix) holt ihn ab, ein KI-Agent
// setzt die Empfehlung im Repository um, prüft Build und Tests und öffnet einen Pull Request. Gemergt wird nie
// automatisch. Ist der Befund nicht im Repository zu beheben (z. B. Datensicherung auf dem Server), meldet der
// Agent »nicht_moeglich« mit Begründung.
//
// Aufträge entstehen von Hand in der App (POST /v1/architektur/fix) oder automatisch in der Pipeline für alle
// offenen, nicht hingenommenen Befunde ab einem Schweregrad (POST /v1/ci/architektur/fixes/auto).

const archFixCols = `id, repo, schluessel, befund, status, pr_url AS "prUrl", log, erstellt_von AS "erstelltVon",
	created_at AS erstellt, updated_at AS aktualisiert`

// letzterBefund sucht einen Befund im letzten Lauf des Repositorys.
func (s *Server) letzterBefund(r *http.Request, tx pgx.Tx, repo, schluessel string) (*archBefund, error) {
	var raw []byte
	err := tx.QueryRow(r.Context(), `SELECT befunde FROM architektur_laeufe WHERE tenant_id = $1 AND repo = $2
		ORDER BY erstellt DESC LIMIT 1`, sess(r.Context()).TenantID, repo).Scan(&raw)
	if err == pgx.ErrNoRows {
		return nil, &HTTPError{404, "Für dieses Repository gibt es noch kein Architektur-Review"}
	}
	if err != nil {
		return nil, err
	}
	var befunde []archBefund
	if err := json.Unmarshal(raw, &befunde); err != nil {
		return nil, err
	}
	for i := range befunde {
		if befunde[i].key() == schluessel {
			return &befunde[i], nil
		}
	}
	return nil, &HTTPError{404, "Befund nicht im letzten Architektur-Review dieses Repositorys"}
}

// requestArchFix legt einen Auftrag an; gibt es schon einen offenen, bleibt es bei diesem.
//
//	POST /v1/architektur/fix {"repo": "acme/shop-api", "schluessel": "sicherheit/api-ohne-ratenbegrenzung"}
func (s *Server) requestArchFix(w http.ResponseWriter, r *http.Request) {
	if err := s.requireKI(r); err != nil {
		writeErr(w, err)
		return
	}
	var req struct{ Repo, Schluessel string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	repo, schluessel := clean(req.Repo, 200), strings.ToLower(strings.TrimSpace(req.Schluessel))
	if repo == "" || schluessel == "" {
		writeErr(w, &HTTPError{400, "repo und schluessel sind nötig"})
		return
	}
	se := sess(r.Context())
	var body []byte
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		b, err := s.letzterBefund(r, tx, repo, schluessel)
		if err != nil {
			return err
		}
		snap, _ := json.Marshal(b)
		tag, err := tx.Exec(r.Context(), `INSERT INTO architektur_fixes (tenant_id, repo, schluessel, befund, erstellt_von)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, repo, schluessel) WHERE status IN ('offen', 'laeuft') DO NOTHING`,
			se.TenantID, repo, schluessel, snap, se.UserName)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			if err := s.logAudit(r.Context(), tx, "KI-Fix für Architektur-Befund angefordert", clean(repo+" · "+b.Titel, 500), false); err != nil {
				return err
			}
		}
		return tx.QueryRow(r.Context(), `SELECT row_to_json(x)::text FROM (SELECT `+archFixCols+` FROM architektur_fixes
			WHERE tenant_id = $1 AND repo = $2 AND schluessel = $3 ORDER BY created_at DESC LIMIT 1) x`, se.TenantID, repo, schluessel).Scan(&body)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// listArchFixes gibt je Repository und Befund den neuesten Auftrag.
//
//	GET /v1/architektur/fixes
func (s *Server) listArchFixes(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT DISTINCT ON (repo, schluessel) `+archFixCols+` FROM architektur_fixes
		WHERE tenant_id = $1 ORDER BY repo, schluessel, created_at DESC`)
}

// claimArchFixes gibt der Pipeline die offenen Aufträge ihres Repositorys und markiert sie als »läuft«.
// Aufträge, die seit zwei Stunden laufen (abgebrochener Lauf), werden erneut vergeben.
//
//	POST /v1/ci/architektur/fixes/claim?repo=acme/shop-api&max=3
func (s *Server) claimArchFixes(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err == nil {
		err = s.requireKI(r)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	max := 10
	if n, err := strconv.Atoi(r.URL.Query().Get("max")); err == nil && n > 0 && n < max {
		max = n
	}
	// die schwersten zuerst; was über max hinausgeht, bleibt offen für den nächsten Lauf
	var body []byte
	err = s.db.QueryRow(r.Context(), `WITH dran AS (
			SELECT id FROM architektur_fixes
			WHERE tenant_id = $1 AND repo = $2 AND (status = 'offen' OR (status = 'laeuft' AND updated_at < now() - interval '2 hours'))
			ORDER BY CASE befund ->> 'schwere' WHEN 'kritisch' THEN 0 WHEN 'hoch' THEN 1 WHEN 'mittel' THEN 2 ELSE 3 END, created_at
			LIMIT $3 FOR UPDATE SKIP LOCKED),
		x AS (
			UPDATE architektur_fixes f SET status = 'laeuft', updated_at = now() FROM dran WHERE f.id = dran.id
			RETURNING f.id, f.schluessel, f.befund, f.created_at)
		SELECT coalesce(json_agg(json_build_object('id', id, 'schluessel', schluessel, 'befund', befund)
			ORDER BY CASE befund ->> 'schwere' WHEN 'kritisch' THEN 0 WHEN 'hoch' THEN 1 WHEN 'mittel' THEN 2 ELSE 3 END, created_at), '[]')::text FROM x`,
		sess(r.Context()).TenantID, repo, max).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// autoArchFixes legt Aufträge für alle offenen Befunde des letzten Laufs ab einem Schweregrad an: nicht für
// hingenommene, nicht für Befunde mit offenem oder laufendem Auftrag oder offenem PR, und nicht erneut für
// Befunde, die der Agent als »nicht im Repository möglich« gemeldet hat.
//
//	POST /v1/ci/architektur/fixes/auto?repo=acme/shop-api&ab=hoch
func (s *Server) autoArchFixes(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err == nil {
		err = s.requireKI(r)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	ab := failOnParam(r.URL.Query().Get("ab"))
	if ab == "" {
		writeErr(w, &HTTPError{400, "ab: kritisch, hoch, mittel oder niedrig"})
		return
	}
	se := sess(r.Context())
	angelegt := 0
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		angelegt = 0
		var raw []byte
		err := tx.QueryRow(r.Context(), `SELECT befunde FROM architektur_laeufe WHERE tenant_id = $1 AND repo = $2
			ORDER BY erstellt DESC LIMIT 1`, se.TenantID, repo).Scan(&raw)
		if err == pgx.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		var befunde []archBefund
		if err := json.Unmarshal(raw, &befunde); err != nil {
			return err
		}
		for _, b := range befunde {
			if schwereRang[b.Schwere] < schwereRang[ab] {
				continue
			}
			snap, _ := json.Marshal(b)
			tag, err := tx.Exec(r.Context(), `INSERT INTO architektur_fixes (tenant_id, repo, schluessel, befund, erstellt_von)
				SELECT $1, $2, $3, $4, $5
				WHERE NOT EXISTS (SELECT 1 FROM architektur_hingenommen WHERE tenant_id = $1 AND repo = $2 AND schluessel = $3)
				  AND NOT EXISTS (SELECT 1 FROM architektur_fixes WHERE tenant_id = $1 AND repo = $2 AND schluessel = $3
				                  AND status IN ('offen', 'laeuft', 'pr_offen', 'nicht_moeglich'))
				ON CONFLICT DO NOTHING`, se.TenantID, repo, b.key(), snap, "Automatik ab "+ab)
			if err != nil {
				return err
			}
			angelegt += int(tag.RowsAffected())
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]int{"angelegt": angelegt})
}

// reportArchFix nimmt das Ergebnis eines Auftrags entgegen.
//
//	PUT /v1/ci/architektur/fixes/{id} {"status": "pr_offen", "prUrl": "https://…", "log": "…"}
//	status: pr_offen (mit https-Link), fehlgeschlagen, nicht_moeglich (Begründung im log)
func (s *Server) reportArchFix(w http.ResponseWriter, r *http.Request) {
	if err := s.requireKI(r); err != nil {
		writeErr(w, err)
		return
	}
	var req struct{ Status, PrUrl, Log string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	var pr *string
	switch req.Status {
	case "pr_offen":
		u := httpsURL(req.PrUrl)
		if u == "" {
			writeErr(w, &HTTPError{400, "prUrl: https-Link zum Pull Request nötig"})
			return
		}
		pr = &u
	case "fehlgeschlagen", "nicht_moeglich":
	default:
		writeErr(w, &HTTPError{400, "status: pr_offen, fehlgeschlagen oder nicht_moeglich"})
		return
	}
	log := req.Log
	if len(log) > 8000 {
		log = log[len(log)-8000:]
	}
	tag, err := s.db.Exec(r.Context(), `UPDATE architektur_fixes SET status = $3, pr_url = $4, log = $5, updated_at = now()
		WHERE tenant_id = $1 AND id::text = $2 AND status = 'laeuft'`,
		sess(r.Context()).TenantID, chi.URLParam(r, "id"), req.Status, pr, opt(strings.ToValidUTF8(log, "")))
	if err != nil {
		writeErr(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, &HTTPError{404, "Kein laufender Auftrag mit dieser Kennung"})
		return
	}
	w.WriteHeader(204)
}
