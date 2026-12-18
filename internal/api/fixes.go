package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// Fix-Aufträge (»Fix-PR erstellen«). Secupipe sieht keinen Quellcode: Ein Auftrag nennt nur Paket,
// anfällige und gefixte Version. Die Pipeline des Kunden (Vorlage secupipe-autofix) holt offene Aufträge
// mit ihrem Pipeline-Token ab, hebt die Version an, lässt Build und Tests laufen, lässt bei Fehlern
// optional einen KI-Agenten auf dem eigenen Runner den Code anpassen und öffnet einen Pull Request.
// Gemergt wird nie automatisch.

// fixCols sind die Felder eines Auftrags für App und Pipeline; j = fix_jobs, f = findings.
const fixCols = `j.id::text AS id, j.finding_id AS "findingId", j.repo, j.purl, j.komponente, j.version,
	j.fix_version AS "fixVersion", j.ki, j.status, j.art, j.pr_url AS "prUrl", f.cve, f.titel, f.schwere,
	j.erstellt_von AS "erstelltVon", j.created_at AS erstellt, j.updated_at AS aktualisiert`

// offen: Befunde, für die ein Fix noch sinnvoll ist
const fixOffen = `f.vex IN ('in_pruefung', 'betroffen') AND f.fix_version IS NOT NULL AND f.fix_version <> ''`

// fixRepos: Pipelines (Repositories), deren neueste SBOM eines Assets den Befund noch enthält.
// Befunde nennen Assets als »Asset Version«; ältere Versionen zählen nicht.
const fixRepos = `SELECT DISTINCT n.pipeline FROM (
		SELECT DISTINCT ON (s.asset) s.asset, s.version, s.pipeline FROM sboms s
		WHERE s.tenant_id = f.tenant_id ORDER BY s.asset, s.erstellt DESC
	) n WHERE n.asset || ' ' || n.version = ANY(f.assets) AND coalesce(n.pipeline, '') <> ''`

// hatKI sagt, ob die Firma das Modul KI gebucht hat; nur dann darf der Agent Code anpassen.
func (s *Server) hatKI(r *http.Request) (bool, error) {
	p, err := s.plan(r.Context(), sess(r.Context()).TenantID)
	if err != nil {
		return false, err
	}
	for _, m := range p.Modules {
		if m == "ki" {
			return true, nil
		}
	}
	return false, nil
}

// requestFix legt für einen Befund je Repository einen Auftrag an.
//
//	POST /v1/findings/{id}/fix
func (s *Server) requestFix(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	id := chi.URLParam(r, "id")
	ki, err := s.hatKI(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var cve string
	var fix *string
	var offen bool
	err = s.db.QueryRow(r.Context(), `SELECT f.cve, f.fix_version, `+fixOffen+` FROM findings f WHERE f.tenant_id = $1 AND f.id = $2`,
		se.TenantID, id).Scan(&cve, &fix, &offen)
	if err != nil {
		writeErr(w, err)
		return
	}
	if fix == nil || *fix == "" {
		writeErr(w, &HTTPError{409, "Für diese Schwachstelle gibt es noch keine gefixte Version."})
		return
	}
	if !offen {
		writeErr(w, &HTTPError{409, "Der Befund ist bereits bewertet (nicht betroffen oder behoben)."})
		return
	}
	var n int
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var repos int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM findings f, LATERAL (`+fixRepos+`) p
			WHERE f.tenant_id = $1 AND f.id = $2`, se.TenantID, id).Scan(&repos); err != nil {
			return err
		}
		if repos == 0 {
			return &HTTPError{409, "Keine Pipeline bekannt: Die SBOM der betroffenen Assets muss aus einer Pipeline mit Repository-Angabe (pipeline=…) kommen."}
		}
		tag, err := tx.Exec(r.Context(), `
			INSERT INTO fix_jobs (tenant_id, finding_id, repo, purl, komponente, version, fix_version, ki, erstellt_von)
			SELECT f.tenant_id, f.id, p.pipeline, f.purl, f.komponente, f.version, f.fix_version, $3, $4
			FROM findings f, LATERAL (`+fixRepos+`) p
			WHERE f.tenant_id = $1 AND f.id = $2
			ON CONFLICT DO NOTHING`, se.TenantID, id, ki, se.UserName)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		if n == 0 {
			return nil
		}
		return s.logAudit(r.Context(), tx, "hat einen Fix-PR angefordert", cve+" → "+*fix, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.list(w, r, `SELECT `+fixCols+` FROM fix_jobs j JOIN findings f ON f.tenant_id = j.tenant_id AND f.id = j.finding_id
		WHERE j.tenant_id = $1 AND j.finding_id = $2 ORDER BY j.created_at DESC`, id)
}

// listFixes zeigt die Aufträge zu einem Befund.
//
//	GET /v1/findings/{id}/fixes
func (s *Server) listFixes(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT `+fixCols+`, j.log FROM fix_jobs j JOIN findings f ON f.tenant_id = j.tenant_id AND f.id = j.finding_id
		WHERE j.tenant_id = $1 AND j.finding_id = $2 ORDER BY j.created_at DESC LIMIT 20`, chi.URLParam(r, "id"))
}

func repoParam(r *http.Request) (string, error) {
	repo := clean(r.URL.Query().Get("repo"), 200)
	if repo == "" {
		return "", &HTTPError{400, "Parameter repo fehlt, z. B. repo=acme/shop"}
	}
	return repo, nil
}

// claimFixes gibt der Pipeline die offenen Aufträge ihres Repositorys und markiert sie als »läuft«.
// Aufträge, die seit zwei Stunden laufen (abgebrochener Lauf), werden erneut vergeben.
//
//	POST /v1/ci/fixes/claim?repo=acme/shop
func (s *Server) claimFixes(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	// eigene Abfrage statt s.list: ein WITH mit UPDATE muss ganz oben stehen
	var body []byte
	err = s.db.QueryRow(r.Context(), `
		WITH c AS (
			UPDATE fix_jobs j SET status = 'laeuft', updated_at = now()
			FROM findings f
			WHERE j.tenant_id = $1 AND j.repo = $2 AND f.tenant_id = j.tenant_id AND f.id = j.finding_id AND `+fixOffen+`
			  AND (j.status = 'offen' OR (j.status = 'laeuft' AND j.updated_at < now() - interval '2 hours'))
			RETURNING j.*
		)
		SELECT coalesce(json_agg(x ORDER BY x.komponente, x.erstellt), '[]')::text FROM (
			SELECT `+fixCols+`, t.fix_modus AS modus, ('ki' = ANY(t.modules) AND t.fix_modus <> 'update') AS "kiErlaubt",
			       f.beschreibung, f.quelle
			FROM c j JOIN findings f ON f.tenant_id = j.tenant_id AND f.id = j.finding_id JOIN tenants t ON t.id = j.tenant_id
		) x`, sess(r.Context()).TenantID, repo).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// autoFixes legt Aufträge für alle offenen Befunde ab einem Schweregrad an, die das Repository betreffen
// (Pipeline-Eingabe auto: hoch). Befunde mit offenem PR, laufendem Auftrag oder offenem KI-Vorschlag werden übersprungen.
//
//	POST /v1/ci/fixes/auto?repo=acme/shop&ab=hoch
func (s *Server) autoFixes(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	ab := strings.ToLower(r.URL.Query().Get("ab"))
	if _, ok := schwereRang[ab]; !ok {
		writeErr(w, &HTTPError{400, "ab muss kritisch, hoch, mittel oder niedrig sein"})
		return
	}
	ki, err := s.hatKI(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	se := sess(r.Context())
	schweren := []string{}
	for k, v := range schwereRang {
		if v >= schwereRang[ab] {
			schweren = append(schweren, k)
		}
	}
	var n int64
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `
			INSERT INTO fix_jobs (tenant_id, finding_id, repo, purl, komponente, version, fix_version, ki, erstellt_von)
			SELECT f.tenant_id, f.id, $2, f.purl, f.komponente, f.version, f.fix_version, $4, $5
			FROM findings f
			WHERE f.tenant_id = $1 AND `+fixOffen+` AND f.schwere = ANY($3)
			  AND $2 IN (`+fixRepos+`)
			  AND NOT EXISTS (SELECT 1 FROM fix_jobs o WHERE o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.repo = $2
			                  AND o.status IN ('offen', 'laeuft', 'pr_offen', 'vex'))
			  -- offener KI-Vorschlag: erst freigeben oder verwerfen, sonst zahlt jeder Lauf den Agenten erneut
			  AND f.ki IS NULL
			ON CONFLICT DO NOTHING`, se.TenantID, repo, schweren, ki, se.UserName)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		if n == 0 {
			return nil
		}
		return s.logAudit(r.Context(), tx, "hat automatisch Fix-PRs angefordert", repo, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]int64{"angelegt": n})
}

// reportFix: Die Pipeline meldet das Ergebnis eines Auftrags.
//
//	PUT /v1/ci/fixes/{id}   {"status": "pr_offen" | "fehlgeschlagen" | "vex", "art": "update" | "ki", "prUrl": "…", "log": "…",
//	                         "vex": {"justification": "…", "begruendung": "…", "konfidenz": 0.8}}
//
// status vex: Der KI-Agent hält das Produkt für nicht betroffen. Secupipe legt das als KI-Vorschlag am Befund ab;
// gültig wird er erst, wenn ein Mensch ihn freigibt.
func (s *Server) reportFix(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Status string `json:"status"`
		Art    string `json:"art"`
		PrURL  string `json:"prUrl"`
		Log    string `json:"log"`
		Vex    *struct {
			Justification string  `json:"justification"`
			Begruendung   string  `json:"begruendung"`
			Konfidenz     float64 `json:"konfidenz"`
		} `json:"vex"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if req.Status != "pr_offen" && req.Status != "fehlgeschlagen" && req.Status != "vex" {
		writeErr(w, &HTTPError{400, "status muss pr_offen, fehlgeschlagen oder vex sein"})
		return
	}
	if req.Art != "" && req.Art != "update" && req.Art != "ki" {
		writeErr(w, &HTTPError{400, "art muss update oder ki sein"})
		return
	}
	pr := httpsURL(req.PrURL)
	if req.Status == "pr_offen" && pr == "" {
		writeErr(w, &HTTPError{400, "prUrl (https) fehlt"})
		return
	}
	var vex []byte
	if req.Status == "vex" {
		if req.Vex == nil || !justifications[req.Vex.Justification] || clean(req.Vex.Begruendung, 4000) == "" {
			writeErr(w, &HTTPError{400, "vex braucht justification (CISA) und begruendung"})
			return
		}
		k := min(max(req.Vex.Konfidenz, 0), 1)
		vex, _ = json.Marshal(map[string]any{"status": "nicht_betroffen", "justification": req.Vex.Justification,
			"begruendung": clean(req.Vex.Begruendung, 4000), "konfidenz": k})
		req.Art = "ki"
	}
	// Protokoll: nur das Ende, ohne Steuerzeichen
	log := clean(req.Log, 20000)
	if r := []rune(log); len(r) > 4000 {
		log = "…" + string(r[len(r)-4000:])
	}
	se := sess(r.Context())
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var cve, komp, fix, fid, repo string
		if err := tx.QueryRow(r.Context(), `
			UPDATE fix_jobs j SET status = $3, art = $4, pr_url = $5, log = $6, updated_at = now()
			FROM findings f
			WHERE j.tenant_id = $1 AND j.id::text = $2 AND j.status = 'laeuft' AND f.tenant_id = j.tenant_id AND f.id = j.finding_id
			RETURNING f.cve, j.komponente, j.fix_version, f.id, j.repo`,
			se.TenantID, chi.URLParam(r, "id"), req.Status, opt(req.Art), opt(pr), opt(log)).Scan(&cve, &komp, &fix, &fid, &repo); err != nil {
			return err
		}
		aktion := "hat einen Fix-PR geöffnet"
		switch req.Status {
		case "fehlgeschlagen":
			aktion = "konnte keinen Fix erstellen"
		case "vex":
			aktion = "KI-Agent: schlägt »nicht betroffen« vor"
			// Vorschlag am Befund, nur solange er offen ist; Quelle ist das Repository
			if _, err := tx.Exec(r.Context(), `
				UPDATE findings SET ki = $3::jsonb || jsonb_build_object('quellen', jsonb_build_array('KI-Agent (Secupipe Autofix) im Repository ' || $4::text))
				WHERE tenant_id = $1 AND id = $2 AND vex IN ('in_pruefung', 'betroffen')`, se.TenantID, fid, string(vex), repo); err != nil {
				return err
			}
		}
		return s.logAudit(r.Context(), tx, aktion, cve+" · "+komp+" "+fix, req.Art == "ki")
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// Fix-Modus in den Einstellungen
var fixModi = map[string]bool{"update": true, "update_ki": true, "agent": true}

// getFixModus: GET /v1/einstellungen/fix → {"modus": "update_ki"}
func (s *Server) getFixModus(w http.ResponseWriter, r *http.Request) {
	s.one(w, r, `SELECT fix_modus AS modus FROM tenants WHERE id = $1`)
}

// putFixModus: PUT /v1/einstellungen/fix {"modus": "agent"} (nur Administratoren). Die KI-Stufen brauchen das Modul KI.
func (s *Server) putFixModus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Modus string `json:"modus"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if !fixModi[req.Modus] {
		writeErr(w, &HTTPError{400, "modus muss update, update_ki oder agent sein"})
		return
	}
	if req.Modus != "update" {
		ki, err := s.hatKI(r)
		if err != nil {
			writeErr(w, err)
			return
		}
		if !ki {
			writeErr(w, &HTTPError{409, "Der KI-Agent braucht das Modul KI."})
			return
		}
	}
	label := map[string]string{"update": "nur Versions-Update", "update_ki": "Update, KI bei Fehlern", "agent": "KI-Agent zuerst"}[req.Modus]
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE tenants SET fix_modus = $2 WHERE id = $1`, sess(r.Context()).TenantID, req.Modus); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat den Fix-Modus geändert", label, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"modus": req.Modus})
}
