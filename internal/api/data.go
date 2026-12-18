package api

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// list führt eine Abfrage aus, deren Spalten bereits die JSON-Feldnamen des Frontends tragen,
// und schreibt das Ergebnis als JSON-Array. $1 ist immer der Mandant.
func (s *Server) list(w http.ResponseWriter, r *http.Request, query string, args ...any) {
	var body []byte
	q := `SELECT coalesce(json_agg(x), '[]')::text FROM (` + query + `) x`
	if err := s.db.QueryRow(r.Context(), q, append([]any{sess(r.Context()).TenantID}, args...)...).Scan(&body); err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

func (s *Server) one(w http.ResponseWriter, r *http.Request, query string, args ...any) {
	var body []byte
	q := `SELECT row_to_json(x)::text FROM (` + query + `) x`
	if err := s.db.QueryRow(r.Context(), q, append([]any{sess(r.Context()).TenantID}, args...)...).Scan(&body); err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

func (s *Server) logAudit(ctx context.Context, tx pgx.Tx, aktion, objekt string, ki bool) error {
	se := sess(ctx)
	_, err := tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, ki) VALUES ($1,$2,$3,$4,$5)`, se.TenantID, se.UserName, aktion, objekt, ki)
	return err
}

// ---------- Befunde ----------

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `
		SELECT `+findingCols+` FROM findings WHERE tenant_id = $1 ORDER BY frist`)
}

// auditName benennt einen Befund im Protokoll: Paket-Befunde mit ihrer CVE, Code-Befunde zusätzlich mit
// ihrer Nummer, weil dieselbe CWE an mehreren Stellen vorkommt.
const auditName = `CASE WHEN art = 'code' THEN id || ' ' || cve ELSE cve END`

var vexLabel = map[string]string{"in_pruefung": "in Prüfung", "betroffen": "betroffen", "nicht_betroffen": "nicht betroffen", "behoben": "behoben"}
var justifications = map[string]bool{
	"component_not_present": true, "vulnerable_code_not_present": true, "vulnerable_code_not_in_execute_path": true,
	"vulnerable_code_cannot_be_controlled_by_adversary": true, "inline_mitigations_already_exist": true,
}

type vexRequest struct {
	Status        string  `json:"status"`
	Justification *string `json:"justification"`
	Begruendung   string  `json:"begruendung"`
	ViaKI         bool    `json:"viaKi"`
}

func (s *Server) setVex(w http.ResponseWriter, r *http.Request) {
	var req vexRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if _, ok := vexLabel[req.Status]; !ok {
		writeErr(w, &HTTPError{400, "unbekannter VEX-Status"})
		return
	}
	if req.Status == "nicht_betroffen" && (req.Justification == nil || !justifications[*req.Justification]) {
		writeErr(w, &HTTPError{400, "für »nicht betroffen« ist eine Begründung nach CISA nötig"})
		return
	}
	if req.Status != "nicht_betroffen" {
		req.Justification = nil
	}
	if clean(req.Begruendung, 4000) == "" {
		writeErr(w, &HTTPError{400, "Erläuterung für Prüfer fehlt"})
		return
	}
	id := chi.URLParam(r, "id")
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var cve string
		if err := tx.QueryRow(r.Context(), `
			UPDATE findings SET vex = $3, justification = $4, vex_begruendung = $5, ki = NULL
			WHERE tenant_id = $1 AND id = $2 RETURNING `+auditName,
			sess(r.Context()).TenantID, id, req.Status, req.Justification, clean(req.Begruendung, 4000)).Scan(&cve); err != nil {
			return err
		}
		aktion := "hat eine VEX-Bewertung freigegeben für"
		if req.ViaKI {
			aktion = "hat den KI-Vorschlag freigegeben für"
		}
		return s.logAudit(r.Context(), tx, aktion, cve+" · "+vexLabel[req.Status], false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	// eine Bewertung ändert, welche Befunde als offen zählen
	s.evalTenant(r.Context(), sess(r.Context()).TenantID)
	w.WriteHeader(204)
}

func (s *Server) dismissAI(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var cve string
		if err := tx.QueryRow(r.Context(), `UPDATE findings SET ki = NULL WHERE tenant_id = $1 AND id = $2 RETURNING `+auditName,
			sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&cve); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat den KI-Vorschlag verworfen für", cve, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// ---------- Meldungen ----------

func (s *Server) listReports(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, regelwerk, anlass, cve, produkt, erkannt, empfaenger, stufen, entwurf
		FROM reports WHERE tenant_id = $1 ORDER BY erkannt DESC`)
}

func (s *Server) saveDraft(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	tag, err := s.db.Exec(r.Context(), `UPDATE reports SET entwurf = $3 WHERE tenant_id = $1 AND id = $2`,
		sess(r.Context()).TenantID, chi.URLParam(r, "id"), clean(req.Text, 20000))
	if err == nil && tag.RowsAffected() == 0 {
		err = pgx.ErrNoRows
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// sendStage markiert eine Meldestufe als übermittelt und aktiviert die nächste.
// Es wird nichts an Behörden gesendet; die Anbindung der Meldeplattformen fehlt noch.
func (s *Server) sendStage(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(chi.URLParam(r, "n"))
	if err != nil || n < 0 || n > 2 {
		writeErr(w, &HTTPError{400, "ungültige Stufe"})
		return
	}
	id := chi.URLParam(r, "id")
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var status, typ, empfaenger, regelwerk string
		if err := tx.QueryRow(r.Context(), `SELECT stufen->($3::int)->>'status', stufen->($3::int)->>'typ', empfaenger, regelwerk
			FROM reports WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, sess(r.Context()).TenantID, id, n).Scan(&status, &typ, &empfaenger, &regelwerk); err != nil {
			return err
		}
		if status != "aktiv" {
			return &HTTPError{409, "Diese Stufe ist nicht fällig"}
		}
		if _, err := tx.Exec(r.Context(), `
			UPDATE reports SET entwurf = NULL, stufen = (
				SELECT jsonb_agg(CASE
					WHEN i - 1 = $3::int THEN e || jsonb_build_object('status', 'erledigt', 'gesendet', now())
					WHEN i - 1 = $3::int + 1 AND e->>'status' = 'ausstehend' THEN e || '{"status":"aktiv"}'
					ELSE e END ORDER BY i)
				FROM jsonb_array_elements(stufen) WITH ORDINALITY x(e, i))
			WHERE tenant_id = $1 AND id = $2`, sess(r.Context()).TenantID, id, n); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO evidence (tenant_id, id, titel, typ, framework, quelle) VALUES ($1,$2,$3,'Dokument',$4,'Secupipe')`,
			sess(r.Context()).TenantID, fmt.Sprintf("%s-%d", id, n+1), id+" "+typ, regelwerk); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat die "+typ+" übermittelt für", id+" · "+empfaenger, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// ---------- Bestand ----------

func (s *Server) listProducts(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, name, beschreibung, klasse, support_bis AS "supportBis", versionen, dokumentation
		FROM products WHERE tenant_id = $1 ORDER BY name`)
}

func (s *Server) listInfra(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, name, typ, umgebung, standort, system, pakete, offene, kritisch,
		patch_alter_tage AS "patchAlterTage", cis, erreichbar, bausteine
		FROM infra_assets WHERE tenant_id = $1 ORDER BY umgebung, name`)
}

const sbomCols = `id, asset, version, format, erstellt, quelle, signiert, vollstaendigkeit, komponenten, abgeglichen, pipeline, commit, ref, commit_url AS "commitUrl", run_url AS "runUrl", basis, kernel, hinweise, laufend`

func (s *Server) listSboms(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT `+sbomCols+` FROM sboms WHERE tenant_id = $1 ORDER BY erstellt DESC`)
}

func (s *Server) getSbom(w http.ResponseWriter, r *http.Request) {
	s.one(w, r, `SELECT `+sbomCols+` FROM sboms WHERE tenant_id = $1 AND id = $2`, chi.URLParam(r, "id"))
}

func (s *Server) listRequirements(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, framework, gruppe, titel, referenz, nachweise, status, automatisch
		FROM requirements WHERE tenant_id = $1 ORDER BY sort`)
}

// ---------- Policies ----------

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, name, regel, geltung, modus, aktiv, verstoesse, bedingungen, verknuepfung, assets, geprueft,
		bedingungen <> '[]' AS automatisch FROM policies WHERE tenant_id = $1 ORDER BY id`)
}

func (s *Server) togglePolicy(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var aktiv bool
		var name, id string
		if err := tx.QueryRow(r.Context(), `UPDATE policies SET aktiv = NOT aktiv WHERE tenant_id = $1 AND id = $2 RETURNING aktiv, name, id`,
			sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&aktiv, &name, &id); err != nil {
			return err
		}
		aktion := "hat Policy deaktiviert"
		if aktiv {
			aktion = "hat Policy aktiviert"
		}
		return s.logAudit(r.Context(), tx, aktion, id+" "+name, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.evalTenant(r.Context(), sess(r.Context()).TenantID)
	w.WriteHeader(204)
}

// ---------- Kundenprojekte ----------

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, kunde, projekt, letzter_release AS "letzterRelease", release_datum AS "releaseDatum",
		wartung_bis AS "wartungBis", offene, paket FROM projects WHERE tenant_id = $1 ORDER BY kunde`)
}

func (s *Server) deliverProject(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var paket, kunde, projekt, release string
		if err := tx.QueryRow(r.Context(), `SELECT paket, kunde, projekt, letzter_release FROM projects WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
			sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&paket, &kunde, &projekt, &release); err != nil {
			return err
		}
		if paket != "bereit" {
			return &HTTPError{409, "Lieferpaket ist nicht vollständig: VEX-Bewertungen fehlen"}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE projects SET paket = 'ausgeliefert' WHERE tenant_id = $1 AND id = $2`, sess(r.Context()).TenantID, chi.URLParam(r, "id")); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO evidence (tenant_id, id, titel, typ, framework, quelle) VALUES ($1,$2,$3,'Nachweispaket','CRA / Vertrag','Secupipe')`,
			sess(r.Context()).TenantID, fmt.Sprintf("PKG-%04d", rand.IntN(9000)+1000), "Lieferpaket "+projekt+" "+release); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat ein Lieferpaket ausgeliefert für", kunde+" · "+release, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// ---------- Lieferanten ----------

func (s *Server) listSuppliers(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, name, produkt, kategorie, sbom, letzte_lieferung AS "letzteLieferung", offene, ampel, fragebogen, dora
		FROM suppliers WHERE tenant_id = $1 ORDER BY name`)
}

func (s *Server) requestEvidence(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(r.Context(), `UPDATE suppliers SET fragebogen = 'angefordert' WHERE tenant_id = $1 AND id = $2 RETURNING name`,
			sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&name); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat Nachweise angefordert bei", name, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// ---------- Nachweise und Protokoll ----------

func (s *Server) listEvidence(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id, titel, typ, framework, erstellt, quelle,
		EXISTS (SELECT 1 FROM evidence_files f WHERE f.tenant_id = evidence.tenant_id AND f.id = evidence.id) AS datei
		FROM evidence WHERE tenant_id = $1 ORDER BY erstellt DESC`)
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT id::text, zeit, wer, aktion, objekt, ki, art FROM audit WHERE tenant_id = $1 ORDER BY zeit DESC, id DESC LIMIT 200`)
}

// auditFilter übersetzt die Filter der Protokoll-Seite (q, art, tage) in eine WHERE-Bedingung.
func auditFilter(r *http.Request) (string, []any) {
	where := `tenant_id = $1`
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where += " AND " + strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args)+1))
	}
	q := r.URL.Query()
	if t := strings.TrimSpace(q.Get("q")); t != "" {
		if len(t) > 100 {
			t = t[:100]
		}
		add(`(wer || ' ' || aktion || ' ' || objekt) ILIKE ?`, "%"+strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(t)+"%")
	}
	if a := q.Get("art"); a == "person" || a == "ki" || a == "system" {
		add(`art = ?`, a)
	}
	if d, err := strconv.Atoi(q.Get("tage")); err == nil && d > 0 && d <= 3660 {
		add(`zeit >= now() - make_interval(days => ?)`, d)
	}
	return where, args
}

// searchAudit liefert eine Seite des Protokolls samt Gesamtzahl und Zählung nach Herkunft.
func (s *Server) searchAudit(w http.ResponseWriter, r *http.Request) {
	where, args := auditFilter(r)
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 || offset > 100000 {
		offset = 0
	}
	const pageSize = 100
	all := append([]any{sess(r.Context()).TenantID}, args...)
	var body []byte
	err := s.db.QueryRow(r.Context(), `
		SELECT json_build_object(
			'eintraege', coalesce((SELECT json_agg(x) FROM (
				SELECT id::text, zeit, wer, aktion, objekt, ki, art FROM audit WHERE `+where+`
				ORDER BY zeit DESC, id DESC LIMIT `+strconv.Itoa(pageSize)+` OFFSET `+strconv.Itoa(offset)+`) x), '[]'),
			'gesamt', (SELECT count(*) FROM audit WHERE `+where+`)
		)::text`, all...).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// exportAudit liefert das gefilterte Protokoll als CSV (Semikolon, UTF-8 mit BOM für Excel).
func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request) {
	where, args := auditFilter(r)
	rows, err := s.db.Query(r.Context(), `SELECT id, zeit, art, wer, aktion, objekt FROM audit WHERE `+where+` ORDER BY zeit DESC, id DESC LIMIT 50000`,
		append([]any{sess(r.Context()).TenantID}, args...)...)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="secupipe-protokoll-`+time.Now().Format("2006-01-02")+`.csv"`)
	writeAuditCSV(w, rows)
}

// writeAuditCSV schreibt Protokollzeilen (id, zeit, art, wer, aktion, objekt) als CSV.
func writeAuditCSV(w io.Writer, rows pgx.Rows) error {
	w.Write([]byte("\uFEFF"))
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	cw.Write([]string{"ID", "Zeitpunkt (UTC)", "Herkunft", "Wer", "Aktion", "Objekt"})
	herkunft := map[string]string{"person": "Person", "ki": "KI", "system": "System"}
	for rows.Next() {
		var id int64
		var zeit time.Time
		var art, wer, aktion, objekt string
		if err := rows.Scan(&id, &zeit, &art, &wer, &aktion, &objekt); err != nil {
			return err
		}
		cw.Write([]string{strconv.FormatInt(id, 10), zeit.UTC().Format(time.RFC3339), herkunft[art], csvSafe(wer), csvSafe(aktion), csvSafe(objekt)})
	}
	cw.Flush()
	return errors.Join(rows.Err(), cw.Error())
}

// csvSafe verhindert, dass Tabellenprogramme Feldinhalte als Formel ausführen.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}
