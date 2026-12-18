package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Richtlinien: Regeln aus Bedingungen, die Secupipe nach jedem Abgleich gegen die Komponenten der
// jeweils neuesten SBOM je Produkt und Version prüft. Jeder Treffer ist ein Verstoß an einer Komponente.
// Richtlinien ohne Bedingungen sind reine Beschreibungen und werden nicht geprüft.

type bedingung struct {
	Subjekt  string `json:"subjekt"`
	Operator string `json:"operator"`
	Wert     string `json:"wert"`
}

// polOperatoren nennt je Subjekt die erlaubten Operatoren.
var polOperatoren = map[string][]string{
	"lizenz":       {"ist", "ist_nicht", "enthaelt"},
	"lizenzgruppe": {"in", "nicht_in"},
	"ohne_lizenz":  {"ist"},
	"schwere":      {"mindestens"},
	"epss":         {"groesser"},
	"ausgenutzt":   {"ist"},
	"eol":          {"ist"},
	"name":         {"ist", "enthaelt", "beginnt_mit"},
	"purl":         {"enthaelt", "beginnt_mit"},
	"cve":          {"ist"},
}

// polBefund ist ein offener Befund an einer Komponente, soweit Richtlinien ihn auswerten.
type polBefund struct {
	CVE        string
	Schwere    string
	EPSS       float64
	Ausgenutzt bool // KEV-Katalog der CISA oder laut EUVD
}

type polKomponente struct {
	Name, Version, Purl, Lizenz string
	EOL                         bool
	Befunde                     []polBefund
}

type lizenzgruppe struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Lizenzen []string `json:"lizenzen"`
}

// lizenzTeile zerlegt einen Lizenzausdruck (»MIT OR (Apache-2.0 AND BSD-3-Clause)«, »GPL-2.0-only WITH Classpath-exception-2.0«)
// in seine Lizenzkennungen, großgeschrieben. Ausnahmen nach WITH sind keine Lizenzen.
func lizenzTeile(expr string) []string {
	var out []string
	skip := false
	for _, f := range strings.Fields(strings.NewReplacer("(", " ", ")", " ", ",", " ").Replace(expr)) {
		u := strings.ToUpper(f)
		switch {
		case skip:
			skip = false
		case u == "AND" || u == "OR":
		case u == "WITH":
			skip = true
		case u == "NOASSERTION" || u == "NONE":
		default:
			out = append(out, u)
		}
	}
	return out
}

func kommaZahl(f float64) string {
	return strings.Replace(strconv.FormatFloat(f, 'f', -1, 64), ".", ",", 1)
}

// trifft prüft eine Bedingung an einer Komponente und nennt den Grund in einem Satzteil.
func (b bedingung) trifft(k polKomponente, gruppen map[string]lizenzgruppe) (bool, string) {
	wert := strings.TrimSpace(b.Wert)
	teile := lizenzTeile(k.Lizenz)
	switch b.Subjekt {
	case "lizenz":
		w := strings.ToUpper(wert)
		switch b.Operator {
		case "ist":
			if slices.Contains(teile, w) {
				return true, "Lizenz " + wert
			}
		case "ist_nicht":
			if len(teile) > 0 && !slices.Contains(teile, w) {
				return true, "Lizenz " + k.Lizenz + " statt " + wert
			}
		case "enthaelt":
			if w != "" && strings.Contains(strings.ToUpper(k.Lizenz), w) {
				return true, "Lizenz " + k.Lizenz
			}
		}
	case "lizenzgruppe":
		g, ok := gruppen[wert]
		if !ok {
			return false, "" // Gruppe gelöscht: die Bedingung greift nicht mehr
		}
		in := ""
		for _, t := range teile {
			if slices.ContainsFunc(g.Lizenzen, func(l string) bool { return strings.EqualFold(l, t) }) {
				in = t
				break
			}
		}
		if b.Operator == "in" && in != "" {
			return true, "Lizenz " + k.Lizenz + " gehört zur Gruppe »" + g.Name + "«"
		}
		if b.Operator == "nicht_in" && len(teile) > 0 && in == "" {
			return true, "Lizenz " + k.Lizenz + " gehört nicht zur Gruppe »" + g.Name + "«"
		}
	case "ohne_lizenz":
		if len(teile) == 0 {
			return true, "keine Lizenz angegeben"
		}
	case "schwere":
		min := schwereRang[wert]
		var best *polBefund
		for i, f := range k.Befunde {
			if schwereRang[f.Schwere] >= min && (best == nil || schwereRang[f.Schwere] > schwereRang[best.Schwere]) {
				best = &k.Befunde[i]
			}
		}
		if min > 0 && best != nil {
			return true, best.CVE + " ist " + best.Schwere
		}
	case "epss":
		grenze, err := strconv.ParseFloat(strings.Replace(wert, ",", ".", 1), 64)
		if err != nil {
			return false, ""
		}
		for _, f := range k.Befunde {
			if f.EPSS > grenze {
				return true, fmt.Sprintf("%s hat EPSS %s (Grenze %s)", f.CVE, kommaZahl(f.EPSS), kommaZahl(grenze))
			}
		}
	case "ausgenutzt":
		for _, f := range k.Befunde {
			if f.Ausgenutzt {
				return true, f.CVE + " wird aktiv ausgenutzt"
			}
		}
	case "eol":
		if k.EOL {
			return true, "Version erhält keine Sicherheitsupdates mehr"
		}
	case "name", "purl":
		feld, was := k.Name, "Name"
		if b.Subjekt == "purl" {
			feld, was = k.Purl, "Paket-URL"
		}
		f, w := strings.ToLower(feld), strings.ToLower(wert)
		if w == "" {
			return false, ""
		}
		if (b.Operator == "ist" && f == w) || (b.Operator == "enthaelt" && strings.Contains(f, w)) || (b.Operator == "beginnt_mit" && strings.HasPrefix(f, w)) {
			return true, was + " " + feld
		}
	case "cve":
		for _, f := range k.Befunde {
			if strings.EqualFold(f.CVE, wert) {
				return true, f.CVE + " ist offen"
			}
		}
	}
	return false, ""
}

// verstoss prüft alle Bedingungen einer Richtlinie an einer Komponente.
func verstoss(bed []bedingung, verknuepfung string, k polKomponente, gruppen map[string]lizenzgruppe) (bool, string) {
	if len(bed) == 0 {
		return false, ""
	}
	var gruende []string
	for _, b := range bed {
		ok, grund := b.trifft(k, gruppen)
		if ok {
			gruende = append(gruende, grund)
			if verknuepfung == "eine" {
				return true, grund
			}
		} else if verknuepfung != "eine" {
			return false, ""
		}
	}
	if len(gruende) == 0 {
		return false, ""
	}
	return true, strings.Join(gruende, "; ")
}

var schwereText = map[string]string{"kritisch": "kritisch", "hoch": "hoch oder kritisch", "mittel": "mittel oder höher", "niedrig": "beliebiger Schwere"}

// regelText beschreibt die Bedingungen in einem Satz; er steht in der Liste der Richtlinien.
func regelText(bed []bedingung, verknuepfung string, gruppen map[string]lizenzgruppe) string {
	var teile []string
	for _, b := range bed {
		w := b.Wert
		var t string
		switch b.Subjekt + ":" + b.Operator {
		case "lizenz:ist":
			t = "Lizenz ist " + w
		case "lizenz:ist_nicht":
			t = "Lizenz ist nicht " + w
		case "lizenz:enthaelt":
			t = "Lizenz enthält »" + w + "«"
		case "lizenzgruppe:in":
			t = "Lizenz gehört zur Gruppe »" + gruppen[w].Name + "«"
		case "lizenzgruppe:nicht_in":
			t = "Lizenz gehört nicht zur Gruppe »" + gruppen[w].Name + "«"
		case "ohne_lizenz:ist":
			t = "keine Lizenz angegeben"
		case "schwere:mindestens":
			t = "offene Schwachstelle, " + schwereText[w]
		case "epss:groesser":
			t = "offene Schwachstelle mit EPSS über " + strings.Replace(w, ".", ",", 1)
		case "ausgenutzt:ist":
			t = "offene Schwachstelle wird aktiv ausgenutzt"
		case "eol:ist":
			t = "Version ohne Sicherheitsupdates (End of Life)"
		case "name:ist":
			t = "Name ist " + w
		case "name:enthaelt":
			t = "Name enthält »" + w + "«"
		case "name:beginnt_mit":
			t = "Name beginnt mit »" + w + "«"
		case "purl:enthaelt":
			t = "Paket-URL enthält »" + w + "«"
		case "purl:beginnt_mit":
			t = "Paket-URL beginnt mit »" + w + "«"
		case "cve:ist":
			t = w + " ist offen"
		}
		teile = append(teile, t)
	}
	sep := " UND "
	if verknuepfung == "eine" {
		sep = " ODER "
	}
	return strings.Join(teile, sep)
}

var cvePattern = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Za-z]{2,12}-[A-Za-z0-9-]{3,60})$`)

// pruefeBedingungen bereinigt die Bedingungen einer Anfrage und lehnt Unbekanntes ab.
func pruefeBedingungen(in []bedingung, gruppen map[string]lizenzgruppe) ([]bedingung, error) {
	if len(in) > 10 {
		return nil, &HTTPError{400, "Eine Policy hat höchstens zehn Bedingungen."}
	}
	out := make([]bedingung, 0, len(in))
	for _, b := range in {
		ops, ok := polOperatoren[b.Subjekt]
		if !ok || !slices.Contains(ops, b.Operator) {
			return nil, &HTTPError{400, "Unbekannte Bedingung."}
		}
		b.Wert = clean(b.Wert, 200)
		switch b.Subjekt {
		case "ohne_lizenz", "ausgenutzt", "eol":
			b.Wert = "ja"
		case "schwere":
			if !slices.Contains(schweren, b.Wert) {
				return nil, &HTTPError{400, "Bitte eine Schwere wählen: kritisch, hoch, mittel oder niedrig."}
			}
		case "epss":
			f, err := strconv.ParseFloat(strings.Replace(b.Wert, ",", ".", 1), 64)
			if err != nil || f < 0 || f >= 1 {
				return nil, &HTTPError{400, "EPSS ist eine Wahrscheinlichkeit: bitte einen Wert von 0 bis unter 1 angeben, z. B. 0,1."}
			}
			b.Wert = strconv.FormatFloat(f, 'f', -1, 64)
		case "lizenzgruppe":
			if _, ok := gruppen[b.Wert]; !ok {
				return nil, &HTTPError{400, "Die gewählte Lizenzgruppe gibt es nicht mehr."}
			}
		case "cve":
			b.Wert = strings.ToUpper(b.Wert)
			if !cvePattern.MatchString(b.Wert) {
				return nil, &HTTPError{400, "Bitte eine Kennung wie CVE-2021-44228 angeben."}
			}
		default:
			if b.Wert == "" {
				return nil, &HTTPError{400, "Bei einer Bedingung fehlt der Wert."}
			}
		}
		out = append(out, b)
	}
	return out, nil
}

// ---------- Lizenzgruppen ----------

func (s *Server) lizenzgruppen(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, tenantID string) (map[string]lizenzgruppe, error) {
	rows, err := q.Query(ctx, `SELECT id::text, name, lizenzen FROM lizenzgruppen WHERE tenant_id = $1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]lizenzgruppe{}
	for rows.Next() {
		var g lizenzgruppe
		if err := rows.Scan(&g.ID, &g.Name, &g.Lizenzen); err != nil {
			return nil, err
		}
		out[g.ID] = g
	}
	return out, rows.Err()
}

func (s *Server) listLizenzgruppen(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	// Firmen aus der Zeit vor den Lizenzgruppen bekommen die Vorgaben beim ersten Aufruf
	if _, err := s.db.Exec(r.Context(), `SELECT init_lizenzgruppen($1) WHERE NOT EXISTS (SELECT 1 FROM lizenzgruppen WHERE tenant_id = $1)`, se.TenantID); err != nil {
		writeErr(w, err)
		return
	}
	s.list(w, r, `SELECT id::text AS id, name, lizenzen,
		(SELECT count(*) FROM policies p WHERE p.tenant_id = g.tenant_id AND p.bedingungen @> jsonb_build_array(jsonb_build_object('wert', g.id::text))) AS richtlinien
		FROM lizenzgruppen g WHERE tenant_id = $1 ORDER BY name`)
}

var spdxID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,79}$`)

func lizenzListe(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, l := range in {
		l = strings.TrimSpace(l)
		if l == "" || seen[strings.ToUpper(l)] {
			continue
		}
		if !spdxID.MatchString(l) {
			return nil, &HTTPError{400, "»" + clean(l, 80) + "« ist keine SPDX-Kennung. Beispiele: MIT, Apache-2.0, GPL-3.0-only."}
		}
		seen[strings.ToUpper(l)] = true
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil, &HTTPError{400, "Bitte mindestens eine Lizenz angeben."}
	}
	if len(out) > 500 {
		return nil, &HTTPError{400, "Eine Gruppe fasst höchstens 500 Lizenzen."}
	}
	return out, nil
}

func (s *Server) saveLizenzgruppe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string   `json:"name"`
		Lizenzen []string `json:"lizenzen"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	name := clean(req.Name, 80)
	if name == "" {
		writeErr(w, &HTTPError{400, "Bitte einen Namen für die Gruppe angeben."})
		return
	}
	lizenzen, err := lizenzListe(req.Lizenzen)
	if err != nil {
		writeErr(w, err)
		return
	}
	se := sess(r.Context())
	id := chi.URLParam(r, "id")
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if id == "" {
			if err := tx.QueryRow(r.Context(), `INSERT INTO lizenzgruppen (tenant_id, name, lizenzen) VALUES ($1, $2, $3) RETURNING id::text`,
				se.TenantID, name, lizenzen).Scan(&id); err != nil {
				return err
			}
			return s.logAudit(r.Context(), tx, "hat eine Lizenzgruppe angelegt:", fmt.Sprintf("%s · %d Lizenzen", name, len(lizenzen)), false)
		}
		tag, err := tx.Exec(r.Context(), `UPDATE lizenzgruppen SET name = $3, lizenzen = $4 WHERE tenant_id = $1 AND id::text = $2`, se.TenantID, id, name, lizenzen)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return &HTTPError{404, "Lizenzgruppe nicht gefunden"}
		}
		return s.logAudit(r.Context(), tx, "hat eine Lizenzgruppe geändert:", fmt.Sprintf("%s · %d Lizenzen", name, len(lizenzen)), false)
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		err = &HTTPError{409, "Eine Gruppe mit diesem Namen gibt es schon."}
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	s.evalTenant(r.Context(), se.TenantID)
	writeJSON(w, 200, map[string]string{"id": id})
}

func (s *Server) deleteLizenzgruppe(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	id := chi.URLParam(r, "id")
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM policies WHERE tenant_id = $1
			AND bedingungen @> jsonb_build_array(jsonb_build_object('subjekt', 'lizenzgruppe', 'wert', $2::text))`, se.TenantID, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return &HTTPError{409, "Die Gruppe wird noch von einer Policy verwendet."}
		}
		var name string
		if err := tx.QueryRow(r.Context(), `DELETE FROM lizenzgruppen WHERE tenant_id = $1 AND id::text = $2 RETURNING name`, se.TenantID, id).Scan(&name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return &HTTPError{404, "Lizenzgruppe nicht gefunden"}
			}
			return err
		}
		return s.logAudit(r.Context(), tx, "hat eine Lizenzgruppe gelöscht:", name, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// ---------- Richtlinien anlegen, ändern, löschen ----------

type policyRequest struct {
	Name         string      `json:"name"`
	Modus        string      `json:"modus"`
	Verknuepfung string      `json:"verknuepfung"`
	Bedingungen  []bedingung `json:"bedingungen"`
	Assets       []string    `json:"assets"`
}

func (s *Server) savePolicy(w http.ResponseWriter, r *http.Request) {
	var req policyRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	se := sess(r.Context())
	name := clean(req.Name, 120)
	if name == "" {
		writeErr(w, &HTTPError{400, "Bitte einen Namen für die Policy angeben."})
		return
	}
	if req.Modus != "blockieren" && req.Modus != "warnen" {
		writeErr(w, &HTTPError{400, "Bitte wählen, ob die Policy warnt oder blockiert."})
		return
	}
	if req.Verknuepfung != "eine" {
		req.Verknuepfung = "alle"
	}
	gruppen, err := s.lizenzgruppen(r.Context(), s.db, se.TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	bed, err := pruefeBedingungen(req.Bedingungen, gruppen)
	if err != nil {
		writeErr(w, err)
		return
	}
	if len(bed) == 0 {
		writeErr(w, &HTTPError{400, "Bitte mindestens eine Bedingung angeben."})
		return
	}
	var assets []string
	for _, a := range req.Assets {
		if a = clean(a, 200); a != "" && !slices.Contains(assets, a) && len(assets) < 100 {
			assets = append(assets, a)
		}
	}
	if assets == nil {
		assets = []string{}
	}
	geltung := "Alle Produkte und Systeme"
	if len(assets) > 0 {
		geltung = clean(strings.Join(assets, ", "), 300)
	}
	regel := clean(regelText(bed, req.Verknuepfung, gruppen), 1000)
	id := chi.URLParam(r, "id")
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if id == "" {
			if _, err := tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock(hashtext('policies:' || $1))`, se.TenantID); err != nil {
				return err
			}
			if err := tx.QueryRow(r.Context(), `SELECT 'P-' || lpad((coalesce(max(substring(id FROM 3)::int), 0) + 1)::text, 2, '0')
				FROM policies WHERE tenant_id = $1 AND id ~ '^P-[0-9]{1,6}$'`, se.TenantID).Scan(&id); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO policies (tenant_id, id, name, regel, geltung, modus, aktiv, verstoesse, bedingungen, verknuepfung, assets)
				VALUES ($1, $2, $3, $4, $5, $6, true, 0, $7, $8, $9)`, se.TenantID, id, name, regel, geltung, req.Modus, bed, req.Verknuepfung, assets); err != nil {
				return err
			}
			return s.logAudit(r.Context(), tx, "hat eine Policy angelegt:", id+" "+name, false)
		}
		tag, err := tx.Exec(r.Context(), `UPDATE policies SET name = $3, regel = $4, geltung = $5, modus = $6, bedingungen = $7, verknuepfung = $8, assets = $9
			WHERE tenant_id = $1 AND id = $2`, se.TenantID, id, name, regel, geltung, req.Modus, bed, req.Verknuepfung, assets)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return &HTTPError{404, "Policy nicht gefunden"}
		}
		return s.logAudit(r.Context(), tx, "hat eine Policy geändert:", id+" "+name, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.evalTenant(r.Context(), se.TenantID)
	writeJSON(w, 200, map[string]string{"id": id})
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var name, id string
		if err := tx.QueryRow(r.Context(), `DELETE FROM policies WHERE tenant_id = $1 AND id = $2 RETURNING id, name`,
			sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&id, &name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return &HTTPError{404, "Policy nicht gefunden"}
			}
			return err
		}
		return s.logAudit(r.Context(), tx, "hat eine Policy gelöscht:", id+" "+name, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// listVerstoesse zeigt die Verstöße, auf Wunsch nur einer Richtlinie (?policy=) oder einer SBOM (?sbom=).
func (s *Server) listVerstoesse(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.list(w, r, `SELECT v.policy_id AS "policyId", p.name AS policy, p.modus, v.sbom_id AS "sbomId", s.asset, s.version AS "assetVersion",
			v.komponente, v.version, v.purl, v.grund, v.seit
		FROM policy_violations v
		JOIN policies p ON p.tenant_id = v.tenant_id AND p.id = v.policy_id
		JOIN sboms s ON s.tenant_id = v.tenant_id AND s.id = v.sbom_id
		WHERE v.tenant_id = $1 AND ($2 = '' OR v.policy_id = $2) AND ($3 = '' OR v.sbom_id = $3)
		ORDER BY CASE p.modus WHEN 'blockieren' THEN 0 ELSE 1 END, v.policy_id, s.asset, v.komponente LIMIT 2000`,
		clean(q.Get("policy"), 40), clean(q.Get("sbom"), 40))
}

// ---------- Auswertung ----------

const maxVerstoesseJeSbom = 5000

type evalSbomRow struct {
	ID, Asset, Version string
	Komponenten        []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
		Lizenz  string `json:"lizenz"`
		EOL     bool   `json:"eol"`
		Diff    string `json:"diff"`
	}
}

type evalPolicy struct {
	ID           string
	Bedingungen  []bedingung
	Verknuepfung string
	Assets       []string
}

// evalSbom prüft die aktiven Richtlinien an einer SBOM und ersetzt deren Verstöße. Ist die SBOM nicht die
// neueste ihres Produkts in dieser Version, hat sie keine Verstöße: geprüft wird der aktuelle Stand.
func (s *Server) evalSbom(ctx context.Context, tenantID, sbomID string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('policies:' || $1))`, tenantID); err != nil {
			return err
		}
		if err := s.evalSbomTx(ctx, tx, tenantID, sbomID, nil, nil); err != nil {
			return err
		}
		return zaehleVerstoesse(ctx, tx, tenantID)
	})
}

func zaehleVerstoesse(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, `UPDATE policies p SET geprueft = now(),
			verstoesse = (SELECT count(*) FROM policy_violations v WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.id)
		WHERE p.tenant_id = $1 AND p.bedingungen <> '[]'`, tenantID)
	return err
}

func (s *Server) ladePolicies(ctx context.Context, tx pgx.Tx, tenantID string) ([]evalPolicy, map[string]lizenzgruppe, error) {
	gruppen, err := s.lizenzgruppen(ctx, tx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id, bedingungen, verknuepfung, assets FROM policies WHERE tenant_id = $1 AND aktiv AND bedingungen <> '[]' ORDER BY id`, tenantID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var ps []evalPolicy
	for rows.Next() {
		var p evalPolicy
		if err := rows.Scan(&p.ID, &p.Bedingungen, &p.Verknuepfung, &p.Assets); err != nil {
			return nil, nil, err
		}
		ps = append(ps, p)
	}
	return ps, gruppen, rows.Err()
}

func (s *Server) evalSbomTx(ctx context.Context, tx pgx.Tx, tenantID, sbomID string, ps []evalPolicy, gruppen map[string]lizenzgruppe) error {
	var sb evalSbomRow
	var neueste bool
	err := tx.QueryRow(ctx, `SELECT s.id, s.asset, s.version, s.komponenten,
			NOT EXISTS (SELECT 1 FROM sboms n WHERE n.tenant_id = s.tenant_id AND n.asset = s.asset AND n.version = s.version
			            AND (n.erstellt, n.id) > (s.erstellt, s.id))
		FROM sboms s WHERE s.tenant_id = $1 AND s.id = $2`, tenantID, sbomID).Scan(&sb.ID, &sb.Asset, &sb.Version, &sb.Komponenten, &neueste)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM policy_violations WHERE tenant_id = $1 AND sbom_id = $2`, tenantID, sbomID); err != nil {
		return err
	}
	if !neueste {
		return nil
	}
	// ältere Stände derselben Version zählen nicht mehr
	if _, err := tx.Exec(ctx, `DELETE FROM policy_violations v USING sboms s
		WHERE v.tenant_id = $1 AND s.tenant_id = v.tenant_id AND s.id = v.sbom_id AND s.asset = $2 AND s.version = $3 AND s.id <> $4`,
		tenantID, sb.Asset, sb.Version, sbomID); err != nil {
		return err
	}
	if ps == nil {
		if ps, gruppen, err = s.ladePolicies(ctx, tx, tenantID); err != nil {
			return err
		}
	}
	if len(ps) == 0 {
		return nil
	}
	label := sb.Asset + " " + sb.Version
	purls := make([]string, 0, len(sb.Komponenten))
	for _, k := range sb.Komponenten {
		if k.Purl != "" {
			purls = append(purls, k.Purl)
		}
	}
	rows, err := tx.Query(ctx, `SELECT purl, cve, schwere, coalesce(epss, 0)::float8, kev OR euvd_ausgenutzt FROM findings
		WHERE tenant_id = $1 AND art = 'paket' AND vex IN ('in_pruefung', 'betroffen') AND ($2 = ANY(assets) OR (quelle IS NULL AND purl = ANY($3)))`,
		tenantID, label, purls)
	if err != nil {
		return err
	}
	befunde := map[string][]polBefund{}
	for rows.Next() {
		var purl string
		var f polBefund
		if err := rows.Scan(&purl, &f.CVE, &f.Schwere, &f.EPSS, &f.Ausgenutzt); err != nil {
			rows.Close()
			return err
		}
		befunde[purl] = append(befunde[purl], f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	type key struct{ policy, name, version, purl string }
	seen := map[key]bool{}
	var batch pgx.Batch
	for _, p := range ps {
		if len(p.Assets) > 0 && !slices.Contains(p.Assets, sb.Asset) {
			continue
		}
		for _, k := range sb.Komponenten {
			if k.Diff == "entfernt" {
				continue
			}
			pk := polKomponente{Name: k.Name, Version: k.Version, Purl: k.Purl, Lizenz: k.Lizenz, EOL: k.EOL}
			if k.Purl != "" {
				pk.Befunde = befunde[k.Purl]
			}
			ok, grund := verstoss(p.Bedingungen, p.Verknuepfung, pk, gruppen)
			kk := key{p.ID, k.Name, k.Version, k.Purl}
			if !ok || seen[kk] || len(seen) >= maxVerstoesseJeSbom {
				continue
			}
			seen[kk] = true
			batch.Queue(`INSERT INTO policy_violations (tenant_id, policy_id, sbom_id, komponente, version, purl, grund) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				tenantID, p.ID, sbomID, k.Name, k.Version, k.Purl, clean(grund, 500))
		}
	}
	if batch.Len() == 0 {
		return nil
	}
	return tx.SendBatch(ctx, &batch).Close()
}

// evalTenant prüft alle Richtlinien einer Firma neu, nach einer Änderung an Richtlinien, Lizenzgruppen oder Bewertungen.
// Fehler stehen im Protokoll des Dienstes; die auslösende Änderung ist dann trotzdem gespeichert.
func (s *Server) evalTenant(ctx context.Context, tenantID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('policies:' || $1))`, tenantID); err != nil {
			return err
		}
		ps, gruppen, err := s.ladePolicies(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if ps == nil {
			ps = []evalPolicy{}
		}
		rows, err := tx.Query(ctx, `SELECT id FROM sboms WHERE tenant_id = $1 ORDER BY erstellt DESC`, tenantID)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := s.evalSbomTx(ctx, tx, tenantID, id, ps, gruppen); err != nil {
				return err
			}
		}
		return zaehleVerstoesse(ctx, tx, tenantID)
	})
	if err != nil {
		slog.Warn("richtlinien", "tenant", tenantID, "err", err)
	}
}

// richtlinienStand fasst die Verstöße einer SBOM für die Antwort an die Pipeline zusammen.
func (s *Server) richtlinienStand(ctx context.Context, tenantID, sbomID string) (map[string]any, bool, error) {
	rows, err := s.db.Query(ctx, `SELECT v.policy_id, p.name, p.modus, v.komponente, v.version, v.grund FROM policy_violations v
		JOIN policies p ON p.tenant_id = v.tenant_id AND p.id = v.policy_id
		WHERE v.tenant_id = $1 AND v.sbom_id = $2 ORDER BY CASE p.modus WHEN 'blockieren' THEN 0 ELSE 1 END, v.policy_id, v.komponente`, tenantID, sbomID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	liste := []map[string]string{}
	n, blockierend := 0, 0
	for rows.Next() {
		var id, name, modus, komp, version, grund string
		if err := rows.Scan(&id, &name, &modus, &komp, &version, &grund); err != nil {
			return nil, false, err
		}
		n++
		if modus == "blockieren" {
			blockierend++
		}
		if len(liste) < 20 {
			liste = append(liste, map[string]string{"richtlinie": id + " " + name, "modus": modus, "komponente": strings.TrimSpace(komp + " " + version), "grund": grund})
		}
	}
	return map[string]any{"verstoesse": n, "blockierend": blockierend, "liste": liste}, blockierend > 0, rows.Err()
}
