package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

// Seitenweises Laden für wachsende Listen: Befunde und SBOMs. Die App lädt nur die sichtbare Seite;
// Übersicht und Navigation holen ihre Zahlen über /findings/kennzahlen.

const findingCols = `id, cve, titel, beschreibung, komponente, version, fix_version AS "fixVersion", purl, schwere,
	cvss::float8 AS cvss, epss::float8 AS epss, kev, erreichbar, assets, vex, justification,
	vex_begruendung AS "vexBegruendung", frist, zustaendig, ki, quelle, erkannt, euvd, euvd_ausgenutzt AS "euvdAusgenutzt",
	jira_key AS "jiraKey", jira_url AS "jiraUrl",
	art, repo, datei, zeile, funktion, empfehlung, konfidenz::float8 AS konfidenz, zuletzt_gesehen AS "zuletztGesehen", commit`

const sevOrder = `CASE schwere WHEN 'kritisch' THEN 1 WHEN 'hoch' THEN 2 WHEN 'mittel' THEN 3 ELSE 4 END`

// pageParams liest offset und limit (Standard 25, höchstens 200).
func pageParams(r *http.Request) (offset, limit int) {
	q := r.URL.Query()
	offset, _ = strconv.Atoi(q.Get("offset"))
	limit, _ = strconv.Atoi(q.Get("limit"))
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 25
	}
	if limit > 200 {
		limit = 200
	}
	return offset, limit
}

// likeEscape macht einen Suchtext für ILIKE sicher (%, _ und \ wörtlich).
func likeEscape(s string) string {
	return "%" + likeRaw(s) + "%"
}

func likeRaw(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// findingFilter baut die WHERE-Bedingung aus den Filtern der Liste; $1 ist immer die Firma.
func findingFilter(r *http.Request) (string, []any) {
	q := r.URL.Query()
	where := []string{"tenant_id = $1"}
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args)+1)))
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		add(`(cve ILIKE ? OR komponente ILIKE ? OR titel ILIKE ? OR id ILIKE ? OR array_to_string(assets, ' ') ILIKE ?)`, likeEscape(clean(s, 200)))
	}
	if s := q.Get("schwere"); s != "" {
		add(`schwere = ?`, s)
	}
	switch v := q.Get("vex"); v {
	case "":
	case "offen":
		where = append(where, `vex IN ('in_pruefung', 'betroffen')`)
	default:
		add(`vex = ?`, v)
	}
	if q.Get("kev") == "1" {
		where = append(where, "(kev OR euvd_ausgenutzt)")
	}
	if q.Get("ki") == "1" {
		where = append(where, "ki IS NOT NULL")
	}
	if s := q.Get("art"); s == "paket" || s == "code" {
		add(`art = ?`, s)
	}
	if s := q.Get("asset"); s != "" {
		add(`? = ANY(assets)`, clean(s, 300))
	}
	if s := q.Get("produkt"); s != "" {
		// alle Versionen eines Produkts: Assets beginnen mit dem Produktnamen
		add(`EXISTS (SELECT 1 FROM unnest(assets) a WHERE a ILIKE ?)`, likeRaw(clean(s, 200))+" %")
	}
	if s := q.Get("cve"); s != "" {
		add(`cve = ?`, clean(s, 60))
	}
	return strings.Join(where, " AND "), args
}

// pageFindings liefert eine Seite Befunde, sortiert nach Schwere und Frist, mit Gesamtzahl und Zahl je Schwere.
func (s *Server) pageFindings(w http.ResponseWriter, r *http.Request) {
	offset, limit := pageParams(r)
	where, args := findingFilter(r)
	n := len(args) + 1
	query := fmt.Sprintf(`SELECT json_build_object(
		'eintraege', coalesce((SELECT json_agg(x) FROM (
			SELECT %s FROM findings WHERE %s ORDER BY %s, frist, id OFFSET $%d LIMIT $%d) x), '[]'),
		'gesamt', (SELECT count(*) FROM findings WHERE %s),
		'schweren', (SELECT coalesce(json_object_agg(schwere, n), '{}') FROM (SELECT schwere, count(*) n FROM findings WHERE %s GROUP BY schwere) g)
	)::text`, findingCols, where, sevOrder, n+1, n+2, where, where)
	var body []byte
	if err := s.db.QueryRow(r.Context(), query, append(append([]any{sess(r.Context()).TenantID}, args...), offset, limit)...).Scan(&body); err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	var body []byte
	err := s.db.QueryRow(r.Context(), `SELECT row_to_json(x)::text FROM (SELECT `+findingCols+` FROM findings WHERE tenant_id = $1 AND id = $2) x`,
		sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// findingStats liefert die Zahlen für Übersicht, Navigation und Assistent, ohne alle Befunde zu laden.
func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	var body []byte
	err := s.db.QueryRow(r.Context(), `SELECT json_build_object(
		'gesamt', count(*),
		'offen', count(*) FILTER (WHERE vex IN ('in_pruefung', 'betroffen')),
		'kev', count(*) FILTER (WHERE vex IN ('in_pruefung', 'betroffen') AND (kev OR euvd_ausgenutzt)),
		'bewertet', count(*) FILTER (WHERE vex <> 'in_pruefung'),
		'kiOffen', count(*) FILTER (WHERE ki IS NOT NULL),
		'code', count(*) FILTER (WHERE art = 'code'),
		'sboms', (SELECT count(*) FROM sboms WHERE tenant_id = $1),
		'naechste', coalesce((SELECT json_agg(x) FROM (
			SELECT `+findingCols+` FROM findings WHERE tenant_id = $1 AND vex IN ('in_pruefung', 'betroffen') ORDER BY frist LIMIT 6) x), '[]')
	)::text FROM findings WHERE tenant_id = $1`, sess(r.Context()).TenantID).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// pageSboms liefert eine Seite SBOMs ohne Komponentenliste; Anzahl und offene Befunde sind vorberechnet.
func (s *Server) pageSboms(w http.ResponseWriter, r *http.Request) {
	offset, limit := pageParams(r)
	where := "tenant_id = $1"
	args := []any{sess(r.Context()).TenantID}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		args = append(args, likeEscape(clean(q, 200)))
		where += ` AND (asset ILIKE $2 OR version ILIKE $2 OR id ILIKE $2 OR quelle ILIKE $2)`
	}
	n := len(args)
	query := fmt.Sprintf(`SELECT json_build_object(
		'eintraege', coalesce((SELECT json_agg(x) FROM (
			SELECT id, asset, version, format, erstellt, quelle, signiert, vollstaendigkeit, abgeglichen, pipeline, commit, ref,
			       commit_url AS "commitUrl", run_url AS "runUrl", basis,
			       jsonb_array_length(komponenten) AS "komponentenAnzahl",
			       (SELECT coalesce(sum((c->>'befunde')::int), 0) FROM jsonb_array_elements(komponenten) c
			         WHERE coalesce(c->>'diff', '') <> 'entfernt') AS "offeneBefunde"
			FROM sboms WHERE %s ORDER BY erstellt DESC, id DESC OFFSET $%d LIMIT $%d) x), '[]'),
		'gesamt', (SELECT count(*) FROM sboms WHERE %s)
	)::text`, where, n+1, n+2, where)
	var body []byte
	if err := s.db.QueryRow(r.Context(), query, append(args, offset, limit)...).Scan(&body); err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}
