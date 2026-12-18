package api

import (
	"net/http"
	"strings"
)

// Komponentensuche über alle Projekte: »Wo nutzen wir log4j, und in welcher Version?«
//
//	GET /v1/komponenten?q=log4j-core@2.14&lizenz=GPL&eol=1&offset=0&limit=50
//
// Durchsucht wird der aktuelle Stand: je Produkt und Version die neueste SBOM. q findet Namen und Paket-URLs;
// nach einem @ steht der Anfang der Version. Ohne q braucht es einen der Filter lizenz oder eol.
func (s *Server) searchKomponenten(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset, limit := pageParams(r)
	name, version := clean(q.Get("q"), 200), ""
	// »name@version«, aber nicht der führende Klammeraffe eines npm-Bereichs (»@angular/core«)
	if i := strings.LastIndex(name, "@"); i > 0 {
		name, version = strings.TrimSpace(name[:i]), strings.TrimSpace(name[i+1:])
	}
	lizenz := clean(q.Get("lizenz"), 100)
	eol := q.Get("eol") == "1" || q.Get("eol") == "true"
	if len([]rune(name)) < 2 && lizenz == "" && !eol {
		writeErr(w, &HTTPError{400, "Bitte mindestens zwei Zeichen eingeben."})
		return
	}
	// Treffer: Name oder Paket-URL enthält den Suchtext; Schreibweisen mit %40 und @ gelten als gleich
	const treffer = `WITH aktuell AS (
			SELECT DISTINCT ON (asset, version) id, asset, version, erstellt, komponenten
			FROM sboms WHERE tenant_id = $1 ORDER BY asset, version, erstellt DESC, id DESC),
		t AS (
			SELECT s.id AS sbom, s.asset, s.version AS asset_version, c->>'name' AS name, coalesce(c->>'version', '') AS version,
			       coalesce(c->>'purl', '') AS purl, coalesce(c->>'lizenz', '') AS lizenz,
			       coalesce((c->>'eol')::boolean, false) AS eol, c->>'eolSeit' AS eol_seit, coalesce((c->>'befunde')::int, 0) AS befunde
			FROM aktuell s, jsonb_array_elements(s.komponenten) c
			WHERE coalesce(c->>'diff', '') <> 'entfernt'
			  AND ($2 = '' OR c->>'name' ILIKE $2 OR replace(coalesce(c->>'purl', ''), '%40', '@') ILIKE $2)
			  AND ($3 = '' OR coalesce(c->>'version', '') ILIKE $3)
			  AND ($4 = '' OR coalesce(c->>'lizenz', '') ILIKE $4)
			  AND (NOT $5 OR coalesce((c->>'eol')::boolean, false)))`
	nameLike, versionLike, lizenzLike := "", "", ""
	if name != "" {
		nameLike = likeEscape(strings.ReplaceAll(name, "%40", "@"))
	}
	if version != "" {
		versionLike = likeRaw(version) + "%"
	}
	if lizenz != "" {
		lizenzLike = likeEscape(lizenz)
	}
	var body []byte
	err := s.db.QueryRow(r.Context(), treffer+`
		SELECT json_build_object(
			'eintraege', coalesce((SELECT json_agg(x) FROM (
				SELECT name, version, purl, lizenz, eol, eol_seit AS "eolSeit", befunde, sbom AS "sbomId", asset, asset_version AS "assetVersion"
				FROM t ORDER BY lower(name), version, asset, asset_version OFFSET $6 LIMIT $7) x), '[]'),
			'gesamt', (SELECT count(*) FROM t),
			'projekte', (SELECT count(DISTINCT asset) FROM t),
			'versionen', coalesce((SELECT json_agg(v) FROM (
				SELECT version, count(*) AS anzahl FROM t GROUP BY version ORDER BY count(*) DESC, version LIMIT 12) v), '[]')
		)::text`, sess(r.Context()).TenantID, nameLike, versionLike, lizenzLike, eol, offset, limit).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}
