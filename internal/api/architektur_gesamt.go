package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Gesamtarchitektur je Projekt (Modul KI). Nach dem Review eines Repositorys holt die Pipeline die Modelle und
// Befunde aller Repositorys desselben Projekts, ein KI-Agent fasst sie zu einem Modell zusammen (Komponenten über
// Repository-Grenzen, Datenflüsse zwischen Repositorys) und macht Verbesserungsvorschläge für die Architektur als
// Ganzes. Grundlage sind nur die Daten aus Secupipe, kein Quellcode.
//
//	GET  /v1/ci/architektur/projekt?repo=acme/shop-api  Modelle und Befunde aller Repositorys des Projekts
//	POST /v1/ci/architektur/projekt?repo=acme/shop-api  Gesamtmodell, Diagramm und Vorschläge

const maxVorschlaege = 30

var (
	archAufwand    = map[string]bool{"klein": true, "mittel": true, "gross": true}
	archPrioritaet = map[string]bool{"hoch": true, "mittel": true, "niedrig": true}
)

type archVorschlag struct {
	Schluessel   string   `json:"schluessel"`
	Titel        string   `json:"titel"`
	Beschreibung string   `json:"beschreibung"`
	Nutzen       string   `json:"nutzen"`
	Aufwand      string   `json:"aufwand"`
	Prioritaet   string   `json:"prioritaet"`
	Komponenten  []string `json:"komponenten"`
	Repos        []string `json:"repos"`
	Befunde      []string `json:"befunde"`
}

// projektVonRepo liest das Projekt aus dem letzten Lauf des Repositorys.
func (s *Server) projektVonRepo(r *http.Request, repo string) (string, error) {
	var p string
	err := s.db.QueryRow(r.Context(), `SELECT projekt FROM architektur_laeufe WHERE tenant_id = $1 AND repo = $2
		ORDER BY erstellt DESC LIMIT 1`, sess(r.Context()).TenantID, repo).Scan(&p)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", &HTTPError{404, "Für dieses Repository gibt es noch kein Architektur-Review"}
	}
	return p, err
}

// ciProjekt gibt der Pipeline die letzten Läufe aller Repositorys des Projekts und die letzte Zusammenfassung.
func (s *Server) ciProjekt(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err == nil {
		err = s.requireKI(r)
	}
	var projekt string
	if err == nil {
		projekt, err = s.projektVonRepo(r, repo)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	var body []byte
	err = s.db.QueryRow(r.Context(), `SELECT json_build_object(
			'projekt', $2::text,
			'repos', coalesce((SELECT json_agg(x ORDER BY x.repo) FROM (
				SELECT DISTINCT ON (repo) repo, commit, erstellt, modell,
					(SELECT coalesce(json_agg(json_build_object('schluessel', b ->> 'bereich' || '/' || (b ->> 'schluessel'),
						'titel', b ->> 'titel', 'schwere', b ->> 'schwere', 'komponente', b ->> 'komponente')), '[]')
					 FROM jsonb_array_elements(l.befunde) b
					 WHERE NOT EXISTS (SELECT 1 FROM architektur_hingenommen h WHERE h.tenant_id = l.tenant_id AND h.repo = l.repo
					                   AND h.schluessel = b ->> 'bereich' || '/' || (b ->> 'schluessel'))) AS befunde,
					(SELECT coalesce(json_agg(DISTINCT s.asset), '[]') FROM sboms s WHERE s.tenant_id = l.tenant_id AND s.pipeline = l.repo) AS sboms
				FROM architektur_laeufe l WHERE tenant_id = $1 AND projekt = $2 ORDER BY repo, erstellt DESC) x), '[]'),
			'vorher', (SELECT json_build_object('modell', modell, 'vorschlaege', vorschlaege) FROM architektur_gesamt
				WHERE tenant_id = $1 AND projekt = $2 ORDER BY erstellt DESC LIMIT 1))::text`,
		sess(r.Context()).TenantID, projekt).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// reportProjekt speichert die Zusammenfassung eines Projekts.
//
//	POST /v1/ci/architektur/projekt?repo=acme/shop-api
//	{"modell": {…, "komponenten": [{…, "repo": "acme/shop-api", "sbom": "shop-api"}]}, "mermaid": "…",
//	 "vorschlaege": [{"schluessel", "titel", "beschreibung", "nutzen", "aufwand", "prioritaet", "komponenten", "repos", "befunde"}]}
func (s *Server) reportProjekt(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err == nil {
		err = s.requireKI(r)
	}
	var projekt string
	if err == nil {
		projekt, err = s.projektVonRepo(r, repo)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	var req struct {
		Modell      archModell      `json:"modell"`
		Mermaid     string          `json:"mermaid"`
		Vorschlaege []archVorschlag `json:"vorschlaege"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if err := pruefeModellBis(&req.Modell, 2*maxKomponenten); err != nil {
		writeErr(w, err)
		return
	}
	if len(req.Vorschlaege) > maxVorschlaege {
		writeErr(w, &HTTPError{400, fmt.Sprintf("höchstens %d Vorschläge", maxVorschlaege)})
		return
	}
	if len(req.Mermaid) > 50_000 {
		writeErr(w, &HTTPError{400, "mermaid: höchstens 50 000 Zeichen"})
		return
	}
	se := sess(r.Context())
	ctx := r.Context()

	// Repositorys des Projekts mit Commit und SBOM-Assets
	type repoStand struct {
		Repo     string  `json:"repo"`
		Commit   *string `json:"commit"`
		Erstellt string  `json:"erstellt"`
	}
	var stand []repoStand
	assets := map[string]map[string]bool{}
	rows, err := s.db.Query(ctx, `SELECT DISTINCT ON (repo) repo, commit, to_char(erstellt AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
			(SELECT coalesce(array_agg(DISTINCT s.asset), '{}') FROM sboms s WHERE s.tenant_id = l.tenant_id AND s.pipeline = l.repo)
		FROM architektur_laeufe l WHERE tenant_id = $1 AND projekt = $2 ORDER BY repo, erstellt DESC`, se.TenantID, projekt)
	if err != nil {
		writeErr(w, err)
		return
	}
	for rows.Next() {
		var st repoStand
		var a []string
		if err := rows.Scan(&st.Repo, &st.Commit, &st.Erstellt, &a); err != nil {
			rows.Close()
			writeErr(w, err)
			return
		}
		stand = append(stand, st)
		assets[st.Repo] = map[string]bool{}
		for _, x := range a {
			assets[st.Repo][x] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		writeErr(w, err)
		return
	}

	// Komponenten: Repository nur aus dem Projekt, SBOM nur aus der Pipeline dieses Repositorys
	ids := map[string]bool{}
	for i := range req.Modell.Komponenten {
		k := &req.Modell.Komponenten[i]
		ids[k.ID] = true
		k.Repo = clean(k.Repo, 200)
		if _, ok := assets[k.Repo]; !ok {
			k.Repo = ""
		}
		k.Sbom = clean(k.Sbom, 200)
		if k.Repo == "" || !assets[k.Repo][k.Sbom] {
			k.Sbom = ""
		}
	}
	vorschlaege := []archVorschlag{}
	seen := map[string]bool{}
	for i, v := range req.Vorschlaege {
		v.Schluessel = strings.ToLower(strings.TrimSpace(v.Schluessel))
		v.Titel = clean(v.Titel, 300)
		if !archSchluesselRe.MatchString(v.Schluessel) || v.Titel == "" || !archAufwand[v.Aufwand] || !archPrioritaet[v.Prioritaet] {
			writeErr(w, &HTTPError{400, fmt.Sprintf("vorschlaege[%d]: schluessel, titel, aufwand (klein, mittel, gross) und prioritaet (hoch, mittel, niedrig) sind nötig", i)})
			return
		}
		if seen[v.Schluessel] {
			continue
		}
		seen[v.Schluessel] = true
		v.Beschreibung, v.Nutzen = clean(v.Beschreibung, 4000), clean(v.Nutzen, 1500)
		komp := []string{}
		for _, k := range v.Komponenten {
			if ids[k] && len(komp) < 20 {
				komp = append(komp, k)
			}
		}
		v.Komponenten = komp
		rs := []string{}
		for _, x := range v.Repos {
			if _, ok := assets[x]; ok && len(rs) < 20 {
				rs = append(rs, x)
			}
		}
		v.Repos = rs
		bef := []string{}
		for _, b := range v.Befunde {
			if b = clean(b, 300); b != "" && len(bef) < 20 {
				bef = append(bef, b)
			}
		}
		v.Befunde = bef
		vorschlaege = append(vorschlaege, v)
	}

	modell, _ := json.Marshal(req.Modell)
	vor, _ := json.Marshal(vorschlaege)
	st, _ := json.Marshal(stand)
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO architektur_gesamt (tenant_id, projekt, modell, mermaid, vorschlaege, repos, erstellt_in)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, se.TenantID, projekt, modell, clean(req.Mermaid, 50_000), vor, st, repo); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM architektur_gesamt WHERE tenant_id = $1 AND projekt = $2 AND id NOT IN (
			SELECT id FROM architektur_gesamt WHERE tenant_id = $1 AND projekt = $2 ORDER BY erstellt DESC LIMIT $3)`, se.TenantID, projekt, archLaeufeJeRepo); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, ki) VALUES ($1, $2, $3, $4, true)`, se.TenantID, se.UserName,
			"KI-Gesamtarchitektur zusammengefasst für Projekt", clean(fmt.Sprintf("%s · %d Repositorys, %d Komponenten, %d Vorschläge", projekt, len(stand), len(req.Modell.Komponenten), len(vorschlaege)), 500))
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"projekt": projekt, "repos": len(stand), "komponenten": len(req.Modell.Komponenten), "vorschlaege": len(vorschlaege),
		"link": strings.TrimRight(s.cfg.AppURL, "/") + "/architektur?projekt=" + projekt})
}
