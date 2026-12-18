package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Architektur-Review (Modul KI). KI-Agenten beschreiben auf dem Runner des Kunden die Architektur eines Repositorys
// und prüfen sie auf Sicherheit (STRIDE), CRA Anhang I und Struktur (Vorlage secupipe-archreview). Secupipe sieht
// keinen Quellcode: gemeldet werden das Modell (Komponenten, Zonen, Datenflüsse), ein Mermaid-Diagramm und Befunde
// mit Dateipfad und Zeile.
//
// Ablauf eines Laufs:
//  1. GET  /v1/ci/architektur?repo=…  letztes Modell, Schlüssel der letzten Befunde, hingenommene Befunde
//  2. POST /v1/ci/architektur?repo=…  neues Modell und Befunde
//
// Befunde haben je Repository einen festen Schlüssel (bereich/schluessel). Daran erkennt Secupipe, was seit dem
// letzten Lauf neu ist oder entfallen ist. Hingenommene Befunde zählen nicht für das Freigabe-Gate.

const (
	maxKomponenten   = 30
	maxFluesse       = 80
	maxArchBefunde   = 200
	archLaeufeJeRepo = 30
)

var (
	archIDRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	archSchluesselRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,79}$`)
	archZonen        = map[string]bool{"nutzer": true, "rand": true, "anwendung": true, "daten": true, "extern": true}
	archArten        = map[string]bool{"nutzer": true, "frontend": true, "dienst": true, "job": true, "datenbank": true,
		"speicher": true, "warteschlange": true, "cache": true, "gateway": true, "extern": true}
	archBereiche = map[string]bool{"sicherheit": true, "cra": true, "struktur": true}
)

type archKomponente struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Art          string   `json:"art"`
	Zone         string   `json:"zone"`
	Technik      string   `json:"technik"`
	Beschreibung string   `json:"beschreibung"`
	Belege       []string `json:"belege"`
	// SBOM (Asset aus der Pipeline dieses Repositorys), die den Inhalt der Komponente beschreibt
	Sbom string `json:"sbom"`
	// nur in der Gesamtarchitektur: Repository, in dem die Komponente liegt
	Repo string `json:"repo,omitempty"`
}

type archFluss struct {
	Von               string `json:"von"`
	Nach              string `json:"nach"`
	Protokoll         string `json:"protokoll"`
	Daten             string `json:"daten"`
	Authentifizierung string `json:"authentifizierung"`
	Verschluesselt    *bool  `json:"verschluesselt"`
}

type archModell struct {
	Zusammenfassung string           `json:"zusammenfassung"`
	Betrieb         string           `json:"betrieb"`
	Updates         string           `json:"updates"`
	Komponenten     []archKomponente `json:"komponenten"`
	Fluesse         []archFluss      `json:"fluesse"`
}

type archBeleg struct {
	Datei string `json:"datei"`
	Zeile int    `json:"zeile"`
}

type archBefund struct {
	Bereich      string      `json:"bereich"`
	Schluessel   string      `json:"schluessel"`
	Titel        string      `json:"titel"`
	Beschreibung string      `json:"beschreibung"`
	Empfehlung   string      `json:"empfehlung"`
	Schwere      string      `json:"schwere"`
	Komponente   string      `json:"komponente"`
	Anforderung  string      `json:"anforderung"`
	Belege       []archBeleg `json:"belege"`
	Konfidenz    float64     `json:"konfidenz"`
	Neu          bool        `json:"neu"`
}

func (b archBefund) key() string { return b.Bereich + "/" + b.Schluessel }

var (
	projektEndung = regexp.MustCompile(`-(api|web|site|app|frontend|backend|server|client|ui|www|service|worker)$`)
	projektRe     = regexp.MustCompile(`[^a-z0-9._-]+`)
)

// projektVon bestimmt das Projekt eines Laufs: Angabe der Pipeline (projekt=…), sonst der Repository-Name ohne
// Endung wie -api oder -web. So landen acme/shop-api, acme/shop-web und acme/shop-site im Projekt »shop«.
func projektVon(angabe, repo string) string {
	p := strings.ToLower(clean(angabe, 80))
	if p == "" {
		p = strings.ToLower(repo[strings.LastIndex(repo, "/")+1:])
		p = projektEndung.ReplaceAllString(p, "")
	}
	p = strings.Trim(projektRe.ReplaceAllString(p, "-"), "-")
	if p == "" {
		return "ohne-projekt"
	}
	return p
}

// pruefeModell säubert das Modell und lehnt es ab, wenn Pflichtangaben fehlen.
func pruefeModell(m *archModell) error { return pruefeModellBis(m, maxKomponenten) }

// pruefeModellBis wie pruefeModell, mit eigener Höchstzahl (Gesamtarchitektur eines Projekts: mehr Komponenten)
func pruefeModellBis(m *archModell, maxK int) error {
	if len(m.Komponenten) == 0 || len(m.Komponenten) > maxK {
		return &HTTPError{400, fmt.Sprintf("modell.komponenten: 1 bis %d Komponenten", maxK)}
	}
	if maxF := maxFluesse * maxK / maxKomponenten; len(m.Fluesse) > maxF {
		return &HTTPError{400, fmt.Sprintf("modell.fluesse: höchstens %d Datenflüsse", maxF)}
	}
	m.Zusammenfassung, m.Betrieb, m.Updates = clean(m.Zusammenfassung, 3000), clean(m.Betrieb, 1500), clean(m.Updates, 1500)
	ids := map[string]bool{}
	for i := range m.Komponenten {
		k := &m.Komponenten[i]
		k.ID = strings.ToLower(strings.TrimSpace(k.ID))
		k.Name = clean(k.Name, 80)
		if !archIDRe.MatchString(k.ID) || k.Name == "" || ids[k.ID] {
			return &HTTPError{400, fmt.Sprintf("modell.komponenten[%d]: eindeutige id (a-z, 0-9, - und _) und name sind nötig", i)}
		}
		ids[k.ID] = true
		if !archZonen[k.Zone] {
			return &HTTPError{400, fmt.Sprintf("modell.komponenten[%d].zone: nutzer, rand, anwendung, daten oder extern", i)}
		}
		if !archArten[k.Art] {
			k.Art = "dienst"
		}
		k.Technik, k.Beschreibung = clean(k.Technik, 120), clean(k.Beschreibung, 600)
		belege := []string{}
		for _, d := range k.Belege {
			if d = repoDatei(d); d != "" && len(belege) < 5 {
				belege = append(belege, d)
			}
		}
		k.Belege = belege
	}
	if m.Fluesse == nil {
		m.Fluesse = []archFluss{}
	}
	for i := range m.Fluesse {
		f := &m.Fluesse[i]
		if !ids[f.Von] || !ids[f.Nach] || f.Von == f.Nach {
			return &HTTPError{400, fmt.Sprintf("modell.fluesse[%d]: von und nach müssen verschiedene Komponenten des Modells sein", i)}
		}
		f.Protokoll, f.Daten, f.Authentifizierung = clean(f.Protokoll, 60), clean(f.Daten, 300), clean(f.Authentifizierung, 200)
	}
	return nil
}

// repoSboms sind die SBOM-Assets, die aus der Pipeline eines Repositorys hochgeladen wurden (je Asset die neueste).
func repoSbomsSQL(tenant, repo string) string {
	return `SELECT DISTINCT ON (asset) id, asset, version, erstellt, jsonb_array_length(komponenten) AS pakete,
		(SELECT count(*) FROM findings f WHERE f.tenant_id = s.tenant_id AND f.art = 'paket'
		 AND (s.asset || ' ' || s.version) = ANY(f.assets) AND f.vex IN ('in_pruefung', 'betroffen')) AS offen
	FROM sboms s WHERE s.tenant_id = ` + tenant + ` AND s.pipeline = ` + repo + ` ORDER BY asset, erstellt DESC`
}

// ordneSboms behält nur SBOM-Zuordnungen zu Assets dieses Repositorys. Hat das Repository genau eine SBOM und hat der
// Agent sie keiner Komponente zugeordnet, gehört sie zur einzigen eigenen Anwendungskomponente, falls es genau eine gibt.
func ordneSboms(m *archModell, assets []string) {
	bekannt := map[string]bool{}
	for _, a := range assets {
		bekannt[a] = true
	}
	zugeordnet := false
	for i := range m.Komponenten {
		k := &m.Komponenten[i]
		k.Sbom = clean(k.Sbom, 200)
		if !bekannt[k.Sbom] {
			k.Sbom = ""
		}
		zugeordnet = zugeordnet || k.Sbom != ""
	}
	if zugeordnet || len(assets) != 1 {
		return
	}
	var kandidat *archKomponente
	for i := range m.Komponenten {
		k := &m.Komponenten[i]
		if k.Zone == "anwendung" && (k.Art == "dienst" || k.Art == "frontend" || k.Art == "job") {
			if kandidat != nil {
				return
			}
			kandidat = k
		}
	}
	if kandidat != nil {
		kandidat.Sbom = assets[0]
	}
}

// pruefeBefunde säubert die Befunde; doppelte Schlüssel zählen einmal.
func pruefeBefunde(in []archBefund, m *archModell) ([]archBefund, error) {
	if len(in) > maxArchBefunde {
		return nil, &HTTPError{400, fmt.Sprintf("höchstens %d Befunde je Lauf", maxArchBefunde)}
	}
	ids := map[string]bool{}
	for _, k := range m.Komponenten {
		ids[k.ID] = true
	}
	seen := map[string]bool{}
	out := []archBefund{}
	for i, b := range in {
		b.Schluessel = strings.ToLower(strings.TrimSpace(b.Schluessel))
		b.Titel = clean(b.Titel, 300)
		b.Schwere = failOnParam(b.Schwere)
		if !archBereiche[b.Bereich] || !archSchluesselRe.MatchString(b.Schluessel) || b.Titel == "" || b.Schwere == "" {
			return nil, &HTTPError{400, fmt.Sprintf("befunde[%d]: bereich (sicherheit, cra, struktur), schluessel, titel und schwere sind nötig", i)}
		}
		if seen[b.key()] {
			continue
		}
		seen[b.key()] = true
		b.Beschreibung, b.Empfehlung, b.Anforderung = clean(b.Beschreibung, 4000), clean(b.Empfehlung, 2000), clean(b.Anforderung, 120)
		if b.Beschreibung == "" {
			b.Beschreibung = b.Titel
		}
		if !ids[b.Komponente] {
			b.Komponente = ""
		}
		belege := []archBeleg{}
		for _, o := range b.Belege {
			if o.Datei = repoDatei(o.Datei); o.Datei != "" && len(belege) < 10 {
				if o.Zeile < 0 || o.Zeile > 10_000_000 {
					o.Zeile = 0
				}
				belege = append(belege, o)
			}
		}
		b.Belege = belege
		b.Konfidenz = min(max(b.Konfidenz, 0), 1)
		b.Neu = false
		out = append(out, b)
	}
	return out, nil
}

// ciArchitektur gibt der Pipeline den letzten Stand: Modell (für Läufe in Pull Requests), die Schlüssel der
// letzten Befunde (damit dasselbe Problem denselben Schlüssel behält) und die hingenommenen Befunde.
//
//	GET /v1/ci/architektur?repo=acme/shop
func (s *Server) ciArchitektur(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err == nil {
		err = s.requireKI(r)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	var body []byte
	err = s.db.QueryRow(r.Context(), `SELECT json_build_object(
			'modell', (SELECT modell FROM architektur_laeufe WHERE tenant_id = $1 AND repo = $2 ORDER BY erstellt DESC LIMIT 1),
			'befunde', coalesce((SELECT json_agg(json_build_object('bereich', b ->> 'bereich', 'schluessel', b ->> 'schluessel', 'titel', b ->> 'titel'))
				FROM jsonb_array_elements((SELECT befunde FROM architektur_laeufe WHERE tenant_id = $1 AND repo = $2 ORDER BY erstellt DESC LIMIT 1)) b), '[]'),
			'akzeptiert', coalesce((SELECT json_agg(json_build_object('schluessel', schluessel, 'begruendung', begruendung) ORDER BY schluessel)
				FROM architektur_hingenommen WHERE tenant_id = $1 AND repo = $2), '[]'),
			'sboms', coalesce((SELECT json_agg(json_build_object('asset', asset, 'version', version, 'pakete', pakete)) FROM (`+repoSbomsSQL("$1", "$2")+`) x), '[]'))::text`,
		sess(r.Context()).TenantID, repo).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// reportArchitektur nimmt das Ergebnis eines Laufs entgegen.
//
//	POST /v1/ci/architektur?repo=acme/shop-api&projekt=shop&commit=…&umfang=voll&fail_on=hoch
//	{"modell": {…}, "mermaid": "flowchart LR …", "befunde": [{"bereich": "sicherheit", "schluessel": "…", …}]}
//
// Antwort 201, mit fail_on und offenen (nicht hingenommenen) Befunden ab diesem Schweregrad 422.
func (s *Server) reportArchitektur(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err == nil {
		err = s.requireKI(r)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	var req struct {
		Modell  archModell   `json:"modell"`
		Mermaid string       `json:"mermaid"`
		Befunde []archBefund `json:"befunde"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if err := pruefeModell(&req.Modell); err != nil {
		writeErr(w, err)
		return
	}
	befunde, err := pruefeBefunde(req.Befunde, &req.Modell)
	if err != nil {
		writeErr(w, err)
		return
	}
	if len(req.Mermaid) > 50_000 {
		writeErr(w, &HTTPError{400, "mermaid: höchstens 50 000 Zeichen"})
		return
	}
	q := r.URL.Query()
	umfang := q.Get("umfang")
	if umfang != "diff" {
		umfang = "voll"
	}
	commit := opt(commitID(q.Get("commit")))
	se := sess(r.Context())
	ctx := r.Context()

	var neu, akzeptiert int
	var entfallen []archBefund
	offen := map[string]int{"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		neu, akzeptiert, entfallen = 0, 0, []archBefund{}
		for k := range offen {
			offen[k] = 0
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('architektur:' || $1 || ':' || $2))`, se.TenantID, repo); err != nil {
			return err
		}
		var vorher []archBefund
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT befunde FROM architektur_laeufe WHERE tenant_id = $1 AND repo = $2 ORDER BY erstellt DESC LIMIT 1`,
			se.TenantID, repo).Scan(&raw)
		erster := errors.Is(err, pgx.ErrNoRows)
		if err != nil && !erster {
			return err
		}
		if raw != nil {
			if err := json.Unmarshal(raw, &vorher); err != nil {
				return err
			}
		}
		hingenommen := map[string]bool{}
		rows, err := tx.Query(ctx, `SELECT schluessel FROM architektur_hingenommen WHERE tenant_id = $1 AND repo = $2`, se.TenantID, repo)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				rows.Close()
				return err
			}
			hingenommen[k] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		alt := map[string]bool{}
		for _, b := range vorher {
			alt[b.key()] = true
		}
		jetzt := map[string]bool{}
		for i := range befunde {
			b := &befunde[i]
			jetzt[b.key()] = true
			// im ersten Lauf ist alles neu, aber das sagt nichts; »neu« heißt: seit dem letzten Lauf
			b.Neu = !erster && !alt[b.key()]
			if b.Neu {
				neu++
			}
			if hingenommen[b.key()] {
				akzeptiert++
				continue
			}
			offen[b.Schwere]++
		}
		// in einem Diff-Lauf prüfen die Agenten nur Änderungen: was sie nicht nennen, gilt nicht als entfallen
		for _, b := range vorher {
			if jetzt[b.key()] {
				continue
			}
			if umfang == "diff" {
				b.Neu = false
				befunde = append(befunde, b)
				if !hingenommen[b.key()] {
					offen[b.Schwere]++
				} else {
					akzeptiert++
				}
				continue
			}
			entfallen = append(entfallen, b)
		}
		var assets []string
		rows, err = tx.Query(ctx, `SELECT DISTINCT asset FROM sboms WHERE tenant_id = $1 AND pipeline = $2`, se.TenantID, repo)
		if err != nil {
			return err
		}
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				rows.Close()
				return err
			}
			assets = append(assets, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		ordneSboms(&req.Modell, assets)
		modell, _ := json.Marshal(req.Modell)
		bef, _ := json.Marshal(befunde)
		ent, _ := json.Marshal(entfallen)
		if _, err := tx.Exec(ctx, `INSERT INTO architektur_laeufe (tenant_id, repo, projekt, commit, umfang, modell, mermaid, befunde, entfallen)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, se.TenantID, repo, projektVon(q.Get("projekt"), repo), commit, umfang, modell,
			clean(req.Mermaid, 50_000), bef, ent); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM architektur_laeufe WHERE tenant_id = $1 AND repo = $2 AND id NOT IN (
			SELECT id FROM architektur_laeufe WHERE tenant_id = $1 AND repo = $2 ORDER BY erstellt DESC LIMIT $3)`, se.TenantID, repo, archLaeufeJeRepo); err != nil {
			return err
		}
		objekt := fmt.Sprintf("%s · %d Komponenten, %d Befunde (%d neu, %d entfallen)", repo, len(req.Modell.Komponenten), len(befunde), neu, len(entfallen))
		_, err = tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, ki) VALUES ($1, $2, $3, $4, true)`,
			se.TenantID, se.UserName, "KI-Architektur-Review abgeschlossen für", clean(objekt, 500))
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	out := map[string]any{
		"neu": neu, "entfallen": len(entfallen), "akzeptiert": akzeptiert, "offen": offen,
		"link": strings.TrimRight(s.cfg.AppURL, "/") + "/architektur?repo=" + strings.ReplaceAll(repo, " ", "%20"),
	}
	status := 201
	if failOn := failOnParam(q.Get("fail_on")); failOn != "" {
		ok, _ := gate(offen, failOn)
		out["gate"] = map[string]any{"failOn": failOn, "bestanden": ok}
		if !ok {
			status = 422
		}
	}
	writeJSON(w, status, out)
}

// listArchitektur gibt je Repository den letzten Lauf und alle hingenommenen Befunde.
//
//	GET /v1/architektur
func (s *Server) listArchitektur(w http.ResponseWriter, r *http.Request) {
	var body []byte
	err := s.db.QueryRow(r.Context(), `SELECT json_build_object(
			'repos', coalesce((SELECT json_agg(x ORDER BY x.projekt, x.repo) FROM (
				SELECT DISTINCT ON (repo) id, repo, projekt, commit, umfang, modell, mermaid, befunde, entfallen, erstellt,
					(SELECT count(*) FROM architektur_laeufe l2 WHERE l2.tenant_id = l.tenant_id AND l2.repo = l.repo) AS laeufe,
					(SELECT coalesce(json_agg(y), '[]') FROM (`+repoSbomsSQL("l.tenant_id", "l.repo")+`) y) AS sboms
				FROM architektur_laeufe l WHERE tenant_id = $1 ORDER BY repo, erstellt DESC) x), '[]'),
			'gesamt', coalesce((SELECT json_agg(g ORDER BY g.projekt) FROM (
				SELECT DISTINCT ON (projekt) projekt, modell, mermaid, vorschlaege, repos, erstellt_in AS "erstelltIn", erstellt
				FROM architektur_gesamt WHERE tenant_id = $1 ORDER BY projekt, erstellt DESC) g), '[]'),
			'hingenommen', coalesce((SELECT json_agg(json_build_object('repo', repo, 'schluessel', schluessel, 'begruendung', begruendung,
				'von', von, 'erstellt', erstellt) ORDER BY repo, schluessel) FROM architektur_hingenommen WHERE tenant_id = $1), '[]'))::text`,
		sess(r.Context()).TenantID).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// hinnehmen markiert einen Befund als bewusst hingenommen (mit Begründung); die Agenten melden ihn dann nicht mehr.
//
//	PUT /v1/architektur/hingenommen {"repo": "acme/shop", "schluessel": "sicherheit/api-ohne-ratenbegrenzung", "begruendung": "…"}
func (s *Server) hinnehmen(w http.ResponseWriter, r *http.Request) {
	var req struct{ Repo, Schluessel, Begruendung string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	repo, schluessel, text := clean(req.Repo, 200), strings.ToLower(strings.TrimSpace(req.Schluessel)), clean(req.Begruendung, 1000)
	bereich, key, _ := strings.Cut(schluessel, "/")
	if repo == "" || !archBereiche[bereich] || !archSchluesselRe.MatchString(key) {
		writeErr(w, &HTTPError{400, "repo und schluessel (bereich/schluessel) sind nötig"})
		return
	}
	if len([]rune(text)) < 10 {
		writeErr(w, &HTTPError{400, "Bitte begründen, warum der Befund hingenommen wird (mindestens 10 Zeichen)."})
		return
	}
	se := sess(r.Context())
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO architektur_hingenommen (tenant_id, repo, schluessel, begruendung, von) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, repo, schluessel) DO UPDATE SET begruendung = excluded.begruendung, von = excluded.von, erstellt = now()`,
			se.TenantID, repo, schluessel, text, se.UserName); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "Architektur-Befund hingenommen", clean(repo+" · "+schluessel+" · "+text, 500), false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// nichtHinnehmen nimmt die Bewertung zurück; der Befund zählt wieder als offen.
//
//	DELETE /v1/architektur/hingenommen?repo=acme/shop&schluessel=sicherheit/api-ohne-ratenbegrenzung
func (s *Server) nichtHinnehmen(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	schluessel := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("schluessel")))
	se := sess(r.Context())
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `DELETE FROM architektur_hingenommen WHERE tenant_id = $1 AND repo = $2 AND schluessel = $3`, se.TenantID, repo, schluessel)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return &HTTPError{404, "Befund ist nicht als hingenommen markiert"}
		}
		return s.logAudit(r.Context(), tx, "Architektur-Befund wieder offen", clean(repo+" · "+schluessel, 500), false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}
