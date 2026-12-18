package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/costa-chown/secupipe-api/internal/config"
	"github.com/costa-chown/secupipe-api/internal/notify"
	"github.com/costa-chown/secupipe-api/internal/scan"
)

// SetScanner tauscht die Anbindung an OSV, EPSS und KEV aus (in Tests ein lokaler Server).
func (s *Server) SetScanner(c *scan.Client) { s.scanner = c }

const maxSbomBytes = 25 << 20

type sbomComponent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl"`
	Lizenz  string `json:"lizenz"`
	// stärkste Prüfsumme aus der SBOM als »Algorithmus:Wert«
	Pruefsumme       string `json:"pruefsumme,omitempty"`
	PruefsummeQuelle string `json:"pruefsummeQuelle,omitempty"`
	Herkunft         string `json:"herkunft"`
	EOL              bool   `json:"eol"`
	// End of Life laut endoflife.date: Produkt, Versionszweig, Ende der Sicherheitsupdates, neuester gepflegter Zweig
	EOLProdukt string `json:"eolProdukt,omitempty"`
	EOLZweig   string `json:"eolZweig,omitempty"`
	EOLSeit    string `json:"eolSeit,omitempty"`
	EOLNeueste string `json:"eolNeueste,omitempty"`
	Befunde    int    `json:"befunde"`
}

type scanResult struct {
	Neu    int           `json:"neu"`    // neu angelegte Befunde
	Gesamt int           `json:"gesamt"` // alle gefundenen Schwachstellen dieser SBOM
	Fehler string        `json:"fehler,omitempty"`
	alarm  []notify.Item // neue Befunde für Alarme
}

// uploadSbom nimmt eine SBOM als JSON entgegen, legt sie an und gleicht sie sofort ab.
//
//	POST /v1/sboms?asset=…&version=…&produkt=…   Body: CycloneDX- oder SPDX-JSON
//
// opt macht aus einem leeren Text NULL.
func opt(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

// commitID lässt nur eine Commit-Kennung zu (Hex, 7 bis 64 Zeichen, z. B. Git-SHA-1 oder SHA-256).
func commitID(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) < 7 || len(v) > 64 {
		return ""
	}
	for _, c := range v {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return v
}

// httpsURL lässt nur absolute https-Adressen zu, damit in der App keine fremden Schemata (javascript: …) verlinkt werden.
func httpsURL(v string) string {
	v = strings.TrimSpace(v)
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(v) > 1000 {
		return ""
	}
	return u.String()
}

func (s *Server) uploadSbom(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSbomBytes))
	if err != nil {
		writeErr(w, &HTTPError{413, "Die Datei ist größer als 25 MB."})
		return
	}
	doc, err := scan.Parse(data)
	if err != nil {
		writeErr(w, &HTTPError{400, err.Error()})
		return
	}
	q := r.URL.Query()
	asset := clean(q.Get("asset"), 200)
	version := clean(q.Get("version"), 100)
	produkt := clean(q.Get("produkt"), 100)
	if asset == "" {
		asset = clean(doc.Name, 200)
	}
	if version == "" {
		version = clean(doc.Version, 100)
	}
	if version == "" {
		version = "ohne Version"
	}
	if asset == "" && produkt == "" {
		writeErr(w, &HTTPError{400, "Bitte angeben, zu welchem Produkt oder System die SBOM gehört."})
		return
	}

	// laufend: eine SBOM je Asset und Version, die jeder Upload ersetzt (z. B. die Paketliste eines Servers)
	laufend := q.Get("laufend") == "1" || q.Get("laufend") == "true"
	if version == "ohne Version" && laufend {
		version = "laufend"
	}

	// Debian- und Ubuntu-Pakete: Prüfsumme der .deb-Datei aus dem Paketarchiv, wenn die SBOM keine nennt.
	// Nicht für laufende SBOMs: ein Server hat über tausend Pakete, das Nachschlagen dauerte zu lange.
	kk := doc.Komponenten
	if !laufend {
		s.debPruefsummen(r.Context(), len(kk), func(i int) string { return kk[i].Purl }, func(i int) bool { return kk[i].Pruefsumme == "" },
			func(i int, sha, quelle string) {
				kk[i].Pruefsumme, kk[i].PruefsummeQuelle, kk[i].Hash = sha, quelle, true
			})
	}

	komps := make([]sbomComponent, len(doc.Komponenten))
	abgleichbar := 0
	for i, c := range doc.Komponenten {
		komps[i] = sbomComponent{
			Name: clean(c.Name, 300), Version: clean(c.Version, 200), Purl: clean(c.Purl, 1000),
			Lizenz: clean(c.Lizenz, 300), Pruefsumme: clean(c.Pruefsumme, 320), PruefsummeQuelle: clean(c.PruefsummeQuelle, 100), Herkunft: "unbekannt",
		}
		if scan.QueryPurl(c.Purl) != "" {
			abgleichbar++
		}
	}
	kjson, _ := json.Marshal(komps)
	// Server mit Angabe des laufenden Kernels: Warnungen zu alten oder noch nicht gestarteten Kerneln
	kernel := clean(doc.Kernel, 100)
	_, hinweise := scan.KernelFilter(doc.Komponenten, kernel)
	hinweise = append(hinweise, scan.TeilHinweise(doc.Komponenten)...)
	if hinweise == nil {
		hinweise = []scan.Hinweis{}
	}
	hjson, _ := json.Marshal(hinweise)
	quelle := "Upload"
	se := sess(r.Context())
	// Upload aus einer Pipeline: der Name der Pipeline (z. B. das Repo) erscheint im Protokoll und als Quelle
	if strings.HasPrefix(se.UserID, "token:") {
		if p := clean(q.Get("pipeline"), 120); p != "" {
			se.UserName = "Pipeline · " + p
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, se))
		}
		quelle = strings.Replace(se.UserName, "Pipeline · ", "CI · ", 1)
	}
	if doc.Werkzeug != "" {
		quelle += " · " + clean(doc.Werkzeug, 100)
	}

	// Herkunft aus der Pipeline (optional): Commit, Branch, Links zu Commit und Lauf
	var pipeline, commit, ref, commitURL, runURL *string
	if strings.HasPrefix(se.UserID, "token:") {
		pipeline = opt(clean(q.Get("pipeline"), 120))
	}
	commit = opt(commitID(q.Get("commit")))
	ref = opt(clean(q.Get("ref"), 200))
	commitURL = opt(httpsURL(q.Get("commit_url")))
	runURL = opt(httpsURL(q.Get("run_url")))

	var id string
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if produkt != "" {
			if err := tx.QueryRow(r.Context(), `SELECT name FROM products WHERE tenant_id = $1 AND id = $2`, se.TenantID, produkt).Scan(&asset); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return &HTTPError{400, "Produkt nicht gefunden"}
				}
				return err
			}
		}
		// neues Projekt (Asset) im Plan Free nur, solange das Limit nicht erreicht ist
		var known bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM sboms WHERE tenant_id = $1 AND asset = $2)`, se.TenantID, asset).Scan(&known); err != nil {
			return err
		}
		if !known {
			if err := s.checkFree(r.Context(), se.TenantID, "projekt"); err != nil {
				return err
			}
		}
		if produkt != "" {
			if err := tx.QueryRow(r.Context(), `SELECT name FROM products WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, se.TenantID, produkt).Scan(&asset); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return &HTTPError{400, "Produkt nicht gefunden"}
				}
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock(hashtext('sboms:' || $1))`, se.TenantID); err != nil {
			return err
		}
		if laufend {
			// vorhandene laufende SBOM ersetzen: gleiche Kennung, neue Komponenten
			err := tx.QueryRow(r.Context(), `
				UPDATE sboms SET format = $4, erstellt = now(), quelle = $5, vollstaendigkeit = $6, komponenten = $7, basis = $8, kernel = $9, hinweise = $10
				WHERE tenant_id = $1 AND asset = $2 AND version = $3 AND laufend RETURNING id`,
				se.TenantID, asset, version, doc.Format, quelle, doc.Vollstaendigkeit(), kjson, opt(clean(doc.System, 100)), opt(kernel), hjson).Scan(&id)
			if err == nil {
				return nil // kein Protokolleintrag je Upload: ein Server meldet sich täglich
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if err := tx.QueryRow(r.Context(), `
			SELECT 'S-' || (coalesce(max(substring(id FROM 3)::int), 0) + 1)
			FROM sboms WHERE tenant_id = $1 AND id ~ '^S-[0-9]{1,9}$'`, se.TenantID).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `
			INSERT INTO sboms (tenant_id, id, asset, version, format, erstellt, quelle, signiert, vollstaendigkeit, komponenten,
				pipeline, commit, ref, commit_url, run_url, basis, laufend, kernel, hinweise)
			VALUES ($1, $2, $3, $4, $5, now(), $6, false, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
			se.TenantID, id, asset, version, doc.Format, quelle, doc.Vollstaendigkeit(), kjson,
			pipeline, commit, ref, commitURL, runURL, opt(clean(doc.System, 100)), laufend, opt(kernel), hjson); err != nil {
			return err
		}
		if produkt != "" {
			// neue Version vorne einreihen, eine gleichnamige ersetzen
			if _, err := tx.Exec(r.Context(), `
				UPDATE products SET versionen =
					jsonb_build_array(jsonb_build_object('version', $3::text, 'release', now(), 'sbomId', $4::text, 'offene', 0, 'signiert', false))
					|| coalesce((SELECT jsonb_agg(e ORDER BY i) FROM jsonb_array_elements(versionen) WITH ORDINALITY x(e, i)
					             WHERE e->>'version' <> $3), '[]')
				WHERE tenant_id = $1 AND id = $2`, se.TenantID, produkt, version, id); err != nil {
				return err
			}
		}
		return s.logAudit(r.Context(), tx, "hat eine SBOM hochgeladen für", fmt.Sprintf("%s %s · %d Komponenten", asset, version, len(komps)), false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}

	if laufend {
		// Große Paketlisten gleichen wir im Hintergrund ab; die Antwort wartet nicht darauf.
		go s.scanLaufend(se.TenantID, id)
		writeJSON(w, 202, map[string]any{
			"id": id, "asset": asset, "version": version, "format": doc.Format, "komponenten": len(komps), "abgleichbar": abgleichbar,
			"abgleich": "läuft im Hintergrund", "link": strings.TrimRight(s.cfg.AppURL, "/") + "/sboms/" + id,
		})
		return
	}
	res := s.scanAndReport(r.Context(), se.TenantID, id)
	out := map[string]any{
		"id": id, "asset": asset, "version": version, "format": doc.Format,
		"komponenten": len(komps), "abgleichbar": abgleichbar, "vollstaendigkeit": doc.Vollstaendigkeit(),
		"neu": res.Neu, "gesamt": res.Gesamt, "fehler": res.Fehler,
		"link": strings.TrimRight(s.cfg.AppURL, "/") + "/sboms/" + id,
	}
	offen, err := s.offeneBefunde(r.Context(), se.TenantID, asset+" "+version)
	if err != nil {
		writeErr(w, err)
		return
	}
	out["offen"] = offen
	// Freigabe-Gate für Pipelines: ?fail_on=kritisch (oder critical, hoch/high, …) → 422, wenn offene Befunde ab diesem Schweregrad vorliegen
	status := 201
	if failOn := failOnParam(q.Get("fail_on")); failOn != "" {
		ok, _ := gate(offen, failOn)
		out["gate"] = map[string]any{"failOn": failOn, "bestanden": ok}
		if !ok {
			status = 422
		}
	}
	// Verstöße gegen Richtlinien stehen immer in der Antwort; mit ?richtlinien=1 (oder policies=1) lässt eine
	// blockierende Richtlinie die Pipeline scheitern (422).
	stand, blockiert, err := s.richtlinienStand(r.Context(), se.TenantID, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	out["richtlinien"] = stand
	if p := q.Get("richtlinien") + q.Get("policies"); (p == "1" || p == "true") && blockiert {
		stand["bestanden"] = false
		status = 422
	} else if p == "1" || p == "true" {
		stand["bestanden"] = true
	}
	writeJSON(w, status, out)
}

func failOnParam(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "kritisch", "critical":
		return "kritisch"
	case "hoch", "high":
		return "hoch"
	case "mittel", "medium":
		return "mittel"
	case "niedrig", "low":
		return "niedrig"
	}
	return ""
}

// rescanSbom gleicht eine vorhandene SBOM erneut ab.
func (s *Server) rescanSbom(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var exists bool
	if err := s.db.QueryRow(r.Context(), `SELECT true FROM sboms WHERE tenant_id = $1 AND id = $2`, sess(r.Context()).TenantID, id).Scan(&exists); err != nil {
		writeErr(w, err)
		return
	}
	// fehlende Prüfsummen von Debian- und Ubuntu-Paketen nachtragen; ein Ausfall des Archivs stört den Abgleich nicht
	if err := s.debPruefsummenNachtragen(r.Context(), sess(r.Context()).TenantID, id); err != nil {
		slog.Warn("deb-pruefsummen", "sbom", id, "err", err)
	}
	res := s.scanAndReport(r.Context(), sess(r.Context()).TenantID, id)
	if res.Fehler != "" {
		writeErr(w, &HTTPError{502, res.Fehler})
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) scanAndReport(ctx context.Context, tenantID, id string) scanResult {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	res, err := s.scanSbom(ctx, tenantID, id)
	if err != nil {
		slog.Warn("sbom-abgleich", "tenant", tenantID, "sbom", id, "err", err)
		res.Fehler = "Der Abgleich mit der Schwachstellendatenbank ist fehlgeschlagen. Bitte später erneut versuchen."
		return res
	}
	// Upload oder »Jetzt prüfen«: Alarme und, wo eingeschaltet, Info-Meldung auch bei grünem Ergebnis
	go s.alert(tenantID, id, res.alarm, true)
	return res
}

// frist für die Bewertung eines neuen Befunds; aktiv ausgenutzte Lücken lösen die 24-Stunden-Frist aus.
func bewertungsfrist(v *scan.Vuln) time.Duration {
	if v.KEV {
		return 24 * time.Hour
	}
	switch v.Schwere {
	case "kritisch":
		return 7 * 24 * time.Hour
	case "hoch":
		return 14 * 24 * time.Hour
	case "mittel":
		return 30 * 24 * time.Hour
	}
	return 90 * 24 * time.Hour
}

// scanLaufend gleicht eine laufende SBOM im Hintergrund ab und alarmiert bei neuen Befunden.
// Schlägt der Abgleich fehl, holt ihn die regelmäßige Neuprüfung nach.
func (s *Server) scanLaufend(tenantID, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()
	res, err := s.scanSbom(ctx, tenantID, id)
	if err != nil {
		slog.Warn("sbom-abgleich", "tenant", tenantID, "sbom", id, "err", err)
		s.db.Exec(context.Background(), `UPDATE sboms SET abgeglichen = to_timestamp(0) WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		return
	}
	s.alert(tenantID, id, res.alarm, false)
}

// scanTimeout begrenzt einen Abgleich im Hintergrund; große Paketlisten brauchen beim ersten Mal mehrere Minuten.
const scanTimeout = 8 * time.Minute

// scanSbom gleicht die Komponenten einer SBOM ab, legt neue Befunde an und aktualisiert die Zähler.
func (s *Server) scanSbom(ctx context.Context, tenantID, id string) (scanResult, error) {
	var (
		res     scanResult
		asset   string
		version string
		komps   []scan.Component
		laufend bool
		kernel  *string
		basis   *string
		stand   time.Time
	)
	if err := s.db.QueryRow(ctx, `SELECT asset, version, komponenten, laufend, kernel, basis, erstellt FROM sboms WHERE tenant_id = $1 AND id = $2`, tenantID, id).
		Scan(&asset, &version, &komps, &laufend, &kernel, &basis, &stand); err != nil {
		return res, err
	}
	// End of Life: Komponenten und Betriebssystem, deren Versionszweig keine Sicherheitsupdates mehr erhält.
	// Ohne Katalog (Quelle nicht erreichbar) bleiben die bisherigen Angaben stehen.
	eolMap, eolSystem := s.scanner.EndOfLife(ctx, komps, deref(basis))
	eolBekannt := eolMap != nil
	eolJSON := map[string]map[string]any{}
	for purl, e := range eolMap {
		eolJSON[purl] = map[string]any{"eol": true, "eolProdukt": e.Produkt, "eolZweig": e.Zweig, "eolSeit": e.Seit, "eolNeueste": e.Neueste}
	}
	systemHinweis := []map[string]any{}
	if eolSystem != nil {
		systemHinweis = append(systemHinweis, map[string]any{"art": "system_eol", "produkt": eolSystem.Produkt, "zweig": eolSystem.Zweig,
			"seit": eolSystem.Seit, "neueste": eolSystem.Neueste})
	}
	if kernel != nil {
		// nur die Pakete des laufenden Kernels abgleichen; alte Kernel und linux-libc-dev zählen nicht
		komps, _ = scan.KernelFilter(komps, *kernel)
	}
	hits, err := s.scanner.Match(ctx, komps)
	if err != nil {
		return res, err
	}
	label := asset + " " + version

	var neue []string
	var alarm []notify.Item
	ueberholt := false
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		alarm = nil
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('findings:' || $1))`, tenantID); err != nil {
			return err
		}
		// Wurde die SBOM seit dem Laden ersetzt (laufende SBOM, neuer Upload), gilt dieser Abgleich nicht mehr:
		// er würde Befunde des neuen Stands schließen. Der Abgleich des neuen Stands läuft bereits.
		var aktuell time.Time
		if err := tx.QueryRow(ctx, `SELECT erstellt FROM sboms WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, id).Scan(&aktuell); err != nil {
			return err
		}
		if !aktuell.Equal(stand) {
			ueberholt = true
			return nil
		}
		var next int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(substring(id FROM 3)::int), 1000) + 1
			FROM findings WHERE tenant_id = $1 AND id ~ '^F-[0-9]{1,9}$'`, tenantID).Scan(&next); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, h := range hits {
			key := h.Vuln.ID + "|" + h.Komponente.Purl
			if seen[key] {
				continue
			}
			seen[key] = true
			var fix *string
			if h.Fix != "" {
				fix = &h.Fix
			}
			var inserted bool
			if err := tx.QueryRow(ctx, `
				INSERT INTO findings (tenant_id, id, cve, titel, beschreibung, komponente, version, fix_version, purl, schwere,
				                      cvss, epss, kev, erreichbar, assets, vex, frist, zustaendig, quelle, erkannt, euvd, euvd_ausgenutzt)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL, ARRAY[$14::text], 'in_pruefung',
				        now() + make_interval(secs => $15), 'Nicht zugewiesen', $16, now(), $17, $18)
				ON CONFLICT (tenant_id, quelle, purl) WHERE quelle IS NOT NULL AND art = 'paket' DO UPDATE SET
					assets = (SELECT array_agg(DISTINCT a ORDER BY a) FROM unnest(findings.assets || EXCLUDED.assets) a),
					cve = EXCLUDED.cve,
					-- von der Prüfung selbst geschlossen und jetzt wieder gemeldet: wieder öffnen
					vex = CASE WHEN findings.vex = 'behoben' AND findings.vex_begruendung LIKE 'Automatisch geschlossen:%' THEN 'in_pruefung' ELSE findings.vex END,
					vex_begruendung = CASE WHEN findings.vex = 'behoben' AND findings.vex_begruendung LIKE 'Automatisch geschlossen:%' THEN NULL ELSE findings.vex_begruendung END,
					cvss = coalesce(EXCLUDED.cvss, findings.cvss),
					epss = coalesce(EXCLUDED.epss, findings.epss),
					kev = findings.kev OR EXCLUDED.kev,
					euvd = coalesce(EXCLUDED.euvd, findings.euvd),
					euvd_ausgenutzt = findings.euvd_ausgenutzt OR EXCLUDED.euvd_ausgenutzt,
					fix_version = coalesce(findings.fix_version, EXCLUDED.fix_version)
				RETURNING xmax = 0`,
				tenantID, fmt.Sprintf("F-%d", next), h.Vuln.CVE, clean(h.Vuln.Titel, 300), clean(h.Vuln.Beschreibung, 4000),
				h.Komponente.Name, h.Komponente.Version, fix, h.Komponente.Purl, h.Vuln.Schwere,
				h.Vuln.CVSS, h.Vuln.EPSS, h.Vuln.KEV, label, bewertungsfrist(h.Vuln).Seconds(), h.Vuln.ID,
				opt(h.Vuln.EUVD), h.Vuln.EUVDAusgenutzt).Scan(&inserted); err != nil {
				return err
			}
			if inserted {
				alarm = append(alarm, notify.Item{ID: fmt.Sprintf("F-%d", next), CVE: h.Vuln.CVE, Titel: h.Vuln.Titel, Schwere: h.Vuln.Schwere,
					Komponente: h.Komponente.Name, Version: h.Komponente.Version, Fix: h.Fix, KEV: h.Vuln.KEV || h.Vuln.EUVDAusgenutzt, EPSS: h.Vuln.EPSS,
					Link: strings.TrimRight(s.cfg.AppURL, "/") + "/schwachstellen?id=" + fmt.Sprintf("F-%d", next)})
				next++
				neue = append(neue, h.Vuln.CVE)
			}
		}
		res.Gesamt = len(seen)
		res.Neu = len(neue)

		// Laufende SBOM (z. B. ein Server): Befunde, die diese Prüfung nicht mehr meldet, gehören nicht mehr zu diesem Asset –
		// das Paket wurde aktualisiert oder entfernt, oder die Distribution hat den Hinweis des Herstellers abgelöst.
		// Hat ein offener Befund danach kein Asset mehr, gilt er als behoben.
		if laufend {
			keys := make([]string, 0, len(seen))
			for k := range seen {
				keys = append(keys, k)
			}
			if _, err := tx.Exec(ctx, `
				UPDATE findings f SET
					assets = array_remove(f.assets, $2),
					vex = CASE WHEN array_remove(f.assets, $2) = '{}' AND f.vex IN ('in_pruefung', 'betroffen') THEN 'behoben' ELSE f.vex END,
					vex_begruendung = CASE WHEN array_remove(f.assets, $2) = '{}' AND f.vex IN ('in_pruefung', 'betroffen')
						THEN 'Automatisch geschlossen: ' || $2 || ' enthält das betroffene Paket in dieser Version nicht mehr, oder die Meldung gilt nach erneutem Abgleich nicht mehr (z. B. abgelöst durch den Hinweis der Distribution oder laut Datenbank des Herstellers nicht betroffen).'
						ELSE f.vex_begruendung END
				WHERE f.tenant_id = $1 AND f.art = 'paket' AND f.quelle IS NOT NULL AND $2 = ANY(f.assets)
				  AND f.quelle NOT LIKE 'CSAF %' -- aus einem Hinweis des Herstellers übernommen, nicht aus diesem Abgleich
				  AND NOT (f.quelle || '|' || f.purl = ANY($3::text[]))`, tenantID, label, keys); err != nil {
				return err
			}
		}

		// offene Befunde je Komponente (gefundene nur für dieses Asset) und je Produktversion
		if _, err := tx.Exec(ctx, `
			UPDATE sboms s SET abgeglichen = now(), komponenten = coalesce((
				SELECT jsonb_agg(
					CASE WHEN $4 THEN (c - 'eolProdukt' - 'eolZweig' - 'eolSeit' - 'eolNeueste') || '{"eol": false}'::jsonb || coalesce($5::jsonb -> (c->>'purl'), '{}'::jsonb)
					     ELSE c END
					|| jsonb_build_object('befunde', (
					SELECT count(*) FROM findings f
					WHERE f.tenant_id = s.tenant_id AND f.art = 'paket' AND f.purl = c->>'purl' AND f.vex IN ('in_pruefung', 'betroffen')
					  AND (f.quelle IS NULL OR $3 = ANY(f.assets)))) ORDER BY i)
				FROM jsonb_array_elements(s.komponenten) WITH ORDINALITY x(c, i)), '[]'),
				hinweise = CASE WHEN $4 THEN coalesce((SELECT jsonb_agg(h) FROM jsonb_array_elements(s.hinweise) h WHERE h->>'art' <> 'system_eol'), '[]'::jsonb) || $6::jsonb
				                ELSE s.hinweise END
			WHERE tenant_id = $1 AND id = $2`, tenantID, id, label, eolBekannt, eolJSON, systemHinweis); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE products p SET versionen = (
				SELECT jsonb_agg(CASE WHEN e->>'sbomId' = $2 THEN e || jsonb_build_object('offene', (
					SELECT count(*) FROM findings f
					WHERE f.tenant_id = p.tenant_id AND $3 = ANY(f.assets) AND f.vex IN ('in_pruefung', 'betroffen'))) ELSE e END ORDER BY i)
				FROM jsonb_array_elements(p.versionen) WITH ORDINALITY x(e, i))
			WHERE tenant_id = $1 AND versionen @> jsonb_build_array(jsonb_build_object('sbomId', $2::text))`, tenantID, id, label); err != nil {
			return err
		}

		if len(neue) > 0 {
			objekt := label + " · " + strings.Join(neue, ", ")
			if len(neue) > 3 {
				objekt = fmt.Sprintf("%s · %s und %d weitere", label, strings.Join(neue[:3], ", "), len(neue)-3)
			}
			aktion := "hat eine neue Schwachstelle gefunden in"
			if len(neue) > 1 {
				aktion = "hat neue Schwachstellen gefunden in"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, art) VALUES ($1, 'Secupipe', $2, $3, 'system')`,
				tenantID, aktion, clean(objekt, 500)); err != nil {
				return err
			}
		}
		return nil
	})
	if ueberholt {
		return scanResult{}, nil
	}
	res.alarm = alarm
	if err == nil {
		// Richtlinien am neuen Stand prüfen; ein Fehler dabei macht den Abgleich nicht ungültig
		if perr := s.evalSbom(ctx, tenantID, id); perr != nil {
			slog.Warn("richtlinien", "tenant", tenantID, "sbom", id, "err", perr)
		}
	}
	return res, err
}

// scanEvery ist der Abstand der Neuprüfung für den Plan der Firma.
func (s *Server) scanEvery(p planState) time.Duration {
	iv := s.cfg.Scan
	switch {
	case iv.Off:
		return 0
	case p.name() == "enterprise":
		return iv.Enterprise
	case p.name() == "team":
		return iv.Team
	}
	return iv.Free
}

// Rescan prüft alle bereits abgeglichenen SBOMs regelmäßig erneut, damit neu veröffentlichte
// Schwachstellen auch ohne neuen Upload als Befund erscheinen. Wie oft, hängt vom Plan ab:
// Free alle 6 Stunden, Team alle 3 Stunden, Enterprise laufend (Standard alle 5 Minuten).
func (s *Server) Rescan(ctx context.Context, iv config.ScanIntervals) {
	if iv.Off || iv.Free <= 0 || iv.Team <= 0 || iv.Enterprise <= 0 {
		return
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		// Intervall je Zeile: Enterprise (auch eigene Firma) > Team (bezahltes Abo) > Free
		rows, err := s.db.Query(ctx, `SELECT x.tenant, x.id, x.secs FROM (
			SELECT s.tenant_id::text AS tenant, s.id, s.abgeglichen,
				CASE WHEN t.enterprise OR t.id::text = ANY($4) THEN $3::float8
				     WHEN t.plan_status IN ('active', 'past_due') THEN $2::float8
				     ELSE $1::float8 END AS secs
			FROM sboms s JOIN tenants t ON t.id = s.tenant_id
			WHERE s.abgeglichen IS NOT NULL) x
			WHERE x.abgeglichen < now() - make_interval(secs => x.secs)
			ORDER BY x.abgeglichen + make_interval(secs => x.secs) LIMIT 50`,
			iv.Free.Seconds(), iv.Team.Seconds(), iv.Enterprise.Seconds(), s.cfg.InternalTenants)
		if err != nil {
			slog.Error("rescan", "err", err)
			continue
		}
		type job struct {
			tenant, id string
			secs       float64
		}
		var jobs []job
		for rows.Next() {
			var j job
			if rows.Scan(&j.tenant, &j.id, &j.secs) == nil {
				jobs = append(jobs, j)
			}
		}
		rows.Close()
		for _, j := range jobs {
			c, cancel := context.WithTimeout(ctx, scanTimeout)
			res, err := s.scanSbom(c, j.tenant, j.id)
			cancel()
			if err != nil {
				slog.Warn("rescan", "tenant", j.tenant, "sbom", j.id, "err", err)
				// nicht sofort wiederholen: der nächste Versuch folgt nach dem halben Intervall
				s.db.Exec(ctx, `UPDATE sboms SET abgeglichen = now() - make_interval(secs => $3) WHERE tenant_id = $1 AND id = $2`,
					j.tenant, j.id, j.secs/2)
				continue
			}
			if res.Neu > 0 {
				slog.Info("rescan: neue Befunde", "tenant", j.tenant, "sbom", j.id, "neu", res.Neu)
				go s.alert(j.tenant, j.id, res.alarm, false)
			}
		}
	}
}
