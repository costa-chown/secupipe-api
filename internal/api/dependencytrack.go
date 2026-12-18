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
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/costa-chown/secupipe-api/internal/scan"
)

// Anbindung an OWASP Dependency-Track: Secupipe liest die Projekte einer vorhandenen Instanz über deren
// API (v1, Kopfzeile X-Api-Key, Berechtigung VIEW_PORTFOLIO), holt je Projekt die SBOM als CycloneDX und
// führt sie als laufende SBOM. Jeder Lauf ersetzt den Stand; Befunde, Fristen und Alarme entstehen wie
// bei einem Upload aus der Pipeline.

const (
	dtMaxProjekte = 1000
	dtSeite       = 100
	dtAlle        = 6 * time.Hour
	dtHaengt      = 30 * time.Minute // ein Lauf, der länger »läuft«, gilt als abgebrochen
	dtWer         = "Dependency-Track"
)

type dtConn struct{ URL, Token string }

type dtProject struct {
	UUID    string `json:"uuid"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// dtBase macht aus der eingegebenen Adresse die Basis der API: ohne Schrägstrich am Ende, ohne /api.
func dtBase(u string) string {
	u = strings.TrimRight(u, "/")
	u = strings.TrimSuffix(u, "/api/v1")
	return strings.TrimSuffix(u, "/api")
}

// dtGet ruft einen Pfad der API ab und liefert höchstens max Bytes der Antwort.
func (s *Server) dtGet(ctx context.Context, c dtConn, path string, max int64) ([]byte, error) {
	if _, err := s.notifier.CheckURL(c.URL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Api-Key", c.Token)
	req.Header.Set("User-Agent", "Secupipe-Import/1.0")
	res, err := s.notifier.HTTP.Do(req)
	if err != nil {
		return nil, errors.New("Dependency-Track ist nicht erreichbar. Die Instanz muss aus dem Internet über https erreichbar sein.")
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == 401 || res.StatusCode == 403:
		return nil, errors.New("Dependency-Track lehnt den API-Schlüssel ab. Der Schlüssel braucht die Berechtigung VIEW_PORTFOLIO.")
	case res.StatusCode == 404:
		return nil, errors.New("Unter dieser Adresse antwortet keine Dependency-Track-API. Bitte die Adresse der API angeben, nicht die der Oberfläche.")
	case res.StatusCode >= 300:
		return nil, fmt.Errorf("Dependency-Track antwortet mit Status %d.", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, errors.New("Die Antwort von Dependency-Track ist abgebrochen.")
	}
	if int64(len(data)) > max {
		return nil, errors.New("Die Antwort von Dependency-Track ist zu groß.")
	}
	return data, nil
}

// dtProjects liest die aktiven Projekte seitenweise.
func (s *Server) dtProjects(ctx context.Context, c dtConn, limit int) ([]dtProject, error) {
	var all []dtProject
	for page := 1; len(all) < limit; page++ {
		data, err := s.dtGet(ctx, c, "/api/v1/project?excludeInactive=true&pageSize="+strconv.Itoa(dtSeite)+"&pageNumber="+strconv.Itoa(page), 8<<20)
		if err != nil {
			return nil, err
		}
		var ps []dtProject
		if err := json.Unmarshal(data, &ps); err != nil {
			return nil, errors.New("Unter dieser Adresse antwortet keine Dependency-Track-API. Bitte die Adresse der API angeben, nicht die der Oberfläche.")
		}
		all = append(all, ps...)
		if len(ps) < dtSeite {
			break
		}
	}
	if len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

func (s *Server) loadDT(ctx context.Context, tenantID string) (dtConn, error) {
	var c dtConn
	err := s.db.QueryRow(ctx, `SELECT url, token FROM dependency_track WHERE tenant_id = $1`, tenantID).Scan(&c.URL, &c.Token)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, &HTTPError{404, "Dependency-Track ist noch nicht verbunden. Ein Administrator richtet es unter Integrationen ein."}
	}
	return c, err
}

// getDT liefert den Stand der Anbindung, ohne den API-Schlüssel.
func (s *Server) getDT(w http.ResponseWriter, r *http.Request) {
	var u string
	var laeuft bool
	var abgleich *time.Time
	var fehler *string
	var projekte, ausgelassen int
	err := s.db.QueryRow(r.Context(), `SELECT url, coalesce(laeuft_seit > now() - make_interval(secs => $2), false), letzter_abgleich, letzter_fehler, projekte, ausgelassen
		FROM dependency_track WHERE tenant_id = $1`, sess(r.Context()).TenantID, dtHaengt.Seconds()).Scan(&u, &laeuft, &abgleich, &fehler, &projekte, &ausgelassen)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 200, map[string]any{"verbunden": false})
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"verbunden": true, "url": u, "laeuft": laeuft, "letzterAbgleich": abgleich,
		"letzterFehler": fehler, "projekte": projekte, "ausgelassen": ausgelassen})
}

// putDT speichert Adresse und API-Schlüssel, prüft die Verbindung und startet die erste Übernahme.
func (s *Server) putDT(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL   string `json:"url"`
		Token string `json:"token"` // leer = bisherigen Schlüssel behalten
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	se := sess(r.Context())
	u, err := s.notifier.CheckURL(req.URL)
	if err != nil {
		writeErr(w, &HTTPError{400, err.Error()})
		return
	}
	c := dtConn{URL: dtBase(u), Token: strings.TrimSpace(req.Token)}
	if c.Token == "" {
		// der gespeicherte Schlüssel gilt nur für die gespeicherte Adresse: sonst ließe er sich an einen fremden Server schicken
		if old, err := s.loadDT(r.Context(), se.TenantID); err == nil {
			if old.URL != c.URL {
				writeErr(w, &HTTPError{400, "Für eine neue Adresse bitte den API-Schlüssel erneut eingeben."})
				return
			}
			c.Token = old.Token
		}
	}
	if c.Token == "" || len(c.Token) > 500 {
		writeErr(w, &HTTPError{400, "Bitte den API-Schlüssel angeben."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if _, err := s.dtProjects(ctx, c, 1); err != nil {
		writeErr(w, &HTTPError{400, err.Error()})
		return
	}
	host := c.URL
	if p, err := url.Parse(c.URL); err == nil {
		host = p.Host
	}
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO dependency_track (tenant_id, url, token) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id) DO UPDATE SET url = $2, token = $3, letzter_fehler = NULL`, se.TenantID, c.URL, c.Token); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat Dependency-Track verbunden:", host, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	go s.dtSync(context.WithoutCancel(r.Context()), se.TenantID)
	w.WriteHeader(204)
}

// deleteDT trennt die Verbindung. Bereits übernommene SBOMs und ihre Befunde bleiben erhalten.
func (s *Server) deleteDT(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `DELETE FROM dependency_track WHERE tenant_id = $1`, sess(r.Context()).TenantID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat die Verbindung zu Dependency-Track getrennt", "", false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// syncDT startet eine Übernahme von Hand; sie läuft im Hintergrund, der Stand steht in getDT.
func (s *Server) syncDT(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	if _, err := s.loadDT(r.Context(), se.TenantID); err != nil {
		writeErr(w, err)
		return
	}
	go s.dtSync(context.WithoutCancel(r.Context()), se.TenantID)
	w.WriteHeader(202)
}

// DTSync übernimmt regelmäßig den Stand aller verbundenen Dependency-Track-Instanzen.
func (s *Server) DTSync(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		rows, err := s.db.Query(ctx, `SELECT tenant_id::text FROM dependency_track
			WHERE letzter_abgleich IS NULL OR letzter_abgleich < now() - make_interval(secs => $1)
			ORDER BY letzter_abgleich NULLS FIRST LIMIT 20`, dtAlle.Seconds())
		if err != nil {
			slog.Error("dependency-track", "err", err)
			continue
		}
		var tenants []string
		for rows.Next() {
			var t string
			if rows.Scan(&t) == nil {
				tenants = append(tenants, t)
			}
		}
		rows.Close()
		for _, t := range tenants {
			s.dtSync(ctx, t)
		}
	}
}

// dtSync holt die SBOMs aller aktiven Projekte einer Firma und gleicht sie ab. Je Firma läuft nur eine Übernahme.
func (s *Server) dtSync(ctx context.Context, tenantID string) {
	var c dtConn
	err := s.db.QueryRow(ctx, `UPDATE dependency_track SET laeuft_seit = now()
		WHERE tenant_id = $1 AND (laeuft_seit IS NULL OR laeuft_seit < now() - make_interval(secs => $2))
		RETURNING url, token`, tenantID, dtHaengt.Seconds()).Scan(&c.URL, &c.Token)
	if err != nil {
		return // nicht verbunden oder ein Lauf ist schon unterwegs
	}
	ctx, cancel := context.WithTimeout(ctx, dtHaengt)
	defer cancel()
	n, ausgelassen, err := s.dtImport(ctx, tenantID, c)
	var fehler *string
	if err != nil {
		slog.Warn("dependency-track", "tenant", tenantID, "err", err)
		fehler = opt(clean(err.Error(), 300))
	}
	// Abschluss auch dann vermerken, wenn die Zeit des Laufs abgelaufen ist
	done := context.WithoutCancel(ctx)
	s.db.Exec(done, `UPDATE dependency_track SET laeuft_seit = NULL, letzter_abgleich = now(), letzter_fehler = $2, projekte = $3, ausgelassen = $4
		WHERE tenant_id = $1`, tenantID, fehler, n, ausgelassen)
}

// dtImport übernimmt die Projekte: n übernommene, ausgelassen = wegen des Limits im Plan Free nicht angelegt.
func (s *Server) dtImport(ctx context.Context, tenantID string, c dtConn) (n, ausgelassen int, err error) {
	projects, err := s.dtProjects(ctx, c, dtMaxProjekte)
	if err != nil {
		return 0, 0, err
	}
	quelle := dtWer
	if p, perr := url.Parse(c.URL); perr == nil && p.Host != "" {
		quelle += " · " + clean(p.Host, 100)
	}
	neu := 0
	var letzter error
	for _, p := range projects {
		if ctx.Err() != nil {
			return n, ausgelassen, errors.New("Die Übernahme hat zu lange gedauert und wurde abgebrochen; der nächste Lauf setzt sie fort.")
		}
		asset := clean(p.Name, 200)
		if asset == "" || p.UUID == "" {
			continue
		}
		version := clean(p.Version, 100)
		if version == "" {
			version = "laufend"
		}
		data, gerr := s.dtGet(ctx, c, "/api/v1/bom/cyclonedx/project/"+url.PathEscape(p.UUID)+"?format=json&variant=inventory", maxSbomBytes)
		if gerr != nil {
			letzter = fmt.Errorf("%s: %s", asset, gerr.Error())
			continue
		}
		doc, perr := scan.Parse(data)
		if perr != nil || len(doc.Komponenten) == 0 {
			continue // Projekt ohne SBOM: in Dependency-Track angelegt, aber noch nichts importiert
		}
		id, angelegt, serr := s.dtStore(ctx, tenantID, asset, version, quelle, doc)
		var he *HTTPError
		if errors.As(serr, &he) && he.Status == http.StatusPaymentRequired {
			ausgelassen++
			continue
		}
		if serr != nil {
			return n, ausgelassen, serr
		}
		n++
		if angelegt {
			neu++
		}
		// nacheinander abgleichen: viele Projekte auf einmal würden OSV überlasten
		s.scanLaufend(tenantID, id)
	}
	if neu > 0 {
		s.db.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, ki) VALUES ($1, $2, $3, $4, false)`,
			tenantID, dtWer, "hat SBOMs übernommen:", fmt.Sprintf("%d neue Projekte", neu))
	}
	return n, ausgelassen, letzter
}

// dtStore legt die SBOM eines Projekts als laufende SBOM an oder ersetzt deren Stand.
func (s *Server) dtStore(ctx context.Context, tenantID, asset, version, quelle string, doc scan.Doc) (id string, angelegt bool, err error) {
	komps := make([]sbomComponent, len(doc.Komponenten))
	for i, k := range doc.Komponenten {
		komps[i] = sbomComponent{
			Name: clean(k.Name, 300), Version: clean(k.Version, 200), Purl: clean(k.Purl, 1000),
			Lizenz: clean(k.Lizenz, 300), Pruefsumme: clean(k.Pruefsumme, 320), PruefsummeQuelle: clean(k.PruefsummeQuelle, 100), Herkunft: "unbekannt",
		}
	}
	kjson, _ := json.Marshal(komps)
	hinweise := scan.TeilHinweise(doc.Komponenten)
	if hinweise == nil {
		hinweise = []scan.Hinweis{}
	}
	hjson, _ := json.Marshal(hinweise)
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('sboms:' || $1))`, tenantID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `
			UPDATE sboms SET format = $4, erstellt = now(), quelle = $5, vollstaendigkeit = $6, komponenten = $7, basis = $8, hinweise = $9
			WHERE tenant_id = $1 AND asset = $2 AND version = $3 AND laufend RETURNING id`,
			tenantID, asset, version, doc.Format, quelle, doc.Vollstaendigkeit(), kjson, opt(clean(doc.System, 100)), hjson).Scan(&id)
		if err == nil || !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// neues Projekt (Asset) im Plan Free nur, solange das Limit nicht erreicht ist
		var known bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sboms WHERE tenant_id = $1 AND asset = $2)`, tenantID, asset).Scan(&known); err != nil {
			return err
		}
		if !known {
			if err := s.checkFree(ctx, tenantID, "projekt"); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, `
			SELECT 'S-' || (coalesce(max(substring(id FROM 3)::int), 0) + 1)
			FROM sboms WHERE tenant_id = $1 AND id ~ '^S-[0-9]{1,9}$'`, tenantID).Scan(&id); err != nil {
			return err
		}
		angelegt = true
		_, err = tx.Exec(ctx, `
			INSERT INTO sboms (tenant_id, id, asset, version, format, erstellt, quelle, signiert, vollstaendigkeit, komponenten, basis, laufend, hinweise)
			VALUES ($1, $2, $3, $4, $5, now(), $6, false, $7, $8, $9, true, $10)`,
			tenantID, id, asset, version, doc.Format, quelle, doc.Vollstaendigkeit(), kjson, opt(clean(doc.System, 100)), hjson)
		return err
	})
	return id, angelegt, err
}
