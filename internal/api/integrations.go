package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/costa-chown/secupipe-api/internal/notify"
)

// ---------- Kanäle für Alarme ----------

type channelView struct {
	ID             string     `json:"id"`
	Art            string     `json:"art"`
	Name           string     `json:"name"`
	Ziel           string     `json:"ziel"` // nur Host, Pfad und Token bleiben verborgen
	Chat           string     `json:"chat,omitempty"`
	MinSchwere     string     `json:"minSchwere"`
	Info           bool       `json:"info"`
	Bericht        bool       `json:"bericht"`
	Aktiv          bool       `json:"aktiv"`
	Erstellt       time.Time  `json:"erstellt"`
	LetzterVersand *time.Time `json:"letzterVersand"`
	LetzterFehler  *string    `json:"letzterFehler"`
}

// maskTarget zeigt von einer Webhook-Adresse nur den Host; der Pfad enthält meist das Geheimnis.
func maskTarget(art, ziel string) string {
	if art == notify.Telegram {
		return "api.telegram.org"
	}
	if art == notify.Email {
		return ziel // die Adresse ist kein Geheimnis
	}
	u, err := url.Parse(ziel)
	if err != nil || u.Host == "" {
		return ""
	}
	if art == notify.Matrix {
		return u.Host
	}
	return u.Host + "/…"
}

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(r.Context(), `SELECT id::text, art, name, ziel, chat, min_schwere, info, bericht, aktiv, erstellt, letzter_versand, letzter_fehler
		FROM channels WHERE tenant_id = $1 ORDER BY erstellt`, sess(r.Context()).TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()
	out := []channelView{}
	for rows.Next() {
		var c channelView
		if err := rows.Scan(&c.ID, &c.Art, &c.Name, &c.Ziel, &c.Chat, &c.MinSchwere, &c.Info, &c.Bericht, &c.Aktiv, &c.Erstellt, &c.LetzterVersand, &c.LetzterFehler); err != nil {
			writeErr(w, err)
			return
		}
		c.Ziel = maskTarget(c.Art, c.Ziel)
		out = append(out, c)
	}
	writeJSON(w, 200, out)
}

var schweren = []string{"kritisch", "hoch", "mittel", "niedrig"}

type channelRequest struct {
	Art        string `json:"art"`
	Name       string `json:"name"`
	Ziel       string `json:"ziel"`
	Geheimnis  string `json:"geheimnis"`
	Chat       string `json:"chat"`
	MinSchwere string `json:"minSchwere"`
	Info       bool   `json:"info"`
	Bericht    bool   `json:"bericht"`
}

func (s *Server) createChannel(w http.ResponseWriter, r *http.Request) {
	var req channelRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	req.Name = clean(req.Name, 80)
	req.Chat = clean(req.Chat, 200)
	req.Geheimnis = strings.TrimSpace(req.Geheimnis)
	if !slices.Contains(notify.Arten, req.Art) {
		writeErr(w, &HTTPError{400, "Unbekannte Art des Kanals"})
		return
	}
	if req.MinSchwere == "" {
		req.MinSchwere = "hoch"
	}
	if !slices.Contains(schweren, req.MinSchwere) {
		writeErr(w, &HTTPError{400, "Ungültige Mindestschwere"})
		return
	}
	if req.Name == "" {
		writeErr(w, &HTTPError{400, "Bitte einen Namen angeben, z. B. den Kanal oder das Team."})
		return
	}
	switch req.Art {
	case notify.Email:
		adresse, err := s.alarmAdresse(r.Context(), req.Ziel)
		if err != nil {
			writeErr(w, err)
			return
		}
		req.Ziel, req.Geheimnis, req.Chat = adresse, "", ""
	case notify.Telegram:
		if req.Geheimnis == "" || req.Chat == "" {
			writeErr(w, &HTTPError{400, "Für Telegram werden Bot-Token und Chat-ID gebraucht."})
			return
		}
		req.Ziel = ""
	case notify.Matrix:
		if req.Geheimnis == "" || !strings.HasPrefix(req.Chat, "!") {
			writeErr(w, &HTTPError{400, "Für Matrix werden Zugriffstoken und Raum-ID (beginnt mit !) gebraucht."})
			return
		}
		fallthrough
	default:
		u, err := s.notifier.CheckURL(req.Ziel)
		if err != nil {
			writeErr(w, &HTTPError{400, err.Error()})
			return
		}
		req.Ziel = u
	}
	if len(req.Geheimnis) > 500 {
		writeErr(w, &HTTPError{400, "Das Token ist zu lang."})
		return
	}
	var id string
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM channels WHERE tenant_id = $1`, sess(r.Context()).TenantID).Scan(&n); err != nil {
			return err
		}
		if n >= 20 {
			return &HTTPError{400, "Höchstens 20 Kanäle je Firma."}
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO channels (tenant_id, art, name, ziel, geheimnis, chat, min_schwere, info, bericht)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id::text`,
			sess(r.Context()).TenantID, req.Art, req.Name, req.Ziel, req.Geheimnis, req.Chat, req.MinSchwere, req.Info, req.Bericht).Scan(&id); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat einen Alarm-Kanal eingerichtet:", req.Name+" ("+req.Art+")", false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, map[string]string{"id": id})
}

func (s *Server) updateChannel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Aktiv      *bool   `json:"aktiv"`
		MinSchwere *string `json:"minSchwere"`
		Info       *bool   `json:"info"`
		Bericht    *bool   `json:"bericht"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if req.MinSchwere != nil && !slices.Contains(schweren, *req.MinSchwere) {
		writeErr(w, &HTTPError{400, "Ungültige Mindestschwere"})
		return
	}
	tag, err := s.db.Exec(r.Context(), `UPDATE channels SET aktiv = coalesce($3, aktiv), min_schwere = coalesce($4, min_schwere),
		info = coalesce($5, info), bericht = coalesce($6, bericht)
		WHERE tenant_id = $1 AND id::text = $2`, sess(r.Context()).TenantID, chi.URLParam(r, "id"), req.Aktiv, req.MinSchwere, req.Info, req.Bericht)
	if err == nil && tag.RowsAffected() == 0 {
		err = &HTTPError{404, "Kanal nicht gefunden"}
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(r.Context(), `DELETE FROM channels WHERE tenant_id = $1 AND id::text = $2 RETURNING name`,
			sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return &HTTPError{404, "Kanal nicht gefunden"}
			}
			return err
		}
		return s.logAudit(r.Context(), tx, "hat einen Alarm-Kanal entfernt:", name, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) loadChannel(ctx context.Context, tenantID, id string) (notify.Channel, error) {
	var c notify.Channel
	err := s.db.QueryRow(ctx, `SELECT art, ziel, geheimnis, chat FROM channels WHERE tenant_id = $1 AND id::text = $2`, tenantID, id).
		Scan(&c.Art, &c.Ziel, &c.Geheimnis, &c.Chat)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, &HTTPError{404, "Kanal nicht gefunden"}
	}
	return c, err
}

// testChannel schickt eine Testnachricht und meldet das Ergebnis.
func (s *Server) testChannel(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	id := chi.URLParam(r, "id")
	ch, err := s.loadChannel(r.Context(), se.TenantID, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	var firma string
	s.db.QueryRow(r.Context(), `SELECT name FROM tenants WHERE id = $1`, se.TenantID).Scan(&firma)
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	err = s.notifier.Send(ctx, ch, notify.Message{Firma: firma, Test: true, Link: strings.TrimRight(s.cfg.AppURL, "/") + "/integrationen"})
	s.markChannel(se.TenantID, id, err)
	if err != nil {
		writeErr(w, &HTTPError{502, "Testnachricht nicht zugestellt: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) markChannel(tenantID, id string, sendErr error) {
	var msg *string
	if sendErr != nil {
		m := clean(sendErr.Error(), 300)
		msg = &m
	}
	if _, err := s.db.Exec(context.Background(), `UPDATE channels SET letzter_versand = now(), letzter_fehler = $3 WHERE tenant_id = $1 AND id::text = $2`,
		tenantID, id, msg); err != nil {
		slog.Warn("kanal-status", "err", err)
	}
}

// alert benachrichtigt die aktiven Kanäle über neue Befunde einer SBOM und legt bei Bedarf Jira-Tickets an.
// info: Upload oder manuelle Prüfung; Kanäle mit Info-Meldungen bekommen dann auch ohne neue Befunde eine Rückmeldung.
// Läuft im Hintergrund; Fehler landen am Kanal und im Log.
func (s *Server) alert(tenantID, sbomID string, items []notify.Item, info bool) {
	if len(items) == 0 && !info {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if !s.isPaid(ctx, tenantID) {
		return // Integrationen nur mit bezahltem Plan; Kanäle bleiben gespeichert
	}
	var firma, artefakt string
	if err := s.db.QueryRow(ctx, `SELECT t.name, s.asset || ' ' || s.version FROM sboms s JOIN tenants t ON t.id = s.tenant_id
		WHERE s.tenant_id = $1 AND s.id = $2`, tenantID, sbomID).Scan(&firma, &artefakt); err != nil {
		slog.Warn("alarm", "tenant", tenantID, "sbom", sbomID, "err", err)
		return
	}
	s.alertFor(ctx, tenantID, firma, artefakt, strings.TrimRight(s.cfg.AppURL, "/")+"/sboms/"+sbomID, items, info)
}

// alertCode benachrichtigt über neue Befunde eines KI-Code-Scans; das Artefakt ist das Repository.
func (s *Server) alertCode(tenantID, repo string, items []notify.Item) {
	if len(items) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if !s.isPaid(ctx, tenantID) {
		return
	}
	var firma string
	if err := s.db.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1`, tenantID).Scan(&firma); err != nil {
		slog.Warn("alarm", "tenant", tenantID, "repo", repo, "err", err)
		return
	}
	s.alertFor(ctx, tenantID, firma, repo+" (Code-Scan)", strings.TrimRight(s.cfg.AppURL, "/")+"/schwachstellen?art=code", items, false)
}

// alertFor schickt die Meldung zu einem Artefakt an die Kanäle und legt bei Bedarf Jira-Tickets an.
func (s *Server) alertFor(ctx context.Context, tenantID, firma, artefakt, link string, items []notify.Item, info bool) {
	notify.Sort(items)
	targets, err := s.activeChannels(ctx, tenantID, "")
	if err != nil {
		slog.Warn("alarm", "err", err)
		return
	}
	var offen map[string]int
	for _, t := range targets {
		msg := notify.Message{Firma: firma, Artefakt: artefakt, Link: link, Items: notify.Filter(items, t.min)}
		if len(msg.Items) == 0 {
			if !info || !t.info {
				continue
			}
			if offen == nil {
				if offen, err = s.offeneBefunde(ctx, tenantID, artefakt); err != nil {
					slog.Warn("alarm", "err", err)
					return
				}
			}
			msg.Info, msg.Offen = true, offen
		}
		err := s.notifier.Send(ctx, t.ch, msg)
		s.markChannel(tenantID, t.id, err)
		if err != nil {
			slog.Warn("alarm", "tenant", tenantID, "kanal", t.id, "err", err)
		}
	}

	// Jira: automatisch Tickets ab der eingestellten Schwere
	if len(items) == 0 {
		return
	}
	j, auto, err := s.loadJira(ctx, tenantID)
	if err != nil || auto == "" {
		return
	}
	for _, it := range notify.Filter(items, auto) {
		if _, err := s.createJiraIssue(ctx, tenantID, it.ID, j, "Secupipe"); err != nil {
			slog.Warn("jira-auto", "tenant", tenantID, "befund", it.ID, "err", err)
		}
	}
}

type target struct {
	id, tenant, min string
	ch              notify.Channel
	info            bool
}

// activeChannels liefert die aktiven Kanäle einer Firma; extra schränkt weiter ein (z. B. nur mit Tagesbericht).
func (s *Server) activeChannels(ctx context.Context, tenantID, extra string) ([]target, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text, tenant_id::text, art, ziel, geheimnis, chat, min_schwere, info
		FROM channels WHERE aktiv AND ($1 = '' OR tenant_id::text = $1) `+extra, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []target
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.id, &t.tenant, &t.ch.Art, &t.ch.Ziel, &t.ch.Geheimnis, &t.ch.Chat, &t.min, &t.info); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// berlin ist die Zeitzone für den Tagesbericht.
var berlin = func() *time.Location {
	if l, err := time.LoadLocation("Europe/Berlin"); err == nil {
		return l
	}
	return time.UTC
}()

// berichtFaellig liefert den Zeitpunkt des heutigen Tagesberichts (8 Uhr deutscher Zeit).
func berichtFaellig(now time.Time) time.Time {
	n := now.In(berlin)
	return time.Date(n.Year(), n.Month(), n.Day(), 8, 0, 0, 0, berlin)
}

// DailyReports verschickt einmal am Tag ab 8 Uhr den Tagesbericht an alle Kanäle, die ihn eingeschaltet haben.
func (s *Server) DailyReports(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		s.sendDailyReports(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) sendDailyReports(ctx context.Context, now time.Time) {
	due := berichtFaellig(now)
	if now.Before(due) {
		return
	}
	targets, err := s.activeChannels(ctx, "", `AND bericht AND (letzter_bericht IS NULL OR letzter_bericht < '`+due.UTC().Format(time.RFC3339)+`')`)
	if err != nil {
		slog.Warn("tagesbericht", "err", err)
		return
	}
	reports := map[string]notify.Message{}
	for _, t := range targets {
		if !s.isPaid(ctx, t.tenant) {
			continue
		}
		m, ok := reports[t.tenant]
		if !ok {
			if m, err = s.dailyReport(ctx, t.tenant, now); err != nil {
				slog.Warn("tagesbericht", "tenant", t.tenant, "err", err)
				continue
			}
			reports[t.tenant] = m
		}
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := s.notifier.Send(c, t.ch, m)
		cancel()
		s.markChannel(t.tenant, t.id, err)
		// auch bei Fehler als erledigt vermerken, damit ein kaputtes Ziel nicht alle 5 Minuten angefragt wird
		s.db.Exec(ctx, `UPDATE channels SET letzter_bericht = now() WHERE tenant_id::text = $1 AND id::text = $2`, t.tenant, t.id)
		if err != nil {
			slog.Warn("tagesbericht", "tenant", t.tenant, "kanal", t.id, "err", err)
		}
	}
}

// dailyReport fasst die letzten 24 Stunden einer Firma zusammen.
func (s *Server) dailyReport(ctx context.Context, tenantID string, now time.Time) (notify.Message, error) {
	since := now.Add(-24 * time.Hour)
	m := notify.Message{Bericht: &notify.Tagesbericht{}, Link: strings.TrimRight(s.cfg.AppURL, "/") + "/sboms"}
	b := m.Bericht
	if err := s.db.QueryRow(ctx, `SELECT name FROM tenants WHERE id::text = $1`, tenantID).Scan(&m.Firma); err != nil {
		return m, err
	}
	// Pipeline-Läufe: hochgeladene SBOMs; grün = keine offenen Befunde zu Asset und Version
	rows, err := s.db.Query(ctx, `SELECT s.asset || ' ' || s.version AS label,
			(SELECT count(*) FROM findings f WHERE f.tenant_id = s.tenant_id AND (s.asset || ' ' || s.version) = ANY(f.assets)
			   AND f.vex IN ('in_pruefung', 'betroffen')) AS offen
		FROM sboms s WHERE s.tenant_id::text = $1 AND s.erstellt >= $2 ORDER BY s.erstellt DESC`, tenantID, since)
	if err != nil {
		return m, err
	}
	seen := map[string]bool{}
	for rows.Next() {
		var label string
		var offen int
		if err := rows.Scan(&label, &offen); err != nil {
			rows.Close()
			return m, err
		}
		b.Laeufe++
		if offen == 0 {
			b.Gruen++
		} else if !seen[label] {
			seen[label] = true
			b.Probleme = append(b.Probleme, fmt.Sprintf("%s (%d offen)", label, offen))
		}
	}
	rows.Close()
	if err := s.db.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE erkannt >= $2),
			count(*) FILTER (WHERE vex IN ('in_pruefung', 'betroffen') AND frist < $3)
		FROM findings WHERE tenant_id::text = $1`, tenantID, since, now).Scan(&b.Neu, &b.Ueberfaellig); err != nil {
		return m, err
	}
	m.Offen = map[string]int{}
	orows, err := s.db.Query(ctx, `SELECT schwere, count(*) FROM findings WHERE tenant_id::text = $1 AND vex IN ('in_pruefung', 'betroffen') GROUP BY schwere`, tenantID)
	if err != nil {
		return m, err
	}
	defer orows.Close()
	for orows.Next() {
		var k string
		var n int
		if err := orows.Scan(&k, &n); err != nil {
			return m, err
		}
		m.Offen[k] = n
	}
	return m, orows.Err()
}

// ---------- Jira ----------

func (s *Server) loadJira(ctx context.Context, tenantID string) (notify.Jira, string, error) {
	var j notify.Jira
	var auto *string
	err := s.db.QueryRow(ctx, `SELECT url, email, token, projekt, typ, auto_schwere FROM jira WHERE tenant_id = $1`, tenantID).
		Scan(&j.URL, &j.Email, &j.Token, &j.Projekt, &j.Typ, &auto)
	if errors.Is(err, pgx.ErrNoRows) {
		return j, "", &HTTPError{404, "Jira ist noch nicht verbunden. Ein Administrator richtet es unter Integrationen ein."}
	}
	if auto != nil {
		return j, *auto, err
	}
	return j, "", err
}

func (s *Server) getJira(w http.ResponseWriter, r *http.Request) {
	j, auto, err := s.loadJira(r.Context(), sess(r.Context()).TenantID)
	var he *HTTPError
	if errors.As(err, &he) && he.Status == 404 {
		writeJSON(w, 200, map[string]any{"verbunden": false})
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"verbunden": true, "url": j.URL, "email": j.Email, "projekt": j.Projekt, "typ": j.Typ, "autoSchwere": auto})
}

func (s *Server) putJira(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL         string  `json:"url"`
		Email       string  `json:"email"`
		Token       string  `json:"token"` // leer = bisheriges Token behalten
		Projekt     string  `json:"projekt"`
		Typ         string  `json:"typ"`
		AutoSchwere *string `json:"autoSchwere"`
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
	j := notify.Jira{URL: strings.TrimRight(u, "/"), Email: clean(req.Email, 200), Token: strings.TrimSpace(req.Token),
		Projekt: strings.ToUpper(clean(req.Projekt, 40)), Typ: clean(req.Typ, 60)}
	if j.Typ == "" {
		j.Typ = "Task"
	}
	if j.Projekt == "" {
		writeErr(w, &HTTPError{400, "Bitte den Projektschlüssel angeben, z. B. SEC."})
		return
	}
	if req.AutoSchwere != nil && *req.AutoSchwere != "" && !slices.Contains(schweren, *req.AutoSchwere) {
		writeErr(w, &HTTPError{400, "Ungültige Schwere für automatische Tickets"})
		return
	}
	var auto *string
	if req.AutoSchwere != nil && *req.AutoSchwere != "" {
		auto = req.AutoSchwere
	}
	if j.Token == "" {
		// das gespeicherte Token gilt nur für die gespeicherte Adresse: sonst ließe es sich an einen fremden Server schicken
		if old, _, err := s.loadJira(r.Context(), se.TenantID); err == nil {
			if old.URL != j.URL {
				writeErr(w, &HTTPError{400, "Für eine neue Jira-Adresse bitte das API-Token erneut eingeben."})
				return
			}
			j.Token = old.Token
		}
	}
	if j.Token == "" {
		writeErr(w, &HTTPError{400, "Bitte das API-Token angeben."})
		return
	}
	// Verbindung vor dem Speichern prüfen
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.notifier.TestJira(ctx, j); err != nil {
		writeErr(w, &HTTPError{400, err.Error()})
		return
	}
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO jira (tenant_id, url, email, token, projekt, typ, auto_schwere) VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id) DO UPDATE SET url = $2, email = $3, token = $4, projekt = $5, typ = $6, auto_schwere = $7`,
			se.TenantID, j.URL, j.Email, j.Token, j.Projekt, j.Typ, auto); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat Jira verbunden:", j.Projekt+" auf "+maskTarget("matrix", j.URL), false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) deleteJira(w http.ResponseWriter, r *http.Request) {
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `DELETE FROM jira WHERE tenant_id = $1`, sess(r.Context()).TenantID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat die Jira-Verbindung getrennt", "", false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// createJiraIssue legt für einen Befund ein Ticket an (einmal je Befund) und vermerkt es am Befund.
func (s *Server) createJiraIssue(ctx context.Context, tenantID, findingID string, j notify.Jira, wer string) (notify.Issue, error) {
	var it notify.Item
	var fix *string
	var assets []string
	var beschreibung string
	var key, link *string
	err := s.db.QueryRow(ctx, `SELECT id, cve, titel, beschreibung, schwere, komponente, version, fix_version, kev, assets, jira_key, jira_url
		FROM findings WHERE tenant_id = $1 AND id = $2`, tenantID, findingID).
		Scan(&it.ID, &it.CVE, &it.Titel, &beschreibung, &it.Schwere, &it.Komponente, &it.Version, &fix, &it.KEV, &assets, &key, &link)
	if errors.Is(err, pgx.ErrNoRows) {
		return notify.Issue{}, &HTTPError{404, "Befund nicht gefunden"}
	}
	if err != nil {
		return notify.Issue{}, err
	}
	if key != nil {
		return notify.Issue{Key: *key, URL: deref(link)}, &HTTPError{409, "Für diesen Befund gibt es schon ein Ticket: " + *key}
	}
	if fix != nil {
		it.Fix = *fix
	}
	it.Link = strings.TrimRight(s.cfg.AppURL, "/") + "/schwachstellen?id=" + url.QueryEscape(it.ID)
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	issue, err := s.notifier.CreateIssue(cctx, j, it, assets, beschreibung)
	if err != nil {
		return issue, &HTTPError{502, err.Error()}
	}
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE findings SET jira_key = $3, jira_url = $4 WHERE tenant_id = $1 AND id = $2`, tenantID, findingID, issue.Key, issue.URL); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, art) VALUES ($1, $2, 'hat ein Jira-Ticket angelegt:', $3, 'system')`,
			tenantID, wer, issue.Key+" · "+it.CVE+" "+it.Komponente)
		return err
	})
	return issue, err
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Server) findingToJira(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	j, _, err := s.loadJira(r.Context(), se.TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	issue, err := s.createJiraIssue(r.Context(), se.TenantID, chi.URLParam(r, "id"), j, se.UserName)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, issue)
}

// reportNow schickt den Tagesbericht sofort an einen Kanal (zum Ausprobieren).
func (s *Server) reportNow(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	id := chi.URLParam(r, "id")
	ch, err := s.loadChannel(r.Context(), se.TenantID, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	m, err := s.dailyReport(r.Context(), se.TenantID, time.Now())
	if err != nil {
		writeErr(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	err = s.notifier.Send(ctx, ch, m)
	s.markChannel(se.TenantID, id, err)
	if err != nil {
		writeErr(w, &HTTPError{502, "Tagesbericht nicht zugestellt: " + err.Error()})
		return
	}
	writeJSON(w, 200, m.Bericht)
}

// freemail sind Anbieter, bei denen eine gemeinsame Domain nichts über die Zugehörigkeit zur Firma sagt.
var freemail = map[string]bool{"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true, "live.com": true,
	"yahoo.com": true, "yahoo.de": true, "icloud.com": true, "me.com": true, "gmx.de": true, "gmx.net": true, "gmx.at": true, "gmx.ch": true,
	"web.de": true, "t-online.de": true, "freenet.de": true, "posteo.de": true, "mailbox.org": true, "proton.me": true, "protonmail.com": true, "aol.com": true}

// alarmAdresse prüft die Adresse eines E-Mail-Kanals. Damit niemand über Secupipe Mails an Fremde verschickt,
// muss sie einem Mitglied der Firma gehören oder in der Mail-Domain der anlegenden Person liegen
// (z. B. security@firma.de); bei Freemail-Anbietern zählt nur die Adresse eines Mitglieds.
func (s *Server) alarmAdresse(ctx context.Context, raw string) (string, error) {
	if s.notifier.Mail == nil {
		return "", &HTTPError{400, "E-Mail-Versand ist auf diesem Server nicht eingerichtet."}
	}
	a, err := mail.ParseAddress(strings.TrimSpace(raw))
	if err != nil || len(raw) > 200 || strings.ContainsAny(a.Address, " ,;<>") {
		return "", &HTTPError{400, "Bitte eine gültige E-Mail-Adresse angeben."}
	}
	adresse := strings.ToLower(a.Address)
	_, domain, _ := strings.Cut(adresse, "@")
	se := sess(ctx)
	var mitglied bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = $1 AND lower(u.email) = $2)`, se.TenantID, adresse).Scan(&mitglied); err != nil {
		return "", err
	}
	if mitglied {
		return adresse, nil
	}
	var eigene string
	if err := s.db.QueryRow(ctx, `SELECT lower(email) FROM users WHERE id = $1`, se.UserID).Scan(&eigene); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if _, d, _ := strings.Cut(eigene, "@"); d != "" && d == domain && !freemail[domain] {
		return adresse, nil
	}
	return "", &HTTPError{400, "Die Adresse muss einem Mitglied Ihrer Firma gehören oder in Ihrer eigenen E-Mail-Domain liegen."}
}
