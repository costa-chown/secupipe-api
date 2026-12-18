package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"html/template"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// Nachweispaket: ein ZIP für Audit oder Behörde mit Übersicht, Anforderungen, SBOMs, VEX, Sicherheitsberichten,
// Meldungen und Protokoll. Es entsteht einmal beim Erstellen und wird danach unverändert ausgeliefert.

var frameworks = map[string]bool{"CRA": true, "BSI IT-Grundschutz": true, "NIS2": true, "ISO 27001": true}

// maxPaketSboms begrenzt die Größe; die Übersicht nennt es, wenn ältere SBOMs fehlen.
const maxPaketSboms = 200

type paketAnforderung struct {
	ID, Gruppe, Titel, Referenz, Status string
	Nachweise                           []string
}

type paketSbom struct {
	ID, Asset, Version, Datei string
	Komponenten, Befunde      int
	Offen                     int
}

type paketMeldung struct {
	ID, Regelwerk, Anlass, Produkt string
	CVE                            *string
	Erkannt                        time.Time
	Stufen                         []struct {
		Typ, Label, Status string
		Frist              time.Time
		Gesendet           *time.Time
	}
}

type paketDatei struct {
	Name, Sha string
	inhalt    []byte
}

type paket struct {
	ID, Regelwerk, Firma, Person string
	Jetzt                        time.Time
	Anforderungen                []paketAnforderung
	Erfuellt                     int
	Sboms                        []paketSbom
	SbomsGesamt                  int
	Meldungen                    []paketMeldung
	Dateien                      []paketDatei
}

func (p *paket) add(name string, inhalt []byte) {
	h := sha256.Sum256(inhalt)
	p.Dateien = append(p.Dateien, paketDatei{Name: name, Sha: hex.EncodeToString(h[:]), inhalt: inhalt})
}

func csvFile(head []string, rows [][]string) []byte {
	var b bytes.Buffer
	b.WriteString("\uFEFF")
	cw := csv.NewWriter(&b)
	cw.Comma = ';'
	cw.Write(head)
	for _, r := range rows {
		for i := range r {
			r[i] = csvSafe(r[i])
		}
		cw.Write(r)
	}
	cw.Flush()
	return b.Bytes()
}

var anforderungStatus = map[string]string{"erfuellt": "erfüllt", "teilweise": "teilweise erfüllt", "offen": "offen", "nicht_bewertet": "nicht bewertet"}
var stufenStatus = map[string]string{"aktiv": "läuft", "ausstehend": "ausstehend", "erledigt": "erledigt"}

// erstellePaket sammelt den aktuellen Stand der Firma und liefert Dateiname und ZIP.
func (s *Server) erstellePaket(ctx context.Context, se session, id, regelwerk string) (string, []byte, error) {
	p := &paket{ID: id, Regelwerk: regelwerk, Person: se.UserName, Jetzt: time.Now()}
	if err := s.db.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1`, se.TenantID).Scan(&p.Firma); err != nil {
		return "", nil, err
	}

	// Anforderungen des Regelwerks (»CRA« umfasst »CRA Anhang I«, »NIS2« umfasst »NIS2 Art. 21«)
	rows, err := s.db.Query(ctx, `SELECT id, gruppe, titel, referenz, status, nachweise FROM requirements
		WHERE tenant_id = $1 AND (framework = $2 OR starts_with(framework, $2 || ' ')) ORDER BY sort`, se.TenantID, regelwerk)
	if err != nil {
		return "", nil, err
	}
	if p.Anforderungen, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (a paketAnforderung, err error) {
		err = r.Scan(&a.ID, &a.Gruppe, &a.Titel, &a.Referenz, &a.Status, &a.Nachweise)
		return a, err
	}); err != nil {
		return "", nil, err
	}
	var zeilen [][]string
	for _, a := range p.Anforderungen {
		if a.Status == "erfuellt" {
			p.Erfuellt++
		}
		zeilen = append(zeilen, []string{a.ID, a.Referenz, a.Gruppe, a.Titel, anforderungStatus[a.Status], strings.Join(a.Nachweise, ", ")})
	}
	p.add("anforderungen.csv", csvFile([]string{"ID", "Referenz", "Gruppe", "Anforderung", "Status", "Nachweise"}, zeilen))

	// je SBOM: Stückliste, VEX und Sicherheitsbericht
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM sboms WHERE tenant_id = $1`, se.TenantID).Scan(&p.SbomsGesamt); err != nil {
		return "", nil, err
	}
	rows, err = s.db.Query(ctx, `SELECT id FROM sboms WHERE tenant_id = $1 ORDER BY erstellt DESC, id LIMIT $2`, se.TenantID, maxPaketSboms)
	if err != nil {
		return "", nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", nil, err
	}
	for _, sid := range ids {
		e, fs, err := s.loadExport(ctx, se.TenantID, sid)
		if err != nil {
			return "", nil, err
		}
		offen := 0
		for _, f := range fs {
			if f.Vex == "in_pruefung" || f.Vex == "betroffen" {
				offen++
			}
		}
		// Kennung voran: dieselbe Version kann mehrere SBOMs haben
		name := unsafeName.ReplaceAllString(e.ID, "-") + "_" + fileName(e, "")
		var bericht bytes.Buffer
		if err := writeReport(&bericht, reportDE, e, fs, p.Firma); err != nil {
			return "", nil, err
		}
		p.add("sboms/"+name+".cdx.json", cdxDoc(e))
		p.add("vex/"+name+".vex.cdx.json", vexDoc(e, fs))
		p.add("berichte/"+name+"-bericht.html", bericht.Bytes())
		p.Sboms = append(p.Sboms, paketSbom{ID: e.ID, Asset: e.Asset, Version: e.Version, Datei: "berichte/" + name + "-bericht.html",
			Komponenten: len(e.Komponenten), Befunde: len(fs), Offen: offen})
	}

	// Meldungen mit ihren Fristen
	rows, err = s.db.Query(ctx, `SELECT id, regelwerk, anlass, cve, produkt, erkannt, stufen FROM reports WHERE tenant_id = $1 ORDER BY erkannt DESC`, se.TenantID)
	if err != nil {
		return "", nil, err
	}
	if p.Meldungen, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (m paketMeldung, err error) {
		err = r.Scan(&m.ID, &m.Regelwerk, &m.Anlass, &m.CVE, &m.Produkt, &m.Erkannt, &m.Stufen)
		return m, err
	}); err != nil {
		return "", nil, err
	}
	zeilen = nil
	for _, m := range p.Meldungen {
		cve := ""
		if m.CVE != nil {
			cve = *m.CVE
		}
		for _, st := range m.Stufen {
			gesendet := ""
			if st.Gesendet != nil {
				gesendet = st.Gesendet.UTC().Format(time.RFC3339)
			}
			zeilen = append(zeilen, []string{m.ID, m.Regelwerk, m.Anlass, cve, m.Produkt, m.Erkannt.UTC().Format(time.RFC3339),
				st.Typ, st.Frist.UTC().Format(time.RFC3339), statusText(st.Status), gesendet})
		}
	}
	p.add("meldungen.csv", csvFile([]string{"ID", "Regelwerk", "Anlass", "Schwachstelle", "Produkt", "Erkannt (UTC)", "Stufe", "Frist (UTC)", "Status", "Erledigt (UTC)"}, zeilen))

	// Protokoll
	rows, err = s.db.Query(ctx, `SELECT id, zeit, art, wer, aktion, objekt FROM audit WHERE tenant_id = $1 ORDER BY zeit DESC, id DESC LIMIT 50000`, se.TenantID)
	if err != nil {
		return "", nil, err
	}
	var protokoll bytes.Buffer
	err = writeAuditCSV(&protokoll, rows)
	rows.Close()
	if err != nil {
		return "", nil, err
	}
	p.add("protokoll.csv", protokoll.Bytes())

	var uebersicht bytes.Buffer
	if err := paketTpl.Execute(&uebersicht, p); err != nil {
		return "", nil, err
	}
	p.add("uebersicht.html", uebersicht.Bytes())

	var summen strings.Builder
	for _, d := range p.Dateien {
		fmt.Fprintf(&summen, "%s  %s\n", d.Sha, d.Name)
	}
	p.add("SHA256SUMS", []byte(summen.String()))

	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, d := range p.Dateien {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: d.Name, Method: zip.Deflate, Modified: p.Jetzt})
		if err != nil {
			return "", nil, err
		}
		if _, err := f.Write(d.inhalt); err != nil {
			return "", nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return "", nil, err
	}
	name := strings.Trim(unsafeName.ReplaceAllString("nachweispaket-"+regelwerk+"-"+p.Jetzt.UTC().Format("2006-01-02")+"-"+id, "-"), "-")
	return strings.ToLower(name) + ".zip", out.Bytes(), nil
}

func statusText(s string) string {
	if t := stufenStatus[s]; t != "" {
		return t
	}
	return s
}

func (s *Server) buildPackage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Framework string `json:"framework"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if !frameworks[req.Framework] {
		writeErr(w, &HTTPError{400, "unbekanntes Regelwerk"})
		return
	}
	se := sess(r.Context())
	id := fmt.Sprintf("PKG-%06d", rand.IntN(900000)+100000)
	name, inhalt, err := s.erstellePaket(r.Context(), se, id, req.Framework)
	if err != nil {
		writeErr(w, err)
		return
	}
	sum := sha256.Sum256(inhalt)
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO evidence (tenant_id, id, titel, typ, framework, quelle) VALUES ($1,$2,$3,'Nachweispaket',$4,'Secupipe')`,
			se.TenantID, id, "Nachweispaket "+req.Framework, req.Framework); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO evidence_files (tenant_id, id, name, sha256, inhalt) VALUES ($1,$2,$3,$4,$5)`,
			se.TenantID, id, name, hex.EncodeToString(sum[:]), inhalt); err != nil {
			return err
		}
		return s.logAudit(r.Context(), tx, "hat ein Nachweispaket erstellt", id+" · "+req.Framework, false)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, map[string]string{"id": id})
}

func (s *Server) downloadPackage(w http.ResponseWriter, r *http.Request) {
	var name string
	var inhalt []byte
	if err := s.db.QueryRow(r.Context(), `SELECT name, inhalt FROM evidence_files WHERE tenant_id = $1 AND id = $2`,
		sess(r.Context()).TenantID, chi.URLParam(r, "id")).Scan(&name, &inhalt); err != nil {
		writeErr(w, err)
		return
	}
	sendDownload(w, "application/zip", name, inhalt)
}

var paketTpl = template.Must(template.New("paket").Funcs(template.FuncMap{
	"datum":  func(t time.Time) string { return t.UTC().Format("02.01.2006, 15:04 UTC") },
	"status": func(s string) string { return anforderungStatus[s] },
	"stufe":  statusText,
	"liste":  func(v []string) string { return strings.Join(v, ", ") },
}).Parse(`<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nachweispaket {{.Regelwerk}} · {{.Firma}}</title>
<style>
:root{--ink:#101828;--ink2:#475467;--line:#e4e7ec;--brand:#465fff}
*{box-sizing:border-box}body{margin:0;background:#fff;color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
main{max-width:960px;margin:0 auto;padding:40px 32px}
header{display:flex;justify-content:space-between;gap:24px;border-bottom:2px solid var(--ink);padding-bottom:18px}
h1{font-size:26px;margin:0}h2{font-size:17px;margin:32px 0 10px}.sub,.muted{color:var(--ink2)}.sub{margin:4px 0 0}
.brand{font-weight:700;color:var(--brand);text-align:right}.brand small{display:block;color:var(--ink2);font-weight:400}
table{width:100%;border-collapse:collapse;font-size:12.5px}th{text-align:left;color:var(--ink2);border-bottom:1px solid var(--ink);padding:6px 8px}
td{border-bottom:1px solid var(--line);padding:6px 8px;vertical-align:top;overflow-wrap:anywhere}tr{break-inside:avoid}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}a{color:var(--brand)}
footer{margin-top:36px;padding-top:12px;border-top:1px solid var(--line);color:var(--ink2);font-size:12px}
.print{position:fixed;right:20px;bottom:20px;background:var(--brand);color:#fff;border:0;border-radius:8px;padding:10px 16px;font:600 14px inherit;cursor:pointer}
@media print{.print{display:none}main{padding:0}@page{margin:16mm}}
</style></head><body>
<button class="print" onclick="window.print()">Als PDF speichern</button>
<main>
<header><div><h1>Nachweispaket {{.Regelwerk}}</h1><p class="sub">{{.Firma}}</p></div>
<div class="brand">Secupipe<small>{{.ID}}</small><small>{{datum .Jetzt}}</small><small>erstellt von {{.Person}}</small></div></header>

<h2>Anforderungen</h2>
{{if .Anforderungen}}<p>{{.Erfuellt}} von {{len .Anforderungen}} Anforderungen sind erfüllt.</p>
<table><thead><tr><th>Referenz</th><th>Anforderung</th><th>Status</th><th>Nachweise</th></tr></thead><tbody>
{{range .Anforderungen}}<tr><td>{{.Referenz}}</td><td>{{.Titel}}<br><span class="muted">{{.Gruppe}}</span></td><td>{{status .Status}}</td><td class="mono">{{if .Nachweise}}{{liste .Nachweise}}{{else}}–{{end}}</td></tr>{{end}}
</tbody></table>{{else}}<p>Zu diesem Regelwerk sind in Secupipe keine Anforderungen hinterlegt. Das Paket enthält die technischen Nachweise.</p>{{end}}

<h2>SBOMs und Schwachstellen</h2>
{{if .Sboms}}{{if gt .SbomsGesamt (len .Sboms)}}<p>Enthalten sind die neuesten {{len .Sboms}} von {{.SbomsGesamt}} SBOMs.</p>{{end}}
<table><thead><tr><th>SBOM</th><th>Artefakt</th><th>Komponenten</th><th>Schwachstellen</th><th>davon offen</th><th>Bericht</th></tr></thead><tbody>
{{range .Sboms}}<tr><td class="mono">{{.ID}}</td><td>{{.Asset}} <span class="mono">{{.Version}}</span></td><td>{{.Komponenten}}</td><td>{{.Befunde}}</td><td>{{.Offen}}</td><td><a href="{{.Datei}}">öffnen</a></td></tr>{{end}}
</tbody></table>{{else}}<p>Keine SBOMs vorhanden.</p>{{end}}

<h2>Meldungen</h2>
{{if .Meldungen}}<table><thead><tr><th>Meldung</th><th>Anlass</th><th>Erkannt</th><th>Stufen</th></tr></thead><tbody>
{{range .Meldungen}}<tr><td class="mono">{{.ID}}<br>{{.Regelwerk}}</td><td>{{.Anlass}}{{with .CVE}} <span class="mono">{{.}}</span>{{end}}<br><span class="muted">{{.Produkt}}</span></td><td>{{datum .Erkannt}}</td>
<td>{{range .Stufen}}{{.Typ}}: {{stufe .Status}} <span class="muted">(Frist {{datum .Frist}})</span><br>{{end}}</td></tr>{{end}}
</tbody></table>{{else}}<p>Keine Meldungen vorhanden.</p>{{end}}

<h2>Dateien in diesem Paket</h2>
<table><thead><tr><th>Datei</th><th>SHA-256</th></tr></thead><tbody>
{{range .Dateien}}<tr><td><a href="{{.Name}}">{{.Name}}</a></td><td class="mono muted">{{.Sha}}</td></tr>{{end}}
</tbody></table>

<footer>Automatisch erstellt von Secupipe aus den Daten zum Zeitpunkt der Erstellung. Alle Prüfsummen stehen auch in der Datei SHA256SUMS.</footer>
</main></body></html>`))
