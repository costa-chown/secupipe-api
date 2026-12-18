package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// Automatische Dokumentation: SBOM als CycloneDX, VEX-Dokument und ein druckfertiger Sicherheitsbericht je SBOM.

type exportSbom struct {
	ID, Asset, Version, Format, Quelle string
	Erstellt                           time.Time
	Abgeglichen                        *time.Time
	Vollstaendigkeit                   int
	Komponenten                        []sbomComponent
	Pipeline, Commit, Ref, CommitURL   *string
	RunURL                             *string
}

type exportFinding struct {
	ID, CVE, Titel, Schwere, Komponente, Version, Purl, Vex string
	Fix, Justification, Begruendung                         *string
	CVSS, EPSS                                              *float64
	KEV                                                     bool
	Frist                                                   time.Time
	JiraKey                                                 *string
}

func (s *Server) loadExport(ctx context.Context, tenantID, id string) (exportSbom, []exportFinding, error) {
	var e exportSbom
	err := s.db.QueryRow(ctx, `SELECT id, asset, version, format, quelle, erstellt, abgeglichen, vollstaendigkeit, komponenten,
		pipeline, commit, ref, commit_url, run_url FROM sboms WHERE tenant_id = $1 AND id = $2`, tenantID, id).
		Scan(&e.ID, &e.Asset, &e.Version, &e.Format, &e.Quelle, &e.Erstellt, &e.Abgeglichen, &e.Vollstaendigkeit, &e.Komponenten,
			&e.Pipeline, &e.Commit, &e.Ref, &e.CommitURL, &e.RunURL)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, nil, &HTTPError{404, "SBOM nicht gefunden"}
	}
	if err != nil {
		return e, nil, err
	}
	purls := make([]string, 0, len(e.Komponenten))
	for _, c := range e.Komponenten {
		if c.Purl != "" {
			purls = append(purls, c.Purl)
		}
	}
	rows, err := s.db.Query(ctx, `SELECT id, cve, titel, schwere, komponente, version, purl, vex, fix_version, justification, vex_begruendung,
			cvss::float8, epss::float8, kev, frist, jira_key
		FROM findings WHERE tenant_id = $1 AND art = 'paket' AND ($2 = ANY(assets) OR (quelle IS NULL AND purl = ANY($3)))
		ORDER BY CASE schwere WHEN 'kritisch' THEN 1 WHEN 'hoch' THEN 2 WHEN 'mittel' THEN 3 ELSE 4 END, cve`,
		tenantID, e.Asset+" "+e.Version, purls)
	if err != nil {
		return e, nil, err
	}
	defer rows.Close()
	var fs []exportFinding
	for rows.Next() {
		var f exportFinding
		if err := rows.Scan(&f.ID, &f.CVE, &f.Titel, &f.Schwere, &f.Komponente, &f.Version, &f.Purl, &f.Vex, &f.Fix, &f.Justification,
			&f.Begruendung, &f.CVSS, &f.EPSS, &f.KEV, &f.Frist, &f.JiraKey); err != nil {
			return e, nil, err
		}
		fs = append(fs, f)
	}
	return e, fs, rows.Err()
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func fileName(e exportSbom, suffix string) string {
	n := strings.Trim(unsafeName.ReplaceAllString(e.Asset+"-"+e.Version, "-"), "-")
	if n == "" {
		n = e.ID
	}
	return n + suffix
}

// cdxAlgs übersetzt gespeicherte Algorithmen in die Schreibweise von CycloneDX.
var cdxAlgs = map[string]string{"MD5": "MD5", "SHA-1": "SHA-1", "SHA-256": "SHA-256", "SHA-384": "SHA-384", "SHA-512": "SHA-512",
	"SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512", "BLAKE2B-256": "BLAKE2b-256",
	"BLAKE2B-384": "BLAKE2b-384", "BLAKE2B-512": "BLAKE2b-512", "BLAKE3": "BLAKE3"}

func cdxComponents(e exportSbom) []map[string]any {
	out := make([]map[string]any, 0, len(e.Komponenten))
	for _, c := range e.Komponenten {
		m := map[string]any{"type": "library", "name": c.Name, "version": c.Version}
		if c.Purl != "" {
			m["purl"] = c.Purl
			m["bom-ref"] = c.Purl
		}
		if c.Lizenz != "" {
			if strings.ContainsAny(c.Lizenz, " ()") {
				m["licenses"] = []any{map[string]any{"expression": c.Lizenz}}
			} else {
				m["licenses"] = []any{map[string]any{"license": map[string]string{"id": c.Lizenz}}}
			}
		}
		// Prüfsumme mitgeben, sofern CycloneDX den Algorithmus kennt (die Go-Prüfsumme h1 gehört nicht dazu)
		if alg, val, ok := strings.Cut(c.Pruefsumme, ":"); ok && cdxAlgs[alg] != "" {
			m["hashes"] = []any{map[string]string{"alg": cdxAlgs[alg], "content": val}}
			if c.PruefsummeQuelle != "" {
				m["properties"] = []any{map[string]string{"name": "secupipe:pruefsumme-quelle", "value": c.PruefsummeQuelle}}
			}
		}
		out = append(out, m)
	}
	return out
}

func cdxMeta(e exportSbom) map[string]any {
	return map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"tools":     map[string]any{"components": []any{map[string]string{"type": "application", "name": "Secupipe", "publisher": "Konstantin Kauz Cloud Solutions Ltd"}}},
		"component": map[string]any{"type": "application", "name": e.Asset, "version": e.Version, "bom-ref": "secupipe:" + e.ID},
	}
}

func sendDownload(w http.ResponseWriter, ctype, name string, body []byte) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(body)
}

func (s *Server) exportCycloneDX(w http.ResponseWriter, r *http.Request) {
	e, _, err := s.loadExport(r.Context(), sess(r.Context()).TenantID, chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	sendDownload(w, "application/vnd.cyclonedx+json", fileName(e, ".cdx.json"), cdxDoc(e))
}

// cdxDoc liefert die SBOM als CycloneDX 1.6.
func cdxDoc(e exportSbom) []byte {
	b, _ := json.MarshalIndent(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"serialNumber": "urn:uuid:" + newUUID(),
		"metadata":     cdxMeta(e), "components": cdxComponents(e),
	}, "", "  ")
	return b
}

var vexState = map[string]string{"in_pruefung": "in_triage", "betroffen": "exploitable", "nicht_betroffen": "not_affected", "behoben": "resolved"}
var vexJustification = map[string]string{
	"component_not_present":                             "code_not_present",
	"vulnerable_code_not_present":                       "code_not_present",
	"vulnerable_code_not_in_execute_path":               "code_not_reachable",
	"vulnerable_code_cannot_be_controlled_by_adversary": "requires_environment",
	"inline_mitigations_already_exist":                  "protected_by_mitigating_control",
}
var cdxSeverity = map[string]string{"kritisch": "critical", "hoch": "high", "mittel": "medium", "niedrig": "low"}

func (s *Server) exportVEX(w http.ResponseWriter, r *http.Request) {
	e, fs, err := s.loadExport(r.Context(), sess(r.Context()).TenantID, chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	sendDownload(w, "application/vnd.cyclonedx+json", fileName(e, ".vex.cdx.json"), vexDoc(e, fs))
}

// vexDoc liefert die Bewertungen einer SBOM als CycloneDX-VEX.
func vexDoc(e exportSbom, fs []exportFinding) []byte {
	vulns := make([]map[string]any, 0, len(fs))
	for _, f := range fs {
		analysis := map[string]any{"state": vexState[f.Vex]}
		if f.Justification != nil && vexJustification[*f.Justification] != "" {
			analysis["justification"] = vexJustification[*f.Justification]
		}
		if f.Begruendung != nil && *f.Begruendung != "" {
			analysis["detail"] = *f.Begruendung
		}
		if f.Vex == "betroffen" && f.Fix != nil {
			analysis["response"] = []string{"update"}
		}
		rating := map[string]any{"severity": cdxSeverity[f.Schwere]}
		if f.CVSS != nil {
			rating["score"] = *f.CVSS
			rating["method"] = "CVSSv31"
		}
		v := map[string]any{
			"bom-ref": "secupipe:" + f.ID, "id": f.CVE, "description": f.Titel,
			"ratings":  []any{rating},
			"analysis": analysis,
			"affects":  []any{map[string]any{"ref": f.Purl}},
		}
		if strings.HasPrefix(f.CVE, "CVE-") {
			v["source"] = map[string]string{"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/" + f.CVE}
		}
		vulns = append(vulns, v)
	}
	doc := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"serialNumber": "urn:uuid:" + newUUID(),
		"metadata":     cdxMeta(e), "components": cdxComponents(e), "vulnerabilities": vulns,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return b
}

// ---------- Sicherheitsbericht (HTML, druckfertig) ----------

type reportText struct {
	Lang, Titel, Untertitel, Erstellt, Artefakt, Herkunft, Pipeline, Branch, Commit, Lauf, Zusammenfassung, Komponenten,
	Vollstaendigkeit, Abgleich, NieAbgeglichen, Befunde, Offen, Bewertet, Schwachstelle, Schwere, Komponente, Status,
	Begruendung, Frist, KeineBefunde, Lizenz, Version, Fusszeile, Drucken, Ausgenutzt, BehobenIn, Ticket string
	Vex     map[string]string
	SevName map[string]string
}

var reportDE = reportText{
	Lang: "de", Titel: "Sicherheitsbericht", Untertitel: "Software-Stückliste, Schwachstellen und Bewertungen", Erstellt: "Erstellt am",
	Artefakt: "Artefakt", Herkunft: "Herkunft", Pipeline: "Pipeline", Branch: "Branch", Commit: "Commit", Lauf: "Pipeline-Lauf",
	Zusammenfassung: "Zusammenfassung", Komponenten: "Komponenten", Vollstaendigkeit: "Vollständigkeit nach BSI TR-03183",
	Abgleich: "Letzter Abgleich mit OSV, EPSS und CISA KEV", NieAbgeglichen: "noch nicht abgeglichen", Befunde: "Schwachstellen",
	Offen: "offen", Bewertet: "bewertet", Schwachstelle: "Schwachstelle", Schwere: "Schwere", Komponente: "Komponente", Status: "VEX-Status",
	Begruendung: "Begründung", Frist: "Frist", KeineBefunde: "Keine bekannten Schwachstellen in diesem Artefakt.", Lizenz: "Lizenz",
	Version: "Version", Fusszeile: "Automatisch erstellt von Secupipe. Grundlage sind die Daten zum Zeitpunkt der Erstellung.",
	Drucken: "Als PDF speichern", Ausgenutzt: "aktiv ausgenutzt", BehobenIn: "behoben in", Ticket: "Ticket",
	Vex:     map[string]string{"in_pruefung": "in Prüfung", "betroffen": "betroffen", "nicht_betroffen": "nicht betroffen", "behoben": "behoben"},
	SevName: map[string]string{"kritisch": "kritisch", "hoch": "hoch", "mittel": "mittel", "niedrig": "niedrig"},
}

var reportEN = reportText{
	Lang: "en", Titel: "Security report", Untertitel: "Software bill of materials, vulnerabilities and assessments", Erstellt: "Created on",
	Artefakt: "Artifact", Herkunft: "Provenance", Pipeline: "Pipeline", Branch: "Branch", Commit: "Commit", Lauf: "Pipeline run",
	Zusammenfassung: "Summary", Komponenten: "Components", Vollstaendigkeit: "Completeness per BSI TR-03183",
	Abgleich: "Last matched against OSV, EPSS and CISA KEV", NieAbgeglichen: "not matched yet", Befunde: "Vulnerabilities",
	Offen: "open", Bewertet: "assessed", Schwachstelle: "Vulnerability", Schwere: "Severity", Komponente: "Component", Status: "VEX status",
	Begruendung: "Justification", Frist: "Due", KeineBefunde: "No known vulnerabilities in this artifact.", Lizenz: "License",
	Version: "Version", Fusszeile: "Generated automatically by Secupipe from the data available at the time of creation.",
	Drucken: "Save as PDF", Ausgenutzt: "actively exploited", BehobenIn: "fixed in", Ticket: "Ticket",
	Vex:     map[string]string{"in_pruefung": "under review", "betroffen": "affected", "nicht_betroffen": "not affected", "behoben": "fixed"},
	SevName: map[string]string{"kritisch": "critical", "hoch": "high", "mittel": "medium", "niedrig": "low"},
}

var reportTpl = template.Must(template.New("bericht").Funcs(template.FuncMap{
	"datum": func(t time.Time, lang string) string {
		if lang == "en" {
			return t.UTC().Format("2 Jan 2006, 15:04 UTC")
		}
		return t.UTC().Format("02.01.2006, 15:04 UTC")
	},
	"tag": func(t time.Time, lang string) string {
		if lang == "en" {
			return t.UTC().Format("2 Jan 2006")
		}
		return t.UTC().Format("02.01.2006")
	},
	"kurz": func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	},
}).Parse(`<!doctype html>
<html lang="{{.T.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.T.Titel}} · {{.S.Asset}} {{.S.Version}}</title>
<style>
:root{--ink:#101828;--ink2:#475467;--line:#e4e7ec;--soft:#f9fafb;--brand:#465fff}
*{box-sizing:border-box}body{margin:0;background:#fff;color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
main{max-width:960px;margin:0 auto;padding:40px 32px}
header{display:flex;justify-content:space-between;gap:24px;align-items:flex-start;border-bottom:2px solid var(--ink);padding-bottom:18px}
h1{font-size:26px;margin:0}h2{font-size:17px;margin:32px 0 10px}.sub{color:var(--ink2);margin:4px 0 0}
.brand{font-weight:700;color:var(--brand);font-size:15px;text-align:right}.brand small{display:block;color:var(--ink2);font-weight:400}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px 24px;margin:0}dt{color:var(--ink2);font-size:12px}dd{margin:2px 0 0;font-weight:600;word-break:break-all}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.kpi{border:1px solid var(--line);border-radius:10px;padding:12px 14px}.kpi b{display:block;font-size:22px}.kpi span{color:var(--ink2);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:12.5px}th{text-align:left;color:var(--ink2);font-weight:600;border-bottom:1px solid var(--ink);padding:6px 8px}
td{border-bottom:1px solid var(--line);padding:6px 8px;vertical-align:top}tr{break-inside:avoid}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}.muted{color:var(--ink2)}
.sev{display:inline-block;border-radius:999px;padding:1px 8px;font-size:11.5px;font-weight:600;border:1px solid}
.s-kritisch{color:#b42318;border-color:#fda29b}.s-hoch{color:#b54708;border-color:#fec84b}.s-mittel{color:#475467;border-color:#d0d5dd}.s-niedrig{color:#667085;border-color:#e4e7ec}
.kev{color:#b42318;font-weight:600}a{color:var(--brand)}
footer{margin-top:36px;padding-top:12px;border-top:1px solid var(--line);color:var(--ink2);font-size:12px}
.print{position:fixed;right:20px;top:20px;background:var(--brand);color:#fff;border:0;border-radius:8px;padding:10px 16px;font:600 14px inherit;cursor:pointer}
@media print{.print{display:none}main{padding:0}@page{margin:16mm}}
@media (max-width:640px){.kpis{grid-template-columns:1fr 1fr}main{padding:24px 16px}header{flex-direction:column}}
</style></head><body>
<button class="print" onclick="window.print()">{{.T.Drucken}}</button>
<main>
<header><div><h1>{{.T.Titel}}: {{.S.Asset}} <span class="mono">{{.S.Version}}</span></h1><p class="sub">{{.T.Untertitel}} · {{.Firma}}</p></div>
<div class="brand">Secupipe<small>{{.T.Erstellt}} {{datum .Jetzt .T.Lang}}</small></div></header>

<h2>{{.T.Artefakt}}</h2>
<dl>
<div><dt>SBOM</dt><dd class="mono">{{.S.ID}} · {{.S.Format}}</dd></div>
<div><dt>{{.T.Erstellt}}</dt><dd>{{datum .S.Erstellt .T.Lang}}</dd></div>
<div><dt>{{.T.Vollstaendigkeit}}</dt><dd>{{.S.Vollstaendigkeit}} %</dd></div>
<div><dt>{{.T.Abgleich}}</dt><dd>{{if .S.Abgeglichen}}{{datum .S.Abgeglichen .T.Lang}}{{else}}{{.T.NieAbgeglichen}}{{end}}</dd></div>
</dl>
{{if or .S.Pipeline .S.Commit .S.Ref .S.RunURL}}
<h2>{{.T.Herkunft}}</h2>
<dl>
{{with .S.Pipeline}}<div><dt>{{$.T.Pipeline}}</dt><dd>{{.}}</dd></div>{{end}}
{{with .S.Ref}}<div><dt>{{$.T.Branch}}</dt><dd class="mono">{{.}}</dd></div>{{end}}
{{with .S.Commit}}<div><dt>{{$.T.Commit}}</dt><dd class="mono">{{if $.S.CommitURL}}<a href="{{$.S.CommitURL}}">{{.}}</a>{{else}}{{.}}{{end}}</dd></div>{{end}}
{{with .S.RunURL}}<div><dt>{{$.T.Lauf}}</dt><dd><a href="{{.}}">{{.}}</a></dd></div>{{end}}
</dl>
{{end}}

<h2>{{.T.Zusammenfassung}}</h2>
<div class="kpis">
<div class="kpi"><b>{{len .S.Komponenten}}</b><span>{{.T.Komponenten}}</span></div>
<div class="kpi"><b>{{len .F}}</b><span>{{.T.Befunde}}</span></div>
<div class="kpi"><b>{{.Offen}}</b><span>{{.T.Offen}}</span></div>
<div class="kpi"><b>{{.Bewertet}}</b><span>{{.T.Bewertet}}</span></div>
</div>

<h2>{{.T.Befunde}}</h2>
{{if .F}}
<table><thead><tr><th>{{.T.Schwachstelle}}</th><th>{{.T.Schwere}}</th><th>{{.T.Komponente}}</th><th>{{.T.Status}}</th><th>{{.T.Begruendung}}</th><th>{{.T.Frist}}</th></tr></thead><tbody>
{{range .F}}<tr>
<td><span class="mono">{{.CVE}}</span>{{if .KEV}} <span class="kev">· {{$.T.Ausgenutzt}}</span>{{end}}<br><span class="muted">{{.Titel}}</span>{{with .JiraKey}}<br><span class="muted">{{$.T.Ticket}} {{.}}</span>{{end}}</td>
<td><span class="sev s-{{.Schwere}}">{{index $.T.SevName .Schwere}}</span>{{with .CVSS}}<br><span class="muted mono">CVSS {{.}}</span>{{end}}</td>
<td>{{.Komponente}} <span class="mono">{{.Version}}</span>{{with .Fix}}<br><span class="muted">{{$.T.BehobenIn}} {{.}}</span>{{end}}</td>
<td>{{index $.T.Vex .Vex}}</td>
<td>{{with .Begruendung}}{{.}}{{else}}<span class="muted">–</span>{{end}}</td>
<td>{{if or (eq .Vex "in_pruefung") (eq .Vex "betroffen")}}{{tag .Frist $.T.Lang}}{{else}}<span class="muted">–</span>{{end}}</td>
</tr>{{end}}
</tbody></table>
{{else}}<p>{{.T.KeineBefunde}}</p>{{end}}

<h2>{{.T.Komponenten}}</h2>
<table><thead><tr><th>{{.T.Komponente}}</th><th>{{.T.Version}}</th><th>{{.T.Lizenz}}</th><th>PURL</th></tr></thead><tbody>
{{range .S.Komponenten}}<tr><td>{{.Name}}</td><td class="mono">{{.Version}}</td><td class="mono">{{.Lizenz}}</td><td class="mono muted">{{.Purl}}</td></tr>{{end}}
</tbody></table>

<footer>{{.T.Fusszeile}}</footer>
</main></body></html>`))

func (s *Server) exportReport(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	e, fs, err := s.loadExport(r.Context(), se.TenantID, chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	t := reportDE
	if r.URL.Query().Get("lang") == "en" {
		t = reportEN
	}
	var firma string
	s.db.QueryRow(r.Context(), `SELECT name FROM tenants WHERE id = $1`, se.TenantID).Scan(&firma)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s"`, fileName(e, "-bericht.html")))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
	w.Header().Set("Cache-Control", "no-store")
	if err := writeReport(w, t, e, fs, firma); err != nil {
		writeErr(w, err)
	}
}

// writeReport schreibt den druckfertigen Sicherheitsbericht einer SBOM.
func writeReport(w io.Writer, t reportText, e exportSbom, fs []exportFinding, firma string) error {
	offen, bewertet := 0, 0
	for _, f := range fs {
		if f.Vex == "in_pruefung" || f.Vex == "betroffen" {
			offen++
		}
		if f.Vex != "in_pruefung" {
			bewertet++
		}
	}
	return reportTpl.Execute(w, map[string]any{"T": t, "S": e, "F": fs, "Firma": firma, "Jetzt": time.Now(), "Offen": offen, "Bewertet": bewertet})
}

// newUUID liefert eine zufällige UUID (Version 4) für die Seriennummer der Dokumente.
func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
