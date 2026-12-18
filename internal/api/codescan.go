package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/costa-chown/secupipe-api/internal/notify"
)

// KI-Code-Scan (Modul KI). Ein KI-Agent prüft auf dem Runner des Kunden den eigenen Quellcode auf
// Schwachstellen (Vorlage secupipe-codescan). Secupipe sieht keinen Quellcode: Die Pipeline meldet je
// Befund nur CWE, Datei, Zeile, Funktion, Beschreibung und Empfehlung.
//
// Ablauf eines Laufs:
//  1. GET  /v1/ci/codescan?repo=…  bekannte Befunde des Repositorys. Der Agent prüft sie erneut und meldet
//     dieselbe Stelle nicht doppelt.
//  2. POST /v1/ci/codescan?repo=…  neue Befunde, bestätigte (noch vorhanden) und behobene.
//
// Ein neuer Befund beginnt »in Prüfung«. Hält der Agent einen bekannten Befund für behoben, wird das ein
// KI-Vorschlag am Befund; gültig ist er erst nach Freigabe durch einen Menschen. Ein Befund gilt nicht
// als behoben, nur weil ein Lauf ihn nicht mehr nennt: KI-Läufe finden nicht jedes Mal dasselbe.

const (
	codeQuelle     = "ki-code"
	maxCodeBefunde = 300
)

const kiModulFehlt = "Der KI-Code-Scan gehört zum Modul KI. Ein Administrator bucht es in den Einstellungen."

var cweRe = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)

type codeBefund struct {
	CWE          string  `json:"cwe"`
	Titel        string  `json:"titel"`
	Beschreibung string  `json:"beschreibung"`
	Empfehlung   string  `json:"empfehlung"`
	Datei        string  `json:"datei"`
	Zeile        int     `json:"zeile"`
	Funktion     string  `json:"funktion"`
	Schwere      string  `json:"schwere"`
	Konfidenz    float64 `json:"konfidenz"`
}

// repoDatei lässt nur einen Pfad innerhalb des Repositorys zu (relativ, ohne ..).
func repoDatei(v string) string {
	v = strings.TrimPrefix(strings.ReplaceAll(clean(v, 500), `\`, "/"), "./")
	if v == "" || strings.HasPrefix(v, "/") || strings.ContainsAny(v, "\n\t") {
		return ""
	}
	p := path.Clean(v)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return ""
	}
	return p
}

// fingerabdruck ist die Kennung eines Code-Befunds über Läufe hinweg: CWE, Datei und Funktion.
// Ohne Funktion zählt der Titel; Zeile und Beschreibung ändern sich zwischen Läufen und zählen nicht.
func fingerabdruck(cwe, datei, funktion, titel string) string {
	ort := strings.ToLower(strings.TrimSpace(funktion))
	if ort == "" {
		ort = "titel:" + strings.Join(strings.Fields(strings.ToLower(titel)), " ")
	}
	sum := sha256.Sum256([]byte(cwe + "\x00" + datei + "\x00" + ort))
	return hex.EncodeToString(sum[:16])
}

// codeFrist ist die Frist für die Bewertung eines neuen Code-Befunds, wie bei Paket-Befunden nach Schwere.
func codeFrist(schwere string) time.Duration {
	switch schwere {
	case "kritisch":
		return 7 * 24 * time.Hour
	case "hoch":
		return 14 * 24 * time.Hour
	case "mittel":
		return 30 * 24 * time.Hour
	}
	return 90 * 24 * time.Hour
}

func (s *Server) requireKI(r *http.Request) error {
	ki, err := s.hatKI(r)
	if err == nil && !ki {
		err = limitErr(kiModulFehlt)
	}
	return err
}

// knownCodeFindings gibt der Pipeline die Code-Befunde ihres Repositorys, damit der Agent sie erneut prüft
// und dieselbe Stelle nicht noch einmal meldet. Als »nicht betroffen« bewertete gehören dazu.
//
//	GET /v1/ci/codescan?repo=acme/shop
func (s *Server) knownCodeFindings(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err == nil {
		err = s.requireKI(r)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	var body []byte
	err = s.db.QueryRow(r.Context(), `SELECT json_build_object('bekannt', coalesce(json_agg(x), '[]'))::text FROM (
		SELECT id, cve AS cwe, titel, datei, zeile, funktion, schwere, vex
		FROM findings WHERE tenant_id = $1 AND art = 'code' AND repo = $2
		ORDER BY (vex IN ('in_pruefung', 'betroffen')) DESC, erkannt DESC LIMIT 500) x`, sess(r.Context()).TenantID, repo).Scan(&body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeRaw(w, body)
}

// reportCodeScan nimmt das Ergebnis eines Laufs entgegen.
//
//	POST /v1/ci/codescan?repo=acme/shop&commit=…&fail_on=hoch
//	{"befunde":    [{"cwe": "CWE-89", "titel": "…", "beschreibung": "…", "empfehlung": "…", "datei": "src/db.ts",
//	                 "zeile": 42, "funktion": "findUser", "schwere": "hoch", "konfidenz": 0.8}],
//	 "bestaetigt": [{"id": "F-1012", "zeile": 44}],
//	 "behoben":    [{"id": "F-1009", "begruendung": "…"}]}
//
// Antwort 201, mit fail_on und offenen Befunden ab diesem Schweregrad 422 (Freigabe-Gate wie beim SBOM-Upload).
func (s *Server) reportCodeScan(w http.ResponseWriter, r *http.Request) {
	repo, err := repoParam(r)
	if err == nil {
		err = s.requireKI(r)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	var req struct {
		Befunde    []codeBefund `json:"befunde"`
		Bestaetigt []struct {
			ID    string `json:"id"`
			Datei string `json:"datei"`
			Zeile int    `json:"zeile"`
		} `json:"bestaetigt"`
		Behoben []struct {
			ID          string `json:"id"`
			Begruendung string `json:"begruendung"`
		} `json:"behoben"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if len(req.Befunde) > maxCodeBefunde || len(req.Bestaetigt) > 500 || len(req.Behoben) > 500 {
		writeErr(w, &HTTPError{400, fmt.Sprintf("höchstens %d neue Befunde je Lauf", maxCodeBefunde)})
		return
	}
	// prüfen und säubern, bevor etwas geschrieben wird
	seen := map[string]bool{}
	befunde := req.Befunde[:0]
	for i, b := range req.Befunde {
		b.Datei = repoDatei(b.Datei)
		b.Titel = clean(b.Titel, 300)
		b.Schwere = failOnParam(b.Schwere)
		if b.Datei == "" || b.Titel == "" || b.Schwere == "" {
			writeErr(w, &HTTPError{400, fmt.Sprintf("befunde[%d]: datei (Pfad im Repository), titel und schwere (kritisch, hoch, mittel, niedrig) sind nötig", i)})
			return
		}
		b.CWE = strings.ToUpper(strings.TrimSpace(b.CWE))
		if !cweRe.MatchString(b.CWE) {
			b.CWE = "CWE-unbekannt"
		}
		b.Beschreibung, b.Empfehlung, b.Funktion = clean(b.Beschreibung, 4000), clean(b.Empfehlung, 2000), clean(b.Funktion, 200)
		if b.Beschreibung == "" {
			b.Beschreibung = b.Titel
		}
		if b.Zeile < 0 || b.Zeile > 10_000_000 {
			b.Zeile = 0
		}
		b.Konfidenz = min(max(b.Konfidenz, 0), 1)
		fp := fingerabdruck(b.CWE, b.Datei, b.Funktion, b.Titel)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		befunde = append(befunde, b)
	}

	q := r.URL.Query()
	commit := opt(commitID(q.Get("commit")))
	se := sess(r.Context())
	if p := clean(q.Get("pipeline"), 120); p != "" {
		se.UserName = "Pipeline · " + p
	}
	quellen := "KI-Agent (Secupipe Code-Scan) im Repository " + repo
	ctx := r.Context()
	var neu, wieder, bekannt, behoben int
	var alarm []notify.Item
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		neu, wieder, bekannt, behoben, alarm = 0, 0, 0, 0, nil
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('findings:' || $1))`, se.TenantID); err != nil {
			return err
		}
		var next int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(substring(id FROM 3)::int), 1000) + 1
			FROM findings WHERE tenant_id = $1 AND id ~ '^F-[0-9]{1,9}$'`, se.TenantID).Scan(&next); err != nil {
			return err
		}
		var neue []string
		for _, b := range befunde {
			fp := fingerabdruck(b.CWE, b.Datei, b.Funktion, b.Titel)
			var id, vex string
			err := tx.QueryRow(ctx, `SELECT id, vex FROM findings WHERE tenant_id = $1 AND art = 'code' AND repo = $2 AND fingerabdruck = $3`,
				se.TenantID, repo, fp).Scan(&id, &vex)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				id = fmt.Sprintf("F-%d", next)
				next++
				if _, err := tx.Exec(ctx, `
					INSERT INTO findings (tenant_id, id, art, cve, titel, beschreibung, komponente, version, purl, schwere, assets, vex,
					                      frist, zustaendig, quelle, erkannt, repo, datei, zeile, funktion, empfehlung, konfidenz,
					                      fingerabdruck, zuletzt_gesehen, commit)
					VALUES ($1, $2, 'code', $3, $4, $5, $6, '', '', $7, ARRAY[$8::text], 'in_pruefung',
					        now() + make_interval(secs => $9), 'Nicht zugewiesen', $10, now(), $8, $6, $11, $12, $13, $14, $15, now(), $16)`,
					se.TenantID, id, b.CWE, b.Titel, b.Beschreibung, b.Datei, b.Schwere, repo, codeFrist(b.Schwere).Seconds(), codeQuelle,
					zeileOpt(b.Zeile), opt(b.Funktion), opt(b.Empfehlung), b.Konfidenz, fp, commit); err != nil {
					return err
				}
				neu++
				neue = append(neue, id+" "+b.CWE)
				alarm = append(alarm, notify.Item{ID: id, CVE: b.CWE, Titel: b.Titel, Schwere: b.Schwere, Komponente: b.Datei, Version: zeileText(b.Zeile),
					Link: strings.TrimRight(s.cfg.AppURL, "/") + "/schwachstellen?id=" + id})
			case err != nil:
				return err
			case vex == "behoben":
				// als behoben bewertet und wieder gefunden: zurück in die Prüfung, mit neuer Frist
				if _, err := tx.Exec(ctx, `UPDATE findings SET vex = 'in_pruefung', justification = NULL, ki = NULL,
						vex_begruendung = 'Im KI-Code-Scan erneut gefunden, nachdem der Befund als behoben bewertet war.',
						frist = now() + make_interval(secs => $3), zeile = coalesce($4, zeile), zuletzt_gesehen = now(), commit = coalesce($5, commit)
					WHERE tenant_id = $1 AND id = $2`, se.TenantID, id, codeFrist(b.Schwere).Seconds(), zeileOpt(b.Zeile), commit); err != nil {
					return err
				}
				wieder++
				if err := s.logAudit(ctx, tx, "KI-Code-Scan: als behoben bewerteter Befund erneut gefunden", id+" "+b.CWE+" · "+repo, true); err != nil {
					return err
				}
			default:
				// schon bekannt (auch »nicht betroffen«): die Bewertung bleibt, nur der Ort wird nachgeführt
				if _, err := tx.Exec(ctx, `UPDATE findings SET zeile = coalesce($3, zeile), zuletzt_gesehen = now(), commit = coalesce($4, commit)
					WHERE tenant_id = $1 AND id = $2`, se.TenantID, id, zeileOpt(b.Zeile), commit); err != nil {
					return err
				}
				bekannt++
			}
		}
		for _, b := range req.Bestaetigt {
			tag, err := tx.Exec(ctx, `UPDATE findings SET zeile = coalesce($4, zeile), zuletzt_gesehen = now(), commit = coalesce($5, commit),
					ki = CASE WHEN ki ->> 'status' = 'behoben' THEN NULL ELSE ki END
				WHERE tenant_id = $1 AND art = 'code' AND repo = $2 AND id = $3`, se.TenantID, repo, clean(b.ID, 30), zeileOpt(b.Zeile), commit)
			if err != nil {
				return err
			}
			bekannt += int(tag.RowsAffected())
		}
		// behoben: als KI-Vorschlag, nur an offenen Befunden; ein Mensch gibt ihn frei
		for _, b := range req.Behoben {
			text := clean(b.Begruendung, 2000)
			if text == "" {
				text = "Die Stelle ist im aktuellen Stand des Repositorys nicht mehr angreifbar."
			}
			if commit != nil {
				text += " (Commit " + (*commit)[:min(len(*commit), 12)] + ")"
			}
			tag, err := tx.Exec(ctx, `UPDATE findings SET ki = jsonb_build_object('status', 'behoben', 'begruendung', $4::text, 'konfidenz', 0.8,
					'quellen', jsonb_build_array($5::text))
				WHERE tenant_id = $1 AND art = 'code' AND repo = $2 AND id = $3 AND vex IN ('in_pruefung', 'betroffen')`,
				se.TenantID, repo, clean(b.ID, 30), text, quellen)
			if err != nil {
				return err
			}
			behoben += int(tag.RowsAffected())
		}
		if len(neue) > 0 {
			objekt := repo + " · " + strings.Join(neue, ", ")
			if len(neue) > 3 {
				objekt = fmt.Sprintf("%s · %s und %d weitere", repo, strings.Join(neue[:3], ", "), len(neue)-3)
			}
			aktion := "KI-Code-Scan: neue Schwachstelle im Code gefunden in"
			if len(neue) > 1 {
				aktion = "KI-Code-Scan: neue Schwachstellen im Code gefunden in"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, ki) VALUES ($1, $2, $3, $4, true)`,
				se.TenantID, se.UserName, aktion, clean(objekt, 500)); err != nil {
				return err
			}
		}
		if behoben > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, ki) VALUES ($1, $2, $3, $4, true)`,
				se.TenantID, se.UserName, "KI-Code-Scan: schlägt »behoben« vor für", fmt.Sprintf("%s · %d Befunde", repo, behoben)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	go s.alertCode(se.TenantID, repo, alarm)

	offen, err := s.offeneCodeBefunde(r, repo)
	if err != nil {
		writeErr(w, err)
		return
	}
	out := map[string]any{
		"neu": neu, "bekannt": bekannt, "wiederGeoeffnet": wieder, "behobenVorgeschlagen": behoben, "offen": offen,
		"link": strings.TrimRight(s.cfg.AppURL, "/") + "/schwachstellen?art=code",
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

// offeneCodeBefunde zählt die offenen Code-Befunde eines Repositorys nach Schweregrad.
func (s *Server) offeneCodeBefunde(r *http.Request, repo string) (map[string]int, error) {
	out := map[string]int{"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}
	rows, err := s.db.Query(r.Context(), `SELECT schwere, count(*) FROM findings
		WHERE tenant_id = $1 AND art = 'code' AND repo = $2 AND vex IN ('in_pruefung', 'betroffen') GROUP BY schwere`, sess(r.Context()).TenantID, repo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

func zeileOpt(z int) *int {
	if z <= 0 {
		return nil
	}
	return &z
}

func zeileText(z int) string {
	if z <= 0 {
		return ""
	}
	return fmt.Sprintf("Zeile %d", z)
}
