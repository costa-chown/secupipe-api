package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/costa-chown/secupipe-api/internal/notify"
	"github.com/costa-chown/secupipe-api/internal/scan"
)

// VEX-Import: Bewertungen aus einem CycloneDX-VEX-Dokument (z. B. aus Dependency-Track) oder einem
// CSAF-2.0-Dokument (VEX-Profil oder Sicherheitshinweis eines Herstellers) an die Befunde übernehmen.
//
//	POST /v1/vex/import?sbom=S-12&ueberschreiben=1&vorschau=1   Body: CycloneDX-VEX (JSON) oder CSAF (JSON)
//
// Ohne ?sbom= gilt eine Aussage nur, wenn sich die Komponente über ihre Paket-URL zuordnen lässt.
// Bereits bewertete Befunde bleiben, wie sie sind, außer mit ?ueberschreiben=1; frühere Übernahmen
// werden aktualisiert. Mit ?vorschau=1 ändert sich nichts, die Antwort zeigt, was geschähe.
// CSAF-Hinweise mit »known_affected« legen fehlende Befunde an, wenn die Komponente in einer SBOM vorkommt.

// vexAussage ist eine Aussage zu einer Schwachstelle und einer Menge von Komponenten.
type vexAussage struct {
	IDs           []string // CVE und Aliase
	Purls         []string // betroffene Komponenten; leer = alle Komponenten der gewählten SBOM
	Status        string   // in_pruefung, betroffen, nicht_betroffen, behoben
	Justification *string
	Detail        string
	// nur aus CSAF, für neue Befunde
	Titel, Beschreibung, Schwere string
	CVSS                         *float64
	Fix                          string
}

type vexDokument struct {
	Format     string // »CycloneDX-VEX 1.6« oder »CSAF 2.0 (csaf_vex)«
	Quelle     string // für Begründung und Protokoll, z. B. »CSAF ACME-SA-2026-001 von ACME GmbH«
	CSAFID     string
	Aussagen   []vexAussage
	Fehlerhaft []string // Aussagen, die nicht gelesen werden konnten
}

var cdxStateImport = map[string]string{"resolved": "behoben", "resolved_with_pedigree": "behoben", "exploitable": "betroffen",
	"in_triage": "in_pruefung", "not_affected": "nicht_betroffen", "false_positive": "nicht_betroffen"}

var cdxJustificationImport = map[string]string{
	"code_not_present": "vulnerable_code_not_present", "code_not_reachable": "vulnerable_code_not_in_execute_path",
	"requires_configuration": "vulnerable_code_cannot_be_controlled_by_adversary", "requires_dependency": "vulnerable_code_cannot_be_controlled_by_adversary",
	"requires_environment": "vulnerable_code_cannot_be_controlled_by_adversary", "protected_by_compiler": "inline_mitigations_already_exist",
	"protected_at_runtime": "inline_mitigations_already_exist", "protected_at_perimeter": "inline_mitigations_already_exist",
	"protected_by_mitigating_control": "inline_mitigations_already_exist",
}

// purlNorm macht Paket-URLs vergleichbar: ohne Zusätze, %40 als @, Typ klein; liefert Grundform und Version.
func purlNorm(p string) (base, version string) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "pkg:") {
		return "", ""
	}
	p = strings.TrimPrefix(p, "pkg:")
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, "@"); i > strings.LastIndex(p, "/") && i > 0 {
		p, version = p[:i], p[i+1:]
	}
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	if v, err := url.PathUnescape(version); err == nil {
		version = v
	}
	typ, rest, _ := strings.Cut(p, "/")
	return "pkg:" + strings.ToLower(typ) + "/" + strings.TrimRight(rest, "/"), version
}

// purlTrifft: eine Aussage zu »wer« (mit oder ohne Version) gilt für die Komponente »komp«.
func purlTrifft(wer, komp string) bool {
	wb, wv := purlNorm(wer)
	kb, kv := purlNorm(komp)
	if wb == "" || !strings.EqualFold(wb, kb) {
		return false
	}
	return wv == "" || wv == kv
}

func parseVEX(data []byte) (vexDokument, error) {
	data = []byte(strings.TrimPrefix(string(data), "\xef\xbb\xbf"))
	var probe struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Document    *struct {
			CSAFVersion string `json:"csaf_version"`
		} `json:"document"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return vexDokument{}, &HTTPError{400, "Die Datei ist kein JSON. Bitte ein CycloneDX-VEX- oder CSAF-Dokument im JSON-Format hochladen."}
	}
	switch {
	case strings.EqualFold(probe.BomFormat, "CycloneDX"):
		return parseCDXVEX(data, probe.SpecVersion)
	case probe.Document != nil && probe.Document.CSAFVersion != "":
		return parseCSAF(data)
	}
	return vexDokument{}, &HTTPError{400, "Unbekanntes Format: Bitte ein CycloneDX-VEX- oder CSAF-2.0-Dokument hochladen."}
}

type cdxVexComp struct {
	BomRef     string       `json:"bom-ref"`
	Purl       string       `json:"purl"`
	Components []cdxVexComp `json:"components"`
}

func parseCDXVEX(data []byte, spec string) (vexDokument, error) {
	var d struct {
		Metadata struct {
			Component *cdxVexComp `json:"component"`
		} `json:"metadata"`
		Components      []cdxVexComp `json:"components"`
		Vulnerabilities []struct {
			ID         string `json:"id"`
			References []struct {
				ID string `json:"id"`
			} `json:"references"`
			Analysis *struct {
				State         string   `json:"state"`
				Justification string   `json:"justification"`
				Detail        string   `json:"detail"`
				Response      []string `json:"response"`
			} `json:"analysis"`
			Affects []struct {
				Ref string `json:"ref"`
			} `json:"affects"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return vexDokument{}, &HTTPError{400, "Das CycloneDX-Dokument ist nicht lesbar: " + clean(err.Error(), 200)}
	}
	refs := map[string]string{}
	var walk func([]cdxVexComp)
	walk = func(cs []cdxVexComp) {
		for _, c := range cs {
			if c.BomRef != "" {
				refs[c.BomRef] = c.Purl
			}
			walk(c.Components)
		}
	}
	walk(d.Components)
	produkt := ""
	if c := d.Metadata.Component; c != nil {
		produkt = c.BomRef
	}
	doc := vexDokument{Format: strings.TrimSpace("CycloneDX-VEX " + spec), Quelle: "VEX-Dokument"}
	if len(d.Vulnerabilities) == 0 {
		return doc, &HTTPError{400, "Das Dokument enthält keine Schwachstellen mit Bewertung (vulnerabilities)."}
	}
	for _, v := range d.Vulnerabilities {
		id := strings.TrimSpace(v.ID)
		if id == "" || v.Analysis == nil || v.Analysis.State == "" {
			doc.Fehlerhaft = append(doc.Fehlerhaft, clean(id, 80)+": keine Bewertung (analysis.state)")
			continue
		}
		status, ok := cdxStateImport[v.Analysis.State]
		if !ok {
			doc.Fehlerhaft = append(doc.Fehlerhaft, clean(id, 80)+": unbekannter Status »"+clean(v.Analysis.State, 40)+"«")
			continue
		}
		a := vexAussage{IDs: []string{strings.ToUpper(id)}, Status: status, Detail: clean(v.Analysis.Detail, 3000)}
		for _, r := range v.References {
			if r.ID != "" && !slices.Contains(a.IDs, strings.ToUpper(r.ID)) {
				a.IDs = append(a.IDs, strings.ToUpper(r.ID))
			}
		}
		if j := cdxJustificationImport[v.Analysis.Justification]; j != "" && status == "nicht_betroffen" {
			a.Justification = &j
		} else if v.Analysis.State == "false_positive" {
			j := "vulnerable_code_not_present"
			a.Justification = &j
		}
		alle := false
		for _, af := range v.Affects {
			ref := af.Ref
			// BOM-Link: urn:cdx:<serial>/<version>#<bom-ref>
			if i := strings.LastIndex(ref, "#"); strings.HasPrefix(ref, "urn:cdx:") && i >= 0 {
				ref = ref[i+1:]
			}
			switch {
			case strings.HasPrefix(ref, "pkg:"):
				a.Purls = append(a.Purls, ref)
			case refs[ref] != "":
				a.Purls = append(a.Purls, refs[ref])
			case ref != "" && ref == produkt:
				alle = true // die Aussage gilt für das ganze Produkt
			case strings.HasPrefix(ref, "secupipe:S-"):
				alle = true // aus unserem eigenen VEX-Export
			}
		}
		if alle {
			a.Purls = nil
		} else if len(a.Purls) == 0 && len(v.Affects) > 0 {
			// Verweise ohne Paket-URL: nur mit gewählter SBOM verwendbar
			a.Purls = nil
		}
		doc.Aussagen = append(doc.Aussagen, a)
	}
	return doc, nil
}

// ---------- CSAF 2.0 ----------

type csafProduct struct {
	ProductID string `json:"product_id"`
	Name      string `json:"name"`
	Helper    *struct {
		Purl string `json:"purl"`
	} `json:"product_identification_helper"`
}

type csafBranch struct {
	Branches []csafBranch `json:"branches"`
	Product  *csafProduct `json:"product"`
}

var csafSchwere = map[string]string{"CRITICAL": "kritisch", "HIGH": "hoch", "MEDIUM": "mittel", "LOW": "niedrig", "NONE": "niedrig"}

func parseCSAF(data []byte) (vexDokument, error) {
	var d struct {
		Document struct {
			Category    string `json:"category"`
			CSAFVersion string `json:"csaf_version"`
			Title       string `json:"title"`
			Publisher   struct {
				Name string `json:"name"`
			} `json:"publisher"`
			Tracking struct {
				ID string `json:"id"`
			} `json:"tracking"`
		} `json:"document"`
		ProductTree struct {
			Branches         []csafBranch  `json:"branches"`
			FullProductNames []csafProduct `json:"full_product_names"`
			Relationships    []struct {
				ProductReference string      `json:"product_reference"`
				FullProductName  csafProduct `json:"full_product_name"`
			} `json:"relationships"`
		} `json:"product_tree"`
		Vulnerabilities []struct {
			CVE string `json:"cve"`
			IDs []struct {
				Text string `json:"text"`
			} `json:"ids"`
			Title string `json:"title"`
			Notes []struct {
				Category string `json:"category"`
				Text     string `json:"text"`
			} `json:"notes"`
			ProductStatus map[string][]string `json:"product_status"`
			Flags         []struct {
				Label      string   `json:"label"`
				ProductIDs []string `json:"product_ids"`
			} `json:"flags"`
			Threats []struct {
				Category   string   `json:"category"`
				Details    string   `json:"details"`
				ProductIDs []string `json:"product_ids"`
			} `json:"threats"`
			Remediations []struct {
				Category   string   `json:"category"`
				Details    string   `json:"details"`
				ProductIDs []string `json:"product_ids"`
			} `json:"remediations"`
			Scores []struct {
				Products []string `json:"products"`
				CVSSv3   *struct {
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvss_v3"`
			} `json:"scores"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return vexDokument{}, &HTTPError{400, "Das CSAF-Dokument ist nicht lesbar: " + clean(err.Error(), 200)}
	}
	if !strings.HasPrefix(d.Document.CSAFVersion, "2.") {
		return vexDokument{}, &HTTPError{400, "Nur CSAF 2.x wird unterstützt."}
	}
	// Produkt-IDs → Paket-URLs; Beziehungen (»Komponente X als Teil von Produkt Y«) erben die Paket-URL der Komponente
	purl := map[string]string{}
	add := func(p *csafProduct) {
		if p != nil && p.ProductID != "" && p.Helper != nil && p.Helper.Purl != "" {
			purl[p.ProductID] = p.Helper.Purl
		}
	}
	var walk func([]csafBranch)
	walk = func(bs []csafBranch) {
		for _, b := range bs {
			add(b.Product)
			walk(b.Branches)
		}
	}
	walk(d.ProductTree.Branches)
	for i := range d.ProductTree.FullProductNames {
		add(&d.ProductTree.FullProductNames[i])
	}
	for _, r := range d.ProductTree.Relationships {
		if p := purl[r.ProductReference]; p != "" && r.FullProductName.ProductID != "" {
			purl[r.FullProductName.ProductID] = p
		}
	}
	quelle := "CSAF " + clean(d.Document.Tracking.ID, 120)
	if n := clean(d.Document.Publisher.Name, 120); n != "" {
		quelle += " von " + n
	}
	doc := vexDokument{Format: "CSAF " + clean(d.Document.CSAFVersion, 10) + " (" + clean(d.Document.Category, 40) + ")",
		Quelle: quelle, CSAFID: clean(d.Document.Tracking.ID, 120)}
	if doc.CSAFID == "" {
		return doc, &HTTPError{400, "Dem CSAF-Dokument fehlt die Kennung (document.tracking.id)."}
	}
	statusGruppe := map[string]string{"known_not_affected": "nicht_betroffen", "fixed": "behoben", "first_fixed": "behoben",
		"known_affected": "betroffen", "first_affected": "betroffen", "last_affected": "betroffen", "under_investigation": "in_pruefung"}
	for _, v := range d.Vulnerabilities {
		var ids []string
		if c := strings.ToUpper(strings.TrimSpace(v.CVE)); c != "" {
			ids = append(ids, c)
		}
		for _, x := range v.IDs {
			if t := strings.ToUpper(strings.TrimSpace(x.Text)); t != "" && !slices.Contains(ids, t) {
				ids = append(ids, t)
			}
		}
		if len(ids) == 0 {
			doc.Fehlerhaft = append(doc.Fehlerhaft, "Schwachstelle ohne CVE oder Kennung")
			continue
		}
		beschreibung := ""
		for _, n := range v.Notes {
			if n.Category == "description" || (beschreibung == "" && n.Category == "summary") {
				beschreibung = n.Text
			}
		}
		titel := v.Title
		if titel == "" {
			titel = d.Document.Title
		}
		// je Produkt: Begründung (Flag), Erläuterung (Auswirkung) und Abhilfe
		flag, impact, abhilfe, score := map[string]string{}, map[string]string{}, map[string]string{}, map[string]*float64{}
		schwereVon := map[string]string{}
		for _, f := range v.Flags {
			for _, p := range f.ProductIDs {
				flag[p] = f.Label
			}
		}
		for _, t := range v.Threats {
			if t.Category == "impact" {
				for _, p := range t.ProductIDs {
					impact[p] = t.Details
				}
			}
		}
		for _, r := range v.Remediations {
			for _, p := range r.ProductIDs {
				abhilfe[p] = r.Details
			}
		}
		for _, sc := range v.Scores {
			if sc.CVSSv3 == nil {
				continue
			}
			b := sc.CVSSv3.BaseScore
			for _, p := range sc.Products {
				score[p], schwereVon[p] = &b, csafSchwere[strings.ToUpper(sc.CVSSv3.BaseSeverity)]
			}
		}
		// gleiche Aussagen zusammenfassen: Status, Begründung, Erläuterung
		type gk struct{ status, flag, detail string }
		gruppen := map[gk]*vexAussage{}
		var order []gk
		for gruppe, pids := range v.ProductStatus {
			status, ok := statusGruppe[gruppe]
			if !ok {
				continue // recommended u. a. sind keine Bewertung
			}
			for _, pid := range pids {
				p := purl[pid]
				if p == "" {
					continue // Produkt ohne Paket-URL: nicht zuzuordnen
				}
				detail := impact[pid]
				if status == "betroffen" || status == "behoben" {
					detail = abhilfe[pid]
				}
				k := gk{status, flag[pid], detail}
				if status != "nicht_betroffen" {
					k.flag = ""
				}
				a := gruppen[k]
				if a == nil {
					a = &vexAussage{IDs: ids, Status: status, Detail: clean(detail, 3000), Titel: clean(titel, 300), Beschreibung: clean(beschreibung, 4000)}
					if k.flag != "" && justifications[k.flag] {
						j := k.flag
						a.Justification = &j
					}
					gruppen[k], order = a, append(order, k)
				}
				if !slices.Contains(a.Purls, p) {
					a.Purls = append(a.Purls, p)
				}
				if s := score[pid]; s != nil && (a.CVSS == nil || *s > *a.CVSS) {
					a.CVSS, a.Schwere = s, schwereVon[pid]
				}
			}
		}
		sort.Slice(order, func(i, j int) bool {
			return order[i].status+order[i].flag+order[i].detail < order[j].status+order[j].flag+order[j].detail
		})
		for _, k := range order {
			doc.Aussagen = append(doc.Aussagen, *gruppen[k])
		}
	}
	if len(doc.Aussagen) == 0 {
		return doc, &HTTPError{400, "Das CSAF-Dokument enthält keine Aussagen zu Produkten mit Paket-URL (product_identification_helper.purl)."}
	}
	return doc, nil
}

// ---------- Übernahme ----------

type vexAenderung struct {
	Befund     string `json:"befund"`
	CVE        string `json:"cve"`
	Komponente string `json:"komponente"`
	Von        string `json:"von"`
	Nach       string `json:"nach"`
	Neu        bool   `json:"neu,omitempty"`
}

type vexErgebnis struct {
	Format          string         `json:"format"`
	Quelle          string         `json:"quelle"`
	Aussagen        int            `json:"aussagen"`
	Uebernommen     int            `json:"uebernommen"`
	Neu             int            `json:"neu"`
	Unveraendert    int            `json:"unveraendert"`
	BereitsBewertet int            `json:"bereitsBewertet"`
	NichtGefunden   int            `json:"nichtGefunden"`
	Hinweise        []string       `json:"hinweise"`
	Aenderungen     []vexAenderung `json:"aenderungen"`
	Vorschau        bool           `json:"vorschau"`
}

var errVorschau = errors.New("vorschau")

// eigeneUebernahme: Begründungen früherer Übernahmen, die ein neuer Import aktualisieren darf
const eigeneUebernahme = `(vex_begruendung LIKE 'Aus VEX übernommen%' OR vex_begruendung LIKE 'Laut CSAF%' OR vex_begruendung LIKE 'Aus CSAF übernommen%')`

func (s *Server) importVEX(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSbomBytes))
	if err != nil {
		writeErr(w, &HTTPError{413, "Die Datei ist größer als 25 MB."})
		return
	}
	doc, err := parseVEX(data)
	if err != nil {
		writeErr(w, err)
		return
	}
	q := r.URL.Query()
	se := sess(r.Context())
	sbomID := clean(q.Get("sbom"), 40)
	ueberschreiben := q.Get("ueberschreiben") == "1" || q.Get("ueberschreiben") == "true"
	vorschau := q.Get("vorschau") == "1" || q.Get("vorschau") == "true"
	res := vexErgebnis{Format: doc.Format, Quelle: doc.Quelle, Aussagen: len(doc.Aussagen), Hinweise: []string{}, Aenderungen: []vexAenderung{}, Vorschau: vorschau}
	for _, f := range doc.Fehlerhaft {
		if len(res.Hinweise) < 50 {
			res.Hinweise = append(res.Hinweise, "Nicht gelesen: "+f)
		}
	}
	alarme := map[string][]notify.Item{} // neue Befunde je SBOM
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock(hashtext('findings:' || $1))`, se.TenantID); err != nil {
			return err
		}
		label := ""
		if sbomID != "" {
			if err := tx.QueryRow(r.Context(), `SELECT asset || ' ' || version FROM sboms WHERE tenant_id = $1 AND id = $2`, se.TenantID, sbomID).Scan(&label); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return &HTTPError{404, "SBOM nicht gefunden"}
				}
				return err
			}
		}
		for _, a := range doc.Aussagen {
			if err := s.vexAnwenden(r.Context(), tx, se.TenantID, sbomID, label, doc, a, ueberschreiben, &res, alarme); err != nil {
				return err
			}
		}
		if vorschau {
			return errVorschau
		}
		if res.Uebernommen+res.Neu == 0 {
			return nil
		}
		obj := fmt.Sprintf("%s · %d Bewertungen", doc.Format, res.Uebernommen)
		if res.Neu > 0 {
			obj += fmt.Sprintf(", %d neue Befunde", res.Neu)
		}
		if doc.CSAFID != "" {
			obj = doc.CSAFID + " · " + obj
		}
		return s.logAudit(r.Context(), tx, "hat ein VEX-Dokument übernommen:", clean(obj, 500), false)
	})
	if err != nil && !errors.Is(err, errVorschau) {
		writeErr(w, err)
		return
	}
	if !vorschau && res.Uebernommen+res.Neu > 0 {
		s.evalTenant(r.Context(), se.TenantID)
		for sb, items := range alarme {
			go s.alert(se.TenantID, sb, items, false)
		}
	}
	writeJSON(w, 200, res)
}

type vexKandidat struct {
	ID, CVE, Quelle, Komponente, Purl, Vex string
	Justification, Begruendung             *string
	Assets                                 []string
}

// vexAnwenden überträgt eine Aussage auf die passenden Befunde und legt bei CSAF »betroffen« fehlende an.
func (s *Server) vexAnwenden(ctx context.Context, tx pgx.Tx, tenantID, sbomID, label string, doc vexDokument, a vexAussage,
	ueberschreiben bool, res *vexErgebnis, alarme map[string][]notify.Item) error {
	if len(a.Purls) == 0 && label == "" {
		if len(res.Hinweise) < 50 {
			res.Hinweise = append(res.Hinweise, a.IDs[0]+": Komponente nicht zuzuordnen. Bitte eine SBOM wählen, für die das Dokument gilt.")
		}
		res.NichtGefunden++
		return nil
	}
	if a.Status == "nicht_betroffen" && a.Justification == nil && a.Detail == "" {
		if len(res.Hinweise) < 50 {
			res.Hinweise = append(res.Hinweise, a.IDs[0]+": »nicht betroffen« ohne Begründung übergangen (CISA verlangt Begründung oder Erläuterung).")
		}
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id, cve, coalesce(quelle, ''), komponente, purl, vex, justification, vex_begruendung, assets FROM findings
		WHERE tenant_id = $1 AND art = 'paket' AND (upper(cve) = ANY($2) OR upper(coalesce(quelle, '')) = ANY($2))
		  AND ($3 = '' OR $3 = ANY(assets)) FOR UPDATE`, tenantID, a.IDs, label)
	if err != nil {
		return err
	}
	var kand []vexKandidat
	for rows.Next() {
		var k vexKandidat
		if err := rows.Scan(&k.ID, &k.CVE, &k.Quelle, &k.Komponente, &k.Purl, &k.Vex, &k.Justification, &k.Begruendung, &k.Assets); err != nil {
			rows.Close()
			return err
		}
		kand = append(kand, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	begruendung := a.Detail
	herkunft := "Aus VEX übernommen"
	if doc.CSAFID != "" {
		herkunft = "Aus CSAF übernommen (" + doc.Quelle + ")"
	}
	if begruendung == "" {
		begruendung = herkunft + "."
	} else {
		begruendung = herkunft + ": " + begruendung
	}
	getroffen := map[string]bool{} // Paket-URLs mit vorhandenem Befund
	for _, k := range kand {
		if len(a.Purls) > 0 {
			ok := false
			for _, p := range a.Purls {
				if purlTrifft(p, k.Purl) {
					ok = true
					getroffen[p] = true
				}
			}
			if !ok {
				continue
			}
		}
		if k.Vex == a.Status && deref(k.Justification) == deref(a.Justification) {
			res.Unveraendert++
			continue
		}
		eigen := k.Vex == "in_pruefung" || strings.HasPrefix(deref(k.Begruendung), "Aus VEX übernommen") ||
			strings.HasPrefix(deref(k.Begruendung), "Aus CSAF übernommen") || strings.HasPrefix(deref(k.Begruendung), "Laut CSAF")
		if !eigen && !ueberschreiben {
			res.BereitsBewertet++
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE findings SET vex = $3, justification = $4, vex_begruendung = $5, ki = NULL WHERE tenant_id = $1 AND id = $2`,
			tenantID, k.ID, a.Status, a.Justification, clean(begruendung, 4000)); err != nil {
			return err
		}
		res.Uebernommen++
		if len(res.Aenderungen) < 200 {
			res.Aenderungen = append(res.Aenderungen, vexAenderung{Befund: k.ID, CVE: k.CVE, Komponente: k.Komponente, Von: k.Vex, Nach: a.Status})
		}
	}
	// CSAF: der Hersteller meldet »betroffen« für eine Komponente, zu der es noch keinen Befund gibt
	if doc.CSAFID != "" && a.Status == "betroffen" {
		var fehlend []string
		for _, p := range a.Purls {
			if !getroffen[p] {
				fehlend = append(fehlend, p)
			}
		}
		if len(fehlend) > 0 {
			return s.csafNeueBefunde(ctx, tx, tenantID, sbomID, doc, a, fehlend, res, alarme)
		}
		return nil
	}
	if len(kand) == 0 || (len(a.Purls) > 0 && len(getroffen) == 0) {
		res.NichtGefunden++
	}
	return nil
}

func (s *Server) csafNeueBefunde(ctx context.Context, tx pgx.Tx, tenantID, sbomID string, doc vexDokument, a vexAussage, purls []string,
	res *vexErgebnis, alarme map[string][]notify.Item) error {
	// Komponenten im aktuellen Stand je Produkt und Version (oder in der gewählten SBOM)
	rows, err := tx.Query(ctx, `WITH aktuell AS (
			SELECT DISTINCT ON (asset, version) id, asset, version, komponenten FROM sboms WHERE tenant_id = $1
			ORDER BY asset, version, erstellt DESC, id DESC)
		SELECT s.id, s.asset || ' ' || s.version, c->>'name', coalesce(c->>'version', ''), c->>'purl'
		FROM (SELECT * FROM aktuell WHERE $2 = '' UNION ALL SELECT id, asset, version, komponenten FROM sboms WHERE tenant_id = $1 AND id = $2) s,
		     jsonb_array_elements(s.komponenten) c
		WHERE coalesce(c->>'purl', '') <> '' AND coalesce(c->>'diff', '') <> 'entfernt'`, tenantID, sbomID)
	if err != nil {
		return err
	}
	type treffer struct{ sbom, label, name, version, purl string }
	var ts []treffer
	for rows.Next() {
		var t treffer
		if err := rows.Scan(&t.sbom, &t.label, &t.name, &t.version, &t.purl); err != nil {
			rows.Close()
			return err
		}
		for _, p := range purls {
			if purlTrifft(p, t.purl) {
				ts = append(ts, t)
				break
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ts) == 0 {
		res.NichtGefunden++
		return nil
	}
	schwere := a.Schwere
	if schwere == "" {
		schwere = "mittel" // ohne Bewertung des Herstellers
	}
	cve := a.IDs[0]
	titel := a.Titel
	if titel == "" {
		titel = cve
	}
	beschreibung := a.Beschreibung
	if beschreibung == "" {
		beschreibung = "Gemeldet im CSAF-Hinweis " + doc.CSAFID + "."
	}
	begruendung := "Laut CSAF-Hinweis " + doc.CSAFID + " betroffen."
	if a.Detail != "" {
		begruendung += " Abhilfe: " + a.Detail
	}
	frist := bewertungsfrist(&scan.Vuln{Schwere: schwere, CVSS: a.CVSS})
	for _, t := range ts {
		var next int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(substring(id FROM 3)::int), 1000) + 1 FROM findings WHERE tenant_id = $1 AND id ~ '^F-[0-9]{1,9}$'`,
			tenantID).Scan(&next); err != nil {
			return err
		}
		id := fmt.Sprintf("F-%d", next)
		var inserted bool
		if err := tx.QueryRow(ctx, `
			INSERT INTO findings (tenant_id, id, cve, titel, beschreibung, komponente, version, purl, schwere, cvss, epss, kev, erreichbar, assets,
			                      vex, vex_begruendung, frist, zustaendig, quelle, erkannt)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL, false, NULL, ARRAY[$11::text], 'betroffen', $12,
			        now() + make_interval(secs => $13), 'Nicht zugewiesen', $14, now())
			ON CONFLICT (tenant_id, quelle, purl) WHERE quelle IS NOT NULL AND art = 'paket' DO UPDATE SET
				assets = (SELECT array_agg(DISTINCT x ORDER BY x) FROM unnest(findings.assets || EXCLUDED.assets) x)
			RETURNING xmax = 0, id`,
			tenantID, id, cve, titel, clean(beschreibung, 4000), t.name, t.version, t.purl, schwere, a.CVSS, t.label, clean(begruendung, 4000),
			frist.Seconds(), clean("CSAF "+doc.CSAFID+" "+cve, 300)).Scan(&inserted, &id); err != nil {
			return err
		}
		if !inserted {
			res.Unveraendert++
			continue
		}
		res.Neu++
		if len(res.Aenderungen) < 200 {
			res.Aenderungen = append(res.Aenderungen, vexAenderung{Befund: id, CVE: cve, Komponente: t.name + " " + t.version + " · " + t.label, Nach: "betroffen", Neu: true})
		}
		alarme[t.sbom] = append(alarme[t.sbom], notify.Item{ID: id, CVE: cve, Titel: titel, Schwere: schwere, Komponente: t.name, Version: t.version,
			Link: strings.TrimRight(s.cfg.AppURL, "/") + "/schwachstellen?id=" + id})
	}
	return nil
}

// ---------- CSAF-Export ----------

var csafStatus = map[string]string{"betroffen": "known_affected", "nicht_betroffen": "known_not_affected", "behoben": "fixed", "in_pruefung": "under_investigation"}

// Rang, wenn derselbe Befund doppelt vorkommt (zwei Kennungen derselben CVE): ein Produkt darf in CSAF nur einen Status haben
var csafRang = map[string]int{"betroffen": 4, "in_pruefung": 3, "behoben": 2, "nicht_betroffen": 1}

var csafDateiname = regexp.MustCompile(`[^+\-a-z0-9]+`)

// exportCSAF liefert die Bewertungen einer SBOM als CSAF-2.0-Dokument im VEX-Profil.
func (s *Server) exportCSAF(w http.ResponseWriter, r *http.Request) {
	se := sess(r.Context())
	e, fs, err := s.loadExport(r.Context(), se.TenantID, chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	var firma string
	s.db.QueryRow(r.Context(), `SELECT name FROM tenants WHERE id = $1`, se.TenantID).Scan(&firma)
	if firma == "" {
		firma = "Secupipe"
	}
	namespace := strings.TrimRight(s.cfg.AppURL, "/")
	if !strings.HasPrefix(namespace, "https://") && !strings.HasPrefix(namespace, "http://") {
		namespace = "https://secupipe.com"
	}
	jetzt := time.Now().UTC().Format(time.RFC3339)
	trackingID := "SECUPIPE-" + e.ID + "-" + time.Now().UTC().Format("20060102T150405Z")
	lang := "de"
	if r.URL.Query().Get("lang") == "en" {
		lang = "en"
	}
	txt := func(de, en string) string {
		if lang == "en" {
			return en
		}
		return de
	}

	produktID := "CSAFPID-0001"
	produkte := []map[string]any{{"product_id": produktID, "name": strings.TrimSpace(e.Asset + " " + e.Version)}}
	var beziehungen []map[string]any
	kompID := map[string]string{} // Paket-URL → ID »Komponente als Teil des Produkts«
	for _, f := range fs {
		if _, ok := kompID[f.Purl]; ok || f.Purl == "" {
			continue
		}
		n := len(kompID) + 2
		kid, pid := fmt.Sprintf("CSAFPID-%04d", n), fmt.Sprintf("CSAFPID-%04d-IN-0001", n)
		kompID[f.Purl] = pid
		produkte = append(produkte, map[string]any{"product_id": kid, "name": strings.TrimSpace(f.Komponente + " " + f.Version),
			"product_identification_helper": map[string]string{"purl": f.Purl}})
		beziehungen = append(beziehungen, map[string]any{
			"category": "default_component_of", "product_reference": kid, "relates_to_product_reference": produktID,
			"full_product_name": map[string]string{"product_id": pid,
				"name": strings.TrimSpace(f.Komponente+" "+f.Version) + txt(" als Teil von ", " as part of ") + strings.TrimSpace(e.Asset+" "+e.Version)},
		})
	}

	// je Kennung eine Schwachstelle; je Produkt der stärkste Status
	type stand struct {
		f   exportFinding
		vex string
	}
	jeCVE := map[string]map[string]stand{}
	var cves []string
	for _, f := range fs {
		pid := kompID[f.Purl]
		if pid == "" {
			continue
		}
		if jeCVE[f.CVE] == nil {
			jeCVE[f.CVE] = map[string]stand{}
			cves = append(cves, f.CVE)
		}
		if alt, ok := jeCVE[f.CVE][pid]; !ok || csafRang[f.Vex] > csafRang[alt.vex] {
			jeCVE[f.CVE][pid] = stand{f, f.Vex}
		}
	}
	cvePattern := regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	vulns := []map[string]any{}
	for _, cve := range cves {
		var pids []string
		for pid := range jeCVE[cve] {
			pids = append(pids, pid)
		}
		sort.Strings(pids)
		status := map[string][]string{}
		flags := map[string][]string{}
		var threats, remediations []map[string]any
		titel := ""
		for _, pid := range pids {
			st := jeCVE[cve][pid]
			f := st.f
			if titel == "" {
				titel = f.Titel
			}
			status[csafStatus[st.vex]] = append(status[csafStatus[st.vex]], pid)
			switch st.vex {
			case "nicht_betroffen":
				if f.Justification != nil && justifications[*f.Justification] {
					flags[*f.Justification] = append(flags[*f.Justification], pid)
				}
				detail := deref(f.Begruendung)
				if detail == "" {
					detail = txt("Nicht betroffen laut Bewertung in Secupipe.", "Not affected according to the assessment in Secupipe.")
				}
				threats = append(threats, map[string]any{"category": "impact", "details": detail, "product_ids": []string{pid}})
			case "betroffen":
				if f.Fix != nil && *f.Fix != "" {
					remediations = append(remediations, map[string]any{"category": "vendor_fix", "product_ids": []string{pid},
						"details": txt("Auf Version "+*f.Fix+" von "+f.Komponente+" aktualisieren.", "Update "+f.Komponente+" to version "+*f.Fix+".")})
				} else {
					detail := deref(f.Begruendung)
					if detail == "" {
						detail = txt("Noch keine Korrektur bekannt.", "No fix known yet.")
					}
					remediations = append(remediations, map[string]any{"category": "none_available", "details": detail, "product_ids": []string{pid}})
				}
			}
		}
		v := map[string]any{
			"notes":          []any{map[string]string{"category": "description", "title": txt("Beschreibung", "Description"), "text": orDefault(titel, cve)}},
			"product_status": status,
		}
		if cvePattern.MatchString(cve) {
			v["cve"] = cve
		} else {
			system := "OSV"
			if strings.HasPrefix(cve, "GHSA-") {
				system = "GitHub Security Advisory"
			}
			v["ids"] = []any{map[string]string{"system_name": system, "text": cve}}
		}
		if titel != "" {
			v["title"] = clean(titel, 300)
		}
		if len(flags) > 0 {
			var fl []any
			labels := make([]string, 0, len(flags))
			for l := range flags {
				labels = append(labels, l)
			}
			sort.Strings(labels)
			for _, l := range labels {
				fl = append(fl, map[string]any{"label": l, "product_ids": flags[l]})
			}
			v["flags"] = fl
		}
		if len(threats) > 0 {
			v["threats"] = threats
		}
		if len(remediations) > 0 {
			v["remediations"] = remediations
		}
		vulns = append(vulns, v)
	}
	tree := map[string]any{"full_product_names": produkte}
	if len(beziehungen) > 0 {
		tree["relationships"] = beziehungen
	}
	doc := map[string]any{
		"document": map[string]any{
			"category":     "csaf_vex",
			"csaf_version": "2.0",
			"lang":         lang,
			"title":        "VEX: " + strings.TrimSpace(e.Asset+" "+e.Version),
			"publisher":    map[string]string{"category": "vendor", "name": firma, "namespace": namespace},
			"distribution": map[string]any{"tlp": map[string]string{"label": "WHITE"}},
			"tracking": map[string]any{
				"id": trackingID, "status": "final", "version": "1",
				"initial_release_date": jetzt, "current_release_date": jetzt,
				"revision_history": []any{map[string]string{"number": "1", "date": jetzt, "summary": txt("Erstellt aus den Bewertungen in Secupipe.", "Created from the assessments in Secupipe.")}},
				"generator":        map[string]any{"date": jetzt, "engine": map[string]string{"name": "Secupipe"}},
			},
		},
		"product_tree":    tree,
		"vulnerabilities": vulns,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	sendDownload(w, "application/json", csafDateiname.ReplaceAllString(strings.ToLower(trackingID), "_")+".json", b)
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
