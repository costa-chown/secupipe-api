package scan

import (
	"encoding/json"
	"fmt"
	"strings"
)

// SPDX 3 ist JSON-LD: statt »packages« gibt es eine flache Liste »@graph« aus Elementen,
// die über ihre Kennung (spdxId) aufeinander verweisen. Lizenzen hängen als Beziehung am Paket.

// istSPDX3 erkennt eine SPDX-3-Datei am Kontext; ein »@graph« allein hat auch anderes JSON-LD.
func istSPDX3(context json.RawMessage) bool {
	return strings.Contains(string(context), "spdx.org/rdf/3.")
}

// spdx3Refs liest Verweise, die als einzelne Kennung, als Liste oder als eingebettete Elemente stehen dürfen.
type spdx3Refs []string

func (r *spdx3Refs) UnmarshalJSON(b []byte) error {
	var one json.RawMessage = b
	list := []json.RawMessage{one}
	if len(b) > 0 && b[0] == '[' {
		if err := json.Unmarshal(b, &list); err != nil {
			return err
		}
	}
	for _, raw := range list {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			*r = append(*r, s)
			continue
		}
		var o struct {
			SpdxID string `json:"spdxId"`
			ID     string `json:"@id"`
		}
		if json.Unmarshal(raw, &o) == nil {
			if o.SpdxID != "" {
				*r = append(*r, o.SpdxID)
			} else if o.ID != "" {
				*r = append(*r, o.ID)
			}
		}
	}
	return nil
}

type spdx3Element struct {
	Type         string          `json:"type"`
	SpdxID       string          `json:"spdxId"`
	ID           string          `json:"@id"`
	Name         string          `json:"name"`
	CreationInfo json.RawMessage `json:"creationInfo"`
	// CreationInfo
	SpecVersion  string    `json:"specVersion"`
	CreatedUsing spdx3Refs `json:"createdUsing"`
	RootElement  spdx3Refs `json:"rootElement"`
	Version      string    `json:"software_packageVersion"`
	Purl         string    `json:"software_packageUrl"`
	External     []struct {
		Type       string `json:"externalIdentifierType"`
		Identifier string `json:"identifier"`
	} `json:"externalIdentifier"`
	VerifiedUsing []struct {
		Type      string `json:"type"`
		Algorithm string `json:"algorithm"`
		HashValue string `json:"hashValue"`
	} `json:"verifiedUsing"`
	// Relationship
	From             spdx3Refs `json:"from"`
	To               spdx3Refs `json:"to"`
	RelationshipType string    `json:"relationshipType"`
	// Lizenz-Elemente
	LicenseExpression string `json:"simplelicensing_licenseExpression"`
}

func (e spdx3Element) id() string {
	if e.SpdxID != "" {
		return e.SpdxID
	}
	return e.ID
}

// spdx3Hash übersetzt die Schreibweise von SPDX 3 (»sha256«, »sha3_256«, »blake2b256«) in die von CycloneDX.
func spdx3Hash(alg string) string {
	a := strings.ToUpper(strings.TrimSpace(alg))
	if i := strings.LastIndexAny(a, "/#"); i >= 0 {
		a = a[i+1:]
	}
	switch {
	case a == "SHA1":
		return "SHA-1"
	case strings.HasPrefix(a, "SHA3_"):
		return "SHA3-" + strings.TrimPrefix(a, "SHA3_")
	case strings.HasPrefix(a, "SHA") && !strings.HasPrefix(a, "SHA-") && !strings.HasPrefix(a, "SHA3"):
		return "SHA-" + strings.TrimPrefix(a, "SHA")
	case strings.HasPrefix(a, "BLAKE2B") && !strings.HasPrefix(a, "BLAKE2B-"):
		return "BLAKE2B-" + strings.TrimPrefix(a, "BLAKE2B")
	}
	return a
}

// spdx3Lizenz liefert den Lizenzausdruck zu einer Kennung: aus dem Element im Graphen oder aus einer
// Adresse der SPDX-Lizenzliste (https://spdx.org/licenses/MIT). »Keine Angabe« und »keine Lizenz« bleiben leer.
func spdx3Lizenz(id string, elems map[string]spdx3Element) string {
	if e, ok := elems[id]; ok {
		if strings.Contains(e.Type, "NoAssertionLicense") || strings.Contains(e.Type, "NoneLicense") {
			return ""
		}
		if v := spdxValue(strings.TrimSpace(e.LicenseExpression)); v != "" {
			return v
		}
		if strings.Contains(e.Type, "ListedLicense") || strings.Contains(e.Type, "CustomLicense") {
			if e.Name != "" {
				return e.Name
			}
		}
	}
	if rest, ok := strings.CutPrefix(id, "https://spdx.org/licenses/"); ok && rest != "" && !strings.Contains(rest, "/") {
		return rest
	}
	return ""
}

func parseSPDX3(data []byte) (Doc, error) {
	var d struct {
		Graph []spdx3Element `json:"@graph"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return Doc{}, fmt.Errorf("SPDX nicht lesbar: %v", err)
	}
	elems := make(map[string]spdx3Element, len(d.Graph))
	for _, e := range d.Graph {
		if id := e.id(); id != "" {
			elems[id] = e
		}
	}

	doc := Doc{Format: "SPDX 3"}
	var werkzeug spdx3Refs
	creation := func(e spdx3Element) {
		if e.SpecVersion != "" && doc.Format == "SPDX 3" {
			doc.Format = "SPDX " + e.SpecVersion
		}
		if len(werkzeug) == 0 {
			werkzeug = e.CreatedUsing
		}
	}
	// Wurzeln: das Dokument nennt die Stückliste, die Stückliste das beschriebene Produkt
	root := map[string]bool{}
	besucht := map[string]bool{} // jedes Element nur einmal auflösen: Schleifen und Mehrfachverweise kosten sonst beliebig viel Zeit
	var folge func(ids spdx3Refs, tiefe int)
	folge = func(ids spdx3Refs, tiefe int) {
		for _, id := range ids {
			if e, ok := elems[id]; ok && len(e.RootElement) > 0 && tiefe < 4 && e.Type != "software_Package" {
				if !besucht[id] {
					besucht[id] = true
					folge(e.RootElement, tiefe+1)
				}
				continue
			}
			root[id] = true
		}
	}
	lizenz := map[string][2]string{} // Paket → [festgestellt, erklärt]
	for _, e := range d.Graph {
		switch e.Type {
		case "CreationInfo":
			creation(e)
		case "SpdxDocument":
			doc.Name = e.Name
			folge(e.RootElement, 0)
		case "Relationship":
			i := map[string]int{"hasConcludedLicense": 0, "hasDeclaredLicense": 1}
			pos, ok := i[e.RelationshipType]
			if !ok {
				continue
			}
			for _, to := range e.To {
				l := spdx3Lizenz(to, elems)
				if l == "" {
					continue
				}
				for _, from := range e.From {
					cur := lizenz[from]
					if cur[pos] == "" {
						cur[pos] = l
						lizenz[from] = cur
					}
				}
				break // die erste brauchbare Lizenz gilt für alle Pakete der Beziehung
			}
		}
		// eingebettete Erstellungsangaben statt eines Verweises
		if len(e.CreationInfo) > 0 && e.CreationInfo[0] == '{' {
			var ci spdx3Element
			if json.Unmarshal(e.CreationInfo, &ci) == nil {
				creation(ci)
			}
		}
	}
	for _, id := range werkzeug {
		if t, ok := elems[id]; ok && t.Name != "" {
			doc.Werkzeug = t.Name
			break
		}
	}

	for _, p := range d.Graph {
		if p.Type != "software_Package" {
			continue
		}
		purl := p.Purl
		for _, x := range p.External {
			if purl == "" && x.Type == "packageUrl" {
				purl = x.Identifier
			}
		}
		// das beschriebene Produkt selbst ist keine Komponente
		if root[p.id()] && purl == "" {
			doc.Name, doc.Version = p.Name, spdxValue(p.Version)
			continue
		}
		if p.Name == "" || len(doc.Komponenten) > MaxComponents {
			continue
		}
		l := lizenz[p.id()]
		if l[0] == "" {
			l[0] = l[1]
		}
		var hs [][2]string
		for _, h := range p.VerifiedUsing {
			// ein PackageVerificationCode ist keine Prüfsumme der Datei
			if h.Type != "" && h.Type != "Hash" {
				continue
			}
			hs = append(hs, [2]string{spdx3Hash(h.Algorithm), h.HashValue})
		}
		ps := besteHash(hs)
		doc.Komponenten = append(doc.Komponenten, Component{
			Name: p.Name, Version: spdxValue(p.Version), Purl: purl, Lizenz: l[0], Hash: ps != "", Pruefsumme: ps,
		})
	}
	return doc, nil
}
