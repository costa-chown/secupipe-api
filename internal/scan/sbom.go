// Package scan liest SBOMs (CycloneDX als JSON oder XML, SPDX 2 als JSON, SPDX 3 als JSON-LD) und gleicht ihre Komponenten
// mit der Schwachstellendatenbank OSV ab.
package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Component ist ein Baustein aus der Stückliste.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl"`
	Lizenz  string `json:"lizenz"`
	Hash    bool   `json:"-"`
	// stärkste angegebene Prüfsumme als »Algorithmus:Wert«, z. B. »SHA-256:4b90…« oder »h1:abc=« (Go-Modul)
	Pruefsumme string `json:"pruefsumme,omitempty"`
	// woher eine nachträglich ergänzte Prüfsumme stammt, z. B. »Debian trixie«; leer = aus der SBOM
	PruefsummeQuelle string `json:"pruefsummeQuelle,omitempty"`
}

// Doc ist eine gelesene SBOM.
type Doc struct {
	Format      string // z. B. »CycloneDX 1.6« oder »SPDX 2.3«
	Name        string // Name des beschriebenen Produkts, falls angegeben
	Version     string
	Werkzeug    string // Erzeuger, z. B. »syft 1.18«
	System      string // Betriebssystem eines Container-Images, z. B. »Debian 13.7«
	Kernel      string // laufender Kernel eines Servers (»uname -r«), aus der Eigenschaft secupipe:kernel
	Komponenten []Component
}

// MaxComponents begrenzt die Größe einer SBOM.
const MaxComponents = 20000

var ErrFormat = errors.New("Unbekanntes Format: Bitte eine CycloneDX-SBOM (JSON oder XML) oder eine SPDX-SBOM (JSON) hochladen.")

// Parse erkennt das Format und liest die Komponenten.
func Parse(data []byte) (Doc, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	var (
		doc Doc
		err error
	)
	if t := bytes.TrimSpace(data); len(t) > 0 && t[0] == '<' {
		// XML gibt es nur bei CycloneDX; SPDX als RDF/XML oder Tag-Value lesen wir nicht
		doc, err = parseCycloneDXXML(t)
	} else {
		var probe struct {
			BomFormat   string          `json:"bomFormat"`
			SpecVersion string          `json:"specVersion"`
			SpdxVersion string          `json:"spdxVersion"`
			Context     json.RawMessage `json:"@context"`
			Graph       json.RawMessage `json:"@graph"`
		}
		if err := json.Unmarshal(data, &probe); err != nil {
			return Doc{}, ErrFormat
		}
		switch {
		case strings.EqualFold(probe.BomFormat, "CycloneDX"):
			doc, err = parseCycloneDX(data)
			doc.Format = strings.TrimSpace("CycloneDX " + probe.SpecVersion)
		case strings.HasPrefix(probe.SpdxVersion, "SPDX-"):
			doc, err = parseSPDX(data)
			doc.Format = "SPDX " + strings.TrimPrefix(probe.SpdxVersion, "SPDX-")
		case len(probe.Graph) > 0 && istSPDX3(probe.Context):
			doc, err = parseSPDX3(data)
		default:
			return Doc{}, ErrFormat
		}
	}
	if err != nil {
		return Doc{}, err
	}
	if len(doc.Komponenten) == 0 {
		return Doc{}, errors.New("Die SBOM enthält keine Komponenten.")
	}
	if len(doc.Komponenten) > MaxComponents {
		return Doc{}, fmt.Errorf("Die SBOM enthält mehr als %d Komponenten.", MaxComponents)
	}
	return doc, nil
}

// ---------- CycloneDX ----------

type cdxLicense struct {
	License struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	Purl       string         `json:"purl"`
	Licenses   []cdxLicense   `json:"licenses"`
	Hashes     []cdxHash      `json:"hashes"`
	Components []cdxComponent `json:"components"`
	// erkannte (nicht deklarierte) Lizenzen, z. B. von cyclonedx-gomod
	Evidence struct {
		Licenses []cdxLicense `json:"licenses"`
	} `json:"evidence"`
	// Prüfsummen an Download-Referenzen, z. B. von cyclonedx-npm aus package-lock.json
	ExternalReferences []struct {
		Hashes []cdxHash `json:"hashes"`
	} `json:"externalReferences"`
	// Syft legt die Go-Modul-Prüfsumme (h1, SHA-256 wie in go.sum) als Eigenschaft ab
	Properties []cdxProperty `json:"properties"`
}

// version liefert die Version ohne Platzhalter wie »UNKNOWN« (Syft) oder »(devel)« (Go ohne VCS-Angaben).
func (c cdxComponent) version() string {
	switch strings.ToUpper(strings.TrimSpace(c.Version)) {
	case "UNKNOWN", "(DEVEL)", "NOASSERTION":
		return ""
	}
	return c.Version
}

// lizenz liefert deklarierte Lizenzen, sonst erkannte.
func (c cdxComponent) lizenz() string {
	if l := cdxLicenses(c.Licenses); l != "" {
		return l
	}
	return cdxLicenses(c.Evidence.Licenses)
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// hashRang ordnet Algorithmen nach Stärke; unbekannte zählen am wenigsten.
var hashRang = map[string]int{"SHA-512": 9, "SHA3-512": 9, "BLAKE3": 8, "SHA-384": 8, "SHA3-384": 8, "BLAKE2B-512": 8,
	"SHA-256": 7, "SHA3-256": 7, "BLAKE2B-384": 7, "BLAKE2B-256": 6, "H1": 5, "SHA-1": 2, "MD5": 1}

// besteHash wählt aus Paaren (Algorithmus, Wert) die stärkste Prüfsumme als »Algorithmus:Wert«.
func besteHash(hs [][2]string) string {
	best, rang := "", -1
	for _, h := range hs {
		alg, val := strings.ToUpper(strings.TrimSpace(h[0])), strings.TrimSpace(h[1])
		if alg == "" || val == "" || len(val) > 300 {
			continue
		}
		if r := hashRang[alg]; r > rang {
			best, rang = alg+":"+val, r
		}
	}
	if strings.HasPrefix(best, "H1:") {
		best = "h1:" + strings.TrimPrefix(best, "H1:")
	}
	return best
}

// pruefsumme liefert die stärkste Prüfsumme der Komponente selbst, ihrer Referenzen oder (Syft) des Go-Moduls.
func (c cdxComponent) pruefsumme() string {
	var hs [][2]string
	for _, h := range c.Hashes {
		hs = append(hs, [2]string{h.Alg, h.Content})
	}
	for _, r := range c.ExternalReferences {
		for _, h := range r.Hashes {
			hs = append(hs, [2]string{h.Alg, h.Content})
		}
	}
	for _, p := range c.Properties {
		if p.Name == "syft:metadata:h1Digest" && strings.HasPrefix(p.Value, "h1:") {
			hs = append(hs, [2]string{"h1", strings.TrimPrefix(p.Value, "h1:")})
		}
	}
	return besteHash(hs)
}

// cdxProperty ist eine Eigenschaft (Name und Wert) an der SBOM oder an einer Komponente.
type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func parseCycloneDX(data []byte) (Doc, error) {
	var bom struct {
		Metadata struct {
			Component  *cdxComponent   `json:"component"`
			Tools      json.RawMessage `json:"tools"`
			Properties []cdxProperty   `json:"properties"`
		} `json:"metadata"`
		Components []cdxComponent `json:"components"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		return Doc{}, fmt.Errorf("CycloneDX nicht lesbar: %v", err)
	}
	return cdxDoc(bom.Metadata.Component, cdxTool(bom.Metadata.Tools), bom.Metadata.Properties, bom.Components), nil
}

// cdxDoc baut aus den gelesenen Teilen einer CycloneDX-SBOM (JSON oder XML) die Stückliste.
func cdxDoc(haupt *cdxComponent, werkzeug string, props []cdxProperty, comps []cdxComponent) Doc {
	var doc Doc
	if c := haupt; c != nil {
		doc.Name, doc.Version = joinGroup(c.Group, c.Name), c.Version
	}
	doc.Werkzeug = werkzeug
	for _, p := range props {
		if p.Name == "secupipe:kernel" {
			doc.Kernel = p.Value
		}
	}

	var walk func([]cdxComponent)
	walk = func(list []cdxComponent) {
		for _, c := range list {
			// Betriebssystem (z. B. »debian 13«) und einzelne Dateien sind keine Pakete: nicht abgleichbar, nicht mitzählen.
			// Das Betriebssystem merken wir uns als Basis des Images.
			if c.Type == "operating-system" && doc.System == "" && c.Name != "" {
				doc.System = strings.TrimSpace(osName(c.Name) + " " + c.version())
			}
			skip := c.Type == "operating-system" || c.Type == "file"
			if c.Name != "" && !skip && len(doc.Komponenten) <= MaxComponents {
				doc.Komponenten = append(doc.Komponenten, Component{
					Name:       joinGroup(c.Group, c.Name),
					Version:    c.version(),
					Purl:       c.Purl,
					Lizenz:     c.lizenz(),
					Hash:       c.pruefsumme() != "",
					Pruefsumme: c.pruefsumme(),
				})
			}
			walk(c.Components)
		}
	}
	walk(comps)
	return doc
}

// osName schreibt bekannte Distributionen wie üblich (»debian« → »Debian«).
func osName(n string) string {
	known := map[string]string{"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine Linux", "rhel": "Red Hat Enterprise Linux",
		"centos": "CentOS", "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "amzn": "Amazon Linux", "fedora": "Fedora",
		"wolfi": "Wolfi", "chainguard": "Chainguard", "opensuse-leap": "openSUSE Leap", "sles": "SUSE Linux Enterprise", "photon": "Photon OS"}
	if v, ok := known[strings.ToLower(n)]; ok {
		return v
	}
	return n
}

func joinGroup(group, name string) string {
	if group == "" {
		return name
	}
	return group + "/" + name
}

func cdxLicenses(ls []cdxLicense) string {
	var out []string
	for _, l := range ls {
		switch {
		case l.Expression != "":
			out = append(out, l.Expression)
		case l.License.ID != "":
			out = append(out, l.License.ID)
		case l.License.Name != "" && !strings.HasPrefix(l.License.Name, "sha256:"):
			// Syft nennt nicht erkannte Lizenztexte nur mit ihrer Prüfsumme – das ist keine Lizenzangabe
			out = append(out, l.License.Name)
		}
	}
	return strings.Join(out, " OR ")
}

// cdxTool liest den Erzeuger aus metadata.tools (Liste in 1.4, Objekt mit components ab 1.5).
func cdxTool(raw json.RawMessage) string {
	type tool struct {
		Vendor  string `json:"vendor"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var list []tool
	if json.Unmarshal(raw, &list) != nil {
		var obj struct {
			Components []tool `json:"components"`
		}
		json.Unmarshal(raw, &obj)
		list = obj.Components
	}
	if len(list) == 0 {
		return ""
	}
	return strings.TrimSpace(list[0].Name + " " + list[0].Version)
}

// ---------- SPDX ----------

func parseSPDX(data []byte) (Doc, error) {
	var d struct {
		Name         string `json:"name"`
		CreationInfo struct {
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		DocumentDescribes []string `json:"documentDescribes"`
		Packages          []struct {
			SPDXID           string `json:"SPDXID"`
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			Checksums        []struct {
				Algorithm     string `json:"algorithm"`
				ChecksumValue string `json:"checksumValue"`
			} `json:"checksums"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			Element string `json:"spdxElementId"`
			Type    string `json:"relationshipType"`
			Related string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return Doc{}, fmt.Errorf("SPDX nicht lesbar: %v", err)
	}
	root := map[string]bool{}
	for _, id := range d.DocumentDescribes {
		root[id] = true
	}
	for _, r := range d.Relationships {
		if r.Element == "SPDXRef-DOCUMENT" && r.Type == "DESCRIBES" {
			root[r.Related] = true
		}
	}
	doc := Doc{Name: d.Name}
	for _, c := range d.CreationInfo.Creators {
		if t, ok := strings.CutPrefix(c, "Tool: "); ok {
			doc.Werkzeug = strings.ReplaceAll(t, "-", " ")
			break
		}
	}
	for _, p := range d.Packages {
		purl := ""
		for _, ref := range p.ExternalRefs {
			if ref.ReferenceType == "purl" {
				purl = ref.ReferenceLocator
				break
			}
		}
		// das beschriebene Produkt selbst ist keine Komponente
		if root[p.SPDXID] && purl == "" {
			doc.Name, doc.Version = p.Name, spdxValue(p.VersionInfo)
			continue
		}
		if p.Name == "" || len(doc.Komponenten) > MaxComponents {
			continue
		}
		lizenz := spdxValue(p.LicenseConcluded)
		if lizenz == "" {
			lizenz = spdxValue(p.LicenseDeclared)
		}
		var hs [][2]string
		for _, c := range p.Checksums {
			// SPDX schreibt »SHA256«, CycloneDX »SHA-256«
			alg := strings.ToUpper(c.Algorithm)
			if strings.HasPrefix(alg, "SHA") && !strings.HasPrefix(alg, "SHA-") && !strings.HasPrefix(alg, "SHA3") && alg != "SHA1" {
				alg = "SHA-" + strings.TrimPrefix(alg, "SHA")
			} else if alg == "SHA1" {
				alg = "SHA-1"
			}
			hs = append(hs, [2]string{alg, c.ChecksumValue})
		}
		ps := besteHash(hs)
		doc.Komponenten = append(doc.Komponenten, Component{
			Name: p.Name, Version: spdxValue(p.VersionInfo), Purl: purl, Lizenz: lizenz, Hash: ps != "", Pruefsumme: ps,
		})
	}
	return doc, nil
}

func spdxValue(s string) string {
	if s == "NOASSERTION" || s == "NONE" {
		return ""
	}
	return s
}

// Vollstaendigkeit bewertet die Pflichtangaben je Komponente nach BSI TR-03183-2
// (Version, eindeutige Kennung, Lizenz, Prüfsumme) in Prozent.
func (d Doc) Vollstaendigkeit() int {
	if len(d.Komponenten) == 0 {
		return 0
	}
	ok := 0
	for _, c := range d.Komponenten {
		for _, v := range []bool{c.Version != "", c.Purl != "", c.Lizenz != "", c.Hash} {
			if v {
				ok++
			}
		}
	}
	return ok * 100 / (len(d.Komponenten) * 4)
}
