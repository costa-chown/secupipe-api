package scan

import (
	"bytes"
	"encoding/xml"
	"errors"
	"strings"
)

// CycloneDX als XML. Die Elemente entsprechen dem JSON-Format; gelesen wird dasselbe wie dort:
// Hauptkomponente, Werkzeug, Eigenschaften und alle (auch verschachtelten) Komponenten.

type xmlLicenses struct {
	License []struct {
		ID   string `xml:"id"`
		Name string `xml:"name"`
	} `xml:"license"`
	Expression []string `xml:"expression"`
}

func (l xmlLicenses) cdx() []cdxLicense {
	var out []cdxLicense
	for _, x := range l.License {
		var c cdxLicense
		c.License.ID, c.License.Name = strings.TrimSpace(x.ID), strings.TrimSpace(x.Name)
		out = append(out, c)
	}
	for _, e := range l.Expression {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, cdxLicense{Expression: e})
		}
	}
	return out
}

type xmlHash struct {
	Alg     string `xml:"alg,attr"`
	Content string `xml:",chardata"`
}

type xmlProperty struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

type xmlComponent struct {
	Type     string      `xml:"type,attr"`
	Group    string      `xml:"group"`
	Name     string      `xml:"name"`
	Version  string      `xml:"version"`
	Purl     string      `xml:"purl"`
	Licenses xmlLicenses `xml:"licenses"`
	Hashes   []xmlHash   `xml:"hashes>hash"`
	Evidence struct {
		Licenses xmlLicenses `xml:"licenses"`
	} `xml:"evidence"`
	References []struct {
		Hashes []xmlHash `xml:"hashes>hash"`
	} `xml:"externalReferences>reference"`
	Properties []xmlProperty  `xml:"properties>property"`
	Components []xmlComponent `xml:"components>component"`
}

func xmlHashes(hs []xmlHash) []cdxHash {
	out := make([]cdxHash, 0, len(hs))
	for _, h := range hs {
		out = append(out, cdxHash{Alg: h.Alg, Content: strings.TrimSpace(h.Content)})
	}
	return out
}

func xmlProps(ps []xmlProperty) []cdxProperty {
	out := make([]cdxProperty, 0, len(ps))
	for _, p := range ps {
		out = append(out, cdxProperty{Name: p.Name, Value: strings.TrimSpace(p.Value)})
	}
	return out
}

func (x xmlComponent) cdx() cdxComponent {
	c := cdxComponent{
		Type: x.Type, Group: strings.TrimSpace(x.Group), Name: strings.TrimSpace(x.Name), Version: strings.TrimSpace(x.Version),
		Purl: strings.TrimSpace(x.Purl), Licenses: x.Licenses.cdx(), Hashes: xmlHashes(x.Hashes), Properties: xmlProps(x.Properties),
	}
	c.Evidence.Licenses = x.Evidence.Licenses.cdx()
	for _, r := range x.References {
		c.ExternalReferences = append(c.ExternalReferences, struct {
			Hashes []cdxHash `json:"hashes"`
		}{xmlHashes(r.Hashes)})
	}
	for _, k := range x.Components {
		c.Components = append(c.Components, k.cdx())
	}
	return c
}

type xmlTool struct {
	Name    string `xml:"name"`
	Version string `xml:"version"`
}

func parseCycloneDXXML(data []byte) (Doc, error) {
	var bom struct {
		XMLName  xml.Name
		Metadata struct {
			Component *xmlComponent `xml:"component"`
			// bis 1.4 <tools><tool>, ab 1.5 <tools><components><component>
			Tools      []xmlTool     `xml:"tools>tool"`
			ToolComps  []xmlTool     `xml:"tools>components>component"`
			Properties []xmlProperty `xml:"properties>property"`
		} `xml:"metadata"`
		Components []xmlComponent `xml:"components>component"`
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	// keine fremden Zeichensätze nachladen; CycloneDX ist UTF-8
	dec.CharsetReader = nil
	if err := dec.Decode(&bom); err != nil {
		return Doc{}, errors.New("Die XML-Datei ist nicht lesbar. Bitte eine CycloneDX-SBOM als XML oder JSON hochladen.")
	}
	ns := bom.XMLName.Space
	if bom.XMLName.Local != "bom" || !strings.Contains(ns, "cyclonedx.org/schema/bom") {
		return Doc{}, ErrFormat
	}
	var haupt *cdxComponent
	if bom.Metadata.Component != nil {
		c := bom.Metadata.Component.cdx()
		haupt = &c
	}
	tools := append(bom.Metadata.Tools, bom.Metadata.ToolComps...)
	werkzeug := ""
	if len(tools) > 0 {
		werkzeug = strings.TrimSpace(strings.TrimSpace(tools[0].Name) + " " + strings.TrimSpace(tools[0].Version))
	}
	comps := make([]cdxComponent, 0, len(bom.Components))
	for _, k := range bom.Components {
		comps = append(comps, k.cdx())
	}
	doc := cdxDoc(haupt, werkzeug, xmlProps(bom.Metadata.Properties), comps)
	// die Version der Spezifikation steht im Namensraum: http://cyclonedx.org/schema/bom/1.6
	doc.Format = strings.TrimSpace("CycloneDX " + ns[strings.LastIndex(ns, "/")+1:])
	return doc, nil
}
