package scan

import (
	"regexp"
	"sort"
	"strings"
)

// Teilpakete: Distributionen führen Lücken je Quellpaket und nennen dabei pauschal alle Binärpakete.
// Ist von einem großen Quellpaket nur ein kleiner Teil installiert (vom Emulator QEMU nur der Guest Agent
// in einer virtuellen Maschine), gelten fast alle Meldungen für Code, der auf dem System gar nicht liegt.
// Für bekannte Fälle zählt eine Meldung deshalb nur, wenn ihr Text den installierten Teil nennt.
// Sobald ein Paket mit dem Hauptprogramm installiert ist, gilt wieder alles.

type teilRegel struct {
	quelle *regexp.Regexp            // Quellpakete, für die die Regel gilt
	voll   *regexp.Regexp            // Binärpakete mit dem Hauptprogramm: sind sie da, greift die Regel nicht
	teile  map[string]*regexp.Regexp // Teilpaket → Stichwörter, die eine Meldung nennen muss (nil: nie betroffen)
}

var teilRegeln = []teilRegel{{
	quelle: regexp.MustCompile(`^qemu(-hwe)?$`),
	voll:   regexp.MustCompile(`^qemu-(system|user|utils|block|kvm)`),
	teile: map[string]*regexp.Regexp{
		"qemu-guest-agent":       regexp.MustCompile(`(?i)guest agent|qemu-ga|\bqga\b`),
		"ubuntu-helper-virt":     nil, // Hilfsskripte ohne Code des Emulators
		"ubuntu-helper-virt-hwe": nil,
	},
}}

// teilAuswertung findet je Regel die installierten Teilpakete, sofern das Hauptprogramm fehlt.
func teilAuswertung(comps []Component) map[string]*regexp.Regexp {
	gilt := map[string]*regexp.Regexp{} // Paket-URL → Stichwörter
	for _, r := range teilRegeln {
		var teile []Component
		voll := false
		for _, k := range comps {
			typ, _, name, _, _ := purlParts(k.Purl)
			if typ != "deb" || !r.quelle.MatchString(strings.ToLower(quellName(queryFor(k.Purl)))) {
				continue
			}
			name = strings.ToLower(name)
			if _, ok := r.teile[name]; ok {
				teile = append(teile, k)
			} else if r.voll.MatchString(name) {
				voll = true
			}
		}
		if voll {
			continue
		}
		for _, k := range teile {
			_, _, name, _, _ := purlParts(k.Purl)
			gilt[k.Purl] = r.teile[strings.ToLower(name)]
		}
	}
	return gilt
}

// teilFilter entfernt Treffer an Teilpaketen, deren Text den installierten Teil nicht nennt.
func teilFilter(comps []Component, hits []Hit) []Hit {
	gilt := teilAuswertung(comps)
	if len(gilt) == 0 {
		return hits
	}
	out := hits[:0:0]
	for _, h := range hits {
		re, teil := gilt[h.Komponente.Purl]
		if !teil || (re != nil && re.MatchString(h.Vuln.Titel+" "+h.Vuln.Beschreibung)) {
			out = append(out, h)
		}
	}
	return out
}

// TeilHinweise nennt die Teilpakete, bei denen nur Meldungen zum installierten Teil zählen (für die Anzeige an der SBOM).
func TeilHinweise(comps []Component) []Hinweis {
	var out []Hinweis
	for purl := range teilAuswertung(comps) {
		_, _, name, _, _ := purlParts(purl)
		out = append(out, Hinweis{Art: "teilpaket", Paket: name, Quelle: quellName(queryFor(purl))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Paket < out[j].Paket })
	return out
}
