package scan

import (
	"context"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Hersteller-Abgleich: Distributionen veröffentlichen ihre Hinweise oft Tage nach dem Hersteller.
// Bis dahin kennt OSV die Lücke für das Paket der Distribution nicht. Für nginx lesen wir deshalb
// zusätzlich die Sicherheitshinweise von nginx.org und melden ein Paket als »laut Hersteller betroffen«,
// solange die Distribution keinen eigenen Eintrag zur CVE führt. Sobald sie einen hat, gilt nur noch dieser,
// denn Distributionen spielen Korrekturen häufig ohne neue Versionsnummer ein.

// VendorPrefix kennzeichnet Befunde aus Hinweisen des Herstellers (Quelle des Befunds).
const VendorPrefix = "NGINX-"

type nginxAdvisory struct {
	CVE      string
	Titel    string
	Schwere  string
	Link     string
	Bereiche [][2]string // verwundbar von–bis (einschließlich)
	Behoben  []string    // »1.30.7+«: ab dieser Version im selben Zweig behoben
}

var (
	reLi       = regexp.MustCompile(`(?s)<li><p>(.*?)</p></li>`)
	reCVE      = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	reSeverity = regexp.MustCompile(`Severity:\s*(?:<b>)?\s*([a-zA-Z]+)`)
	reVuln     = regexp.MustCompile(`>\s*Vulnerable:\s*([^<]+)`)
	reNotVuln  = regexp.MustCompile(`Not vulnerable:\s*([^<]+)`)
	reRange    = regexp.MustCompile(`(\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+)`)
	reFixed    = regexp.MustCompile(`(\d+\.\d+\.\d+)\+`)
	reAdvisory = regexp.MustCompile(`href="(https://[^"]+)"[^>]*>Advisory`)
	reUpstream = regexp.MustCompile(`^(?:\d+:)?(\d+\.\d+\.\d+)`)
)

// parseNginxAdvisories liest die Liste von nginx.org/en/security_advisories.html.
func parseNginxAdvisories(page string) []nginxAdvisory {
	var out []nginxAdvisory
	for _, m := range reLi.FindAllStringSubmatch(page, -1) {
		body := m[1]
		a := nginxAdvisory{CVE: reCVE.FindString(body)}
		v := reVuln.FindStringSubmatch(body)
		if a.CVE == "" || v == nil || strings.Contains(v[1], "Windows") {
			continue
		}
		for _, r := range reRange.FindAllStringSubmatch(v[1], -1) {
			a.Bereiche = append(a.Bereiche, [2]string{r[1], r[2]})
		}
		if len(a.Bereiche) == 0 {
			continue
		}
		if n := reNotVuln.FindStringSubmatch(body); n != nil {
			for _, f := range reFixed.FindAllStringSubmatch(n[1], -1) {
				a.Behoben = append(a.Behoben, f[1])
			}
		}
		titel, _, _ := strings.Cut(body, "<br")
		a.Titel = html.UnescapeString(strings.TrimSpace(regexp.MustCompile(`<[^>]+>`).ReplaceAllString(titel, "")))
		if s := reSeverity.FindStringSubmatch(body); s != nil {
			switch strings.ToLower(s[1]) {
			case "critical":
				a.Schwere = "kritisch"
			case "major", "high":
				a.Schwere = "hoch"
			case "minor", "low":
				a.Schwere = "niedrig"
			}
		}
		if a.Schwere == "" {
			a.Schwere = "mittel"
		}
		if l := reAdvisory.FindStringSubmatch(body); l != nil {
			a.Link = l[1]
		}
		out = append(out, a)
	}
	return out
}

func branch(v string) string {
	p := strings.SplitN(v, ".", 3)
	if len(p) < 2 {
		return v
	}
	return p[0] + "." + p[1]
}

// affects sagt, ob die Version laut Hinweis verwundbar ist, und nennt die passende korrigierte Version.
func (a nginxAdvisory) affects(version string) (bool, string) {
	in := false
	for _, r := range a.Bereiche {
		if CompareVersions(version, r[0]) >= 0 && CompareVersions(version, r[1]) <= 0 {
			in = true
		}
	}
	fix := ""
	for _, f := range a.Behoben {
		if branch(f) == branch(version) {
			if CompareVersions(version, f) >= 0 {
				return false, ""
			}
			fix = f
		}
	}
	if !in {
		return false, ""
	}
	if fix == "" { // kein Fix im eigenen Zweig: die kleinste neuere korrigierte Version
		for _, f := range a.Behoben {
			if CompareVersions(f, version) > 0 && (fix == "" || CompareVersions(f, fix) < 0) {
				fix = f
			}
		}
	}
	return true, fix
}

// nginxAdvisories lädt die Hinweise höchstens alle sechs Stunden; bei Fehlern bleibt der alte Stand.
func (c *Client) nginxAdvisories(ctx context.Context) []nginxAdvisory {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Nginx == "" || (c.nginx != nil && time.Since(c.nginxZeit) < 6*time.Hour) {
		return c.nginx
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Nginx, nil)
	if err != nil {
		return c.nginx
	}
	req.Header.Set("User-Agent", "secupipe")
	res, err := c.HTTP.Do(req)
	if err != nil {
		slog.Warn("nginx-Hinweise nicht geladen", "err", err)
		return c.nginx
	}
	defer res.Body.Close()
	page, _ := io.ReadAll(io.LimitReader(res.Body, 5<<20))
	list := parseNginxAdvisories(string(page))
	if res.StatusCode != 200 || len(list) == 0 {
		slog.Warn("nginx-Hinweise nicht lesbar", "status", res.StatusCode)
		return c.nginx
	}
	c.nginx, c.nginxZeit = list, time.Now()
	return list
}

// nginxPakete sind die Pakete, die das Programm nginx selbst enthalten (nicht Module oder gemeinsame Dateien).
var nginxPakete = map[string]bool{"nginx": true, "nginx-core": true, "nginx-full": true, "nginx-light": true, "nginx-extras": true}

// distroPrefix: Kennung der Distribution in OSV (»UBUNTU-CVE-…«) und ihr Name; leer = keine Prüfung möglich.
func distroPrefix(typ, ns string) (prefix, name string, ok bool) {
	switch {
	case typ == "deb" && ns == "ubuntu":
		return "UBUNTU-", "Ubuntu", true
	case typ == "deb" && ns == "debian":
		return "DEBIAN-", "Debian", true
	case typ == "apk" && ns == "alpine":
		return "ALPINE-", "Alpine Linux", true
	case typ == "generic":
		return "", "", true // selbst gebaut oder aus dem Archiv des Herstellers: der Hersteller ist maßgeblich
	}
	return "", "", false
}

// osvKnows prüft, ob OSV einen Eintrag mit dieser Kennung führt. Fehler gelten als »unbekannt« (ok = false).
func (c *Client) osvKnows(ctx context.Context, id string) (known, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.OSV+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return false, false
	}
	req.Header.Set("User-Agent", "secupipe")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return false, false
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	switch res.StatusCode {
	case 200:
		return true, true
	case 404:
		return false, true
	}
	return false, false
}

// vendorHits meldet nginx-Pakete, die laut Hersteller verwundbar sind und deren Distribution die CVE noch nicht führt.
// bekannt enthält »Paket-URL|CVE« der Treffer, die OSV schon geliefert hat.
func (c *Client) vendorHits(ctx context.Context, comps []Component, bekannt map[string]bool) []Hit {
	if c.Nginx == "" {
		return nil
	}
	type kandidat struct {
		k              Component
		version        string
		prefix, distro string
	}
	var kand []kandidat
	seen := map[string]bool{}
	for _, k := range comps {
		typ, ns, name, version, _ := purlParts(k.Purl)
		if !strings.HasPrefix(k.Purl, "pkg:") || !nginxPakete[strings.ToLower(name)] || seen[k.Purl] {
			continue
		}
		prefix, distro, ok := distroPrefix(typ, ns)
		up := reUpstream.FindStringSubmatch(version)
		if !ok || up == nil {
			continue
		}
		seen[k.Purl] = true
		kand = append(kand, kandidat{k, up[1], prefix, distro})
	}
	if len(kand) == 0 {
		return nil
	}
	advisories := c.nginxAdvisories(ctx)
	fuehrt := map[string]bool{} // Kennung bei der Distribution → Eintrag vorhanden
	vulns := map[string]*Vuln{}
	var hits []Hit
	for _, kd := range kand {
		for _, a := range advisories {
			betroffen, fix := a.affects(kd.version)
			if !betroffen || bekannt[kd.k.Purl+"|"+a.CVE] {
				continue
			}
			zusatz := "Maßgeblich ist der Hinweis des Herstellers."
			if kd.prefix != "" {
				id := kd.prefix + a.CVE
				known, done := fuehrt[id]
				if !done {
					var ok bool
					if known, ok = c.osvKnows(ctx, id); !ok {
						continue // nicht prüfbar: lieber nicht melden als falsch alarmieren; die nächste Prüfung holt es nach
					}
					fuehrt[id] = known
				}
				if known {
					continue // die Distribution führt die CVE: deren Angabe gilt (Korrekturen ohne neue Versionsnummer)
				}
				zusatz = fmt.Sprintf("%s führt diese Lücke noch nicht. Sobald %s einen eigenen Hinweis veröffentlicht, gilt dessen Angabe, "+
					"denn Distributionen spielen Korrekturen oft ohne neue Versionsnummer ein.", kd.distro, kd.distro)
			}
			v := vulns[a.CVE+"|"+zusatz]
			if v == nil {
				var bereiche []string
				for _, r := range a.Bereiche {
					bereiche = append(bereiche, r[0]+" bis "+r[1])
				}
				besch := fmt.Sprintf("Laut Sicherheitshinweis des Herstellers (nginx.org) sind die nginx-Versionen %s verwundbar", strings.Join(bereiche, ", "))
				if len(a.Behoben) > 0 {
					besch += "; behoben ab " + strings.Join(a.Behoben, " und ")
				}
				besch += ". " + zusatz
				if a.Link != "" {
					besch += " Hinweis: " + a.Link
				}
				v = &Vuln{ID: VendorPrefix + a.CVE, CVE: a.CVE, Titel: "nginx: " + a.Titel + " (laut Hersteller betroffen)", Beschreibung: besch, Schwere: a.Schwere}
				vulns[a.CVE+"|"+zusatz] = v
			}
			hits = append(hits, Hit{Komponente: kd.k, Vuln: v, Fix: fix})
		}
	}
	return hits
}
