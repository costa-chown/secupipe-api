package scan

import (
	"context"
	"log/slog"
	"net/url"
	"strings"
	"time"
)

// End-of-Life-Daten von endoflife.date: je Produkt die Versionszweige mit dem Datum, an dem die
// Sicherheitsupdates enden. Der Katalog nennt zu vielen Produkten Paket-URLs; darüber finden wir
// die Komponenten einer SBOM wieder. Pakete von Distributionen (deb, rpm, apk) ordnen wir bewusst
// nicht zu: dort pflegt die Distribution die Version weiter, auch wenn der Hersteller sie aufgegeben hat.
// Für sie zählt das Betriebssystem selbst.

// EOL beschreibt den Stand eines Versionszweigs.
type EOL struct {
	Produkt string `json:"produkt"`           // z. B. »Angular«
	Zweig   string `json:"zweig"`             // z. B. »14«
	Seit    string `json:"seit,omitempty"`    // Ende der Sicherheitsupdates, JJJJ-MM-TT; leer = Datum nicht bekannt
	Neueste string `json:"neueste,omitempty"` // neuester gepflegter Zweig, z. B. »22«
}

type eolRelease struct {
	Name    string  `json:"name"`
	IsEol   *bool   `json:"isEol"`
	EolFrom *string `json:"eolFrom"`
	// isMaintained fasst alle Arten von Support zusammen
	IsMaintained *bool `json:"isMaintained"`
}

type eolProduct struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Identifiers []struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"identifiers"`
	Releases []eolRelease `json:"releases"`
}

type eolIndex struct {
	byPurl map[string]*eolProduct // »npm/@angular/core« → Produkt
	byName map[string]*eolProduct // »debian« → Produkt
}

// eolTypen sind die Ökosysteme, deren Pakete wir zuordnen (Sprachen, keine Distributionen).
var eolTypen = map[string]bool{"npm": true, "pypi": true, "maven": true, "composer": true, "nuget": true, "gem": true,
	"golang": true, "cargo": true, "hex": true}

// eolZusatz ordnet Paket-URLs zu, die der Katalog nicht nennt.
var eolZusatz = map[string]string{"golang/stdlib": "go"}

// eolSysteme ordnet das Betriebssystem einer SBOM (wie von osName geschrieben) dem Produkt im Katalog zu.
var eolSysteme = map[string]string{"debian": "debian", "ubuntu": "ubuntu", "alpine linux": "alpine-linux", "alpine": "alpine-linux",
	"red hat enterprise linux": "rhel", "centos": "centos", "rocky linux": "rocky-linux", "almalinux": "almalinux",
	"amazon linux": "amazon-linux", "fedora": "fedora", "opensuse leap": "opensuse", "suse linux enterprise": "sles", "photon os": "photon"}

const eolTTL = 24 * time.Hour

// eolKatalog lädt den Katalog höchstens einmal am Tag; bei einem Fehler bleibt der alte Stand.
func (c *Client) eolKatalog(ctx context.Context) *eolIndex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.EOL == "" || (c.eol != nil && time.Since(c.eolZeit) < eolTTL) {
		return c.eol
	}
	// nach einem Fehlversuch nicht bei jedem Abgleich erneut 3 MB anfragen
	if !c.eolVersuch.IsZero() && time.Since(c.eolVersuch) < 10*time.Minute {
		return c.eol
	}
	c.eolVersuch = time.Now()
	var feed struct {
		Result []eolProduct `json:"result"`
	}
	if err := c.getJSON(ctx, c.EOL, &feed); err != nil || len(feed.Result) == 0 {
		slog.Warn("End-of-Life-Katalog nicht geladen", "err", err)
		return c.eol
	}
	idx := &eolIndex{byPurl: map[string]*eolProduct{}, byName: map[string]*eolProduct{}}
	for i := range feed.Result {
		p := &feed.Result[i]
		idx.byName[strings.ToLower(p.Name)] = p
		for _, id := range p.Identifiers {
			if id.Type != "purl" {
				continue
			}
			if k := eolKey(id.ID); k != "" {
				idx.byPurl[k] = p
			}
		}
	}
	for k, name := range eolZusatz {
		if p := idx.byName[name]; p != nil {
			idx.byPurl[k] = p
		}
	}
	c.eol, c.eolZeit, c.eolVersuch = idx, time.Now(), time.Time{}
	return idx
}

// eolKey macht aus einer Paket-URL den Schlüssel »typ/namensraum/name« (klein, ohne Version und Zusätze).
func eolKey(purl string) string {
	p := strings.TrimPrefix(strings.TrimSpace(purl), "pkg:")
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, "@"); i > 0 && !strings.Contains(p[i:], "/") {
		p = p[:i]
	}
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	typ, _, ok := strings.Cut(p, "/")
	if !ok || !eolTypen[typ] {
		return ""
	}
	return strings.ToLower(strings.TrimRight(p, "/"))
}

// eolZweig findet den Versionszweig zu einer Version: der längste Zweigname, der die Version ist oder mit dem sie beginnt.
func eolZweig(p *eolProduct, version string) *eolRelease {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	// Debian-Epoche und Distro-Anhang zählen nicht zum Zweig: »1:2.4-1ubuntu2« → »2.4-1ubuntu2«
	if i := strings.Index(v, ":"); i >= 0 && i < 3 {
		v = v[i+1:]
	}
	if v == "" {
		return nil
	}
	var best *eolRelease
	for i := range p.Releases {
		n := p.Releases[i].Name
		if n == "" {
			continue
		}
		if v == n || (strings.HasPrefix(v, n) && strings.ContainsRune(".-+_ ", rune(v[len(n)]))) {
			if best == nil || len(n) > len(best.Name) {
				best = &p.Releases[i]
			}
		}
	}
	return best
}

func eolInfo(p *eolProduct, version string) *EOL {
	r := eolZweig(p, version)
	if r == nil || r.IsEol == nil || !*r.IsEol {
		return nil
	}
	e := &EOL{Produkt: p.Label, Zweig: r.Name}
	if e.Produkt == "" {
		e.Produkt = p.Name
	}
	if r.EolFrom != nil {
		e.Seit = *r.EolFrom
	}
	for _, x := range p.Releases {
		if x.IsEol != nil && !*x.IsEol {
			e.Neueste = x.Name
			break
		}
	}
	return e
}

// EndOfLife liefert je Paket-URL die Komponenten, deren Versionszweig keine Sicherheitsupdates mehr erhält,
// und dasselbe für das Betriebssystem (z. B. »Debian 10.13«). Ohne Katalog sind beide leer.
func (c *Client) EndOfLife(ctx context.Context, comps []Component, system string) (map[string]EOL, *EOL) {
	idx := c.eolKatalog(ctx)
	if idx == nil {
		return nil, nil
	}
	out := map[string]EOL{}
	for _, k := range comps {
		key := eolKey(k.Purl)
		if key == "" || k.Version == "" {
			continue
		}
		p := idx.byPurl[key]
		if p == nil {
			continue
		}
		if e := eolInfo(p, k.Version); e != nil {
			out[k.Purl] = *e
		}
	}
	var sys *EOL
	if i := strings.LastIndex(system, " "); i > 0 {
		if name, ok := eolSysteme[strings.ToLower(system[:i])]; ok {
			if p := idx.byName[name]; p != nil {
				sys = eolInfo(p, system[i+1:])
			}
		}
	}
	return out, sys
}
