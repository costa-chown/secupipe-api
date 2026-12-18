package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Client fragt OSV (Schwachstellen), FIRST EPSS (Ausnutzungswahrscheinlichkeit)
// und den CISA-KEV-Katalog (aktiv ausgenutzte Lücken) ab. Alle Adressen sind für Tests austauschbar.
type Client struct {
	OSV  string // https://api.osv.dev
	EPSS string // https://api.first.org/data/v1/epss
	KEV  string // CISA-KEV-Feed als JSON
	// KEVMirror ist die Ausweichadresse: cisa.gov sperrt manche Rechenzentren, das GitHub-Repo von CISA nicht.
	KEVMirror string
	// Nginx ist die Seite mit den Sicherheitshinweisen des Herstellers (leer = kein Hersteller-Abgleich).
	Nginx string
	// GoIndex ist die Liste der Go-Schwachstellen-Datenbank mit Aliasen (leer = Go-Pakete nicht nachprüfen).
	GoIndex string
	// EUVD ist die Schnittstelle der europäischen Schwachstellendatenbank (leer = keine EUVD-Kennungen).
	EUVD string
	// EOL ist der Katalog von endoflife.date mit allen Produkten (leer = keine End-of-Life-Prüfung).
	EOL  string
	HTTP *http.Client

	mu        sync.Mutex
	kev       map[string]bool
	kevZeit   time.Time
	nginx     []nginxAdvisory
	nginxZeit time.Time
	// Details zu Schwachstellen ändern sich selten; der Zwischenspeicher erspart bei jeder Neuprüfung
	// tausende Abfragen (ein Server mit Kernel-Paketen bringt schnell über tausend Meldungen mit).
	cache map[string]cachedVuln
	goIdx goIndex
	euvd  map[string]euvdEntry
	// End-of-Life-Katalog mit Zeitpunkt des Ladens und des letzten Fehlversuchs
	eol        *eolIndex
	eolZeit    time.Time
	eolVersuch time.Time
}

type cachedVuln struct {
	v    *Vuln // nil = zurückgezogen
	zeit time.Time
}

const vulnTTL = 6 * time.Hour

func NewClient() *Client {
	return &Client{
		OSV:       "https://api.osv.dev",
		EPSS:      "https://api.first.org/data/v1/epss",
		KEV:       "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		KEVMirror: "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
		Nginx:     "https://nginx.org/en/security_advisories.html",
		GoIndex:   "https://vuln.go.dev/index/vulns.json",
		EUVD:      "https://euvdservices.enisa.europa.eu/api",
		EOL:       "https://endoflife.date/api/v1/products/full",
		HTTP:      &http.Client{Timeout: 60 * time.Second},
	}
}

// Vuln ist eine Schwachstelle, wie sie als Befund angelegt wird.
type Vuln struct {
	ID           string // OSV-Kennung, z. B. GHSA-… oder GO-…
	CVE          string // CVE-Kennung, sonst die OSV-Kennung
	Titel        string
	Beschreibung string
	CVSS         *float64 // Basiswert nach CVSS 3.x, falls ein Vektor vorliegt
	Schwere      string   // kritisch, hoch, mittel, niedrig
	EPSS         *float64
	KEV          bool
	// EUVD ist die Kennung der europäischen Schwachstellendatenbank, z. B. EUVD-2021-0912 (leer = nicht gefunden).
	EUVD string
	// EUVDAusgenutzt: die ENISA führt die Lücke als aktiv ausgenutzt
	EUVDAusgenutzt bool
	affected       []osvAffected
}

// Hit verbindet eine Komponente mit einer Schwachstelle.
type Hit struct {
	Komponente Component
	Vuln       *Vuln
	Fix        string // erste Version mit Korrektur, falls bekannt
}

// Match gleicht alle Komponenten mit Paket-URL und Version ab.
func (c *Client) Match(ctx context.Context, comps []Component) ([]Hit, error) {
	// gleiche Paket-URLs nur einmal abfragen
	var purls []string
	byPurl := map[string][]Component{}
	for _, k := range comps {
		p := QueryPurl(k.Purl)
		if p == "" {
			continue
		}
		if _, ok := byPurl[p]; !ok {
			purls = append(purls, p)
		}
		byPurl[p] = append(byPurl[p], k)
	}

	// Mehrere Binärpakete aus demselben Quellpaket (linux-modules, linux-libc-dev, …) führen zur selben Anfrage.
	// Sie wird einmal gestellt, und die Treffer stehen an einem Paket: dem, das wie das Quellpaket heißt, sonst dem ersten.
	// So entsteht je Lücke ein Befund statt einer je Binärpaket.
	var keys []string
	anfrage := map[string]osvQuery{}
	vertreter := map[string]string{} // Anfrage → Paket-URL, an der die Treffer stehen
	for _, p := range purls {
		q := queryFor(byPurl[p][0].Purl)
		key := q.Package.Purl + "|" + q.Package.Ecosystem + "|" + q.Package.Name + "|" + q.Version
		if _, ok := anfrage[key]; !ok {
			anfrage[key] = q
			keys = append(keys, key)
			vertreter[key] = p
		} else if strings.EqualFold(byPurl[p][0].Name, quellName(q)) {
			vertreter[key] = p
		}
	}
	ids := map[string][]string{} // purl → OSV-IDs
	// kleine Pakete: OSV braucht für große Sammelanfragen (Server mit Kernel-Paketen) sonst länger als die Frist
	for start := 0; start < len(keys); start += osvBatch {
		batch := keys[start:min(start+osvBatch, len(keys))]
		queries := make([]osvQuery, len(batch))
		for i, k := range batch {
			queries[i] = anfrage[k]
		}
		res, err := c.queryBatch(ctx, queries)
		if err != nil {
			return nil, err
		}
		for i, r := range res {
			ids[vertreter[batch[i]]] = r
		}
	}

	vulns, err := c.vulns(ctx, ids)
	if err != nil {
		return nil, err
	}

	var hits []Hit
	bekannt := map[string]bool{} // Paket-URL|CVE: von OSV bereits gemeldet
	for _, p := range purls {
		for _, id := range ids[p] {
			v := vulns[id]
			if v == nil {
				continue
			}
			for _, k := range byPurl[p] {
				hits = append(hits, Hit{Komponente: k, Vuln: v, Fix: v.fixFor(k)})
				bekannt[k.Purl+"|"+v.CVE] = true
			}
		}
	}
	// Go-Pakete der Distribution: maßgeblich ist die Go-Schwachstellen-Datenbank
	hits = c.goFilter(ctx, hits)
	// Teilpakete großer Quellpakete (QEMU Guest Agent): nur Meldungen, die den installierten Teil nennen
	hits = teilFilter(comps, hits)
	// Hinweise des Herstellers für Pakete, deren Distribution die Lücke noch nicht führt
	for i, h := range c.vendorHits(ctx, comps, bekannt) {
		vulns[fmt.Sprintf("%s#%d", h.Vuln.ID, i)] = h.Vuln // je Treffer eintragen, damit EPSS und KEV ergänzt werden
		hits = append(hits, h)
	}
	c.enrich(ctx, vulns)
	return hits, nil
}

const osvBatch = 100

// quellName ist der Paketname, nach dem OSV gefragt wird (bei Debian, Ubuntu und Alpine das Quellpaket).
func quellName(q osvQuery) string {
	if q.Package.Name != "" {
		return q.Package.Name
	}
	_, _, name, _, _ := purlParts(q.Package.Purl)
	return name
}

// osvQuery ist eine Anfrage an OSV: entweder über die Paket-URL oder über Ökosystem, Name und Version.
type osvQuery struct {
	Package struct {
		Purl      string `json:"purl,omitempty"`
		Name      string `json:"name,omitempty"`
		Ecosystem string `json:"ecosystem,omitempty"`
	} `json:"package"`
	Version   string `json:"version,omitempty"`
	PageToken string `json:"page_token,omitempty"`
}

// purlParts zerlegt eine Paket-URL in Typ, Namensraum, Name, Version und Qualifier.
func purlParts(p string) (typ, ns, name, version string, qual url.Values) {
	p = strings.TrimPrefix(p, "pkg:")
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	qual = url.Values{}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		qual, _ = url.ParseQuery(p[i+1:])
		if qual == nil {
			qual = url.Values{}
		}
		p = p[:i]
	}
	if at := strings.LastIndex(p, "@"); at > strings.LastIndex(p, "/") {
		version, _ = url.PathUnescape(p[at+1:])
		p = p[:at]
	}
	seg := strings.Split(p, "/")
	typ = strings.ToLower(seg[0])
	if len(seg) >= 3 {
		ns = strings.ToLower(strings.Join(seg[1:len(seg)-1], "/"))
	}
	if len(seg) >= 2 {
		name, _ = url.PathUnescape(seg[len(seg)-1])
	}
	return
}

// queryFor baut die OSV-Anfrage zu einer Paket-URL.
//   - Alpine: OSV findet apk-Pakete nur über das Ökosystem mit Release (»Alpine:v3.19«), nicht über die Paket-URL.
//   - Debian und Ubuntu: OSV führt Quellpakete. Nennt die Paket-URL das Quellpaket (upstream=openssl oder
//     upstream=openssl@3.0.2-1), wird danach gefragt; sonst fände »libssl3« nichts.
func queryFor(purl string) osvQuery {
	var q osvQuery
	q.Package.Purl = QueryPurl(purl)
	typ, ns, name, version, qual := purlParts(purl)
	switch typ {
	case "apk":
		if rel := alpineRelease(qual.Get("distro")); rel != "" && (ns == "alpine" || ns == "") {
			if up := qual.Get("upstream"); up != "" {
				name, _, _ = strings.Cut(up, "@")
			}
			q.Package.Purl, q.Package.Name, q.Package.Ecosystem, q.Version = "", name, "Alpine:"+rel, version
		}
	case "deb":
		if up := qual.Get("upstream"); up != "" {
			src, srcVer, _ := strings.Cut(up, "@")
			if srcVer == "" {
				srcVer = version
			}
			q.Package.Purl = "pkg:deb/" + ns + "/" + url.PathEscape(src) + "@" + srcVer
		}
	}
	return q
}

// distroRelease liefert das Release aus dem Qualifier »distro« so, wie es im OSV-Ökosystem steht:
// »ubuntu-24.04« → »24.04« (Ubuntu:24.04:LTS), »debian-12« → »12« (Debian:12), »alpine-3.19.1« → »v3.19«.
func distroRelease(purl string) string {
	typ, _, _, _, qual := purlParts(purl)
	d := strings.ToLower(qual.Get("distro"))
	switch {
	case typ == "apk":
		return alpineRelease(d)
	case typ == "deb" && strings.HasPrefix(d, "ubuntu-"):
		return strings.TrimPrefix(d, "ubuntu-")
	case typ == "deb" && strings.HasPrefix(d, "debian-"):
		r, _, _ := strings.Cut(strings.TrimPrefix(d, "debian-"), ".")
		return r
	}
	return ""
}

// alpineRelease macht aus »alpine-3.19.1« oder »3.19« das Release »v3.19«.
func alpineRelease(distro string) string {
	d := strings.TrimPrefix(strings.ToLower(distro), "alpine-")
	d = strings.TrimPrefix(d, "v")
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return ""
	}
	for _, x := range parts[:2] {
		if _, err := strconv.Atoi(x); err != nil {
			return ""
		}
	}
	return "v" + parts[0] + "." + parts[1]
}

// QueryPurl bereitet eine Paket-URL für OSV vor: ohne Qualifier und Unterpfad, mit Version.
// Paket-URLs ohne Version oder vom Typ »generic« lassen sich nicht abgleichen.
func QueryPurl(p string) string {
	if !strings.HasPrefix(p, "pkg:") || strings.HasPrefix(p, "pkg:generic/") {
		return ""
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	at := strings.LastIndex(p, "@")
	if at < 0 || at == len(p)-1 || strings.LastIndex(p, "/") > at {
		return ""
	}
	return p
}

// purlBase liefert Typ, Namensraum und Name ohne Version, kleingeschrieben.
func purlBase(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if at := strings.LastIndex(p, "@"); at > strings.LastIndex(p, "/") {
		p = p[:at]
	}
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	return strings.ToLower(p)
}

// ---------- OSV ----------

type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Purl      string `json:"purl"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string           `json:"type"`
		Events []map[string]any `json:"events"`
	} `json:"ranges"`
	Severity []osvSeverity `json:"severity"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

func (c *Client) queryBatch(ctx context.Context, queries []osvQuery) ([][]string, error) {
	out := make([][]string, len(queries))
	pending := make([]int, len(queries))
	tokens := make([]string, len(queries))
	for i := range queries {
		pending[i] = i
	}
	// OSV teilt sehr lange Ergebnislisten auf; Folgeseiten werden nachgeladen
	for round := 0; len(pending) > 0 && round < 10; round++ {
		var body struct {
			Queries []osvQuery `json:"queries"`
		}
		for _, i := range pending {
			x := queries[i]
			x.PageToken = tokens[i]
			body.Queries = append(body.Queries, x)
		}
		var res struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := c.postJSON(ctx, c.OSV+"/v1/querybatch", body, &res); err != nil {
			return nil, err
		}
		if len(res.Results) != len(pending) {
			return nil, fmt.Errorf("OSV: %d Antworten für %d Anfragen", len(res.Results), len(pending))
		}
		var next []int
		for j, r := range res.Results {
			i := pending[j]
			for _, v := range r.Vulns {
				out[i] = append(out[i], v.ID)
			}
			if r.NextPageToken != "" {
				tokens[i] = r.NextPageToken
				next = append(next, i)
			}
		}
		pending = next
	}
	return out, nil
}

// vulns lädt die Details aller gefundenen Schwachstellen, höchstens acht gleichzeitig.
func (c *Client) vulns(ctx context.Context, ids map[string][]string) (map[string]*Vuln, error) {
	out := map[string]*Vuln{}
	var all []string
	seen := map[string]bool{}
	for _, list := range ids {
		for _, id := range list {
			if !seen[id] {
				seen[id] = true
				all = append(all, id)
			}
		}
	}
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		firstErr error
		sem      = make(chan struct{}, 8)
	)
	for _, id := range all {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			v, err := c.vuln(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			out[id] = v
		}()
	}
	wg.Wait()
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// vuln liefert die Details einer Schwachstelle, wenn möglich aus dem Zwischenspeicher; immer eine eigene Kopie,
// weil EPSS und KEV je Abgleich eingetragen werden.
func (c *Client) vuln(ctx context.Context, id string) (*Vuln, error) {
	c.mu.Lock()
	e, ok := c.cache[id]
	c.mu.Unlock()
	if ok && time.Since(e.zeit) < vulnTTL {
		return e.v.kopie(), nil
	}
	v, err := c.loadVuln(ctx, id)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.cache == nil || len(c.cache) > 200000 {
		c.cache = map[string]cachedVuln{}
	}
	c.cache[id] = cachedVuln{v, time.Now()}
	c.mu.Unlock()
	return v.kopie(), nil
}

func (v *Vuln) kopie() *Vuln {
	if v == nil {
		return nil
	}
	k := *v
	k.EPSS, k.KEV, k.EUVD, k.EUVDAusgenutzt = nil, false, "", false
	return &k
}

func (c *Client) loadVuln(ctx context.Context, id string) (*Vuln, error) {
	var raw struct {
		ID               string        `json:"id"`
		Summary          string        `json:"summary"`
		Details          string        `json:"details"`
		Aliases          []string      `json:"aliases"`
		Upstream         []string      `json:"upstream"` // Einträge der Distributionen nennen die CVE hier
		Withdrawn        string        `json:"withdrawn"`
		Severity         []osvSeverity `json:"severity"`
		Affected         []osvAffected `json:"affected"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	if err := c.getJSON(ctx, c.OSV+"/v1/vulns/"+url.PathEscape(id), &raw); err != nil {
		return nil, err
	}
	if raw.Withdrawn != "" {
		return nil, nil
	}
	v := &Vuln{ID: raw.ID, CVE: raw.ID, affected: raw.Affected}
	if !strings.HasPrefix(v.CVE, "CVE-") {
		for _, a := range append(raw.Aliases, raw.Upstream...) {
			if strings.HasPrefix(a, "CVE-") {
				v.CVE = a
				break
			}
		}
	}
	// »UBUNTU-CVE-2026-123«, »DEBIAN-CVE-…«, »ALPINE-CVE-…«: die CVE steckt in der Kennung
	if i := strings.Index(v.CVE, "-CVE-"); i > 0 && !strings.HasPrefix(v.CVE, "CVE-") {
		v.CVE = v.CVE[i+1:]
	}
	v.Titel = firstLine(raw.Summary)
	if v.Titel == "" {
		v.Titel = firstLine(raw.Details)
	}
	v.Beschreibung = strings.TrimSpace(raw.Details)
	if v.Beschreibung == "" {
		v.Beschreibung = v.Titel
	}
	sev := raw.Severity
	for _, a := range raw.Affected {
		sev = append(sev, a.Severity...)
	}
	label := raw.DatabaseSpecific.Severity
	for _, s := range sev {
		if strings.HasPrefix(s.Type, "CVSS_V3") && v.CVSS == nil {
			if score, ok := CVSS3(s.Score); ok {
				v.CVSS = &score
			}
		}
		if label == "" && strings.HasPrefix(s.Type, "CVSS_V4") {
			label = cvss4Label(s.Score)
		}
	}
	v.Schwere = schwere(v.CVSS, label)
	// Ubuntu stuft jede Lücke selbst ein (Priorität); für Pakete der Distribution ist das aussagekräftiger als der Basiswert
	for _, s := range sev {
		if s.Type == "Ubuntu" {
			switch strings.ToLower(s.Score) {
			case "critical":
				v.Schwere = "kritisch"
			case "high":
				v.Schwere = "hoch"
			case "medium":
				v.Schwere = "mittel"
			case "low", "negligible":
				v.Schwere = "niedrig"
			}
		}
	}
	return v, nil
}

// cvss4Label schätzt die Schwere aus einem CVSS-4-Vektor, wenn kein CVSS 3 vorliegt (z. B. Debian-Einträge):
// übers Netz ohne Anmeldung und mit hoher Auswirkung ist mindestens »hoch«. Kein vollständiger CVSS-4-Rechner.
func cvss4Label(vector string) string {
	if !strings.HasPrefix(vector, "CVSS:4") {
		return ""
	}
	m := map[string]string{}
	for _, p := range strings.Split(vector, "/")[1:] {
		if k, v, ok := strings.Cut(p, ":"); ok {
			m[k] = v
		}
	}
	hoch := 0
	for _, k := range []string{"VC", "VI", "VA"} {
		if m[k] == "H" {
			hoch++
		}
	}
	netz := m["AV"] == "N" && m["PR"] == "N"
	switch {
	case netz && hoch == 3 && m["AC"] == "L" && m["AT"] == "N" && m["UI"] == "N":
		return "CRITICAL"
	case netz && hoch >= 1, hoch == 3:
		return "HIGH"
	case hoch == 0 && m["VC"] != "L" && m["VI"] != "L" && m["VA"] != "L":
		return "LOW"
	}
	return ""
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if r := []rune(s); len(r) > 200 {
		s = string(r[:199]) + "…"
	}
	return s
}

func schwere(cvss *float64, label string) string {
	if cvss != nil {
		switch {
		case *cvss >= 9:
			return "kritisch"
		case *cvss >= 7:
			return "hoch"
		case *cvss >= 4:
			return "mittel"
		default:
			return "niedrig"
		}
	}
	switch strings.ToUpper(label) {
	case "CRITICAL":
		return "kritisch"
	case "HIGH":
		return "hoch"
	case "LOW":
		return "niedrig"
	}
	return "mittel"
}

// fixFor sucht die erste korrigierte Version, die neuer ist als die eingesetzte.
func (v *Vuln) fixFor(k Component) string {
	base := purlBase(k.Purl)
	// Debian/Ubuntu und Alpine: OSV führt das Quellpaket, die SBOM oft das Binärpaket
	q := queryFor(k.Purl)
	quelle := strings.ToLower(q.Package.Name)
	if q.Package.Purl != "" {
		base = purlBase(q.Package.Purl)
	}
	// Distributionen führen je Release eigene korrigierte Versionen: nur die des eigenen Release zählt
	release := distroRelease(k.Purl)
	var fixes []string
	for _, a := range v.affected {
		if release != "" && a.Package.Ecosystem != "" && !strings.Contains(a.Package.Ecosystem+":", ":"+release+":") {
			continue
		}
		match := a.Package.Purl != "" && purlBase(a.Package.Purl) == base
		if !match && a.Package.Purl == "" {
			match = strings.EqualFold(a.Package.Name, k.Name) || strings.HasSuffix(base, "/"+strings.ToLower(a.Package.Name))
		}
		if !match && quelle != "" {
			match = strings.ToLower(a.Package.Name) == quelle
		}
		if !match {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			for _, e := range r.Events {
				if f, ok := e["fixed"].(string); ok && f != "" {
					fixes = append(fixes, f)
				}
			}
		}
	}
	best := ""
	for _, f := range fixes {
		if CompareVersions(f, k.Version) > 0 && (best == "" || CompareVersions(f, best) < 0) {
			best = f
		}
	}
	return best
}

// CompareVersions vergleicht Versionen grob: Zahlenblöcke numerisch, der Rest als Text.
func CompareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x == y {
			continue
		}
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		switch {
		case ex == nil && ey == nil:
			if nx < ny {
				return -1
			}
			return 1
		case x == "":
			return -1
		case y == "":
			return 1
		case x < y:
			return -1
		default:
			return 1
		}
	}
	return 0
}

func versionParts(v string) []string {
	v = strings.TrimPrefix(strings.ToLower(v), "v")
	return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '_' || r == ':' || r == '~' })
}

// ---------- EPSS und KEV ----------

// enrich ergänzt EPSS-Werte und KEV-Markierung. Fehler hier halten den Abgleich nicht auf.
func (c *Client) enrich(ctx context.Context, vulns map[string]*Vuln) {
	byCVE := map[string][]*Vuln{}
	for _, v := range vulns {
		if v != nil && strings.HasPrefix(v.CVE, "CVE-") {
			byCVE[v.CVE] = append(byCVE[v.CVE], v)
		}
	}
	if len(byCVE) == 0 {
		return
	}
	kev := c.kevSet(ctx)
	var cves []string
	for cve, list := range byCVE {
		cves = append(cves, cve)
		for _, v := range list {
			v.KEV = kev[cve]
		}
	}
	c.euvdLookup(ctx, byCVE)
	if c.EPSS == "" {
		return
	}
	for start := 0; start < len(cves); start += 100 {
		batch := cves[start:min(start+100, len(cves))]
		var res struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		if err := c.getJSON(ctx, c.EPSS+"?cve="+strings.Join(batch, ","), &res); err != nil {
			return
		}
		for _, d := range res.Data {
			if f, err := strconv.ParseFloat(d.EPSS, 64); err == nil {
				for _, v := range byCVE[d.CVE] {
					v.EPSS = &f
				}
			}
		}
	}
}

// kevSet lädt den KEV-Katalog höchstens alle zwölf Stunden.
func (c *Client) kevSet(ctx context.Context) map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.KEV == "" || (c.kev != nil && time.Since(c.kevZeit) < 12*time.Hour) {
		return c.kev
	}
	var feed struct {
		Vulnerabilities []struct {
			CveID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := c.getJSON(ctx, c.KEV, &feed); err != nil {
		slog.Warn("KEV-Katalog nicht geladen, versuche Ausweichadresse", "err", err)
		if c.KEVMirror == "" {
			return c.kev
		}
		if err := c.getJSON(ctx, c.KEVMirror, &feed); err != nil || len(feed.Vulnerabilities) == 0 {
			slog.Error("KEV-Katalog auch über die Ausweichadresse nicht geladen", "err", err)
			return c.kev // alten Stand behalten und beim nächsten Abgleich erneut versuchen
		}
	}
	m := make(map[string]bool, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		m[v.CveID] = true
	}
	c.kev, c.kevZeit = m, time.Now()
	return m
}

// ---------- HTTP ----------

func (c *Client) postJSON(ctx context.Context, u string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, out)
}

func (c *Client) getJSON(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	req.Header.Set("User-Agent", "secupipe")
	req.Header.Set("Accept", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%s nicht erreichbar: %w", req.URL.Host, err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		return fmt.Errorf("%s antwortet mit %d: %s", req.URL.Host, res.StatusCode, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(res.Body, 50<<20)).Decode(out)
}

// ---------- CVSS 3.x ----------

// CVSS3 berechnet den Basiswert aus einem Vektor wie »CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H«.
func CVSS3(vector string) (float64, bool) {
	m := map[string]string{}
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:3") {
		return 0, false
	}
	for _, p := range parts[1:] {
		if k, v, ok := strings.Cut(p, ":"); ok {
			m[k] = v
		}
	}
	w := func(key string, vals map[string]float64) (float64, bool) {
		x, ok := vals[m[key]]
		return x, ok
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	av, ok1 := w("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac, ok2 := w("AC", map[string]float64{"L": 0.77, "H": 0.44})
	ui, ok3 := w("UI", map[string]float64{"N": 0.85, "R": 0.62})
	cc, ok4 := w("C", cia)
	ii, ok5 := w("I", cia)
	aa, ok6 := w("A", cia)
	changed := m["S"] == "C"
	prVals := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		prVals = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok7 := w("PR", prVals)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || (m["S"] != "U" && m["S"] != "C") {
		return 0, false
	}
	iss := 1 - (1-cc)*(1-ii)*(1-aa)
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	expl := 8.22 * av * ac * pr * ui
	score := impact + expl
	if changed {
		score *= 1.08
	}
	return roundUp(math.Min(score, 10)), true
}

// roundUp rundet nach CVSS 3.1 auf eine Nachkommastelle auf.
func roundUp(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}
