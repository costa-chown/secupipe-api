// Package debhash ergänzt Prüfsummen von Debian- und Ubuntu-Paketen aus den offiziellen Paketverzeichnissen.
//
// SBOM-Werkzeuge wie Syft sehen im Container-Image nur die installierten Dateien, nicht die .deb-Datei.
// Debian und Ubuntu veröffentlichen aber für jede Paketversion die SHA-256 der .deb-Datei in den
// Paketlisten (Packages.xz) ihrer Archive. Dort schlagen wir genau die installierte Version nach.
package debhash

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ulikunitz/xz"
)

// Treffer ist eine gefundene Prüfsumme mit ihrer Herkunft.
type Treffer struct {
	SHA256 string
	Quelle string // z. B. »Debian trixie-security«
}

// Resolver lädt Paketlisten bei Bedarf und hält sie einige Stunden im Speicher.
type Resolver struct {
	Client *http.Client
	// Basisadressen der Archive; in Tests überschreibbar
	Debian, DebianSecurity, Ubuntu, UbuntuPorts string
	TTL                                         time.Duration

	mu    sync.Mutex
	cache map[string]*liste
}

type liste struct {
	ready chan struct{}
	at    time.Time
	m     map[string]string // Name \x00 Version → SHA-256
	err   error
}

func New() *Resolver {
	return &Resolver{
		Client:         &http.Client{Timeout: 90 * time.Second},
		Debian:         "https://deb.debian.org/debian",
		DebianSecurity: "https://security.debian.org/debian-security",
		Ubuntu:         "https://archive.ubuntu.com/ubuntu",
		UbuntuPorts:    "https://ports.ubuntu.com/ubuntu-ports",
		TTL:            6 * time.Hour,
		cache:          map[string]*liste{},
	}
}

var debianCodenames = map[string]string{"10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}

var ubuntuCodenames = map[string]string{"20.04": "focal", "22.04": "jammy", "24.04": "noble", "24.10": "oracular",
	"25.04": "plucky", "25.10": "questing", "26.04": "resolute"}

// Paket ist ein Debian- oder Ubuntu-Paket aus einer Paket-URL.
type Paket struct {
	Distro, Codename, Arch, Name, Version string
}

var reDistro = regexp.MustCompile(`^(debian|ubuntu)-([0-9]+(?:\.[0-9]+)?)`)

// ParsePurl liest pkg:deb/debian/name@version?arch=…&distro=debian-13.7 (wie Syft und Trivy sie schreiben).
func ParsePurl(purl string) (Paket, bool) {
	rest, ok := strings.CutPrefix(purl, "pkg:deb/")
	if !ok {
		return Paket{}, false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	ns, nv, ok := strings.Cut(rest, "/")
	if !ok {
		return Paket{}, false
	}
	name, ver, ok := strings.Cut(nv, "@")
	if !ok || name == "" || ver == "" {
		return Paket{}, false
	}
	p := Paket{Distro: strings.ToLower(ns)}
	var err error
	if p.Name, err = url.PathUnescape(name); err != nil {
		return Paket{}, false
	}
	if p.Version, err = url.PathUnescape(ver); err != nil {
		return Paket{}, false
	}
	q, _ := url.ParseQuery(query)
	if e := q.Get("epoch"); e != "" && !strings.Contains(p.Version, ":") {
		p.Version = e + ":" + p.Version
	}
	p.Arch = q.Get("arch")
	if p.Arch == "" || p.Arch == "all" {
		p.Arch = "amd64" // Pakete für alle Architekturen stehen in jeder Liste
	}
	d := strings.ToLower(q.Get("distro"))
	switch p.Distro {
	case "debian":
		if m := reDistro.FindStringSubmatch(d); m != nil && m[1] == "debian" {
			p.Codename = debianCodenames[strings.SplitN(m[2], ".", 2)[0]]
		} else if d = strings.TrimPrefix(d, "debian-"); isCodename(debianCodenames, d) {
			p.Codename = d
		}
	case "ubuntu":
		if m := reDistro.FindStringSubmatch(d); m != nil && m[1] == "ubuntu" {
			p.Codename = ubuntuCodenames[m[2]]
		} else if d = strings.TrimPrefix(d, "ubuntu-"); isCodename(ubuntuCodenames, d) {
			p.Codename = d
		}
	default:
		return Paket{}, false
	}
	if p.Codename == "" || !reSafe.MatchString(p.Arch) {
		return Paket{}, false
	}
	return p, true
}

var reSafe = regexp.MustCompile(`^[a-z0-9]+$`)

func isCodename(m map[string]string, s string) bool {
	for _, v := range m {
		if v == s {
			return true
		}
	}
	return false
}

// listen nennt die Paketlisten, in denen eine Version stehen kann: Release, Updates, Sicherheitsupdates.
func (r *Resolver) listen(p Paket) (out [][2]string) { // [URL, Quelle]
	add := func(base, suite, comp, quelle string) {
		out = append(out, [2]string{fmt.Sprintf("%s/dists/%s/%s/binary-%s/Packages.xz", base, suite, comp, p.Arch), quelle})
	}
	switch p.Distro {
	case "debian":
		add(r.Debian, p.Codename, "main", "Debian "+p.Codename)
		add(r.Debian, p.Codename+"-updates", "main", "Debian "+p.Codename+"-updates")
		add(r.DebianSecurity, p.Codename+"-security", "main", "Debian "+p.Codename+"-security")
		// Korrekturen für die nächste Zwischenversion, die Images oft schon enthalten
		add(r.Debian, p.Codename+"-proposed-updates", "main", "Debian "+p.Codename+"-proposed-updates")
	case "ubuntu":
		base := r.Ubuntu
		if p.Arch != "amd64" && p.Arch != "i386" {
			base = r.UbuntuPorts
		}
		for _, suite := range []string{p.Codename, p.Codename + "-updates", p.Codename + "-security"} {
			for _, comp := range []string{"main", "universe"} {
				add(base, suite, comp, "Ubuntu "+suite+"/"+comp)
			}
		}
	}
	return out
}

// Lookup sucht die SHA-256 der .deb-Datei genau dieser Version. ok=false, wenn sie in keiner aktuellen Liste steht
// (z. B. eine längst ersetzte Version) oder die Paket-URL keine Distribution nennt.
func (r *Resolver) Lookup(ctx context.Context, purl string) (Treffer, bool) {
	p, ok := ParsePurl(purl)
	if !ok {
		return Treffer{}, false
	}
	key := p.Name + "\x00" + p.Version
	for _, l := range r.listen(p) {
		m, err := r.load(ctx, l[0])
		if err != nil {
			continue
		}
		if h, ok := m[key]; ok {
			return Treffer{SHA256: h, Quelle: l[1]}, true
		}
	}
	return Treffer{}, false
}

// load holt eine Paketliste einmal je TTL; gleichzeitige Anfragen warten auf denselben Download.
func (r *Resolver) load(ctx context.Context, u string) (map[string]string, error) {
	r.mu.Lock()
	l := r.cache[u]
	if l != nil {
		select {
		case <-l.ready:
			// Fehler nur kurz merken, damit ein Ausfall des Archivs nicht stundenlang nachwirkt
			ttl := r.TTL
			if l.err != nil {
				ttl = 5 * time.Minute
			}
			if time.Since(l.at) > ttl {
				l = nil
			}
		default:
		}
	}
	if l == nil {
		l = &liste{ready: make(chan struct{})}
		r.cache[u] = l
		r.mu.Unlock()
		// eigener Kontext: der Download soll auch fertig werden, wenn die auslösende Anfrage abbricht
		dctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		l.m, l.err = r.fetch(dctx, u)
		cancel()
		l.at = time.Now()
		close(l.ready)
	} else {
		r.mu.Unlock()
	}
	select {
	case <-l.ready:
		return l.m, l.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// maxListe begrenzt die entpackte Größe einer Paketliste (Ubuntu universe hat rund 80 MB).
const maxListe = 400 << 20

func (r *Resolver) fetch(ctx context.Context, u string) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "secupipe-api")
	res, err := r.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %d", u, res.StatusCode)
	}
	// Debian bietet die Listen der Update-Bereiche nur als xz an
	zr, err := xz.NewReader(bufio.NewReaderSize(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return parsePackages(io.LimitReader(zr, maxListe))
}

// parsePackages liest aus einer Packages-Datei Name, Version und SHA256 jedes Eintrags.
func parsePackages(rd io.Reader) (map[string]string, error) {
	m := map[string]string{}
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var name, ver, sha string
	flush := func() {
		if name != "" && ver != "" && len(sha) == 64 {
			m[name+"\x00"+ver] = sha
		}
		name, ver, sha = "", "", ""
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Package: "):
			name = strings.TrimSpace(line[len("Package: "):])
		case strings.HasPrefix(line, "Version: "):
			ver = strings.TrimSpace(line[len("Version: "):])
		case strings.HasPrefix(line, "SHA256: "):
			sha = strings.ToLower(strings.TrimSpace(line[len("SHA256: "):]))
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, fmt.Errorf("leere Paketliste")
	}
	return m, nil
}
