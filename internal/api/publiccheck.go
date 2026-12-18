package api

import (
	"cmp"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/costa-chown/secupipe-api/internal/scan"
)

// Öffentlicher SBOM-Check der Website: ohne Anmeldung eine SBOM hochladen und sofort sehen, welche bekannten
// Schwachstellen darin stecken. Nichts wird gespeichert; die Antwort enthält nur Zahlen und die wichtigsten Befunde.
const (
	maxCheckBytes      = 5 << 20 // 5 MB
	maxCheckComponents = 5000
	checkTop           = 15               // so viele Befunde zeigt die Website
	checkPerIP         = 5                // Prüfungen je Adresse …
	checkWindow        = 10 * time.Minute // … in diesem Zeitraum
	checkParallel      = 2                // gleichzeitige Prüfungen insgesamt
)

type checkFinding struct {
	CVE        string   `json:"cve"`
	Titel      string   `json:"titel"`
	Schwere    string   `json:"schwere"`
	CVSS       *float64 `json:"cvss"`
	EPSS       *float64 `json:"epss"`
	KEV        bool     `json:"kev"`
	Komponente string   `json:"komponente"`
	Version    string   `json:"version"`
	Fix        string   `json:"fix"`
}

type checkResult struct {
	Format      string         `json:"format"`
	Name        string         `json:"name"`
	Komponenten int            `json:"komponenten"`
	Abgleichbar int            `json:"abgleichbar"` // Komponenten mit Paket-URL und Version
	Befunde     int            `json:"befunde"`
	Schwere     map[string]int `json:"schwere"` // kritisch, hoch, mittel, niedrig
	KEV         int            `json:"kev"`     // aktiv ausgenutzt laut CISA
	MitFix      int            `json:"mitFix"`  // Befunde, für die es schon eine korrigierte Version gibt
	Top         []checkFinding `json:"top"`
}

// checkLimiter begrenzt die Prüfungen je Adresse und insgesamt.
type checkLimiter struct {
	mu   sync.Mutex
	seen map[string][]time.Time
	slot chan struct{}
}

func newCheckLimiter() *checkLimiter {
	return &checkLimiter{seen: map[string][]time.Time{}, slot: make(chan struct{}, checkParallel)}
}

func (l *checkLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.seen) > 10000 { // nie unbegrenzt wachsen
		for k, ts := range l.seen {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > checkWindow {
				delete(l.seen, k)
			}
		}
	}
	ts := slices.DeleteFunc(l.seen[ip], func(t time.Time) bool { return now.Sub(t) > checkWindow })
	if len(ts) >= checkPerIP {
		l.seen[ip] = ts
		return false
	}
	l.seen[ip] = append(ts, now)
	return true
}

// summarize verdichtet die Treffer: je Schwachstelle und Komponente ein Befund, die dringendsten zuerst.
func summarize(doc scan.Doc, hits []scan.Hit) checkResult {
	res := checkResult{Format: doc.Format, Name: clean(doc.Name, 200), Komponenten: len(doc.Komponenten),
		Schwere: map[string]int{"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}, Top: []checkFinding{}}
	for _, k := range doc.Komponenten {
		if k.Purl != "" && k.Version != "" {
			res.Abgleichbar++
		}
	}
	seen := map[string]bool{}
	var all []checkFinding
	for _, h := range hits {
		key := h.Vuln.ID + "|" + h.Komponente.Purl
		if seen[key] {
			continue
		}
		seen[key] = true
		res.Schwere[h.Vuln.Schwere]++
		if h.Vuln.KEV {
			res.KEV++
		}
		if h.Fix != "" {
			res.MitFix++
		}
		all = append(all, checkFinding{CVE: h.Vuln.CVE, Titel: clean(h.Vuln.Titel, 160), Schwere: h.Vuln.Schwere, CVSS: h.Vuln.CVSS, EPSS: h.Vuln.EPSS,
			KEV: h.Vuln.KEV, Komponente: clean(h.Komponente.Name, 120), Version: clean(h.Komponente.Version, 60), Fix: h.Fix})
	}
	res.Befunde = len(all)
	val := func(p *float64) float64 {
		if p == nil {
			return 0
		}
		return *p
	}
	slices.SortStableFunc(all, func(a, b checkFinding) int {
		if a.KEV != b.KEV {
			if a.KEV {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(schwereRang[b.Schwere], schwereRang[a.Schwere]), cmp.Compare(val(b.EPSS), val(a.EPSS)), cmp.Compare(a.CVE, b.CVE))
	})
	res.Top = all[:min(len(all), checkTop)]
	return res
}

func clientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// publicCheck nimmt eine SBOM als Anfragekörper an (ohne Anmeldung) und liefert die Zusammenfassung.
func (s *Server) publicCheck(w http.ResponseWriter, r *http.Request) {
	// Die Website liegt auf einer anderen Adresse als die App; sie darf dieses eine Ergebnis lesen (ohne Cookies).
	if o := r.Header.Get("Origin"); o != "" && slices.Contains(s.cfg.PublicOrigins, o) {
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Add("Vary", "Origin")
	}
	if !s.checks.allow(clientIP(r), time.Now()) {
		writeErr(w, &HTTPError{429, "Zu viele Prüfungen von dieser Adresse. Bitte in ein paar Minuten noch einmal versuchen oder kostenlos registrieren."})
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCheckBytes))
	if err != nil {
		writeErr(w, &HTTPError{413, "Die Datei ist größer als 5 MB. Größere SBOMs prüft Secupipe nach der kostenlosen Registrierung."})
		return
	}
	doc, err := scan.Parse(data)
	if err != nil {
		writeErr(w, &HTTPError{400, err.Error()})
		return
	}
	if len(doc.Komponenten) > maxCheckComponents {
		writeErr(w, &HTTPError{413, "Die SBOM hat mehr als 5000 Komponenten. Größere SBOMs prüft Secupipe nach der kostenlosen Registrierung."})
		return
	}
	select {
	case s.checks.slot <- struct{}{}:
		defer func() { <-s.checks.slot }()
	case <-time.After(20 * time.Second):
		writeErr(w, &HTTPError{503, "Gerade laufen viele Prüfungen. Bitte gleich noch einmal versuchen."})
		return
	case <-r.Context().Done():
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	hits, err := s.scanner.Match(ctx, doc.Komponenten)
	if err != nil {
		slog.Warn("öffentlicher SBOM-Check", "err", err)
		writeErr(w, &HTTPError{502, "Die Schwachstellendatenbank ist gerade nicht erreichbar. Bitte gleich noch einmal versuchen."})
		return
	}
	res := summarize(doc, hits)
	slog.Info("öffentlicher SBOM-Check", "komponenten", res.Komponenten, "befunde", res.Befunde, "kev", res.KEV)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, res)
}
