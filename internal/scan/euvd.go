package scan

import (
	"context"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"
)

// EUVD ist die Schwachstellendatenbank der ENISA. Zu jeder CVE schlagen wir die europäische Kennung nach
// und ob die ENISA die Lücke als aktiv ausgenutzt führt (das europäische Gegenstück zum KEV-Katalog der CISA).

type euvdEntry struct {
	id         string
	ausgenutzt bool
	zeit       time.Time
}

const (
	euvdTTL = 24 * time.Hour
	// je Abgleich höchstens so viele neue Nachfragen; der Rest folgt bei der nächsten Neuprüfung
	euvdBudget = 300
)

// euvdLookup trägt EUVD-Kennung und Ausnutzung an den Schwachstellen ein. Fehler der ENISA-Schnittstelle
// halten den Abgleich nicht auf: die Angaben fehlen dann bis zur nächsten Neuprüfung.
func (c *Client) euvdLookup(ctx context.Context, byCVE map[string][]*Vuln) {
	if c.EUVD == "" {
		return
	}
	var offen []string
	c.mu.Lock()
	for cve, list := range byCVE {
		if e, ok := c.euvd[cve]; ok && time.Since(e.zeit) < euvdTTL {
			for _, v := range list {
				v.EUVD, v.EUVDAusgenutzt = e.id, e.ausgenutzt
			}
			continue
		}
		offen = append(offen, cve)
	}
	c.mu.Unlock()
	if len(offen) > euvdBudget {
		offen = offen[:euvdBudget]
	}
	var (
		wg     sync.WaitGroup
		sem    = make(chan struct{}, 4)
		fehler int
		fmu    sync.Mutex
	)
	for _, cve := range offen {
		fmu.Lock()
		stop := fehler >= 3 // Schnittstelle gestört: nicht hunderte Anfragen in die Zeitüberschreitung schicken
		fmu.Unlock()
		if stop || ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			cx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			var res struct {
				Items []struct {
					ID             string `json:"id"`
					Aliases        string `json:"aliases"`
					ExploitedSince string `json:"exploitedSince"`
				} `json:"items"`
			}
			if err := c.getJSON(cx, strings.TrimRight(c.EUVD, "/")+"/search?size=5&text="+url.QueryEscape(cve), &res); err != nil {
				fmu.Lock()
				fehler++
				if fehler == 1 {
					slog.Warn("EUVD nicht abgefragt", "err", err)
				}
				fmu.Unlock()
				return
			}
			e := euvdEntry{zeit: time.Now()}
			for _, it := range res.Items {
				// die Volltextsuche findet auch Erwähnungen; es zählt nur der Eintrag, der die CVE als Alias führt
				for _, a := range strings.Fields(it.Aliases) {
					if strings.EqualFold(a, cve) && strings.HasPrefix(it.ID, "EUVD-") {
						e.id, e.ausgenutzt = it.ID, it.ExploitedSince != ""
					}
				}
			}
			c.mu.Lock()
			if c.euvd == nil || len(c.euvd) > 200000 {
				c.euvd = map[string]euvdEntry{}
			}
			c.euvd[cve] = e
			c.mu.Unlock()
			for _, v := range byCVE[cve] {
				v.EUVD, v.EUVDAusgenutzt = e.id, e.ausgenutzt
			}
		}()
	}
	wg.Wait()
}
