package scan

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"time"
)

// Go-Pakete der Distributionen (golang-1.26-go, golang-1.26-src, …): Ubuntu und Debian führen viele Go-CVEs
// ohne korrigierte Version, auch wenn die paketierte Go-Version sie längst enthält, oder ordnen CVEs von
// golang.org/x/… dem Compiler-Paket zu. Für diese Pakete zählt deshalb die Go-Schwachstellen-Datenbank:
// die Go-Version steckt in der Paketversion (1.26.8-1~ubuntu…), und ein Treffer der Distribution ohne
// eigene korrigierte Version bleibt nur, wenn Go selbst (stdlib oder toolchain) in dieser Version betroffen ist.

var reGoPaket = regexp.MustCompile(`^golang(-\d+\.\d+)?(-go|-src)?$`)

type goIndex struct {
	byCVE map[string][]string // CVE → Kennungen der Go-Datenbank (GO-2026-…)
	zeit  time.Time
}

// goVulnIndex lädt die Liste aller Einträge der Go-Schwachstellen-Datenbank samt Aliasen (höchstens alle sechs Stunden).
func (c *Client) goVulnIndex(ctx context.Context) map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.GoIndex == "" || (c.goIdx.byCVE != nil && time.Since(c.goIdx.zeit) < 6*time.Hour) {
		return c.goIdx.byCVE
	}
	var list []struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	}
	if err := c.getJSON(ctx, c.GoIndex, &list); err != nil || len(list) == 0 {
		slog.Warn("Go-Schwachstellen-Datenbank nicht geladen", "err", err)
		return c.goIdx.byCVE
	}
	m := map[string][]string{}
	for _, e := range list {
		for _, a := range e.Aliases {
			if strings.HasPrefix(a, "CVE-") {
				m[a] = append(m[a], e.ID)
			}
		}
	}
	c.goIdx = goIndex{m, time.Now()}
	return m
}

// goFilter entfernt bei Go-Paketen der Distribution die Treffer, die laut Go-Datenbank für die paketierte
// Go-Version nicht gelten. Treffer mit einer korrigierten Version der Distribution bleiben: dort hat die
// Distribution selbst gepatcht und weiß es besser. CVEs, die die Go-Datenbank nicht kennt, bleiben ebenfalls.
func (c *Client) goFilter(ctx context.Context, hits []Hit) []Hit {
	if c.GoIndex == "" {
		return hits
	}
	versionen := map[string]bool{}
	istGo := func(h Hit) (string, bool) {
		typ, _, _, version, _ := purlParts(h.Komponente.Purl)
		if typ != "deb" && typ != "apk" {
			return "", false
		}
		if !reGoPaket.MatchString(strings.ToLower(quellName(queryFor(h.Komponente.Purl)))) {
			return "", false
		}
		up := reUpstream.FindStringSubmatch(version)
		if up == nil {
			return "", false
		}
		return up[1], true
	}
	for _, h := range hits {
		if v, ok := istGo(h); ok {
			versionen[v] = true
		}
	}
	if len(versionen) == 0 {
		return hits
	}
	index := c.goVulnIndex(ctx)
	if index == nil {
		return hits
	}
	// je Go-Version: welche Einträge der Go-Datenbank betreffen stdlib oder toolchain?
	betroffen := map[string]map[string]bool{}
	for v := range versionen {
		var qs []osvQuery
		for _, name := range []string{"stdlib", "toolchain"} {
			var q osvQuery
			q.Package.Name, q.Package.Ecosystem, q.Version = name, "Go", v
			qs = append(qs, q)
		}
		res, err := c.queryBatch(ctx, qs)
		if err != nil {
			slog.Warn("Go-Abgleich nicht möglich, Treffer der Distribution bleiben", "err", err)
			return hits
		}
		set := map[string]bool{}
		for _, r := range res {
			for _, id := range r {
				set[id] = true
			}
		}
		betroffen[v] = set
	}
	out := hits[:0:0]
	for _, h := range hits {
		v, ok := istGo(h)
		if !ok || h.Fix != "" {
			out = append(out, h)
			continue
		}
		ids, kennt := index[h.Vuln.CVE]
		if !kennt {
			out = append(out, h)
			continue
		}
		for _, id := range ids {
			if betroffen[v][id] {
				out = append(out, h)
				break
			}
		}
	}
	return out
}
