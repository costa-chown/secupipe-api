package api

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// debPruefsummen ergänzt bei Debian- und Ubuntu-Paketen ohne Prüfsumme die SHA-256 der .deb-Datei
// aus dem offiziellen Paketarchiv. Gibt die Zahl der ergänzten Komponenten zurück.
// fehlt(i) sagt, ob Komponente i eine Prüfsumme braucht; setze(i, sha, quelle) trägt sie ein.
func (s *Server) debPruefsummen(ctx context.Context, n int, purl func(int) string, fehlt func(int) bool, setze func(int, string, string)) int {
	if s.debs == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ergaenzt := 0
	for i := 0; i < n; i++ {
		if !fehlt(i) || !strings.HasPrefix(purl(i), "pkg:deb/") {
			continue
		}
		if t, ok := s.debs.Lookup(ctx, purl(i)); ok {
			setze(i, "SHA-256:"+t.SHA256, t.Quelle)
			ergaenzt++
		}
		if ctx.Err() != nil {
			break
		}
	}
	return ergaenzt
}

// debPruefsummenNachtragen ergänzt die Prüfsummen einer gespeicherten SBOM (»Jetzt prüfen«) und rechnet die
// Vollständigkeit neu. Nur für SBOMs, die schon Prüfsummen je Komponente speichern; bei älteren fehlt die
// Grundlage für die Rechnung.
func (s *Server) debPruefsummenNachtragen(ctx context.Context, tenantID, id string) error {
	var raw []byte
	if err := s.db.QueryRow(ctx, `SELECT komponenten FROM sboms WHERE tenant_id = $1 AND id = $2`, tenantID, id).Scan(&raw); err != nil {
		return err
	}
	var komps []map[string]any
	if err := json.Unmarshal(raw, &komps); err != nil {
		return err
	}
	str := func(i int, k string) string { v, _ := komps[i][k].(string); return v }
	neu := map[int][2]string{}
	alt := false
	for i := range komps {
		if str(i, "pruefsumme") != "" {
			alt = true
		}
	}
	if !alt {
		return nil
	}
	s.debPruefsummen(ctx, len(komps), func(i int) string { return str(i, "purl") },
		func(i int) bool { return str(i, "pruefsumme") == "" && str(i, "diff") != "entfernt" },
		func(i int, sha, quelle string) { neu[i] = [2]string{sha, quelle} })
	if len(neu) == 0 {
		return nil
	}
	// unter Zeilensperre einarbeiten, damit ein paralleler Abgleich nichts überschreibt
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT komponenten FROM sboms WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, id).Scan(&raw); err != nil {
			return err
		}
		komps = nil
		if err := json.Unmarshal(raw, &komps); err != nil {
			return err
		}
		for i, v := range neu {
			if i < len(komps) && str(i, "pruefsumme") == "" {
				komps[i]["pruefsumme"], komps[i]["pruefsummeQuelle"] = v[0], v[1]
			}
		}
		// Vollständigkeit wie beim Hochladen: Version, PURL, Lizenz, Prüfsumme je Komponente
		ok, total := 0, 0
		for i := range komps {
			if str(i, "diff") == "entfernt" {
				continue
			}
			total += 4
			v := strings.ToUpper(str(i, "version"))
			for _, b := range []bool{v != "" && v != "UNKNOWN", str(i, "purl") != "", str(i, "lizenz") != "", str(i, "pruefsumme") != ""} {
				if b {
					ok++
				}
			}
		}
		pct := 0
		if total > 0 {
			pct = ok * 100 / total
		}
		b, _ := json.Marshal(komps)
		_, err := tx.Exec(ctx, `UPDATE sboms SET komponenten = $3, vollstaendigkeit = $4 WHERE tenant_id = $1 AND id = $2`, tenantID, id, b, pct)
		return err
	})
}
