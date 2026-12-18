package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Ein Server lädt seine Paketliste als laufende SBOM hoch: jeder Upload ersetzt die vorige,
// neue Lücken gehen per E-Mail raus, und nach dem Update des Pakets schließt sich der Befund selbst.
func TestLaufendeSbomMitEmailAlarm(t *testing.T) {
	h := newTestServer(t)
	ctx := context.Background()
	t.Cleanup(func() {
		testDB.Exec(ctx, `DELETE FROM channels WHERE name LIKE 'Test %'`)
		testDB.Exec(ctx, `DELETE FROM users WHERE id = 'dev:dev-a'`)
		testDB.Exec(ctx, `DELETE FROM findings WHERE quelle = 'GHSA-35jh-r3h4-6jhm'`)
		testDB.Exec(ctx, `DELETE FROM sboms WHERE asset = 'srv-test'`)
	})
	testDB.Exec(ctx, `DELETE FROM findings WHERE quelle = 'GHSA-35jh-r3h4-6jhm'`)
	testDB.Exec(ctx, `INSERT INTO users (id, name, email) VALUES ('dev:dev-a', 'Dev A', 'admin@firma.example')
		ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email`)

	// E-Mail-Kanal: fremde Adressen und Unsinn werden abgelehnt, die eigene Domain ist erlaubt
	for _, ziel := range []string{"jemand@fremd.example", "kein-at-zeichen", "a@firma.example, b@fremd.example"} {
		if code := call(t, h, "POST", "/v1/channels", "dev-a", map[string]string{"art": "email", "name": "Test Mail", "ziel": ziel}, nil); code != 400 {
			t.Fatalf("Adresse %q: erwartet 400, war %d", ziel, code)
		}
	}
	var ch struct{ ID string }
	if code := call(t, h, "POST", "/v1/channels", "dev-a", map[string]string{"art": "email", "name": "Test Mail", "ziel": "Security@firma.example", "minSchwere": "hoch"}, &ch); code != 201 {
		t.Fatalf("E-Mail-Kanal anlegen: %d", code)
	}
	var list []map[string]any
	call(t, h, "GET", "/v1/channels", "dev-a", nil, &list)
	var gefunden bool
	for _, c := range list {
		gefunden = gefunden || (c["art"] == "email" && c["ziel"] == "security@firma.example")
	}
	if !gefunden {
		t.Fatalf("E-Mail-Kanal fehlt in der Liste: %v", list)
	}

	bom := func(lodash string) json.RawMessage {
		return json.RawMessage(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
			{"name":"lodash","version":"` + lodash + `","purl":"pkg:npm/lodash@` + lodash + `"},
			{"name":"nginx","version":"1.28.3-0ubuntu1","purl":"pkg:deb/ubuntu/nginx@1.28.3-0ubuntu1?distro=ubuntu-26.04"}]}`)
	}
	type upload struct {
		ID      string `json:"id"`
		Version string `json:"version"`
	}
	var u1 upload
	if code := call(t, h, "POST", "/v1/sboms?asset=srv-test&laufend=1", "dev-a", bom("4.17.20"), &u1); code != 202 || u1.Version != "laufend" {
		t.Fatalf("erster Upload: %d %+v", code, u1)
	}
	m := testMails.wait(t)
	if m.to[0] != "security@firma.example" || !strings.Contains(m.subject, "Neue Schwachstelle in srv-test laufend") ||
		!strings.Contains(m.body, "CVE-2021-23337") || !strings.Contains(m.body, "behoben in 4.17.21") || !strings.Contains(m.body, "https://app.example/sboms/"+u1.ID) {
		t.Fatalf("Alarm-Mail: %+v", m)
	}

	// gleicher Stand noch einmal: dieselbe SBOM, kein neuer Befund, keine Mail
	var u2 upload
	if code := call(t, h, "POST", "/v1/sboms?asset=srv-test&laufend=1", "dev-a", bom("4.17.20"), &u2); code != 202 || u2.ID != u1.ID {
		t.Fatalf("zweiter Upload: %d %+v (erste SBOM %s)", code, u2, u1.ID)
	}
	time.Sleep(time.Second) // der Abgleich läuft im Hintergrund
	if n := testMails.count(); n != 0 {
		t.Fatalf("%d Mails ohne neuen Befund", n)
	}
	var vex string
	testDB.QueryRow(ctx, `SELECT vex FROM findings WHERE quelle = 'GHSA-35jh-r3h4-6jhm'`).Scan(&vex)
	if vex != "in_pruefung" {
		t.Fatalf("Befund nach zweitem Upload: %q", vex)
	}

	// Paket aktualisiert: der Befund schließt sich selbst, die SBOM bleibt dieselbe
	var u3 upload
	if code := call(t, h, "POST", "/v1/sboms?asset=srv-test&laufend=1", "dev-a", bom("4.17.21"), &u3); code != 202 || u3.ID != u1.ID {
		t.Fatalf("dritter Upload: %d %+v", code, u3)
	}
	var grund *string
	var assets []string
	for i := 0; i < 50 && vex != "behoben"; i++ {
		time.Sleep(100 * time.Millisecond)
		testDB.QueryRow(ctx, `SELECT vex, vex_begruendung, assets FROM findings WHERE quelle = 'GHSA-35jh-r3h4-6jhm'`).Scan(&vex, &grund, &assets)
	}
	if vex != "behoben" || grund == nil || !strings.Contains(*grund, "Automatisch geschlossen") || len(assets) != 0 {
		t.Fatalf("Befund nach Update: vex=%q grund=%v assets=%v", vex, grund, assets)
	}
	// die alte Version kommt zurück (z. B. Downgrade): der von der Prüfung geschlossene Befund öffnet sich wieder
	if code := call(t, h, "POST", "/v1/sboms?asset=srv-test&laufend=1", "dev-a", bom("4.17.20"), nil); code != 202 {
		t.Fatalf("vierter Upload: %d", code)
	}
	for i := 0; i < 50 && vex != "in_pruefung"; i++ {
		time.Sleep(100 * time.Millisecond)
		testDB.QueryRow(ctx, `SELECT vex, vex_begruendung, assets FROM findings WHERE quelle = 'GHSA-35jh-r3h4-6jhm'`).Scan(&vex, &grund, &assets)
	}
	if vex != "in_pruefung" || grund != nil || len(assets) != 1 {
		t.Fatalf("Befund nach Rückkehr der Lücke: vex=%q grund=%v assets=%v", vex, grund, assets)
	}
	var n int
	testDB.QueryRow(ctx, `SELECT count(*) FROM sboms WHERE asset = 'srv-test'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d SBOMs für den Server, erwartet 1", n)
	}
}
