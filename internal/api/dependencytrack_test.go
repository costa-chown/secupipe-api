package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDependencyTrackImport(t *testing.T) {
	h := newTestServer(t)
	ctx := context.Background()
	aufraeumen := func() {
		testDB.Exec(ctx, `DELETE FROM dependency_track`)
		testDB.Exec(ctx, `DELETE FROM findings WHERE quelle = 'GHSA-35jh-r3h4-6jhm'`)
		testDB.Exec(ctx, `DELETE FROM sboms WHERE asset LIKE 'dt-test-%'`)
		testDB.Exec(ctx, `DELETE FROM audit WHERE wer = 'Dependency-Track'`)
	}
	aufraeumen()
	t.Cleanup(aufraeumen)

	lodash := "4.17.20"
	var rc recorder
	dt := rc.server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "odt_test" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/project":
			if r.URL.Query().Get("excludeInactive") != "true" || r.URL.Query().Get("pageNumber") != "1" {
				w.Write([]byte(`[]`))
				return
			}
			w.Write([]byte(`[{"uuid":"11111111-1111-1111-1111-111111111111","name":"dt-test-shop","version":"1.2.0"},
				{"uuid":"22222222-2222-2222-2222-222222222222","name":"dt-test-leer"}]`))
		case "/api/v1/bom/cyclonedx/project/11111111-1111-1111-1111-111111111111":
			w.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
				{"name":"lodash","version":"` + lodash + `","purl":"pkg:npm/lodash@` + lodash + `"}]}`))
		case "/api/v1/bom/cyclonedx/project/22222222-2222-2222-2222-222222222222":
			w.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`))
		default:
			http.NotFound(w, r)
		}
	})

	var st map[string]any
	if code := call(t, h, "GET", "/v1/dependency-track", "dev-a", nil, &st); code != 200 || st["verbunden"] != false {
		t.Fatalf("Status vor dem Verbinden: %d %v", code, st)
	}
	if code := call(t, h, "PUT", "/v1/dependency-track", "dev-a", map[string]string{"url": dt.URL, "token": "falsch"}, nil); code != 400 {
		t.Fatalf("falscher Schlüssel: erwartet 400, war %d", code)
	}
	// die Adresse darf mit /api enden; gespeichert wird die Basis
	if code := call(t, h, "PUT", "/v1/dependency-track", "dev-a", map[string]string{"url": dt.URL + "/api/", "token": "odt_test"}, nil); code != 204 {
		t.Fatalf("verbinden: %d", code)
	}
	warte := func() map[string]any {
		t.Helper()
		for range 100 {
			var s map[string]any
			call(t, h, "GET", "/v1/dependency-track", "dev-a", nil, &s)
			if s["laeuft"] == false && s["letzterAbgleich"] != nil {
				return s
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("Übernahme wird nicht fertig")
		return nil
	}
	st = warte()
	if st["url"] != dt.URL || st["projekte"] != float64(1) || st["letzterFehler"] != nil || st["token"] != nil {
		t.Fatalf("Status nach der Übernahme: %v", st)
	}
	var id, version, quelle string
	var laufend bool
	if err := testDB.QueryRow(ctx, `SELECT id, version, quelle, laufend FROM sboms WHERE asset = 'dt-test-shop'`).Scan(&id, &version, &quelle, &laufend); err != nil {
		t.Fatalf("SBOM fehlt: %v", err)
	}
	if version != "1.2.0" || !laufend || !strings.HasPrefix(quelle, "Dependency-Track · ") {
		t.Fatalf("SBOM: %s %s laufend=%v", version, quelle, laufend)
	}
	offen := func() (n int) {
		testDB.QueryRow(ctx, `SELECT count(*) FROM findings WHERE 'dt-test-shop 1.2.0' = ANY(assets) AND cve = 'CVE-2021-23337' AND vex <> 'behoben'`).Scan(&n)
		return
	}
	if offen() != 1 {
		t.Fatalf("Befund zu lodash fehlt")
	}
	var leer, audit int
	testDB.QueryRow(ctx, `SELECT count(*) FROM sboms WHERE asset = 'dt-test-leer'`).Scan(&leer)
	testDB.QueryRow(ctx, `SELECT count(*) FROM audit WHERE wer = 'Dependency-Track' AND objekt = '1 neue Projekte'`).Scan(&audit)
	if leer != 0 || audit != 1 {
		t.Fatalf("Projekt ohne SBOM angelegt: %d, Protokolleinträge: %d", leer, audit)
	}

	// zweiter Lauf mit behobenem Stand: dieselbe SBOM, der Befund schließt sich
	lodash = "4.17.21"
	testDB.Exec(ctx, `UPDATE dependency_track SET letzter_abgleich = NULL`)
	if code := call(t, h, "POST", "/v1/dependency-track/abgleich", "dev-a", nil, nil); code != 202 {
		t.Fatalf("Abgleich von Hand: %d", code)
	}
	warte()
	var id2 string
	testDB.QueryRow(ctx, `SELECT id FROM sboms WHERE asset = 'dt-test-shop'`).Scan(&id2)
	if id2 != id || offen() != 0 {
		t.Fatalf("zweiter Lauf: SBOM %s statt %s, offene Befunde %d", id2, id, offen())
	}

	// neue Adresse ohne Schlüssel: der gespeicherte geht nicht an einen anderen Server
	var fremd recorder
	fremdSrv := fremd.server(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) })
	if code := call(t, h, "PUT", "/v1/dependency-track", "dev-a", map[string]string{"url": fremdSrv.URL}, nil); code != 400 || len(fremd.hits) != 0 {
		t.Fatalf("fremde Adresse ohne Schlüssel: %d, Anfragen %d", code, len(fremd.hits))
	}
	if code := call(t, h, "DELETE", "/v1/dependency-track", "dev-a", nil, nil); code != 204 {
		t.Fatalf("trennen: %d", code)
	}
}
