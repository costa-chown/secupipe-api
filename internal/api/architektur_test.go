package api

import (
	"context"
	"testing"
)

func TestArchitektur(t *testing.T) {
	h := newTestServer(t)
	t.Cleanup(func() {
		testDB.Exec(context.Background(), `DELETE FROM architektur_laeufe WHERE repo LIKE 'acme/%'`)
		testDB.Exec(context.Background(), `DELETE FROM architektur_hingenommen WHERE repo LIKE 'acme/%'`)
	})

	var tok struct{ ID, Token string }
	if code := call(t, h, "POST", "/v1/ci-tokens", "dev-a", map[string]string{"name": "Architektur"}, &tok); code != 201 {
		t.Fatalf("Token: %d", code)
	}
	t.Cleanup(func() { call(t, h, "DELETE", "/v1/ci-tokens/"+tok.ID, "dev-a", nil, nil) })

	type stand struct {
		Modell     *archModell
		Befunde    []struct{ Bereich, Schluessel, Titel string }
		Akzeptiert []struct{ Schluessel, Begruendung string }
	}
	var st stand
	if code := call(t, h, "GET", "/v1/ci/architektur?repo=acme/arch", tok.Token, nil, &st); code != 200 || st.Modell != nil || len(st.Befunde) != 0 {
		t.Fatalf("leer: %d %+v", code, st)
	}

	ja := true
	modell := map[string]any{
		"zusammenfassung": "Shop", "betrieb": "Docker", "updates": "CI",
		"komponenten": []map[string]any{
			{"id": "browser", "name": "Browser", "art": "nutzer", "zone": "nutzer", "technik": "", "beschreibung": "", "belege": []string{}},
			{"id": "api", "name": "API", "art": "dienst", "zone": "anwendung", "technik": "Go", "beschreibung": "REST", "belege": []string{"./cmd/api/main.go", "../etc/passwd"}},
			{"id": "db", "name": "Postgres", "art": "quatsch", "zone": "daten", "technik": "", "beschreibung": "", "belege": []string{}},
		},
		"fluesse": []map[string]any{
			{"von": "browser", "nach": "api", "protokoll": "HTTPS", "daten": "Bestellungen", "authentifizierung": "Cookie", "verschluesselt": ja},
			{"von": "api", "nach": "db", "protokoll": "Postgres", "daten": "alles", "authentifizierung": "Passwort", "verschluesselt": nil},
		},
	}
	befund := func(bereich, schluessel, schwere string) map[string]any {
		return map[string]any{"bereich": bereich, "schluessel": schluessel, "titel": "Titel " + schluessel, "beschreibung": "", "empfehlung": "e",
			"schwere": schwere, "komponente": "api", "anforderung": "STRIDE: Spoofing", "konfidenz": 0.9, "neu": false,
			"belege": []map[string]any{{"datei": "internal/api/server.go", "zeile": 72}, {"datei": "/etc/passwd", "zeile": 1}}}
	}
	melde := func(umfang string, befunde ...map[string]any) (int, map[string]any) {
		var out map[string]any
		code := call(t, h, "POST", "/v1/ci/architektur?repo=acme/arch&commit=abcdef1234&umfang="+umfang, tok.Token,
			map[string]any{"modell": modell, "mermaid": "flowchart LR", "befunde": befunde}, &out)
		return code, out
	}

	// ungültig: Fluss auf unbekannte Komponente, Zone unbekannt, Bereich unbekannt
	bad := map[string]any{"modell": map[string]any{"komponenten": []map[string]any{{"id": "a", "name": "A", "zone": "mond"}}}, "befunde": []any{}}
	if code := call(t, h, "POST", "/v1/ci/architektur?repo=acme/arch", tok.Token, bad, nil); code != 400 {
		t.Fatalf("unbekannte Zone: %d", code)
	}
	if code, _ := melde("voll", befund("egal", "x", "hoch")); code != 400 {
		t.Fatalf("unbekannter Bereich: %d", code)
	}

	// erster Lauf: nichts ist »neu«, Gate schlägt bei hoch an
	code, out := melde("voll", befund("sicherheit", "api-ohne-ratenbegrenzung", "hoch"), befund("cra", "kein-meldekanal", "mittel"),
		befund("cra", "kein-meldekanal", "mittel"))
	if code != 201 {
		t.Fatalf("erster Lauf: %d %v", code, out)
	}
	if out["neu"].(float64) != 0 || out["offen"].(map[string]any)["hoch"].(float64) != 1 || out["offen"].(map[string]any)["mittel"].(float64) != 1 {
		t.Fatalf("erster Lauf: %d %v", code, out)
	}

	// Stand für die Pipeline: Modell und Schlüssel
	call(t, h, "GET", "/v1/ci/architektur?repo=acme/arch", tok.Token, nil, &st)
	if st.Modell == nil || len(st.Modell.Komponenten) != 3 || st.Modell.Komponenten[2].Art != "dienst" || len(st.Modell.Komponenten[1].Belege) != 1 || len(st.Befunde) != 2 {
		t.Fatalf("Stand: %+v", st)
	}

	// hinnehmen: ohne Begründung nicht; danach zählt der Befund nicht fürs Gate
	if code := call(t, h, "PUT", "/v1/architektur/hingenommen", "dev-a", map[string]string{"repo": "acme/arch", "schluessel": "sicherheit/api-ohne-ratenbegrenzung", "begruendung": "egal"}, nil); code != 400 {
		t.Fatalf("ohne Begründung: %d", code)
	}
	if code := call(t, h, "PUT", "/v1/architektur/hingenommen", "dev-a", map[string]string{"repo": "acme/arch", "schluessel": "sicherheit/api-ohne-ratenbegrenzung", "begruendung": "Ratenbegrenzung macht Cloudflare vor dem Server."}, nil); code != 204 {
		t.Fatalf("hinnehmen: %d", code)
	}

	// zweiter Lauf (voll): ein neuer Befund, einer entfallen, der hingenommene zählt nicht
	code, out = melde("voll", befund("sicherheit", "api-ohne-ratenbegrenzung", "hoch"), befund("struktur", "db-ohne-sicherung", "niedrig"))
	if code != 201 || out["neu"].(float64) != 1 || out["entfallen"].(float64) != 1 || out["akzeptiert"].(float64) != 1 {
		t.Fatalf("zweiter Lauf: %d %v", code, out)
	}

	// Diff-Lauf: nicht genannte Befunde bleiben stehen
	code, out = melde("diff", befund("cra", "updates-ohne-signatur", "mittel"))
	if code != 201 || out["neu"].(float64) != 1 || out["entfallen"].(float64) != 0 {
		t.Fatalf("Diff-Lauf: %d %v", code, out)
	}

	// App: letzter Lauf je Repository mit allen Befunden, hingenommene extra
	var app struct {
		Repos []struct {
			Repo, Umfang, Mermaid string
			Laeufe                int
			Befunde               []archBefund
		}
		Hingenommen []struct{ Repo, Schluessel, Begruendung string }
	}
	if code := call(t, h, "GET", "/v1/architektur", "dev-a", nil, &app); code != 200 {
		t.Fatalf("App: %d", code)
	}
	// nur das Repository dieses Tests (lokale Probeläufe können weitere hinterlassen)
	repos := app.Repos[:0]
	for _, r := range app.Repos {
		if r.Repo == "acme/arch" {
			repos = append(repos, r)
		}
	}
	hin := 0
	for _, x := range app.Hingenommen {
		if x.Repo == "acme/arch" {
			hin++
		}
	}
	if len(repos) != 1 || repos[0].Laeufe != 3 || len(repos[0].Befunde) != 3 || hin != 1 {
		t.Fatalf("App: %+v", repos)
	}
	neu := 0
	for _, b := range repos[0].Befunde {
		if b.Neu {
			neu++
		}
		if len(b.Belege) != 1 {
			t.Fatalf("Belege ungeprüft: %+v", b.Belege)
		}
	}
	if neu != 1 {
		t.Fatalf("neu im Diff-Lauf: %d", neu)
	}

	// Freigabe-Gate: offen sind hoch (cra), mittel und niedrig; der hingenommene zählt nicht
	gate := func(failOn string) int {
		return call(t, h, "POST", "/v1/ci/architektur?repo=acme/arch&umfang=diff&fail_on="+failOn, tok.Token,
			map[string]any{"modell": modell, "mermaid": "", "befunde": []any{}}, nil)
	}
	if c := gate("kritisch"); c != 201 {
		t.Fatalf("Gate kritisch: %d", c)
	}
	if c := gate("niedrig"); c != 422 {
		t.Fatalf("Gate niedrig: %d", c)
	}

	// zurücknehmen; Token gilt nicht für App-Routen
	if code := call(t, h, "DELETE", "/v1/architektur/hingenommen?repo=acme/arch&schluessel=sicherheit/api-ohne-ratenbegrenzung", "dev-a", nil, nil); code != 204 {
		t.Fatalf("zurücknehmen: %d", code)
	}
	if code := call(t, h, "GET", "/v1/architektur", tok.Token, nil, nil); code != 401 {
		t.Fatalf("Token auf App-Route: %d", code)
	}
}
