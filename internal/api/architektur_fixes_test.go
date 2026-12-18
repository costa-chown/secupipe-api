package api

import (
	"context"
	"encoding/json"
	"testing"
)

func TestProjektVon(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"", "acme/portal-api"}: "portal", {"", "acme/shop-web"}: "shop", {"", "acme/Shop"}: "shop",
		{"Kunden Portal", "acme/x-api"}: "kunden-portal", {"", "gruppe/sub/shop-site"}: "shop", {"", "acme/api"}: "api",
	} {
		if got := projektVon(in[0], in[1]); got != want {
			t.Errorf("projektVon(%q, %q) = %q, erwartet %q", in[0], in[1], got, want)
		}
	}
}

func TestArchitekturFixes(t *testing.T) {
	h := newTestServer(t)
	t.Cleanup(func() {
		testDB.Exec(context.Background(), `DELETE FROM architektur_laeufe WHERE repo LIKE 'acme/%'`)
		testDB.Exec(context.Background(), `DELETE FROM architektur_hingenommen WHERE repo LIKE 'acme/%'`)
		testDB.Exec(context.Background(), `DELETE FROM architektur_fixes WHERE repo LIKE 'acme/%'`)
	})
	var tok struct{ ID, Token string }
	if code := call(t, h, "POST", "/v1/ci-tokens", "dev-a", map[string]string{"name": "Archfix"}, &tok); code != 201 {
		t.Fatalf("Token: %d", code)
	}
	t.Cleanup(func() { call(t, h, "DELETE", "/v1/ci-tokens/"+tok.ID, "dev-a", nil, nil) })

	modell := map[string]any{"zusammenfassung": "", "betrieb": "", "updates": "",
		"komponenten": []map[string]any{{"id": "api", "name": "API", "art": "dienst", "zone": "anwendung", "technik": "", "beschreibung": "", "belege": []string{}}},
		"fluesse":     []any{}}
	befund := func(key, schwere string) map[string]any {
		return map[string]any{"bereich": "sicherheit", "schluessel": key, "titel": "T " + key, "beschreibung": "b", "empfehlung": "e",
			"schwere": schwere, "komponente": "api", "anforderung": "", "konfidenz": 0.9, "belege": []any{}}
	}
	for _, repo := range []string{"acme/shop-api", "acme/shop-web"} {
		if code := call(t, h, "POST", "/v1/ci/architektur?repo="+repo, tok.Token, map[string]any{"modell": modell, "mermaid": "",
			"befunde": []any{befund("a-hoch", "hoch"), befund("b-mittel", "mittel"), befund("c-hingenommen", "kritisch")}}, nil); code != 201 {
			t.Fatalf("Lauf %s: %d", repo, code)
		}
	}
	// Projekt aus dem Repository-Namen, oder ausdrücklich angegeben
	if code := call(t, h, "POST", "/v1/ci/architektur?repo=acme/legacy&projekt=Shop", tok.Token, map[string]any{"modell": modell, "mermaid": "", "befunde": []any{}}, nil); code != 201 {
		t.Fatal("Lauf mit Projekt")
	}
	var app struct {
		Repos []struct{ Repo, Projekt string }
	}
	call(t, h, "GET", "/v1/architektur", "dev-a", nil, &app)
	n := 0
	for _, r := range app.Repos {
		if r.Repo[:5] == "acme/" {
			n++
			if r.Projekt != "shop" {
				t.Fatalf("Projekt von %s: %q", r.Repo, r.Projekt)
			}
		}
	}
	if n != 3 {
		t.Fatalf("Repos: %+v", app.Repos)
	}

	call(t, h, "PUT", "/v1/architektur/hingenommen", "dev-a", map[string]string{"repo": "acme/shop-api", "schluessel": "sicherheit/c-hingenommen", "begruendung": "Bewusst so entschieden."}, nil)

	// von Hand: nur Befunde aus dem letzten Lauf, doppelt nur einmal
	var job struct{ ID, Status, Schluessel string }
	if code := call(t, h, "POST", "/v1/architektur/fix", "dev-a", map[string]string{"repo": "acme/shop-api", "schluessel": "sicherheit/b-mittel"}, &job); code != 200 || job.Status != "offen" {
		t.Fatalf("anfordern: %d %+v", code, job)
	}
	first := job.ID
	call(t, h, "POST", "/v1/architektur/fix", "dev-a", map[string]string{"repo": "acme/shop-api", "schluessel": "sicherheit/b-mittel"}, &job)
	if job.ID != first {
		t.Fatal("doppelter Auftrag")
	}
	if code := call(t, h, "POST", "/v1/architektur/fix", "dev-a", map[string]string{"repo": "acme/shop-api", "schluessel": "sicherheit/gibtsnicht"}, nil); code != 404 {
		t.Fatalf("unbekannter Befund: %d", code)
	}

	// Automatik ab hoch: a-hoch neu, c-hingenommen nicht (hingenommen), b-mittel unter der Schwelle
	var auto struct{ Angelegt int }
	if code := call(t, h, "POST", "/v1/ci/architektur/fixes/auto?repo=acme/shop-api&ab=hoch", tok.Token, nil, &auto); code != 200 || auto.Angelegt != 1 {
		t.Fatalf("auto: %d %+v", code, auto)
	}
	var jobs []struct {
		ID, Schluessel string
		Befund         archBefund
	}
	if code := call(t, h, "POST", "/v1/ci/architektur/fixes/claim?repo=acme/shop-api", tok.Token, nil, &jobs); code != 200 || len(jobs) != 2 || jobs[0].Befund.Empfehlung != "e" {
		t.Fatalf("abholen: %d %+v", code, jobs)
	}
	call(t, h, "POST", "/v1/ci/architektur/fixes/claim?repo=acme/shop-api", tok.Token, nil, &jobs)
	if len(jobs) != 0 {
		t.Fatal("zweimal vergeben")
	}
	var pr, nm string
	call(t, h, "GET", "/v1/architektur/fixes", "dev-a", nil, &jobs)
	for _, j := range jobs {
		if j.Schluessel == "sicherheit/a-hoch" {
			pr = j.ID
		} else if j.Schluessel == "sicherheit/b-mittel" {
			nm = j.ID
		}
	}
	if code := call(t, h, "PUT", "/v1/ci/architektur/fixes/"+pr, tok.Token, map[string]string{"status": "pr_offen", "prUrl": "javascript:x"}, nil); code != 400 {
		t.Fatalf("unsicherer Link: %d", code)
	}
	if code := call(t, h, "PUT", "/v1/ci/architektur/fixes/"+pr, tok.Token, map[string]string{"status": "pr_offen", "prUrl": "https://github.com/acme/shop-api/pull/3", "log": "ok"}, nil); code != 204 {
		t.Fatalf("PR melden: %d", code)
	}
	if code := call(t, h, "PUT", "/v1/ci/architektur/fixes/"+nm, tok.Token, map[string]string{"status": "nicht_moeglich", "log": "Datensicherung liegt auf dem Server."}, nil); code != 204 {
		t.Fatalf("nicht möglich melden: %d", code)
	}
	if code := call(t, h, "PUT", "/v1/ci/architektur/fixes/"+nm, tok.Token, map[string]string{"status": "fehlgeschlagen"}, nil); code != 404 {
		t.Fatalf("erneut melden: %d", code)
	}
	// Automatik legt weder für den offenen PR noch für »nicht möglich« neue Aufträge an
	if code := call(t, h, "POST", "/v1/ci/architektur/fixes/auto?repo=acme/shop-api&ab=niedrig", tok.Token, nil, &auto); code != 200 || auto.Angelegt != 0 {
		t.Fatalf("auto danach: %d %+v", code, auto)
	}
	var liste []struct{ Status, PrUrl, Schluessel, Repo string }
	call(t, h, "GET", "/v1/architektur/fixes", "dev-a", nil, &liste)
	ok := 0
	for _, j := range liste {
		if j.Repo == "acme/shop-api" && (j.Status == "pr_offen" && j.PrUrl != "" || j.Status == "nicht_moeglich") {
			ok++
		}
	}
	if ok != 2 {
		t.Fatalf("Liste: %+v", liste)
	}
	// Token gilt nicht für die App-Route, App-Sitzung nicht für die CI-Route
	if code := call(t, h, "POST", "/v1/architektur/fix", tok.Token, map[string]string{"repo": "acme/shop-api", "schluessel": "sicherheit/a-hoch"}, nil); code != 401 {
		t.Fatalf("Token auf App-Route: %d", code)
	}
}

func TestArchitekturSboms(t *testing.T) {
	h := newTestServer(t)
	t.Cleanup(func() {
		testDB.Exec(context.Background(), `DELETE FROM architektur_laeufe WHERE repo LIKE 'acme/sbom-%'`)
	})
	var tok struct{ ID, Token string }
	call(t, h, "POST", "/v1/ci-tokens", "dev-a", map[string]string{"name": "Arch SBOM"}, &tok)
	t.Cleanup(func() { call(t, h, "DELETE", "/v1/ci-tokens/"+tok.ID, "dev-a", nil, nil) })
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=sbom-shop&version=2&pipeline=acme/sbom-api", tok.Token, json.RawMessage(testBom), nil); code != 201 {
		t.Fatalf("Upload: %d", code)
	}
	komp := func(id, zone, sbom string) map[string]any {
		return map[string]any{"id": id, "name": id, "art": "dienst", "zone": zone, "technik": "", "beschreibung": "", "belege": []string{}, "sbom": sbom}
	}
	melde := func(repo string, k ...map[string]any) {
		modell := map[string]any{"zusammenfassung": "", "betrieb": "", "updates": "", "komponenten": k, "fluesse": []any{}}
		if code := call(t, h, "POST", "/v1/ci/architektur?repo="+repo, tok.Token, map[string]any{"modell": modell, "mermaid": "", "befunde": []any{}}, nil); code != 201 {
			t.Fatalf("Lauf %s: %d", repo, code)
		}
	}
	// ausdrücklich zugeordnet; unbekanntes Asset fällt weg
	melde("acme/sbom-api", komp("api", "anwendung", "sbom-shop"), komp("worker", "anwendung", "gibts-nicht"))
	// Stand für die Pipeline nennt die SBOMs des Repositorys
	var st struct{ Sboms []struct{ Asset string } }
	call(t, h, "GET", "/v1/ci/architektur?repo=acme/sbom-api", tok.Token, nil, &st)
	if len(st.Sboms) != 1 || st.Sboms[0].Asset != "sbom-shop" {
		t.Fatalf("SBOMs für die Pipeline: %+v", st)
	}
	var app struct {
		Repos []struct {
			Repo   string
			Modell archModell
			Sboms  []struct {
				ID, Asset string
				Pakete    int
				Offen     int
			}
		}
	}
	call(t, h, "GET", "/v1/architektur", "dev-a", nil, &app)
	for _, r := range app.Repos {
		if r.Repo != "acme/sbom-api" {
			continue
		}
		if r.Modell.Komponenten[0].Sbom != "sbom-shop" || r.Modell.Komponenten[1].Sbom != "" {
			t.Fatalf("Zuordnung: %+v", r.Modell.Komponenten)
		}
		if len(r.Sboms) != 1 || r.Sboms[0].ID == "" || r.Sboms[0].Pakete == 0 || r.Sboms[0].Offen == 0 {
			t.Fatalf("SBOMs am Repository: %+v", r.Sboms)
		}
	}
	// ohne Zuordnung durch den Agenten: einzige SBOM zur einzigen Anwendungskomponente
	melde("acme/sbom-api", komp("api", "anwendung", ""), komp("db", "daten", ""))
	call(t, h, "GET", "/v1/architektur", "dev-a", nil, &app)
	for _, r := range app.Repos {
		if r.Repo == "acme/sbom-api" && r.Modell.Komponenten[0].Sbom != "sbom-shop" {
			t.Fatalf("Rückfall: %+v", r.Modell.Komponenten)
		}
	}
}

func TestArchitekturGesamt(t *testing.T) {
	h := newTestServer(t)
	t.Cleanup(func() {
		testDB.Exec(context.Background(), `DELETE FROM architektur_laeufe WHERE repo LIKE 'acme/kasse-%'`)
		testDB.Exec(context.Background(), `DELETE FROM architektur_gesamt WHERE projekt = 'kasse'`)
	})
	var tok struct{ ID, Token string }
	call(t, h, "POST", "/v1/ci-tokens", "dev-a", map[string]string{"name": "Gesamt"}, &tok)
	t.Cleanup(func() { call(t, h, "DELETE", "/v1/ci-tokens/"+tok.ID, "dev-a", nil, nil) })
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=kasse-api&version=1&pipeline=acme/kasse-api", tok.Token, json.RawMessage(testBom), nil); code != 201 {
		t.Fatalf("Upload: %d", code)
	}
	komp := func(id, zone string) map[string]any {
		return map[string]any{"id": id, "name": id, "art": "dienst", "zone": zone, "technik": "", "beschreibung": "", "belege": []string{}, "sbom": ""}
	}
	// ohne Lauf kein Projekt
	if code := call(t, h, "GET", "/v1/ci/architektur/projekt?repo=acme/kasse-api", tok.Token, nil, nil); code != 404 {
		t.Fatalf("ohne Lauf: %d", code)
	}
	for _, r := range []string{"acme/kasse-api", "acme/kasse-web"} {
		modell := map[string]any{"zusammenfassung": "", "betrieb": "", "updates": "", "komponenten": []any{komp("teil", "anwendung")}, "fluesse": []any{}}
		befunde := []any{map[string]any{"bereich": "struktur", "schluessel": "x", "titel": "X in " + r, "beschreibung": "", "empfehlung": "", "schwere": "mittel",
			"komponente": "teil", "anforderung": "", "konfidenz": 0.9, "belege": []any{}}}
		if code := call(t, h, "POST", "/v1/ci/architektur?repo="+r, tok.Token, map[string]any{"modell": modell, "mermaid": "", "befunde": befunde}, nil); code != 201 {
			t.Fatalf("Lauf %s: %d", r, code)
		}
	}
	var st struct {
		Projekt string
		Repos   []struct {
			Repo    string
			Befunde []struct{ Schluessel, Titel string }
			Sboms   []string
		}
		Vorher any
	}
	if code := call(t, h, "GET", "/v1/ci/architektur/projekt?repo=acme/kasse-web", tok.Token, nil, &st); code != 200 || st.Projekt != "kasse" ||
		len(st.Repos) != 2 || st.Repos[0].Befunde[0].Schluessel != "struktur/x" || len(st.Repos[0].Sboms) != 1 || st.Vorher != nil {
		t.Fatalf("Stand: %d %+v", code, st)
	}
	api := komp("api", "anwendung")
	api["repo"], api["sbom"] = "acme/kasse-api", "kasse-api"
	web := komp("web", "anwendung")
	web["repo"], web["sbom"] = "acme/fremd", "kasse-api" // fremdes Repository: Repo und SBOM fallen weg
	gesamt := map[string]any{
		"modell": map[string]any{"zusammenfassung": "Kasse", "betrieb": "", "updates": "", "komponenten": []any{api, web},
			"fluesse": []any{map[string]any{"von": "web", "nach": "api", "protokoll": "HTTPS", "daten": "", "authentifizierung": "", "verschluesselt": true}}},
		"mermaid": "flowchart LR",
		"vorschlaege": []any{map[string]any{"schluessel": "gemeinsame-anmeldung", "titel": "Anmeldung bündeln", "beschreibung": "b", "nutzen": "n",
			"aufwand": "mittel", "prioritaet": "hoch", "komponenten": []string{"api", "gibts-nicht"}, "repos": []string{"acme/kasse-api", "acme/fremd"}, "befunde": []string{"acme/kasse-api#struktur/x"}}},
	}
	bad := map[string]any{"modell": gesamt["modell"], "mermaid": "", "vorschlaege": []any{map[string]any{"schluessel": "a", "titel": "t", "beschreibung": "",
		"nutzen": "", "aufwand": "riesig", "prioritaet": "hoch", "komponenten": []string{}, "repos": []string{}, "befunde": []string{}}}}
	if code := call(t, h, "POST", "/v1/ci/architektur/projekt?repo=acme/kasse-web", tok.Token, bad, nil); code != 400 {
		t.Fatalf("ungültiger Aufwand: %d", code)
	}
	if code := call(t, h, "POST", "/v1/ci/architektur/projekt?repo=acme/kasse-web", tok.Token, gesamt, nil); code != 201 {
		t.Fatalf("Gesamt melden: %d", code)
	}
	var app struct {
		Gesamt []struct {
			Projekt     string
			Modell      archModell
			Vorschlaege []archVorschlag
			Repos       []struct{ Repo string }
		}
	}
	call(t, h, "GET", "/v1/architektur", "dev-a", nil, &app)
	ok := false
	for _, g := range app.Gesamt {
		if g.Projekt != "kasse" {
			continue
		}
		ok = true
		k := g.Modell.Komponenten
		v := g.Vorschlaege[0]
		if k[0].Repo != "acme/kasse-api" || k[0].Sbom != "kasse-api" || k[1].Repo != "" || k[1].Sbom != "" || len(g.Repos) != 2 ||
			len(v.Komponenten) != 1 || len(v.Repos) != 1 || v.Befunde[0] != "acme/kasse-api#struktur/x" {
			t.Fatalf("Gesamt in der App: %+v", g)
		}
	}
	if !ok {
		t.Fatal("Projekt kasse fehlt in der App")
	}
	call(t, h, "GET", "/v1/ci/architektur/projekt?repo=acme/kasse-api", tok.Token, nil, &st)
	if st.Vorher == nil {
		t.Fatal("letzte Zusammenfassung fehlt für die Pipeline")
	}
}
