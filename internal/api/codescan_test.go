package api

import (
	"context"
	"testing"
)

func TestFingerabdruck(t *testing.T) {
	a := fingerabdruck("CWE-89", "src/db.ts", "findUser", "SQL-Injection in findUser")
	// andere Formulierung, andere Zeile: dieselbe Stelle
	if b := fingerabdruck("CWE-89", "src/db.ts", " FindUser ", "Unsichere Abfrage"); a != b {
		t.Fatal("gleiche Stelle, andere Kennung")
	}
	for _, o := range []string{
		fingerabdruck("CWE-79", "src/db.ts", "findUser", ""), fingerabdruck("CWE-89", "src/api.ts", "findUser", ""),
		fingerabdruck("CWE-89", "src/db.ts", "saveUser", ""), fingerabdruck("CWE-89", "src/db.ts", "", "findUser"),
	} {
		if o == a {
			t.Fatal("andere Stelle, gleiche Kennung")
		}
	}
	// ohne Funktion zählt der Titel, ohne Rücksicht auf Groß- und Leerzeichen
	if fingerabdruck("CWE-798", "cfg.go", "", "Fester  Schlüssel") != fingerabdruck("CWE-798", "cfg.go", "", "fester schlüssel") {
		t.Fatal("Titel nicht normalisiert")
	}
	for in, want := range map[string]string{"./src/a.ts": "src/a.ts", `src\b.ts`: "src/b.ts", "/etc/passwd": "", "../x": "", "a/../../x": "", "": "", "a/./b.go": "a/b.go"} {
		if got := repoDatei(in); got != want {
			t.Errorf("repoDatei(%q) = %q, erwartet %q", in, got, want)
		}
	}
}

func TestCodeScan(t *testing.T) {
	h := newTestServer(t)
	t.Cleanup(func() { testDB.Exec(context.Background(), `DELETE FROM findings WHERE art = 'code'`) })
	testDB.Exec(t.Context(), `DELETE FROM findings WHERE art = 'code'`)

	var tok struct{ ID, Token string }
	if code := call(t, h, "POST", "/v1/ci-tokens", "dev-a", map[string]string{"name": "Code-Scan"}, &tok); code != 201 {
		t.Fatalf("Token: %d", code)
	}
	t.Cleanup(func() { call(t, h, "DELETE", "/v1/ci-tokens/"+tok.ID, "dev-a", nil, nil) })

	type known struct {
		Bekannt []struct {
			ID, CWE, Titel, Datei, Funktion, Vex string
			Zeile                                int
		}
	}
	var k known
	if code := call(t, h, "GET", "/v1/ci/codescan?repo=acme/code", tok.Token, nil, &k); code != 200 || len(k.Bekannt) != 0 {
		t.Fatalf("leer: %d %+v", code, k)
	}
	if code := call(t, h, "GET", "/v1/ci/codescan", tok.Token, nil, nil); code != 400 {
		t.Fatalf("ohne repo: %d", code)
	}

	sqli := map[string]any{"cwe": "cwe-89", "titel": "SQL-Injection in findUser", "beschreibung": "Der Parameter name wird ungeprüft in die Abfrage eingesetzt.",
		"empfehlung": "Parameter binden.", "datei": "./src/db.ts", "zeile": 42, "funktion": "findUser", "schwere": "high", "konfidenz": 0.9}
	xss := map[string]any{"cwe": "CWE-79", "titel": "Ungefilterte Ausgabe", "datei": "src/view.ts", "zeile": 7, "funktion": "render", "schwere": "mittel", "konfidenz": 1.7}
	type result struct {
		Neu, Bekannt, WiederGeoeffnet, BehobenVorgeschlagen int
		Offen                                               map[string]int
		Gate                                                *struct{ Bestanden bool }
	}
	var res result
	// ungültig: Pfad außerhalb des Repositorys, unbekannte Schwere
	for _, bad := range []map[string]any{
		{"titel": "x", "datei": "../../etc/passwd", "schwere": "hoch"}, {"titel": "x", "datei": "a.go", "schwere": "schlimm"}, {"datei": "a.go", "schwere": "hoch"},
	} {
		if code := call(t, h, "POST", "/v1/ci/codescan?repo=acme/code", tok.Token, map[string]any{"befunde": []any{bad}}, nil); code != 400 {
			t.Fatalf("ungültiger Befund %v: %d", bad, code)
		}
	}
	// erster Lauf: zwei neue Befunde, doppelt gemeldete Stelle zählt einmal
	if code := call(t, h, "POST", "/v1/ci/codescan?repo=acme/code&commit=0123456789abcdef", tok.Token, map[string]any{"befunde": []any{sqli, xss, sqli}}, &res); code != 201 ||
		res.Neu != 2 || res.Offen["hoch"] != 1 || res.Offen["mittel"] != 1 {
		t.Fatalf("erster Lauf: %d %+v", code, res)
	}
	call(t, h, "GET", "/v1/ci/codescan?repo=acme/code", tok.Token, nil, &k)
	if len(k.Bekannt) != 2 {
		t.Fatalf("bekannt: %+v", k)
	}
	var sid, xid string
	for _, b := range k.Bekannt {
		if b.CWE == "CWE-89" {
			sid = b.ID
			if b.Datei != "src/db.ts" || b.Zeile != 42 || b.Funktion != "findUser" || b.Vex != "in_pruefung" {
				t.Fatalf("SQLi: %+v", b)
			}
		} else {
			xid = b.ID
		}
	}
	// in der App: Liste nach Art, Befund mit Datei, Zeile, Empfehlung, ohne Fix-Version
	var page struct {
		Eintraege []map[string]any
		Gesamt    int
	}
	if code := call(t, h, "GET", "/v1/findings/seite?art=code", "dev-a", nil, &page); code != 200 || page.Gesamt != 2 {
		t.Fatalf("Liste: %d %+v", code, page)
	}
	var f map[string]any
	call(t, h, "GET", "/v1/findings/"+sid, "dev-a", nil, &f)
	if f["art"] != "code" || f["cve"] != "CWE-89" || f["datei"] != "src/db.ts" || f["zeile"] != float64(42) || f["empfehlung"] != "Parameter binden." ||
		f["repo"] != "acme/code" || f["schwere"] != "hoch" || f["konfidenz"] != 0.9 || f["fixVersion"] != nil || f["commit"] != "0123456789abcdef" {
		t.Fatalf("Befund: %v", f)
	}
	var stats struct{ Code int }
	if call(t, h, "GET", "/v1/findings/kennzahlen", "dev-a", nil, &stats); stats.Code != 2 {
		t.Fatalf("Kennzahl code: %+v", stats)
	}
	// andere Firma und anderes Repository sehen nichts
	if call(t, h, "GET", "/v1/findings/"+sid, "dev-b", nil, nil) != 404 {
		t.Fatal("fremde Firma sieht den Befund")
	}
	call(t, h, "GET", "/v1/ci/codescan?repo=acme/anders", tok.Token, nil, &k)
	if len(k.Bekannt) != 0 {
		t.Fatalf("fremdes Repository: %+v", k)
	}
	// für Code-Befunde gibt es keinen Fix-PR über ein Versions-Update
	if code := call(t, h, "POST", "/v1/findings/"+sid+"/fix", "dev-a", nil, nil); code != 409 {
		t.Fatalf("Fix-PR für Code-Befund: %d", code)
	}

	// zweiter Lauf: dieselbe Stelle, anders formuliert und verschoben → kein Duplikat, Zeile nachgeführt
	sqli2 := map[string]any{"cwe": "CWE-89", "titel": "Unsichere SQL-Abfrage", "datei": "src/db.ts", "zeile": 48, "funktion": "findUser", "schwere": "hoch"}
	res = result{}
	if code := call(t, h, "POST", "/v1/ci/codescan?repo=acme/code&fail_on=hoch", tok.Token, map[string]any{"befunde": []any{sqli2},
		"bestaetigt": []any{map[string]any{"id": xid, "zeile": 9}}}, &res); code != 422 {
		t.Fatalf("Gate bei offenem Befund hoch: %d %+v", code, res)
	}
	call(t, h, "GET", "/v1/findings/"+sid, "dev-a", nil, &f)
	if f["zeile"] != float64(48) || f["titel"] != "SQL-Injection in findUser" {
		t.Fatalf("nachgeführt: %v", f)
	}
	call(t, h, "GET", "/v1/findings/seite?art=code", "dev-a", nil, &page)
	if page.Gesamt != 2 {
		t.Fatalf("Duplikat angelegt: %d", page.Gesamt)
	}

	// Agent hält den Befund für behoben: KI-Vorschlag, der Befund bleibt offen bis zur Freigabe
	res = result{}
	if code := call(t, h, "POST", "/v1/ci/codescan?repo=acme/code", tok.Token, map[string]any{"behoben": []any{
		map[string]any{"id": sid, "begruendung": "Die Abfrage bindet den Parameter jetzt."}, map[string]any{"id": "F-999999"}}}, &res); code != 201 ||
		res.BehobenVorgeschlagen != 1 || res.Offen["hoch"] != 1 {
		t.Fatalf("behoben melden: %d %+v", code, res)
	}
	call(t, h, "GET", "/v1/findings/"+sid, "dev-a", nil, &f)
	ki, _ := f["ki"].(map[string]any)
	if ki == nil || ki["status"] != "behoben" || f["vex"] != "in_pruefung" {
		t.Fatalf("Vorschlag behoben: %v", f)
	}
	// Mensch gibt frei → behoben; das Protokoll nennt die Nummer des Befunds
	if code := call(t, h, "PUT", "/v1/findings/"+sid+"/vex", "dev-a", map[string]any{"status": "behoben", "begruendung": "geprüft", "viaKi": true}, nil); code != 204 {
		t.Fatalf("freigeben: %d", code)
	}
	var audit []map[string]any
	call(t, h, "GET", "/v1/audit", "dev-a", nil, &audit)
	if got := audit[0]["objekt"]; got != sid+" CWE-89 · behoben" {
		t.Fatalf("Protokoll: %v", got)
	}
	res = result{}
	if code := call(t, h, "POST", "/v1/ci/codescan?repo=acme/code&fail_on=hoch", tok.Token, map[string]any{}, &res); code != 201 || res.Gate == nil || !res.Gate.Bestanden {
		t.Fatalf("Gate nach Behebung: %d %+v", code, res)
	}
	// als behoben bewertet und erneut gefunden → wieder in Prüfung
	res = result{}
	if code := call(t, h, "POST", "/v1/ci/codescan?repo=acme/code", tok.Token, map[string]any{"befunde": []any{sqli}}, &res); code != 201 || res.WiederGeoeffnet != 1 || res.Neu != 0 {
		t.Fatalf("erneut gefunden: %d %+v", code, res)
	}
	call(t, h, "GET", "/v1/findings/"+sid, "dev-a", nil, &f)
	if f["vex"] != "in_pruefung" {
		t.Fatalf("nicht wieder geöffnet: %v", f)
	}
	// als »nicht betroffen« bewertet (Fehlalarm) und erneut gemeldet → Bewertung bleibt
	call(t, h, "PUT", "/v1/findings/"+xid+"/vex", "dev-a", map[string]any{"status": "nicht_betroffen", "justification": "inline_mitigations_already_exist", "begruendung": "Ausgabe wird vom Framework maskiert."}, nil)
	res = result{}
	call(t, h, "POST", "/v1/ci/codescan?repo=acme/code", tok.Token, map[string]any{"befunde": []any{xss}}, &res)
	call(t, h, "GET", "/v1/findings/"+xid, "dev-a", nil, &f)
	if res.Neu != 0 || res.Bekannt != 1 || f["vex"] != "nicht_betroffen" {
		t.Fatalf("Fehlalarm erneut gemeldet: %+v %v", res, f["vex"])
	}

	// ohne Modul KI: 402
	t.Cleanup(func() {
		call(t, h, "PUT", "/v1/modules", "dev-a", map[string]any{"modules": []string{"produkte", "lieferanten", "ki"}}, nil)
	})
	if code := call(t, h, "PUT", "/v1/modules", "dev-a", map[string]any{"modules": []string{"produkte", "lieferanten"}}, nil); code != 200 {
		t.Fatalf("Modul KI abschalten: %d", code)
	}
	if code := call(t, h, "GET", "/v1/ci/codescan?repo=acme/code", tok.Token, nil, nil); code != 402 {
		t.Fatalf("lesen ohne Modul KI: %d", code)
	}
	if code := call(t, h, "POST", "/v1/ci/codescan?repo=acme/code", tok.Token, map[string]any{"befunde": []any{sqli}}, nil); code != 402 {
		t.Fatalf("melden ohne Modul KI: %d", code)
	}
}
