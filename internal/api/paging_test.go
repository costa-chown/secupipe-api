package api

import (
	"testing"
)

func TestServerPaging(t *testing.T) {
	h := newTestServer(t)
	type page struct {
		Eintraege []map[string]any `json:"eintraege"`
		Gesamt    int              `json:"gesamt"`
		Schweren  map[string]int   `json:"schweren"`
	}
	var all []map[string]any
	call(t, h, "GET", "/v1/findings", "dev-a", nil, &all)

	var p1, p2 page
	if code := call(t, h, "GET", "/v1/findings/seite?limit=3", "dev-a", nil, &p1); code != 200 || len(p1.Eintraege) != 3 || p1.Gesamt != len(all) {
		t.Fatalf("Seite 1: %d %d/%d", code, len(p1.Eintraege), p1.Gesamt)
	}
	call(t, h, "GET", "/v1/findings/seite?limit=3&offset=3", "dev-a", nil, &p2)
	if len(p2.Eintraege) == 0 || p2.Eintraege[0]["id"] == p1.Eintraege[0]["id"] {
		t.Fatalf("Seite 2 überschneidet sich mit Seite 1")
	}
	sum := 0
	for _, n := range p1.Schweren {
		sum += n
	}
	if sum != p1.Gesamt {
		t.Fatalf("Zahl je Schwere %v passt nicht zu %d", p1.Schweren, p1.Gesamt)
	}
	// Reihenfolge: erst kritisch, dann hoch …
	rank := map[string]int{"kritisch": 1, "hoch": 2, "mittel": 3, "niedrig": 4}
	if rank[p1.Eintraege[0]["schwere"].(string)] > rank[p1.Eintraege[2]["schwere"].(string)] {
		t.Fatalf("nicht nach Schwere sortiert")
	}
	// Filter und Suche (Platzhalter werden wörtlich genommen)
	var f page
	call(t, h, "GET", "/v1/findings/seite?schwere=kritisch&limit=200", "dev-a", nil, &f)
	for _, e := range f.Eintraege {
		if e["schwere"] != "kritisch" {
			t.Fatalf("Filter Schwere: %v", e["schwere"])
		}
	}
	cve := all[0]["cve"].(string)
	call(t, h, "GET", "/v1/findings/seite?q="+cve, "dev-a", nil, &f)
	if f.Gesamt == 0 || f.Eintraege[0]["cve"] != cve {
		t.Fatalf("Suche nach %s: %+v", cve, f)
	}
	call(t, h, "GET", "/v1/findings/seite?q=%25", "dev-a", nil, &f)
	if f.Gesamt != 0 {
		t.Fatalf("%% darf nicht alles finden: %d", f.Gesamt)
	}
	// einzelner Befund, fremde Firma
	id := all[0]["id"].(string)
	var one map[string]any
	if code := call(t, h, "GET", "/v1/findings/"+id, "dev-a", nil, &one); code != 200 || one["id"] != id {
		t.Fatalf("Befund: %d", code)
	}
	if code := call(t, h, "GET", "/v1/findings/"+id, "dev-b", nil, nil); code != 404 {
		t.Fatalf("fremder Befund: erwartet 404, war %d", code)
	}
	// Kennzahlen
	var k struct {
		Gesamt, Offen, Sboms int
		Naechste             []map[string]any
	}
	if code := call(t, h, "GET", "/v1/findings/kennzahlen", "dev-a", nil, &k); code != 200 || k.Gesamt != len(all) || k.Sboms == 0 || len(k.Naechste) == 0 {
		t.Fatalf("Kennzahlen: %d %+v", code, k)
	}
	// SBOMs ohne Komponentenliste
	var sp page
	if code := call(t, h, "GET", "/v1/sboms/seite?limit=2", "dev-a", nil, &sp); code != 200 || len(sp.Eintraege) != 2 || sp.Gesamt != k.Sboms {
		t.Fatalf("SBOM-Seite: %d %d/%d", code, len(sp.Eintraege), sp.Gesamt)
	}
	if _, ok := sp.Eintraege[0]["komponenten"]; ok || sp.Eintraege[0]["komponentenAnzahl"] == nil {
		t.Fatalf("SBOM-Seite enthält Komponenten oder keine Anzahl: %v", sp.Eintraege[0])
	}
}
