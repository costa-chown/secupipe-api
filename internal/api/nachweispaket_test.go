package api

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNachweispaket(t *testing.T) {
	h := newTestServer(t)
	holen := func(token, id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/v1/evidence/"+id+"/datei", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if code := call(t, h, "POST", "/v1/evidence/packages", "dev-a", map[string]string{"framework": "Quatsch"}, nil); code != 400 {
		t.Fatalf("unbekanntes Regelwerk: %d", code)
	}
	for _, regelwerk := range []string{"CRA", "NIS2", "BSI IT-Grundschutz", "ISO 27001"} {
		var neu struct{ ID string }
		if code := call(t, h, "POST", "/v1/evidence/packages", "dev-a", map[string]string{"framework": regelwerk}, &neu); code != 201 || neu.ID == "" {
			t.Fatalf("%s: %d %+v", regelwerk, code, neu)
		}
		rec := holen("dev-a", neu.ID)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" || !strings.Contains(rec.Header().Get("Content-Disposition"), ".zip") {
			t.Fatalf("%s: Download %d %v", regelwerk, rec.Code, rec.Header())
		}
		zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		dateien := map[string][]byte{}
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(rc)
			if err != nil {
				t.Fatal(err)
			}
			if _, doppelt := dateien[f.Name]; doppelt {
				t.Fatalf("%s doppelt", f.Name)
			}
			dateien[f.Name] = b
		}
		// jede Datei steht mit richtiger Prüfsumme in SHA256SUMS
		zeilen := strings.Split(strings.TrimSpace(string(dateien["SHA256SUMS"])), "\n")
		if len(zeilen) != len(dateien)-1 {
			t.Fatalf("%d Prüfsummen für %d Dateien", len(zeilen), len(dateien))
		}
		for _, z := range zeilen {
			summe, name, _ := strings.Cut(z, "  ")
			if got := sha256.Sum256(dateien[name]); hex.EncodeToString(got[:]) != summe {
				t.Fatalf("Prüfsumme von %q falsch", name)
			}
		}
		anz := map[string]int{}
		for name, b := range dateien {
			ordner, _, ok := strings.Cut(name, "/")
			if ok {
				anz[ordner]++
			}
			if strings.HasSuffix(name, ".json") && !json.Valid(b) {
				t.Fatalf("%s ist kein JSON", name)
			}
		}
		if anz["sboms"] == 0 || anz["sboms"] != anz["vex"] || anz["sboms"] != anz["berichte"] {
			t.Fatalf("SBOMs, VEX und Berichte: %v", anz)
		}
		anf := string(dateien["anforderungen.csv"])
		if strings.Contains(anf, "CRA-I-1") != (regelwerk == "CRA") || strings.Contains(anf, "NIS2-23") != (regelwerk == "NIS2") {
			t.Fatalf("%s: falsche Anforderungen\n%s", regelwerk, anf)
		}
		if !strings.Contains(string(dateien["meldungen.csv"]), "M-2026-007") || len(dateien["protokoll.csv"]) < 100 {
			t.Fatal("Meldungen oder Protokoll fehlen")
		}
		if html := string(dateien["uebersicht.html"]); !strings.Contains(html, "Nachweispaket "+regelwerk) || !strings.Contains(html, neu.ID) {
			t.Fatal("Übersicht unvollständig")
		}
		// unverändert bei jedem Abruf, und nur für die eigene Firma
		if !bytes.Equal(holen("dev-a", neu.ID).Body.Bytes(), rec.Body.Bytes()) {
			t.Fatal("zweiter Download weicht ab")
		}
		if code := holen("dev-b", neu.ID).Code; code != 404 {
			t.Fatalf("fremde Firma: %d", code)
		}
		var liste []struct {
			ID    string
			Datei bool
		}
		call(t, h, "GET", "/v1/evidence", "dev-a", nil, &liste)
		gefunden := false
		for _, e := range liste {
			if e.ID == neu.ID {
				gefunden = e.Datei
			} else if e.ID == "SCAN-2291" && e.Datei {
				t.Fatal("SCAN-2291 hat keine Datei")
			}
		}
		if !gefunden {
			t.Fatal("Paket ohne Datei in der Liste")
		}
	}
}
