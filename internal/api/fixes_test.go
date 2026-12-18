package api

import (
	"context"
	"encoding/json"
	"testing"
)

func TestFixJobs(t *testing.T) {
	h := newTestServer(t)
	t.Cleanup(func() { testDB.Exec(context.Background(), `DELETE FROM fix_jobs WHERE repo LIKE 'acme/%'`) })

	var tok struct{ ID, Token string }
	if code := call(t, h, "POST", "/v1/ci-tokens", "dev-a", map[string]string{"name": "Autofix"}, &tok); code != 201 {
		t.Fatalf("Token: %d", code)
	}
	t.Cleanup(func() { call(t, h, "DELETE", "/v1/ci-tokens/"+tok.ID, "dev-a", nil, nil) })

	// SBOM aus der Pipeline acme/fix: lodash 4.17.20 mit Fix 4.17.21
	if code := call(t, h, "POST", "/v1/ci/sboms?asset=shop-fix&version=1&pipeline=acme/fix", tok.Token, json.RawMessage(testBom), nil); code != 201 {
		t.Fatalf("Upload: %d", code)
	}
	var fid string
	testDB.QueryRow(t.Context(), `UPDATE findings SET vex = 'in_pruefung' WHERE cve = 'CVE-2021-23337' AND 'shop-fix 1' = ANY(assets) RETURNING id`).Scan(&fid)
	if fid == "" {
		t.Fatal("kein lodash-Befund")
	}

	// Pipeline ohne Auftrag: nichts zu tun
	var jobs []map[string]any
	if code := call(t, h, "POST", "/v1/ci/fixes/claim?repo=acme/fix", tok.Token, nil, &jobs); code != 200 || len(jobs) != 0 {
		t.Fatalf("leer: %d %v", code, jobs)
	}

	// App: Fix-PR anfordern → ein Auftrag für das Repository aus der SBOM-Herkunft, doppelt nur einmal
	if code := call(t, h, "POST", "/v1/findings/"+fid+"/fix", "dev-a", nil, &jobs); code != 200 || len(jobs) != 1 || jobs[0]["repo"] != "acme/fix" || jobs[0]["fixVersion"] != "4.17.21" || jobs[0]["status"] != "offen" {
		t.Fatalf("anfordern: %d %v", code, jobs)
	}
	call(t, h, "POST", "/v1/findings/"+fid+"/fix", "dev-a", nil, &jobs)
	if len(jobs) != 1 {
		t.Fatalf("doppelt: %v", jobs)
	}

	// Pipeline holt den Auftrag ab, ein zweites Abholen bekommt ihn nicht noch einmal
	if code := call(t, h, "POST", "/v1/ci/fixes/claim?repo=acme/fix", tok.Token, nil, &jobs); code != 200 || len(jobs) != 1 || jobs[0]["status"] != "laeuft" || jobs[0]["cve"] != "CVE-2021-23337" || jobs[0]["purl"] != "pkg:npm/lodash@4.17.20" {
		t.Fatalf("abholen: %d %v", code, jobs)
	}
	id := jobs[0]["id"].(string)
	call(t, h, "POST", "/v1/ci/fixes/claim?repo=acme/fix", tok.Token, nil, &jobs)
	if len(jobs) != 0 {
		t.Fatalf("zweimal vergeben: %v", jobs)
	}
	// anderes Repository sieht den Auftrag nicht
	call(t, h, "POST", "/v1/ci/fixes/claim?repo=acme/anders", tok.Token, nil, &jobs)
	if len(jobs) != 0 {
		t.Fatalf("fremdes Repository: %v", jobs)
	}

	// Ergebnis melden: nur https-Links
	if code := call(t, h, "PUT", "/v1/ci/fixes/"+id, tok.Token, map[string]string{"status": "pr_offen", "art": "update", "prUrl": "javascript:alert(1)"}, nil); code != 400 {
		t.Fatalf("unsicherer Link: %d", code)
	}
	if code := call(t, h, "PUT", "/v1/ci/fixes/"+id, tok.Token, map[string]string{"status": "pr_offen", "art": "update", "prUrl": "https://github.com/acme/fix/pull/7", "log": "npm install lodash@4.17.21\nok"}, nil); code != 204 {
		t.Fatalf("melden: %d", code)
	}
	// nicht laufende Aufträge lassen sich nicht erneut melden
	if code := call(t, h, "PUT", "/v1/ci/fixes/"+id, tok.Token, map[string]string{"status": "fehlgeschlagen"}, nil); code != 404 {
		t.Fatalf("erneut melden: %d", code)
	}
	if code := call(t, h, "GET", "/v1/findings/"+fid+"/fixes", "dev-a", nil, &jobs); code != 200 || len(jobs) != 1 || jobs[0]["status"] != "pr_offen" || jobs[0]["prUrl"] != "https://github.com/acme/fix/pull/7" || jobs[0]["art"] != "update" {
		t.Fatalf("Status in der App: %d %v", code, jobs)
	}

	// Automatik: offener PR → kein neuer Auftrag; nach geschlossenem PR (fehlgeschlagen) wieder
	var auto struct{ Angelegt int }
	if code := call(t, h, "POST", "/v1/ci/fixes/auto?repo=acme/fix&ab=hoch", tok.Token, nil, &auto); code != 200 || auto.Angelegt != 0 {
		t.Fatalf("auto bei offenem PR: %d %+v", code, auto)
	}
	testDB.Exec(t.Context(), `UPDATE fix_jobs SET status = 'fehlgeschlagen' WHERE id::text = $1`, id)
	if code := call(t, h, "POST", "/v1/ci/fixes/auto?repo=acme/fix&ab=kritisch", tok.Token, nil, &auto); code != 200 || auto.Angelegt != 0 {
		t.Fatalf("auto ab kritisch: %d %+v", code, auto)
	}
	if code := call(t, h, "POST", "/v1/ci/fixes/auto?repo=acme/fix&ab=hoch", tok.Token, nil, &auto); code != 200 || auto.Angelegt != 1 {
		t.Fatalf("auto ab hoch: %d %+v", code, auto)
	}
	if code := call(t, h, "POST", "/v1/ci/fixes/auto?repo=acme/fix&ab=egal", tok.Token, nil, nil); code != 400 {
		t.Fatalf("auto ohne gültige Schwelle: %d", code)
	}

	// bewerteter Befund wird nicht mehr vergeben und nicht mehr angefordert
	testDB.Exec(t.Context(), `UPDATE findings SET vex = 'behoben' WHERE id = $1`, fid)
	call(t, h, "POST", "/v1/ci/fixes/claim?repo=acme/fix", tok.Token, nil, &jobs)
	if len(jobs) != 0 {
		t.Fatalf("behobener Befund vergeben: %v", jobs)
	}
	if code := call(t, h, "POST", "/v1/findings/"+fid+"/fix", "dev-a", nil, nil); code != 409 {
		t.Fatalf("behoben anfordern: %d", code)
	}
	testDB.Exec(t.Context(), `UPDATE findings SET vex = 'in_pruefung' WHERE id = $1`, fid)

	// Token gilt nicht für die App-Routen
	if code := call(t, h, "POST", "/v1/findings/"+fid+"/fix", tok.Token, nil, nil); code != 401 {
		t.Fatalf("Token auf App-Route: %d", code)
	}

	// Fix-Modus in den Einstellungen: Standard Update mit KI bei Fehlern; Agent zuerst
	t.Cleanup(func() { testDB.Exec(context.Background(), `UPDATE tenants SET fix_modus = 'update_ki'`) })
	var modus struct{ Modus string }
	if code := call(t, h, "GET", "/v1/einstellungen/fix", "dev-a", nil, &modus); code != 200 || modus.Modus != "update_ki" {
		t.Fatalf("Modus lesen: %d %+v", code, modus)
	}
	if code := call(t, h, "PUT", "/v1/einstellungen/fix", "dev-a", map[string]string{"modus": "egal"}, nil); code != 400 {
		t.Fatalf("ungültiger Modus: %d", code)
	}
	if code := call(t, h, "PUT", "/v1/einstellungen/fix", "dev-a", map[string]string{"modus": "agent"}, &modus); code != 200 || modus.Modus != "agent" {
		t.Fatalf("Modus setzen: %d %+v", code, modus)
	}
	testDB.Exec(t.Context(), `DELETE FROM fix_jobs WHERE repo = 'acme/fix'`)
	testDB.Exec(t.Context(), `UPDATE findings SET ki = NULL WHERE id = $1`, fid)
	call(t, h, "POST", "/v1/findings/"+fid+"/fix", "dev-a", nil, nil)
	if code := call(t, h, "POST", "/v1/ci/fixes/claim?repo=acme/fix", tok.Token, nil, &jobs); code != 200 || len(jobs) != 1 || jobs[0]["modus"] != "agent" || jobs[0]["kiErlaubt"] != true {
		t.Fatalf("Abholen im Modus agent: %d %v", code, jobs)
	}
	id = jobs[0]["id"].(string)
	// Agent hält das Produkt für nicht betroffen: Vorschlag am Befund, Status vex
	bad := map[string]any{"status": "vex", "vex": map[string]any{"justification": "weil", "begruendung": "x"}}
	if code := call(t, h, "PUT", "/v1/ci/fixes/"+id, tok.Token, bad, nil); code != 400 {
		t.Fatalf("VEX ohne gültige Begründung: %d", code)
	}
	ok := map[string]any{"status": "vex", "vex": map[string]any{"justification": "vulnerable_code_not_in_execute_path",
		"begruendung": "lodash.template wird nirgends aufgerufen (git grep).", "konfidenz": 0.9}}
	if code := call(t, h, "PUT", "/v1/ci/fixes/"+id, tok.Token, ok, nil); code != 204 {
		t.Fatalf("VEX melden: %d", code)
	}
	var f map[string]any
	call(t, h, "GET", "/v1/findings/"+fid, "dev-a", nil, &f)
	ki, _ := f["ki"].(map[string]any)
	if ki == nil || ki["status"] != "nicht_betroffen" || ki["justification"] != "vulnerable_code_not_in_execute_path" || f["vex"] != "in_pruefung" {
		t.Fatalf("KI-Vorschlag am Befund: %v", f)
	}
	call(t, h, "GET", "/v1/findings/"+fid+"/fixes", "dev-a", nil, &jobs)
	if jobs[0]["status"] != "vex" || jobs[0]["art"] != "ki" {
		t.Fatalf("Auftrag nach VEX: %v", jobs[0])
	}
	// offener KI-Vorschlag: Automatik legt keinen neuen Auftrag an
	var auto2 struct{ Angelegt int }
	if code := call(t, h, "POST", "/v1/ci/fixes/auto?repo=acme/fix&ab=niedrig", tok.Token, nil, &auto2); code != 200 || auto2.Angelegt != 0 {
		t.Fatalf("auto bei offenem KI-Vorschlag: %d %+v", code, auto2)
	}
	// zurück auf »nur Update«
	if code := call(t, h, "PUT", "/v1/einstellungen/fix", "dev-a", map[string]string{"modus": "update"}, nil); code != 200 {
		t.Fatalf("Modus update: %d", code)
	}
}
