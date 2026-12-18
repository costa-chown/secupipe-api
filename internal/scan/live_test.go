package scan

import (
	"context"
	"os"
	"testing"
	"time"
)

// Prüft die Anbindung an die echten Dienste; läuft nur mit LIVE=1 (go test ./internal/scan -run Live).
func TestLiveQuellen(t *testing.T) {
	if os.Getenv("LIVE") == "" {
		t.Skip("LIVE nicht gesetzt")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c := NewClient()
	hits, err := c.Match(ctx, []Component{{Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"},
		{Name: "log4j-core", Version: "2.14.1", Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}})
	if err != nil {
		t.Fatal(err)
	}
	euvd, ausgenutzt := 0, 0
	for _, h := range hits {
		if h.Vuln.EUVD != "" {
			euvd++
		}
		if h.Vuln.EUVDAusgenutzt {
			ausgenutzt++
			t.Logf("laut EUVD ausgenutzt: %s %s", h.Vuln.CVE, h.Vuln.EUVD)
		}
	}
	t.Logf("%d Treffer, %d mit EUVD-Kennung, %d laut EUVD ausgenutzt", len(hits), euvd, ausgenutzt)
	if euvd == 0 || ausgenutzt == 0 {
		t.Fatal("keine EUVD-Kennungen oder keine Ausnutzung (Log4Shell) gefunden")
	}
	eol, sys := c.EndOfLife(ctx, []Component{
		{Version: "14.2.1", Purl: "pkg:npm/%40angular/core@14.2.1"},
		{Version: "2.7.18", Purl: "pkg:maven/org.springframework.boot/spring-boot@2.7.18"},
		{Version: "3.2.25", Purl: "pkg:pypi/django@3.2.25"},
		{Version: "22.0.0", Purl: "pkg:npm/%40angular/core@22.0.0"},
		{Version: "1.21.3", Purl: "pkg:golang/stdlib@1.21.3"},
	}, "Debian 10.13")
	for p, e := range eol {
		t.Logf("EOL %s → %+v", p, e)
	}
	t.Logf("System: %+v", sys)
	if len(eol) < 4 || sys == nil {
		t.Fatalf("erwartet Angular 14, Spring Boot 2.7, Django 3.2, Go 1.21 und Debian 10 als abgelaufen: %v %v", eol, sys)
	}
	if _, ok := eol["pkg:npm/%40angular/core@22.0.0"]; ok {
		t.Fatal("Angular 22 gilt als abgelaufen")
	}
}
