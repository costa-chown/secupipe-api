package scan

import (
	"strings"
	"testing"
	"time"
)

// Präparierte Dateien dürfen den Rechner nicht blockieren: viele Lizenzen mal viele Pakete in einer Beziehung
// und Wurzeln, die auf sich selbst verweisen.
func TestSPDX3Aufwand(t *testing.T) {
	const kopf = `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[`
	viele := func(id string, n int) string { return `"` + strings.Repeat(id+`","`, n-1) + id + `"` }
	for name, doc := range map[string]string{
		"lizenzen": kopf + `{"type":"Relationship","relationshipType":"hasConcludedLicense","from":[` + viele("p", 200_000) + `],"to":[` + viele("https://spdx.org/licenses/MIT", 200_000) + `]}]}`,
		"wurzeln":  kopf + `{"type":"SpdxDocument","spdxId":"d","rootElement":[` + viele("d", 5_000) + `]}]}`,
	} {
		fertig := make(chan struct{})
		go func() { parseSPDX3([]byte(doc)); close(fertig) }()
		select {
		case <-fertig:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: nach 10 s nicht fertig", name)
		}
	}
}
