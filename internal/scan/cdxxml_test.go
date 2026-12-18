package scan

import (
	"strings"
	"testing"
)

const xmlBom = `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" serialNumber="urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79" version="1">
  <metadata>
    <tools><components><component type="application"><name>cyclonedx-maven-plugin</name><version>2.9.1</version></component></components></tools>
    <component type="application"><group>de.acme</group><name>shop</name><version>2.4.0</version></component>
    <properties><property name="secupipe:kernel">7.0.0-42-generic</property></properties>
  </metadata>
  <components>
    <component type="library" bom-ref="a">
      <group>org.apache.logging.log4j</group><name>log4j-core</name><version>2.14.1</version>
      <hashes><hash alg="MD5">aaa</hash><hash alg="SHA-256"> 4b90 </hash></hashes>
      <licenses><license><id>Apache-2.0</id></license></licenses>
      <purl>pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar</purl>
      <components>
        <component type="library"><name>inner</name><version>1.0</version><purl>pkg:maven/x/inner@1.0</purl>
          <licenses><expression>MIT OR Apache-2.0</expression></licenses></component>
      </components>
    </component>
    <component type="library"><name>left-pad</name><version>UNKNOWN</version>
      <evidence><licenses><license><name>WTFPL</name></license></licenses></evidence>
      <externalReferences><reference type="distribution"><url>https://x</url><hashes><hash alg="SHA-512">ffff</hash></hashes></reference></externalReferences>
    </component>
    <component type="operating-system"><name>debian</name><version>13.7</version></component>
    <component type="file"><name>/etc/passwd</name></component>
    <component type="library"><name>gomod</name><version>v1.2.3</version>
      <properties><property name="syft:metadata:h1Digest">h1:abc=</property></properties></component>
  </components>
</bom>`

func TestParseCycloneDXXML(t *testing.T) {
	doc, err := Parse([]byte(xmlBom))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != "CycloneDX 1.6" || doc.Name != "de.acme/shop" || doc.Version != "2.4.0" ||
		doc.Werkzeug != "cyclonedx-maven-plugin 2.9.1" || doc.System != "Debian 13.7" || doc.Kernel != "7.0.0-42-generic" {
		t.Fatalf("Kopf: %+v", doc)
	}
	if len(doc.Komponenten) != 4 {
		t.Fatalf("erwartet 4 Komponenten (ohne Betriebssystem und Datei), waren %d: %+v", len(doc.Komponenten), doc.Komponenten)
	}
	k := doc.Komponenten
	if k[0].Name != "org.apache.logging.log4j/log4j-core" || k[0].Version != "2.14.1" || k[0].Lizenz != "Apache-2.0" ||
		k[0].Purl != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar" || k[0].Pruefsumme != "SHA-256:4b90" || !k[0].Hash {
		t.Fatalf("log4j: %+v", k[0])
	}
	if k[1].Name != "inner" || k[1].Lizenz != "MIT OR Apache-2.0" {
		t.Fatalf("verschachtelte Komponente: %+v", k[1])
	}
	if k[2].Name != "left-pad" || k[2].Version != "" || k[2].Lizenz != "WTFPL" || k[2].Pruefsumme != "SHA-512:ffff" {
		t.Fatalf("left-pad (Platzhalter-Version, erkannte Lizenz, Prüfsumme der Referenz): %+v", k[2])
	}
	if k[3].Pruefsumme != "h1:abc=" {
		t.Fatalf("Go-Modul-Prüfsumme: %+v", k[3])
	}
}

// Dieselbe SBOM als JSON und als XML muss dieselben Komponenten ergeben.
func TestCycloneDXXMLGleichtJSON(t *testing.T) {
	js := `{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"tools":[{"vendor":"anchore","name":"syft","version":"1.18"}],
		"component":{"type":"container","name":"img","version":"1"}},
		"components":[{"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"license":{"id":"MIT"}}],
		"hashes":[{"alg":"SHA-1","content":"abc"}]}]}`
	x := `<bom xmlns="http://cyclonedx.org/schema/bom/1.4"><metadata><tools><tool><vendor>anchore</vendor><name>syft</name><version>1.18</version></tool></tools>
		<component type="container"><name>img</name><version>1</version></component></metadata>
		<components><component type="library"><name>lodash</name><version>4.17.20</version><purl>pkg:npm/lodash@4.17.20</purl>
		<licenses><license><id>MIT</id></license></licenses><hashes><hash alg="SHA-1">abc</hash></hashes></component></components></bom>`
	a, err := Parse([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte("\xef\xbb\xbf  \n" + x))
	if err != nil {
		t.Fatal(err)
	}
	if a.Format != b.Format || a.Name != b.Name || a.Werkzeug != b.Werkzeug || len(a.Komponenten) != 1 || a.Komponenten[0] != b.Komponenten[0] {
		t.Fatalf("JSON %+v\nXML  %+v", a, b)
	}
}

func TestCycloneDXXMLFehler(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"kaputt":          {`<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components>`, "nicht lesbar"},
		"fremdes XML":     {`<html><body>hi</body></html>`, "Unbekanntes Format"},
		"SPDX als RDF":    {`<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"></rdf:RDF>`, "Unbekanntes Format"},
		"ohne Komponente": {`<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components></components></bom>`, "keine Komponenten"},
		"fremde Entität":  {`<!DOCTYPE bom [<!ENTITY x SYSTEM "file:///etc/passwd">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component type="library"><name>&x;</name></component></components></bom>`, "nicht lesbar"},
	} {
		_, err := Parse([]byte(c.in))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: erwartet Fehler mit %q, war %v", name, c.want, err)
		}
	}
}
