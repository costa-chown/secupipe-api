package scan

import "testing"

func TestTeilFilter(t *testing.T) {
	k := func(name, quelle string) Component {
		return Component{Name: name, Version: "1:10.2.1", Purl: "pkg:deb/ubuntu/" + name + "@1:10.2.1?distro=ubuntu-26.04&upstream=" + quelle}
	}
	ga, helfer, nginx := k("qemu-guest-agent", "qemu"), k("ubuntu-helper-virt-hwe", "qemu-hwe"), k("nginx", "nginx")
	emu := &Vuln{ID: "UBUNTU-CVE-1", Titel: "A flaw was found in the SDHCI device of QEMU"}
	agent := &Vuln{ID: "UBUNTU-CVE-2", Beschreibung: "A flaw was found in the QEMU Guest Agent (qga)."}
	hits := []Hit{{Komponente: ga, Vuln: emu}, {Komponente: ga, Vuln: agent}, {Komponente: helfer, Vuln: emu}, {Komponente: helfer, Vuln: agent}, {Komponente: nginx, Vuln: emu}}

	// nur der Guest Agent installiert: es bleiben seine eigene Lücke und nginx
	got := teilFilter([]Component{ga, helfer, nginx}, hits)
	if len(got) != 2 || got[0].Vuln != agent || got[0].Komponente.Name != "qemu-guest-agent" || got[1].Komponente.Name != "nginx" {
		t.Fatalf("ohne Emulator: %+v", got)
	}
	h := TeilHinweise([]Component{ga, helfer, nginx})
	if len(h) != 2 || h[0].Art != "teilpaket" || h[0].Paket != "qemu-guest-agent" || h[0].Quelle != "qemu" || h[1].Quelle != "qemu-hwe" {
		t.Fatalf("Hinweise: %+v", h)
	}
	// der Emulator ist installiert: dann gilt wieder alles, und es gibt keinen Hinweis
	mit := []Component{ga, helfer, nginx, k("qemu-system-x86", "qemu")}
	if got := teilFilter(mit, hits); len(got) != 5 {
		t.Fatalf("mit Emulator: %d Treffer", len(got))
	}
	if h := TeilHinweise(mit); len(h) != 0 {
		t.Fatalf("Hinweise mit Emulator: %+v", h)
	}
}
