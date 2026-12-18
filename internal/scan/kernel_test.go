package scan

import "testing"

func TestKernelFilter(t *testing.T) {
	k := func(name, version, quelle string) Component {
		return Component{Name: name, Version: version, Purl: "pkg:deb/ubuntu/" + name + "@" + version + "?distro=ubuntu-26.04&upstream=" + quelle + "%40" + version}
	}
	comps := []Component{
		k("linux-modules-7.0.0-42-generic", "7.0.0-42.42", "linux"),
		k("linux-image-7.0.0-42-generic", "7.0.0-42.42", "linux-signed"),
		k("linux-modules-7.0.0-43-generic", "7.0.0-43.43", "linux"),
		k("linux-image-7.0.0-43-generic", "7.0.0-43.43", "linux-signed"),
		k("linux-modules-7.0.0-40-generic", "7.0.0-40.40", "linux"),
		k("linux-libc-dev", "7.0.0-43.43", "linux"),
		k("linux-firmware", "20260101", "linux-firmware"),
		k("nginx", "1.28.3-2ubuntu1.12", "nginx"),
	}
	keep, hinweise := KernelFilter(comps, "7.0.0-42-generic")
	var namen []string
	for _, c := range keep {
		namen = append(namen, c.Name)
	}
	want := []string{"linux-modules-7.0.0-42-generic", "linux-image-7.0.0-42-generic", "linux-firmware", "nginx"}
	if len(namen) != len(want) {
		t.Fatalf("behalten: %v", namen)
	}
	for i := range want {
		if namen[i] != want[i] {
			t.Fatalf("behalten: %v", namen)
		}
	}
	if len(hinweise) != 2 || hinweise[0].Art != "kernel_neustart" || hinweise[0].Laeuft != "7.0.0-42" || hinweise[0].Versionen[0] != "7.0.0-43" ||
		hinweise[1].Art != "kernel_alt" || hinweise[1].Versionen[0] != "7.0.0-40" {
		t.Fatalf("Hinweise: %+v", hinweise)
	}
	// ohne Angabe des laufenden Kernels bleibt alles
	if keep, h := KernelFilter(comps, ""); len(keep) != len(comps) || h != nil {
		t.Fatalf("ohne Kernel: %d %v", len(keep), h)
	}
	// neuester Kernel läuft, alter ist noch da
	if _, h := KernelFilter(comps, "7.0.0-43-generic"); len(h) != 1 || h[0].Art != "kernel_alt" || len(h[0].Versionen) != 2 {
		t.Fatalf("nach Neustart: %+v", h)
	}
}
