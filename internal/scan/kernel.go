package scan

import (
	"regexp"
	"sort"
	"strings"
)

// Kernel-Pakete eines Servers: Verwundbar ist nur der Kernel, der läuft. Alte Kernel-Pakete, die nach einem
// Update noch installiert sind, und Pakete wie linux-libc-dev (nur Header-Dateien) aus demselben Quellpaket
// würden sonst hunderte Befunde melden, die für den laufenden Betrieb nicht gelten.

var (
	// linux-image-7.0.0-42-generic, linux-modules-extra-7.0.0-42-generic, linux-headers-7.0.0-42, …
	reKernelPaket = regexp.MustCompile(`^linux-(?:image|image-unsigned|modules|modules-extra|headers|tools|cloud-tools|buildinfo)-(\d+\.\d+\.\d+-\d+)(?:-[a-z0-9.-]+)?$`)
	reKernelABI   = regexp.MustCompile(`^(\d+\.\d+\.\d+-\d+)`)
	// Quellpakete des Kernels und seiner Varianten (nicht linux-firmware oder linux-base)
	reKernelQuelle = regexp.MustCompile(`^linux(-(signed|hwe|aws|azure|gcp|gke|oracle|kvm|lowlatency|raspi|oem|ibm|nvidia|intel|realtime|riscv)(-.*)?)?$`)
)

// Hinweis ist eine Warnung zu einer SBOM, die die App anzeigt.
type Hinweis struct {
	// kernel_neustart: neuerer Kernel installiert, läuft aber nicht; kernel_alt: alte Kernel noch installiert;
	// teilpaket: von einem Quellpaket ist nur ein Teil installiert, nur Meldungen dazu zählen
	Art       string   `json:"art"`
	Laeuft    string   `json:"laeuft,omitempty"`    // laufender Kernel, z. B. 7.0.0-42
	Versionen []string `json:"versionen,omitempty"` // die anderen installierten Kernel
	Paket     string   `json:"paket,omitempty"`     // Teilpaket, z. B. qemu-guest-agent
	Quelle    string   `json:"quelle,omitempty"`    // sein Quellpaket, z. B. qemu
}

// KernelFilter behält von den Kernel-Paketen nur die des laufenden Kernels (kernel wie von »uname -r«)
// und meldet, wenn daneben ältere oder neuere Kernel installiert sind. Ohne Angabe bleibt alles, wie es ist.
func KernelFilter(comps []Component, kernel string) ([]Component, []Hinweis) {
	m := reKernelABI.FindStringSubmatch(strings.TrimSpace(kernel))
	if m == nil {
		return comps, nil
	}
	laeuft := m[1]
	andere := map[string]bool{}
	out := make([]Component, 0, len(comps))
	for _, k := range comps {
		typ, _, name, _, _ := purlParts(k.Purl)
		if typ != "deb" || !reKernelQuelle.MatchString(strings.ToLower(quellName(queryFor(k.Purl)))) {
			out = append(out, k)
			continue
		}
		p := reKernelPaket.FindStringSubmatch(strings.ToLower(name))
		switch {
		case p == nil: // linux-libc-dev und andere Pakete ohne Kernel-Version im Namen: nicht der laufende Kernel
		case p[1] == laeuft:
			out = append(out, k)
		case strings.HasPrefix(strings.ToLower(name), "linux-image") || strings.HasPrefix(strings.ToLower(name), "linux-modules"):
			andere[p[1]] = true
		}
	}
	var alt, neu []string
	for v := range andere {
		if CompareVersions(v, laeuft) < 0 {
			alt = append(alt, v)
		} else {
			neu = append(neu, v)
		}
	}
	sort.Slice(alt, func(i, j int) bool { return CompareVersions(alt[i], alt[j]) < 0 })
	sort.Slice(neu, func(i, j int) bool { return CompareVersions(neu[i], neu[j]) < 0 })
	var hinweise []Hinweis
	if len(neu) > 0 {
		hinweise = append(hinweise, Hinweis{Art: "kernel_neustart", Laeuft: laeuft, Versionen: neu})
	}
	if len(alt) > 0 {
		hinweise = append(hinweise, Hinweis{Art: "kernel_alt", Laeuft: laeuft, Versionen: alt})
	}
	return out, hinweise
}
