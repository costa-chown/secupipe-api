package debhash

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ulikunitz/xz"
)

func gz(s string) []byte {
	var b bytes.Buffer
	w, _ := xz.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestParsePurl(t *testing.T) {
	for in, want := range map[string]Paket{
		"pkg:deb/debian/base-files@13.8%2Bdeb13u7?arch=amd64&distro=debian-13.7":     {"debian", "trixie", "amd64", "base-files", "13.8+deb13u7"},
		"pkg:deb/debian/tzdata@2026f-0%2Bdeb13u1?arch=all&distro=debian-13.7":        {"debian", "trixie", "amd64", "tzdata", "2026f-0+deb13u1"},
		"pkg:deb/ubuntu/libc6@2.39-0ubuntu8.4?arch=arm64&distro=ubuntu-24.04":        {"ubuntu", "noble", "arm64", "libc6", "2.39-0ubuntu8.4"},
		"pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&epoch=1&distro=bookworm": {"debian", "bookworm", "amd64", "libssl3", "1:3.0.15-1~deb12u1"},
	} {
		got, ok := ParsePurl(in)
		if !ok || got != want {
			t.Errorf("ParsePurl(%q) = %+v %v", in, got, ok)
		}
	}
	for _, in := range []string{
		"pkg:deb/debian/zlib1g@1.2.13",                       // ohne Distribution
		"pkg:deb/debian/zlib1g@1.2.13?distro=debian-99",      // unbekannte Version
		"pkg:npm/lodash@4.17.21",                             // kein Debian-Paket
		"pkg:deb/alpine/x@1?distro=debian-13",                // fremder Namensraum
		"pkg:deb/debian/x@1?distro=debian-13&arch=../../etc", // unsichere Architektur
	} {
		if _, ok := ParsePurl(in); ok {
			t.Errorf("ParsePurl(%q) sollte nicht gehen", in)
		}
	}
}

func TestLookup(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/debian/dists/trixie/main/binary-amd64/Packages.xz":
			w.Write(gz("Package: base-files\nVersion: 13.8+deb13u7\nDescription: x\n long text\nSHA256: " + strings.Repeat("a", 64) + "\n\nPackage: other\nVersion: 1\nSHA256: " + strings.Repeat("b", 64) + "\n"))
		case "/security/dists/trixie-security/main/binary-amd64/Packages.xz":
			w.Write(gz("Package: libssl3t64\nVersion: 3.5.4-1~deb13u1\nSHA256: " + strings.Repeat("C", 64) + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	r := New()
	r.Debian, r.DebianSecurity = srv.URL+"/debian", srv.URL+"/security"

	ctx := context.Background()
	got, ok := r.Lookup(ctx, "pkg:deb/debian/base-files@13.8%2Bdeb13u7?arch=amd64&distro=debian-13.7")
	if !ok || got.SHA256 != strings.Repeat("a", 64) || got.Quelle != "Debian trixie" {
		t.Fatalf("base-files: %+v %v", got, ok)
	}
	// aus den Sicherheitsupdates, Prüfsumme kleingeschrieben
	got, ok = r.Lookup(ctx, "pkg:deb/debian/libssl3t64@3.5.4-1~deb13u1?arch=amd64&distro=debian-13.7")
	if !ok || got.SHA256 != strings.Repeat("c", 64) || got.Quelle != "Debian trixie-security" {
		t.Fatalf("libssl3t64: %+v %v", got, ok)
	}
	// andere Version: nicht raten
	if _, ok := r.Lookup(ctx, "pkg:deb/debian/base-files@13.8%2Bdeb13u6?arch=amd64&distro=debian-13.7"); ok {
		t.Fatal("falsche Version darf keine Prüfsumme bekommen")
	}
	// Listen werden zwischengespeichert: 4 Listen, je einmal geladen
	before := calls.Load()
	r.Lookup(ctx, "pkg:deb/debian/other@1?arch=amd64&distro=debian-13")
	if calls.Load() != before || before != 4 {
		t.Fatalf("Downloads: vorher %d, nachher %d", before, calls.Load())
	}
}
