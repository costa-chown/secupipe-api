package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Sperrt cisa.gov den Server, kommt der KEV-Katalog von der Ausweichadresse.
func TestKEVMirror(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /kev", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "Access Denied", http.StatusForbidden) })
	mux.HandleFunc("GET /mirror", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewClient()
	c.EUVD, c.EOL = "", ""
	c.KEV, c.KEVMirror = srv.URL+"/kev", srv.URL+"/mirror"
	if !c.kevSet(context.Background())["CVE-2021-44228"] {
		t.Fatal("KEV-Eintrag fehlt trotz Ausweichadresse")
	}
	c = NewClient()
	c.EUVD, c.EOL = "", ""
	c.KEV, c.KEVMirror = srv.URL+"/kev", srv.URL+"/kev"
	if got := c.kevSet(context.Background()); len(got) != 0 {
		t.Fatalf("ohne erreichbare Quelle: %v", got)
	}
}
