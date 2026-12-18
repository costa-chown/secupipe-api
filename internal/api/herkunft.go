package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"
)

// utmKeys sind die UTM-Parameter, die wir bei der Registrierung übernehmen.
var utmKeys = []string{"utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term"}

var reUTM = regexp.MustCompile(`^[\p{L}\p{N} ._~:/+#@-]{1,100}$`)

// utmFrom liest die UTM-Parameter aus einer Anfrage; unbrauchbare Werte werden verworfen.
func utmFrom(q url.Values) url.Values {
	out := url.Values{}
	for _, k := range utmKeys {
		if v := q.Get(k); reUTM.MatchString(v) {
			out.Set(k, v)
		}
	}
	return out
}

// utmJSON macht aus den Parametern das JSON für users.herkunft (nil, wenn keine da sind).
func utmJSON(v url.Values) []byte {
	if len(v) == 0 {
		return nil
	}
	m := map[string]string{}
	for k := range v {
		m[k[len("utm_"):]] = v.Get(k)
	}
	b, _ := json.Marshal(m)
	return b
}

type herkunftNutzer struct {
	Email    string            `json:"email"`
	Seit     *time.Time        `json:"seit"`
	Herkunft map[string]string `json:"herkunft"`
	HatFirma bool              `json:"hatFirma"`
}

type herkunftGruppe struct {
	Quelle   string `json:"quelle"`
	Kampagne string `json:"kampagne"`
	Inhalt   string `json:"inhalt"`
	Nutzer   int    `json:"nutzer"`
	MitFirma int    `json:"mitFirma"`
}

// listHerkunft zeigt, woher neue Nutzer kamen. Nur für Admins der eigenen Firma (INTERNAL_TENANTS).
func (s *Server) listHerkunft(w http.ResponseWriter, r *http.Request) {
	if !slices.Contains(s.cfg.InternalTenants, sess(r.Context()).TenantID) {
		writeErr(w, &HTTPError{404, "nicht gefunden"})
		return
	}
	rows, err := s.db.Query(r.Context(), `
		SELECT u.email, u.created_at, coalesce(u.herkunft, '{}'::jsonb),
		       EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id)
		FROM users u
		WHERE u.created_at IS NOT NULL
		ORDER BY u.created_at DESC
		LIMIT 500`)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()
	nutzer := []herkunftNutzer{}
	gruppen := map[[3]string]*herkunftGruppe{}
	var reihenfolge [][3]string
	for rows.Next() {
		var n herkunftNutzer
		if err := rows.Scan(&n.Email, &n.Seit, &n.Herkunft, &n.HatFirma); err != nil {
			writeErr(w, err)
			return
		}
		nutzer = append(nutzer, n)
		key := [3]string{n.Herkunft["source"], n.Herkunft["campaign"], n.Herkunft["content"]}
		g := gruppen[key]
		if g == nil {
			g = &herkunftGruppe{Quelle: key[0], Kampagne: key[1], Inhalt: key[2]}
			gruppen[key] = g
			reihenfolge = append(reihenfolge, key)
		}
		g.Nutzer++
		if n.HatFirma {
			g.MitFirma++
		}
	}
	if err := rows.Err(); err != nil {
		writeErr(w, err)
		return
	}
	liste := make([]herkunftGruppe, 0, len(reihenfolge))
	for _, k := range reihenfolge {
		liste = append(liste, *gruppen[k])
	}
	slices.SortStableFunc(liste, func(a, b herkunftGruppe) int { return b.Nutzer - a.Nutzer })
	writeJSON(w, 200, map[string]any{"gruppen": liste, "nutzer": nutzer})
}
