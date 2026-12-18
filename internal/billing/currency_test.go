package billing

import "testing"

func TestBetrag(t *testing.T) {
	for _, c := range []struct {
		eur  int64
		cur  string
		want int64
	}{
		{29000, "usd", 31900}, {29000, "gbp", 24900}, {29000, "jpy", 50000}, {2900, "usd", 3200},
		{2900, "jpy", 5000}, {49900, "usd", 54900}, {29000, "aed", 117900}, {29000, "cad", 43900},
	} {
		if got := Betrag(c.eur, c.cur); got != c.want {
			t.Errorf("Betrag(%d, %s) = %d, erwartet %d", c.eur, c.cur, got, c.want)
		}
	}
}
