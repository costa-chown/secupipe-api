package billing

import "math"

// Feste Preise je Währung: Stripe Checkout zeigt Kundinnen und Kunden außerhalb des Euroraums den Preis
// in ihrer Währung (nach Standort). Die Beträge leiten sich vom Euro-Preis ab und sind auf runde Preise
// gerundet (…9 bzw. volle Hunderter/Tausender Yen); so bleiben sie stabil und unabhängig vom Tageskurs.
var Waehrungen = []string{"usd", "gbp", "chf", "jpy", "aed", "cad", "aud"}

// kurs je Euro, bewusst gerundet; ändern = neue Preise beim nächsten Start (bestehende Abos behalten ihren Preis).
var kurs = map[string]float64{"usd": 1.10, "gbp": 0.86, "chf": 0.95, "jpy": 170, "aed": 4.05, "cad": 1.52, "aud": 1.68}

// zeroDecimal sind Währungen ohne Nachkommastellen (Betrag in ganzen Einheiten).
var zeroDecimal = map[string]bool{"jpy": true}

// Betrag rechnet einen Euro-Betrag (Cent) in einen runden Preis der Währung um, in deren kleinster Einheit.
func Betrag(eurCents int64, cur string) int64 {
	x := float64(eurCents) / 100 * kurs[cur]
	if zeroDecimal[cur] {
		step := 100.0
		if x >= 10000 {
			step = 1000
		}
		return int64(math.Ceil(x/step) * step)
	}
	n := math.Round(x)
	if n >= 100 {
		// auf …9 enden lassen, höchstens 7 Einheiten über dem umgerechneten Betrag
		n = n - math.Mod(n, 10) + 9
		if n-x > 7 {
			n -= 10
		}
	} else {
		n = math.Ceil(x)
	}
	return int64(n) * 100
}

// currencyAmounts liefert alle Fremdwährungsbeträge zu einem Euro-Preis.
func currencyAmounts(eurCents int64) map[string]int64 {
	out := map[string]int64{}
	for _, c := range Waehrungen {
		out[c] = Betrag(eurCents, c)
	}
	return out
}
