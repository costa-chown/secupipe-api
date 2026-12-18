// Package notify verschickt Alarme über neue Schwachstellen an Chat-Dienste und Webhooks
// und legt Tickets in Jira an. Alle Ziele gibt der Kunde selbst an; ausgehende Verbindungen
// gehen deshalb nur an öffentliche Adressen über https (Schutz vor SSRF).
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Arten von Kanälen.
const (
	Slack      = "slack"
	Teams      = "teams"
	Mattermost = "mattermost"
	Discord    = "discord"
	Matrix     = "matrix"
	Telegram   = "telegram"
	Webhook    = "webhook"
	Email      = "email"
)

// Arten listet die unterstützten Kanäle.
var Arten = []string{Slack, Teams, Mattermost, Discord, Matrix, Telegram, Webhook, Email}

// Channel ist ein Benachrichtigungsziel einer Firma.
type Channel struct {
	Art       string
	Ziel      string // Webhook-URL; bei Matrix die Homeserver-URL, bei E-Mail die Adresse
	Geheimnis string // Matrix-Zugriffstoken, Telegram-Bot-Token oder Signaturschlüssel des Webhooks
	Chat      string // Matrix-Raum-ID oder Telegram-Chat-ID
}

// Item ist eine neu gefundene Schwachstelle.
type Item struct {
	ID         string   `json:"id"`
	CVE        string   `json:"cve"`
	Titel      string   `json:"titel"`
	Schwere    string   `json:"schwere"`
	Komponente string   `json:"komponente"`
	Version    string   `json:"version"`
	Fix        string   `json:"fix,omitempty"`
	KEV        bool     `json:"kev"`
	EPSS       *float64 `json:"epss,omitempty"`
	Link       string   `json:"link"`
}

// Message ist ein Alarm über neue Schwachstellen in einem Artefakt.
type Message struct {
	Firma    string `json:"firma"`
	Artefakt string `json:"artefakt"` // Asset und Version
	Link     string `json:"link"`     // SBOM in der App
	Items    []Item `json:"befunde"`
	Test     bool   `json:"test,omitempty"`
	// Info: Rückmeldung nach einer Prüfung ohne (gemeldete) neue Befunde; Offen zählt offene Befunde je Schwere
	Info  bool           `json:"info,omitempty"`
	Offen map[string]int `json:"offen,omitempty"`
	// Tagesbericht: Zusammenfassung der letzten 24 Stunden
	Bericht *Tagesbericht `json:"tagesbericht,omitempty"`
}

// Tagesbericht fasst die Pipeline-Läufe und Befunde der letzten 24 Stunden zusammen.
type Tagesbericht struct {
	Laeufe       int      `json:"laeufe"`       // hochgeladene SBOMs (Pipeline-Läufe und Uploads)
	Gruen        int      `json:"gruen"`        // davon ohne offene Befunde
	Neu          int      `json:"neu"`          // neue Befunde
	Ueberfaellig int      `json:"ueberfaellig"` // offene Befunde mit abgelaufener Frist
	Probleme     []string `json:"probleme"`     // Artefakte mit offenen Befunden
}

// Gruen sagt, ob keine offenen Befunde vorliegen.
func (m Message) Gruen() bool {
	for _, n := range m.Offen {
		if n > 0 {
			return false
		}
	}
	return true
}

func offenText(o map[string]int) string {
	var parts []string
	for _, k := range []string{"kritisch", "hoch", "mittel", "niedrig"} {
		if o[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", o[k], k))
		}
	}
	return strings.Join(parts, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// lines sind die Zeilen unter der Überschrift: neue Befunde oder die Zusammenfassung des Tagesberichts.
func lines(m Message) []string {
	if b := m.Bericht; b != nil {
		out := []string{fmt.Sprintf("Neue Schwachstellen: %d", b.Neu)}
		if o := offenText(m.Offen); o != "" {
			out = append(out, "Offen gesamt: "+o)
		} else {
			out = append(out, "Offen gesamt: keine")
		}
		if b.Ueberfaellig > 0 {
			out = append(out, fmt.Sprintf("Frist überschritten: %d", b.Ueberfaellig))
		}
		for i, p := range b.Probleme {
			if i == 5 {
				out = append(out, fmt.Sprintf("… und %d weitere Artefakte", len(b.Probleme)-5))
				break
			}
			out = append(out, "Nicht grün: "+p)
		}
		return out
	}
	var out []string
	for i, it := range m.Items {
		if i == maxItems {
			out = append(out, fmt.Sprintf("… und %d weitere", len(m.Items)-maxItems))
			break
		}
		out = append(out, itemLine(it))
	}
	return out
}

// Sender verschickt Nachrichten. AllowPrivate erlaubt Ziele im eigenen Netz (nur für Tests).
type Sender struct {
	HTTP         *http.Client
	AllowPrivate bool
	// Mail verschickt E-Mails für Kanäle der Art »email«; nil = E-Mail nicht eingerichtet.
	Mail Mailer
}

// Mailer verschickt eine Textmail.
type Mailer interface {
	Send(ctx context.Context, to []string, subject, body string) error
}

// New liefert einen Sender mit SSRF-Schutz: nur öffentliche IP-Adressen, keine Weiterleitungen.
func New(allowPrivate bool) *Sender {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if !allowPrivate {
		d.Control = func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || !public(ip) {
				return fmt.Errorf("Ziel %s ist keine öffentliche Adresse", host)
			}
			return nil
		}
	}
	tr := &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, Proxy: nil}
	return &Sender{
		AllowPrivate: allowPrivate,
		HTTP: &http.Client{Transport: tr, Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

func public(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	// Carrier-Grade-NAT 100.64.0.0/10
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return false
	}
	return true
}

// CheckURL prüft eine vom Kunden angegebene Adresse: absolut, https (im Testbetrieb auch http), ohne Zugangsdaten.
func (s *Sender) CheckURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(s.AllowPrivate && u.Scheme == "http")) {
		return "", errors.New("Bitte eine vollständige https-Adresse angeben.")
	}
	if len(raw) > 2000 {
		return "", errors.New("Die Adresse ist zu lang.")
	}
	return u.String(), nil
}

// Send verschickt eine Nachricht über den Kanal.
func (s *Sender) Send(ctx context.Context, ch Channel, m Message) error {
	switch ch.Art {
	case Email:
		if s.Mail == nil {
			return errors.New("E-Mail-Versand ist nicht eingerichtet")
		}
		return s.Mail.Send(ctx, []string{ch.Ziel}, truncate(headline(m), 200), mailText(m))
	case Slack, Mattermost:
		return s.post(ctx, ch.Ziel, map[string]any{"text": markdown(m, "*")}, nil)
	case Discord:
		return s.post(ctx, ch.Ziel, map[string]any{"content": truncate(markdown(m, "**"), 1900)}, nil)
	case Teams:
		return s.post(ctx, ch.Ziel, teamsCard(m), nil)
	case Telegram:
		if ch.Geheimnis == "" || ch.Chat == "" {
			return errors.New("Bot-Token und Chat-ID fehlen")
		}
		return s.post(ctx, "https://api.telegram.org/bot"+url.PathEscape(ch.Geheimnis)+"/sendMessage",
			map[string]any{"chat_id": ch.Chat, "text": truncate(htmlText(m), 4000), "parse_mode": "HTML", "disable_web_page_preview": true}, nil)
	case Matrix:
		if ch.Geheimnis == "" || ch.Chat == "" {
			return errors.New("Zugriffstoken und Raum-ID fehlen")
		}
		txn := fmt.Sprintf("secupipe-%d", time.Now().UnixNano())
		u := strings.TrimRight(ch.Ziel, "/") + "/_matrix/client/v3/rooms/" + url.PathEscape(ch.Chat) + "/send/m.room.message/" + txn
		return s.do(ctx, http.MethodPut, u, map[string]any{
			"msgtype": "m.text", "body": markdown(m, ""), "format": "org.matrix.custom.html", "formatted_body": htmlText(m),
		}, map[string]string{"Authorization": "Bearer " + ch.Geheimnis})
	case Webhook:
		body, _ := json.Marshal(map[string]any{"ereignis": eventName(m), "zeit": time.Now().UTC().Format(time.RFC3339), "daten": m})
		h := map[string]string{}
		if ch.Geheimnis != "" {
			mac := hmac.New(sha256.New, []byte(ch.Geheimnis))
			mac.Write(body)
			h["X-Secupipe-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		return s.do(ctx, http.MethodPost, ch.Ziel, json.RawMessage(body), h)
	}
	return fmt.Errorf("unbekannte Kanalart %q", ch.Art)
}

func eventName(m Message) string {
	if m.Test {
		return "test"
	}
	if m.Bericht != nil {
		return "tagesbericht"
	}
	if m.Info {
		return "geprueft"
	}
	return "neue_schwachstellen"
}

func (s *Sender) post(ctx context.Context, u string, body any, h map[string]string) error {
	return s.do(ctx, http.MethodPost, u, body, h)
}

func (s *Sender) do(ctx context.Context, method, u string, body any, h map[string]string) error {
	if _, err := s.CheckURL(u); err != nil {
		return err
	}
	var buf []byte
	if raw, ok := body.(json.RawMessage); ok {
		buf = raw
	} else {
		buf, _ = json.Marshal(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Secupipe-Alerts/1.0")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	res, err := s.HTTP.Do(req)
	if err != nil {
		return errors.New(netError(err, u))
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		return fmt.Errorf("Ziel antwortet mit %d: %s", res.StatusCode, strings.TrimSpace(scrub(string(msg), u)))
	}
	return nil
}

// netError macht aus Verbindungsfehlern eine kurze, verständliche Meldung ohne die (geheime) Adresse.
func netError(err error, u string) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "keine öffentliche Adresse"):
		return msg[strings.Index(msg, "Ziel "):]
	case strings.Contains(msg, "no such host"):
		return "Adresse nicht gefunden (DNS)"
	case strings.Contains(msg, "Client.Timeout") || strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "i/o timeout"):
		return "Ziel antwortet nicht (Zeitüberschreitung)"
	case strings.Contains(msg, "connection refused"):
		return "Ziel lehnt die Verbindung ab"
	case strings.Contains(msg, "certificate"):
		return "TLS-Zertifikat des Ziels ist ungültig"
	}
	return scrub(msg, u)
}

// scrub entfernt die Zieladresse aus Fehlermeldungen; sie enthält oft ein Geheimnis (Webhook-Token).
func scrub(msg, u string) string {
	msg = strings.ReplaceAll(msg, u, "…")
	if p, err := url.Parse(u); err == nil && p.Path != "" {
		msg = strings.ReplaceAll(msg, p.Path, "/…")
	}
	return msg
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

var schwereLabel = map[string]string{"kritisch": "kritisch", "hoch": "hoch", "mittel": "mittel", "niedrig": "niedrig"}

func headline(m Message) string {
	if m.Test {
		return "Secupipe: Testnachricht – dieser Kanal ist richtig eingerichtet."
	}
	if b := m.Bericht; b != nil {
		switch {
		case b.Laeufe == 0:
			return "Tagesbericht: keine Pipeline-Läufe in den letzten 24 Stunden"
		case b.Gruen == b.Laeufe:
			return fmt.Sprintf("✅ Tagesbericht: %d %s in 24 Stunden, alle grün", b.Laeufe, plural(b.Laeufe, "Pipeline-Lauf", "Pipeline-Läufe"))
		}
		return fmt.Sprintf("Tagesbericht: %d %s in 24 Stunden, %d grün, %d mit offenen Schwachstellen", b.Laeufe, plural(b.Laeufe, "Pipeline-Lauf", "Pipeline-Läufe"), b.Gruen, b.Laeufe-b.Gruen)
	}
	if m.Info {
		if m.Gruen() {
			return fmt.Sprintf("✅ Alles grün: %s geprüft, keine offenen Schwachstellen", m.Artefakt)
		}
		return fmt.Sprintf("%s geprüft: keine neuen Schwachstellen, offen: %s", m.Artefakt, offenText(m.Offen))
	}
	if len(m.Items) == 1 {
		return fmt.Sprintf("Neue Schwachstelle in %s", m.Artefakt)
	}
	return fmt.Sprintf("%d neue Schwachstellen in %s", len(m.Items), m.Artefakt)
}

func itemLine(it Item) string {
	s := fmt.Sprintf("%s (%s) in %s %s", it.CVE, schwereLabel[it.Schwere], it.Komponente, it.Version)
	if it.KEV {
		s += " · aktiv ausgenutzt (CISA KEV)"
	}
	if it.Fix != "" {
		s += " · behoben in " + it.Fix
	}
	return s
}

const maxItems = 10

// markdown für Slack/Mattermost/Discord; bold ist das Fett-Zeichen des Dienstes.
func markdown(m Message, bold string) string {
	var b strings.Builder
	b.WriteString(bold + headline(m) + bold)
	if m.Firma != "" {
		b.WriteString(" · " + m.Firma)
	}
	for _, l := range lines(m) {
		b.WriteString("\n• " + l)
	}
	if m.Link != "" {
		b.WriteString("\nIn Secupipe ansehen: " + m.Link)
	}
	return b.String()
}

// mailText ist der Text einer Alarm-Mail.
func mailText(m Message) string {
	var b strings.Builder
	b.WriteString(headline(m) + "\n")
	if m.Firma != "" {
		b.WriteString(m.Firma + "\n")
	}
	for _, l := range lines(m) {
		b.WriteString("\n- " + l)
	}
	if m.Link != "" {
		b.WriteString("\n\nIn Secupipe ansehen: " + m.Link)
	}
	b.WriteString("\n\n--\nDiese Mail kommt von einem Alarm-Kanal in Secupipe. Kanäle verwalten Sie unter Integrationen.")
	return b.String()
}

func htmlText(m Message) string {
	var b strings.Builder
	b.WriteString("<b>" + html.EscapeString(headline(m)) + "</b>")
	if m.Firma != "" {
		b.WriteString(" · " + html.EscapeString(m.Firma))
	}
	for _, l := range lines(m) {
		b.WriteString("\n• " + html.EscapeString(l))
	}
	if m.Link != "" {
		b.WriteString("\n<a href=\"" + html.EscapeString(m.Link) + "\">In Secupipe ansehen</a>")
	}
	return b.String()
}

// teamsCard ist eine Adaptive Card für Teams-Workflows („Post to a channel when a webhook request is received“).
func teamsCard(m Message) map[string]any {
	body := []any{map[string]any{"type": "TextBlock", "text": headline(m), "weight": "Bolder", "size": "Medium", "wrap": true}}
	if m.Firma != "" {
		body = append(body, map[string]any{"type": "TextBlock", "text": m.Firma, "isSubtle": true, "spacing": "None"})
	}
	for _, l := range lines(m) {
		body = append(body, map[string]any{"type": "TextBlock", "text": "• " + l, "wrap": true})
	}
	content := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
	if m.Link != "" {
		content["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "In Secupipe ansehen", "url": m.Link}}
	}
	return map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": content}}}
}

// Rang einer Schwere; höher ist schlimmer.
func Rang(schwere string) int {
	return map[string]int{"niedrig": 1, "mittel": 2, "hoch": 3, "kritisch": 4}[schwere]
}

// Sort ordnet Befunde für die Meldung: aktiv ausgenutzte zuerst, dann nach Schwere. Bei gleicher Schwere stehen
// Komponenten mit wenigen Befunden vorn, damit ein einzelner Dienst (nginx) nicht hinter hunderten Kernel-Lücken verschwindet.
func Sort(items []Item) {
	je := map[string]int{}
	for _, it := range items {
		je[it.Komponente]++
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if Rang(a.Schwere) != Rang(b.Schwere) {
			return Rang(a.Schwere) > Rang(b.Schwere)
		}
		return je[a.Komponente] < je[b.Komponente]
	})
}

// Filter behält die Befunde ab der Mindestschwere; aktiv ausgenutzte (KEV) immer.
func Filter(items []Item, min string) []Item {
	var out []Item
	for _, it := range items {
		if it.KEV || Rang(it.Schwere) >= Rang(min) {
			out = append(out, it)
		}
	}
	return out
}
