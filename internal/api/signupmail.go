package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"
)

type mailSender interface {
	Send(ctx context.Context, to []string, subject, body string) error
}

// SetMailer ersetzt den Mailversand (Tests).
func (s *Server) SetMailer(m mailSender) { s.mailer, s.notifier.Mail = m, m }

// notifySignup schickt uns eine Mail, wenn sich jemand zum ersten Mal anmeldet (im Hintergrund, Fehler nur im Log).
func (s *Server) notifySignup(name, email string, utm url.Values) {
	if s.mailer == nil {
		return
	}
	herkunft := "unbekannt (keine UTM-Parameter)"
	if len(utm) > 0 {
		var parts []string
		for _, k := range utmKeys {
			if v := utm.Get(k); v != "" {
				parts = append(parts, k[len("utm_"):]+"="+v)
			}
		}
		herkunft = strings.Join(parts, ", ")
	}
	if name == "" {
		name = "(ohne Namen)"
	}
	app := strings.TrimRight(s.cfg.AppURL, "/")
	subject := "Neuer Secupipe-Nutzer: " + email
	body := fmt.Sprintf(`Neue Registrierung bei Secupipe

Name:     %s
E-Mail:   %s
Zeit:     %s
Herkunft: %s

%s
`, name, email, time.Now().In(berlin).Format("02.01.2006 15:04 MST"), herkunft, app)
	to := s.cfg.SignupNotifyTo
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.mailer.Send(ctx, to, subject, body); err != nil {
			slog.Warn("mail neuer nutzer", "err", err)
		}
	}()
}
