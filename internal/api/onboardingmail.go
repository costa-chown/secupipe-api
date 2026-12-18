package api

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// OnboardingReminders schreibt einmalig die Administratoren neuer Firmen an, die 24 Stunden nach dem
// Anlegen noch keine SBOM haben. Firmen, die älter als sieben Tage sind, bekommen keine Mail mehr.
func (s *Server) OnboardingReminders(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		s.sendOnboardingReminders(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) sendOnboardingReminders(ctx context.Context) {
	if s.mailer == nil {
		return
	}
	// Erst markieren, dann senden: so geht auch bei mehreren Instanzen höchstens eine Mail raus.
	rows, err := s.db.Query(ctx, `
		UPDATE tenants t SET erinnerung_gesendet = now()
		WHERE t.erinnerung_gesendet IS NULL
		  AND t.created_at < now() - interval '24 hours'
		  AND t.created_at > now() - interval '7 days'
		  AND NOT EXISTS (SELECT 1 FROM sboms b WHERE b.tenant_id = t.id)
		RETURNING t.id, t.name`)
	if err != nil {
		slog.Warn("erinnerung", "err", err)
		return
	}
	type firma struct{ id, name string }
	var due []firma
	for rows.Next() {
		var f firma
		if err := rows.Scan(&f.id, &f.name); err == nil {
			due = append(due, f)
		}
	}
	rows.Close()
	for _, f := range due {
		var names, emails []string
		r, err := s.db.Query(ctx, `
			SELECT u.name, u.email FROM memberships m JOIN users u ON u.id = m.user_id
			WHERE m.tenant_id = $1 AND m.rolle = 'admin' AND u.email <> '' ORDER BY m.created_at`, f.id)
		if err != nil {
			slog.Warn("erinnerung", "firma", f.id, "err", err)
			continue
		}
		for r.Next() {
			var n, e string
			if r.Scan(&n, &e) == nil {
				names, emails = append(names, n), append(emails, e)
			}
		}
		r.Close()
		if len(emails) == 0 {
			continue
		}
		subject, body := onboardingReminder(f.name, firstName(names[0]), strings.TrimRight(s.cfg.AppURL, "/"))
		if err := s.mailer.Send(ctx, emails, subject, body); err != nil {
			slog.Warn("erinnerung senden", "firma", f.id, "err", err)
			continue
		}
		slog.Info("erinnerung gesendet", "firma", f.id, "empfaenger", len(emails))
	}
}

func firstName(name string) string {
	n, _, _ := strings.Cut(strings.TrimSpace(name), " ")
	return n
}

// onboardingReminder liefert Betreff und Text der Erinnerung, deutsch mit englischer Fassung darunter.
func onboardingReminder(firma, vorname, app string) (string, string) {
	gruss, hi := "Hallo,", "Hi,"
	if vorname != "" {
		gruss, hi = "Hallo "+vorname+",", "Hi "+vorname+","
	}
	subject := "Secupipe: nächster Schritt für " + firma
	body := fmt.Sprintf(`%s

du hast gestern %s bei Secupipe angelegt. Damit Secupipe Schwachstellen, CRA-Status und Fix-PRs zeigen kann, fehlt noch die erste SBOM.

So geht es in 5 Minuten:
1. Pipeline verbinden: Token erzeugen und den fertigen Schritt für GitHub Actions, GitLab CI, Jenkins oder Azure DevOps kopieren.
   %s/pipelines
2. Oder eine CycloneDX- oder SPDX-Datei von Hand hochladen:
   %s/sboms?hochladen=1

Lieber einrichten lassen? Antworte einfach auf diese Mail. Mit dem Startpaket binden wir bis zu 5 Pipelines für dich an, drei Monate Team inklusive.

Viele Grüße
Konstantin Kauz, Secupipe

Diese Erinnerung kommt nur einmal.

---

%s

yesterday you created %s on Secupipe. To show vulnerabilities, CRA status and fix PRs, Secupipe still needs the first SBOM.

Connect a pipeline: %s/pipelines
Or upload a CycloneDX or SPDX file: %s/sboms?hochladen=1

Prefer us to set it up? Just reply to this email.

Best regards
Konstantin Kauz, Secupipe

This reminder is sent only once.
`, gruss, firma, app, app, hi, firma, app, app)
	return subject, body
}
