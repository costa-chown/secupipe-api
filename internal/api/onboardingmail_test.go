package api

import (
	"context"
	"strings"
	"testing"

	"github.com/costa-chown/secupipe-api/internal/config"
)

func TestOnboardingReminderText(t *testing.T) {
	subject, body := onboardingReminder("Atikon", "Georg", "https://app.example")
	if subject != "Secupipe: nächster Schritt für Atikon" {
		t.Fatalf("Betreff: %q", subject)
	}
	for _, want := range []string{"Hallo Georg,", "Hi Georg,", "https://app.example/pipelines", "https://app.example/sboms?hochladen=1", "nur einmal"} {
		if !strings.Contains(body, want) {
			t.Errorf("Text ohne %q", want)
		}
	}
	if _, b := onboardingReminder("X", "", "https://app.example"); !strings.HasPrefix(b, "Hallo,") {
		t.Errorf("ohne Vornamen: %q", b[:20])
	}
}

func TestOnboardingReminders(t *testing.T) {
	newTestServer(t) // Datenbank migrieren
	ctx := context.Background()
	s := New(config.Config{AppURL: "https://app.example"}, testDB)
	mails := &fakeMails{ch: make(chan struct{}, 10)}
	s.SetMailer(mails)

	// alt genug ohne SBOM: bekommt die Mail; zu neu, zu alt und schon erinnert: nicht
	setup := []struct {
		id, user, alter string
		erinnert        bool
	}{
		{"00000000-0000-0000-0000-0000000e0001", "user_test_rem_1", "25 hours", false},
		{"00000000-0000-0000-0000-0000000e0002", "user_test_rem_2", "2 hours", false},
		{"00000000-0000-0000-0000-0000000e0003", "user_test_rem_3", "8 days", false},
		{"00000000-0000-0000-0000-0000000e0004", "user_test_rem_4", "30 hours", true},
	}
	t.Cleanup(func() {
		for _, x := range setup {
			testDB.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, x.id)
			testDB.Exec(ctx, `DELETE FROM users WHERE id = $1`, x.user)
		}
	})
	for _, x := range setup {
		if _, err := testDB.Exec(ctx, `INSERT INTO tenants (id, name, kurz, rolle, created_by, created_at, erinnerung_gesendet)
			VALUES ($1, 'Firma '||$2, 'FX', 'Hersteller', $2, now() - $3::interval, CASE WHEN $4 THEN now() END)`, x.id, x.user, x.alter, x.erinnert); err != nil {
			t.Fatal(err)
		}
		testDB.Exec(ctx, `INSERT INTO users (id, name, email) VALUES ($1, 'Georg Steinbacher', $1||'@example.com')`, x.user)
		testDB.Exec(ctx, `INSERT INTO memberships (user_id, tenant_id, rolle) VALUES ($1, $2, 'admin')`, x.user, x.id)
	}

	s.sendOnboardingReminders(ctx)
	m := mails.wait(t)
	if len(m.to) != 1 || m.to[0] != "user_test_rem_1@example.com" || !strings.Contains(m.subject, "Firma user_test_rem_1") || !strings.Contains(m.body, "Hallo Georg,") {
		t.Fatalf("falsche Mail: %+v", m)
	}
	if n := mails.count(); n != 0 {
		t.Fatalf("%d Mails zu viel", n)
	}
	// zweiter Lauf: nichts mehr
	s.sendOnboardingReminders(ctx)
	if n := mails.count(); n != 0 {
		t.Fatalf("Erinnerung doppelt verschickt")
	}
}
