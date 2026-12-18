package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stripe/stripe-go/v87"
	"github.com/stripe/stripe-go/v87/webhook"

	"github.com/costa-chown/secupipe-api/internal/billing"
)

// SetBilling aktiviert die Abrechnung über Stripe (nil = aus).
func (s *Server) SetBilling(b *billing.Billing) { s.billing = b }

type planState struct {
	Status         string     // free, active, past_due, canceled (trial: alte Testphase)
	TrialEndsAt    *time.Time // nur in der Testphase
	CustomerID     string
	SubscriptionID string
	Modules        []string
	Name           string
	Internal       bool       // eigene Firma: keine Limits, keine Abrechnung
	Enterprise     bool       // individuell vereinbart, von uns gesetzt
	Installation   *time.Time // Startpaket bezahlt
	TeamBis        *time.Time // im Startpaket enthaltene Team-Monate laufen bis dahin
}

func (s *Server) plan(ctx context.Context, tenantID string) (planState, error) {
	var p planState
	var cust, sub *string
	err := s.db.QueryRow(ctx, `SELECT plan_status, trial_ends_at, stripe_customer_id, stripe_subscription_id, modules, name, enterprise, installation_gebucht, team_bis
		FROM tenants WHERE id = $1`, tenantID).Scan(&p.Status, &p.TrialEndsAt, &cust, &sub, &p.Modules, &p.Name, &p.Enterprise, &p.Installation, &p.TeamBis)
	if cust != nil {
		p.CustomerID = *cust
	}
	if sub != nil {
		p.SubscriptionID = *sub
	}
	p.Internal = s.cfg.SelfHosted || slices.Contains(s.cfg.InternalTenants, tenantID)
	return p, err
}

// writable sagt, ob die Firma Änderungen vornehmen darf (Testphase läuft oder Abo aktiv).
func (p planState) writable(now time.Time) bool {
	switch p.Status {
	case "active", "past_due", "free", "canceled": // past_due: Stripe versucht noch einzuziehen; free und canceled mit Limits
		return true
	case "trial":
		return p.TrialEndsAt == nil || now.Before(*p.TrialEndsAt)
	}
	return false
}

// requirePlan sperrt Änderungen, wenn die Testphase vorbei und kein Abo aktiv ist. Lesen bleibt erlaubt.
func (s *Server) requirePlan(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			p, err := s.plan(r.Context(), sess(r.Context()).TenantID)
			if err != nil {
				writeErr(w, err)
				return
			}
			if !p.writable(time.Now()) {
				writeErr(w, &HTTPError{402, "Die Testphase ist abgelaufen. Bitte ein Abo abschließen, um weiterzuarbeiten."})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// getBilling zeigt Status, Testphase und Monatspreis der Firma.
func (s *Server) getBilling(w http.ResponseWriter, r *http.Request) {
	p, err := s.plan(r.Context(), sess(r.Context()).TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	seats, err := s.seats(r.Context(), sess(r.Context()).TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.nutzung(r.Context(), sess(r.Context()).TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	type pos struct {
		Key       string `json:"key"`
		Label     string `json:"label"`
		Cents     int64  `json:"cents"`     // Summe der Position
		UnitCents int64  `json:"unitCents"` // Preis je Einheit
		Menge     int64  `json:"menge"`
	}
	var items []pos
	var total int64
	for _, it := range billing.ItemsFor(p.Modules) {
		q := it.Quantity(seats)
		items = append(items, pos{it.Key, it.Label, it.Cents * q, it.Cents, q})
		total += it.Cents * q
	}
	writeJSON(w, 200, map[string]any{
		"status":            p.Status,
		"trialEndsAt":       p.TrialEndsAt,
		"writable":          p.writable(time.Now()),
		"hasSubscription":   p.SubscriptionID != "",
		"stripe":            s.billing != nil,
		"items":             items,
		"totalCents":        total,
		"seats":             seats,
		"plan":              p.name(),
		"pruefung":          s.scanEvery(p).Minutes(), // Abstand der Neuprüfung in Minuten; 0 = aus
		"installation":      p.Installation,           // Zeitpunkt der Zahlung des Installationspakets
		"installationCents": billing.InstallationCents,
		"teamBis":           p.TeamBis, // enthaltene Team-Monate aus dem Startpaket
		"intern":            p.Internal,
		"nutzung":           n,
		"limits":            map[string]int{"projekte": freeProjekte, "pipelines": freePipelines, "benutzer": freeBenutzer},
	})
}

func (s *Server) checkout(w http.ResponseWriter, r *http.Request) {
	if s.billing == nil {
		writeErr(w, &HTTPError{503, "Zahlung ist noch nicht eingerichtet (Stripe-Schlüssel fehlt)"})
		return
	}
	se := sess(r.Context())
	p, err := s.plan(r.Context(), se.TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	if p.SubscriptionID != "" && p.Status != "canceled" {
		writeErr(w, &HTTPError{409, "Es gibt bereits ein Abo. Änderungen bitte über »Abo verwalten«."})
		return
	}
	var email string
	s.db.QueryRow(r.Context(), `SELECT email FROM users WHERE id = $1`, se.UserID).Scan(&email)
	seats, err := s.seats(r.Context(), se.TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	var trialEnd int64
	if p.Status == "trial" && p.TrialEndsAt != nil && time.Until(*p.TrialEndsAt) > 48*time.Hour {
		trialEnd = p.TrialEndsAt.Unix() // alte Testphase bleibt erhalten, abgebucht wird erst danach
	}
	if p.TeamBis != nil && time.Until(*p.TeamBis) > 48*time.Hour {
		trialEnd = p.TeamBis.Unix() // enthaltene Team-Monate aus dem Startpaket: abgebucht wird erst danach
	}
	url, cust, err := s.billing.Checkout(r.Context(), billing.CheckoutParams{
		TenantID: se.TenantID, TenantName: p.Name, Email: email, CustomerID: p.CustomerID, Modules: p.Modules, Seats: seats, TrialEndUnix: trialEnd,
	})
	if cust != "" && cust != p.CustomerID {
		s.db.Exec(r.Context(), `UPDATE tenants SET stripe_customer_id = $2 WHERE id = $1`, se.TenantID, cust)
	}
	if err != nil {
		slog.Error("stripe checkout", "err", err)
		writeErr(w, &HTTPError{502, "Stripe ist gerade nicht erreichbar"})
		return
	}
	writeJSON(w, 200, map[string]string{"url": url})
}

// installation startet die Zahlung des einmaligen Installationspakets (auch im Plan Free).
func (s *Server) installation(w http.ResponseWriter, r *http.Request) {
	if s.billing == nil {
		writeErr(w, &HTTPError{503, "Zahlung ist noch nicht eingerichtet (Stripe-Schlüssel fehlt)"})
		return
	}
	se := sess(r.Context())
	p, err := s.plan(r.Context(), se.TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	var email string
	s.db.QueryRow(r.Context(), `SELECT email FROM users WHERE id = $1`, se.UserID).Scan(&email)
	url, cust, err := s.billing.InstallationCheckout(r.Context(), billing.CheckoutParams{
		TenantID: se.TenantID, TenantName: p.Name, Email: email, CustomerID: p.CustomerID,
	})
	if cust != "" && cust != p.CustomerID {
		s.db.Exec(r.Context(), `UPDATE tenants SET stripe_customer_id = $2 WHERE id = $1`, se.TenantID, cust)
	}
	if err != nil {
		slog.Error("stripe installation", "err", err)
		writeErr(w, &HTTPError{502, "Stripe ist gerade nicht erreichbar"})
		return
	}
	writeJSON(w, 200, map[string]string{"url": url})
}

func (s *Server) portal(w http.ResponseWriter, r *http.Request) {
	if s.billing == nil {
		writeErr(w, &HTTPError{503, "Zahlung ist noch nicht eingerichtet (Stripe-Schlüssel fehlt)"})
		return
	}
	p, err := s.plan(r.Context(), sess(r.Context()).TenantID)
	if err != nil {
		writeErr(w, err)
		return
	}
	if p.CustomerID == "" {
		writeErr(w, &HTTPError{409, "Noch kein Abo abgeschlossen"})
		return
	}
	url, err := s.billing.Portal(r.Context(), p.CustomerID)
	if err != nil {
		slog.Error("stripe portal", "err", err)
		writeErr(w, &HTTPError{502, "Stripe ist gerade nicht erreichbar"})
		return
	}
	writeJSON(w, 200, map[string]string{"url": url})
}

// seats zählt die zahlenden Benutzer einer Firma: Administratoren und Mitglieder, keine Prüfer.
func (s *Server) seats(ctx context.Context, tenantID string) (int64, error) {
	var n int64
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM memberships WHERE tenant_id::text = $1 AND rolle IN ('admin', 'mitglied')`, tenantID).Scan(&n)
	return n, err
}

// syncSubscription überträgt geänderte Module und Benutzerzahl auf das laufende Abo (anteilige Abrechnung).
func (s *Server) syncSubscription(ctx context.Context, tenantID string) {
	if s.billing == nil {
		return
	}
	p, err := s.plan(ctx, tenantID)
	if err != nil || p.SubscriptionID == "" || p.Status == "canceled" {
		return
	}
	seats, err := s.seats(ctx, tenantID)
	if err != nil {
		slog.Error("stripe sync: benutzer zählen", "tenant", tenantID, "err", err)
		return
	}
	if err := s.billing.Sync(ctx, p.SubscriptionID, p.Modules, seats); err != nil {
		slog.Error("stripe sync", "tenant", tenantID, "err", err)
	}
}

// stripeWebhook verarbeitet Ereignisse von Stripe. Die Signatur wird immer geprüft.
func (s *Server) stripeWebhook(w http.ResponseWriter, r *http.Request) {
	if s.cfg.StripeWebhookSecret == "" {
		writeErr(w, &HTTPError{503, "Webhook nicht eingerichtet"})
		return
	}
	payload, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, &HTTPError{400, "ungültiger Body"})
		return
	}
	ev, err := webhook.ConstructEventWithOptions(payload, r.Header.Get("Stripe-Signature"), s.cfg.StripeWebhookSecret,
		webhook.ConstructEventOptions{IgnoreAPIVersionMismatch: true})
	if err != nil {
		writeErr(w, &HTTPError{400, "Signatur ungültig"})
		return
	}
	if err := s.handleStripeEvent(r.Context(), ev); err != nil {
		slog.Error("stripe webhook", "type", ev.Type, "err", err)
		writeErr(w, err)
		return
	}
	w.WriteHeader(200)
}

func (s *Server) handleStripeEvent(ctx context.Context, ev stripe.Event) error {
	switch ev.Type {
	case "checkout.session.completed":
		var cs stripe.CheckoutSession
		if err := json.Unmarshal(ev.Data.Raw, &cs); err != nil {
			return err
		}
		tenant := cs.Metadata["tenant_id"]
		if tenant != "" && cs.Metadata["kind"] == billing.InstallationKind {
			if cs.PaymentStatus != stripe.CheckoutSessionPaymentStatusPaid {
				return nil
			}
			return s.installationPaid(ctx, tenant)
		}
		if tenant == "" || cs.Subscription == nil {
			return nil
		}
		cust := ""
		if cs.Customer != nil {
			cust = cs.Customer.ID
		}
		return s.setPlan(ctx, tenant, "active", cust, cs.Subscription.ID, "hat ein Abo abgeschlossen")
	case "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted":
		var sub stripe.Subscription
		if err := json.Unmarshal(ev.Data.Raw, &sub); err != nil {
			return err
		}
		tenant := sub.Metadata["tenant_id"]
		if tenant == "" {
			return nil
		}
		status := map[stripe.SubscriptionStatus]string{
			stripe.SubscriptionStatusActive: "active", stripe.SubscriptionStatusTrialing: "active",
			stripe.SubscriptionStatusPastDue: "past_due", stripe.SubscriptionStatusUnpaid: "past_due",
			stripe.SubscriptionStatusCanceled: "canceled", stripe.SubscriptionStatusIncompleteExpired: "canceled",
		}[sub.Status]
		if ev.Type == "customer.subscription.deleted" {
			status = "canceled"
		}
		if status == "" {
			return nil // incomplete, paused: Zustand nicht ändern
		}
		cust := ""
		if sub.Customer != nil {
			cust = sub.Customer.ID
		}
		return s.setPlan(ctx, tenant, status, cust, sub.ID, "hat den Abo-Status geändert auf")
	}
	return nil
}

// installationPaid vermerkt das bezahlte Installationspaket und schreibt es ins Protokoll.
func (s *Server) installationPaid(ctx context.Context, tenant string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE tenants SET installation_gebucht = now(), team_bis = now() + make_interval(months => $2)
			WHERE id::text = $1 AND installation_gebucht IS NULL`, tenant, billing.TeamMonate)
		if err != nil || tag.RowsAffected() == 0 {
			return err // schon vermerkt (Stripe wiederholt Events) oder Firma unbekannt
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, art) VALUES ($1::uuid, 'Stripe', 'hat bezahlt:', 'Startpaket (bis zu fünf Pipelines, drei Monate Team)', 'system')`, tenant)
		return err
	})
}

func (s *Server) setPlan(ctx context.Context, tenant, status, customer, subscription, aktion string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var before string
		err := tx.QueryRow(ctx, `SELECT plan_status FROM tenants WHERE id::text = $1 FOR UPDATE`, tenant).Scan(&before)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // Firma gelöscht oder fremdes Event
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET plan_status = $2,
				stripe_customer_id = coalesce(nullif($3, ''), stripe_customer_id),
				stripe_subscription_id = coalesce(nullif($4, ''), stripe_subscription_id)
			WHERE id::text = $1`, tenant, status, customer, subscription); err != nil {
			return err
		}
		if before == status {
			return nil
		}
		label := map[string]string{"active": "Abo aktiv", "past_due": "Zahlung offen", "canceled": "Abo beendet", "trial": "Testphase", "free": "Free"}[status]
		_, err = tx.Exec(ctx, `INSERT INTO audit (tenant_id, wer, aktion, objekt, art) VALUES ($1::uuid, 'Stripe', $2, $3, 'system')`, tenant, aktion, label)
		return err
	})
}
