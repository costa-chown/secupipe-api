// Package billing bildet das Preismodell von Secupipe in Stripe ab: Kern plus ein Preis pro Modul plus ein Preis
// je zahlendem Benutzer (Admins und Mitglieder; Prüfer sind kostenlos), monatlich in Euro, netto. Produkte und Preise legt die API beim Start selbst an (über Lookup-Keys).
package billing

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/stripe/stripe-go/v87"
)

// Item ist ein abrechenbarer Baustein.
type Item struct {
	Key     string // kern oder Modulname
	Label   string
	Cents   int64 // pro Monat, netto; bei PerSeat je Benutzer
	Detail  string
	PerSeat bool // Menge = Anzahl zahlender Benutzer
}

// Catalog ist die Preisliste. Der Kern ist immer Teil des Abos.
var Catalog = []Item{
	{"kern", "Secupipe Kern", 9900, "Schwachstellen, SBOMs, VEX, Policies, Anforderungen, Nachweise, Protokoll", false},
	{"produkte", "Modul Produkte & CRA", 9900, "Meldeassistent, Fristenuhr, technische Dokumentation", false},
	{"infrastruktur", "Modul Infrastruktur", 9900, "Rechenzentrum, Cloud, Kubernetes, Grundschutz, NIS2", false},
	{"kundenprojekte", "Modul Kundenprojekte", 7900, "Lieferpakete, vertragliche Meldefristen", false},
	{"lieferanten", "Modul Lieferanten", 5900, "Nachweise einfordern, Überwachung, DORA", false},
	{"ki", "KI-Assistenz", 4900, "Bewertungsvorschläge und Entwürfe", false},
	{"nutzer", "Benutzer", 900, "Je Administrator oder Mitglied; Prüfer mit Lesezugriff sind kostenlos", true},
}

// SeatKey ist der Baustein, der je Benutzer abgerechnet wird.
const SeatKey = "nutzer"

// ItemsFor liefert die Bausteine für eine Modulliste (Kern immer zuerst).
func ItemsFor(modules []string) []Item {
	var out []Item
	for _, it := range Catalog {
		if it.Key == "kern" || it.PerSeat || slices.Contains(modules, it.Key) {
			out = append(out, it)
		}
	}
	return out
}

// Quantity ist die Menge eines Bausteins im Abo: Benutzerzahl (mindestens 1) oder 1.
func (it Item) Quantity(seats int64) int64 {
	if it.PerSeat {
		return max(seats, 1)
	}
	return 1
}

func lookupKey(key string) string { return "secupipe_" + key + "_monthly" }

type Billing struct {
	sc            *stripe.Client
	webhookSecret string
	appURL        string
	prices        map[string]string // Baustein → Price-ID
	keyOf         map[string]string // Price-ID → Baustein
	portalConfig  string            // eigene Kundenportal-Konfiguration; das Stripe-Konto teilt sich Secupipe mit anderen Produkten
	installPrice  string            // Preis des Installationspakets (einmalig, mit Fremdwährungen)
}

// New verbindet sich mit Stripe und stellt sicher, dass es zu jedem Baustein Produkt und Preis gibt.
func New(ctx context.Context, secretKey, webhookSecret, appURL string) (*Billing, error) {
	b := &Billing{sc: stripe.NewClient(secretKey), webhookSecret: webhookSecret, appURL: strings.TrimRight(appURL, "/"),
		prices: map[string]string{}, keyOf: map[string]string{}}
	for _, it := range Catalog {
		id, err := b.ensurePrice(ctx, it)
		if err != nil {
			return nil, fmt.Errorf("Stripe-Preis %s: %w", it.Key, err)
		}
		b.prices[it.Key], b.keyOf[id] = id, it.Key
	}
	ip, err := b.ensurePriceFor(ctx, "secupipe_installation_once", InstallationCents, false, "Secupipe Startpaket",
		"Wir binden bis zu fünf Pipelines an (SBOM-Erzeugung, Upload, Freigabe-Gate) und stimmen die Einstellungen mit Ihnen ab. Drei Monate Team inklusive.", InstallationKind)
	if err != nil {
		return nil, fmt.Errorf("Stripe-Preis Installationspaket: %w", err)
	}
	b.installPrice = ip
	cfg, err := b.ensurePortal(ctx)
	if err != nil {
		return nil, fmt.Errorf("Stripe-Kundenportal: %w", err)
	}
	b.portalConfig = cfg
	slog.Info("Stripe bereit", "preise", len(b.prices), "portal", cfg)
	return b, nil
}

// ensurePortal sucht die Kundenportal-Konfiguration von Secupipe (Metadaten secupipe=1) oder legt sie an.
// Die Standard-Konfiguration des Kontos bleibt unberührt, sie gehört anderen Produkten.
func (b *Billing) ensurePortal(ctx context.Context) (string, error) {
	for c, err := range b.sc.V1BillingPortalConfigurations.List(ctx, &stripe.BillingPortalConfigurationListParams{Active: stripe.Bool(true)}).All(ctx) {
		if err != nil {
			return "", err
		}
		if c.Metadata["secupipe"] == "1" {
			return c.ID, nil
		}
	}
	c, err := b.sc.V1BillingPortalConfigurations.Create(ctx, &stripe.BillingPortalConfigurationCreateParams{
		Name: stripe.String("Secupipe"),
		BusinessProfile: &stripe.BillingPortalConfigurationCreateBusinessProfileParams{
			Headline:         stripe.String("Secupipe – Abo und Rechnungen verwalten"),
			PrivacyPolicyURL: stripe.String("https://secupipe.com/datenschutz.html"),
		},
		DefaultReturnURL: stripe.String(b.appURL + "/abo"),
		Features: &stripe.BillingPortalConfigurationCreateFeaturesParams{
			CustomerUpdate: &stripe.BillingPortalConfigurationCreateFeaturesCustomerUpdateParams{
				Enabled:        stripe.Bool(true),
				AllowedUpdates: stripe.StringSlice([]string{"name", "email", "address", "tax_id"}),
			},
			InvoiceHistory:      &stripe.BillingPortalConfigurationCreateFeaturesInvoiceHistoryParams{Enabled: stripe.Bool(true)},
			PaymentMethodUpdate: &stripe.BillingPortalConfigurationCreateFeaturesPaymentMethodUpdateParams{Enabled: stripe.Bool(true)},
			// kündigen zum Ende des Abrechnungszeitraums; Module und Benutzer ändert man in der App
			SubscriptionCancel: &stripe.BillingPortalConfigurationCreateFeaturesSubscriptionCancelParams{Enabled: stripe.Bool(true), Mode: stripe.String("at_period_end")},
			SubscriptionUpdate: &stripe.BillingPortalConfigurationCreateFeaturesSubscriptionUpdateParams{Enabled: stripe.Bool(false)},
		},
		Metadata: map[string]string{"secupipe": "1"},
	})
	if err != nil {
		return "", err
	}
	return c.ID, nil
}

func (b *Billing) ensurePrice(ctx context.Context, it Item) (string, error) {
	return b.ensurePriceFor(ctx, lookupKey(it.Key), it.Cents, true, it.Label, it.Detail, it.Key)
}

// ensurePriceFor sucht den Preis über seinen Lookup-Key. Stimmt der Euro-Betrag, werden fehlende oder
// geänderte Währungen ergänzt; sonst entsteht ein neuer Preis, der den Lookup-Key übernimmt.
func (b *Billing) ensurePriceFor(ctx context.Context, key string, cents int64, monthly bool, label, detail, meta string) (string, error) {
	want := currencyAmounts(cents)
	params := &stripe.PriceListParams{LookupKeys: []*string{stripe.String(key)}, Active: stripe.Bool(true)}
	params.AddExpand("data.currency_options")
	for p, err := range b.sc.V1Prices.List(ctx, params).All(ctx) {
		if err != nil {
			return "", err
		}
		if p.UnitAmount != cents {
			continue
		}
		upd := map[string]*stripe.PriceUpdateCurrencyOptionsParams{}
		for c, amount := range want {
			if o := p.CurrencyOptions[c]; o == nil || o.UnitAmount != amount {
				upd[c] = &stripe.PriceUpdateCurrencyOptionsParams{UnitAmount: stripe.Int64(amount), TaxBehavior: stripe.String("exclusive")}
			}
		}
		if len(upd) > 0 {
			if _, err := b.sc.V1Prices.Update(ctx, p.ID, &stripe.PriceUpdateParams{CurrencyOptions: upd}); err != nil {
				return "", fmt.Errorf("Währungen für %s: %w", key, err)
			}
		}
		return p.ID, nil
	}
	prod, err := b.sc.V1Products.Create(ctx, &stripe.ProductCreateParams{
		Name:        stripe.String(label),
		Description: stripe.String(detail),
		Metadata:    map[string]string{"secupipe": meta},
	})
	if err != nil {
		return "", err
	}
	opts := map[string]*stripe.PriceCreateCurrencyOptionsParams{}
	for c, amount := range want {
		opts[c] = &stripe.PriceCreateCurrencyOptionsParams{UnitAmount: stripe.Int64(amount), TaxBehavior: stripe.String("exclusive")}
	}
	cp := &stripe.PriceCreateParams{
		Product:           stripe.String(prod.ID),
		Currency:          stripe.String("eur"),
		UnitAmount:        stripe.Int64(cents),
		CurrencyOptions:   opts,
		LookupKey:         stripe.String(key),
		TransferLookupKey: stripe.Bool(true), // ein geänderter Preis übernimmt den Lookup-Key vom alten
		TaxBehavior:       stripe.String("exclusive"),
	}
	if monthly {
		cp.Recurring = &stripe.PriceCreateRecurringParams{Interval: stripe.String("month")}
	}
	p, err := b.sc.V1Prices.Create(ctx, cp)
	if err != nil {
		return "", err
	}
	return p.ID, nil
}

// CheckoutParams beschreibt ein neues Abo für eine Firma.
type CheckoutParams struct {
	TenantID, TenantName, Email, CustomerID string
	Modules                                 []string
	Seats                                   int64 // zahlende Benutzer
	TrialEndUnix                            int64 // >0: Testphase läuft bis dahin weiter
}

// Startpaket (früher Installationspaket): einmalig, netto. Wir richten bis zu fünf Pipelines ein; mehr auf Anfrage
// (Enterprise). Enthalten sind TeamMonate Monate Team ohne Abo.
const (
	InstallationCents = 49900
	InstallationKind  = "installation"
	TeamMonate        = 3
)

func (b *Billing) customer(ctx context.Context, p CheckoutParams) (string, error) {
	if p.CustomerID != "" {
		return p.CustomerID, nil
	}
	c, err := b.sc.V1Customers.Create(ctx, &stripe.CustomerCreateParams{
		Name: stripe.String(p.TenantName), Email: stripe.String(p.Email),
		Metadata: map[string]string{"tenant_id": p.TenantID},
	})
	if err != nil {
		return "", err
	}
	return c.ID, nil
}

// InstallationCheckout erzeugt eine Stripe-Checkout-Seite für das einmalige Installationspaket.
func (b *Billing) InstallationCheckout(ctx context.Context, p CheckoutParams) (url, customerID string, err error) {
	if customerID, err = b.customer(ctx, p); err != nil {
		return "", "", err
	}
	meta := map[string]string{"tenant_id": p.TenantID, "kind": InstallationKind}
	s, err := b.sc.V1CheckoutSessions.Create(ctx, &stripe.CheckoutSessionCreateParams{
		Mode:                     stripe.String("payment"),
		Customer:                 stripe.String(customerID),
		ClientReferenceID:        stripe.String(p.TenantID),
		LineItems:                []*stripe.CheckoutSessionCreateLineItemParams{{Quantity: stripe.Int64(1), Price: stripe.String(b.installPrice)}},
		Metadata:                 meta,
		PaymentIntentData:        &stripe.CheckoutSessionCreatePaymentIntentDataParams{Metadata: meta},
		InvoiceCreation:          &stripe.CheckoutSessionCreateInvoiceCreationParams{Enabled: stripe.Bool(true)},
		BillingAddressCollection: stripe.String("required"),
		TaxIDCollection:          &stripe.CheckoutSessionCreateTaxIDCollectionParams{Enabled: stripe.Bool(true)},
		CustomerUpdate:           &stripe.CheckoutSessionCreateCustomerUpdateParams{Address: stripe.String("auto"), Name: stripe.String("auto")},
		Locale:                   stripe.String("auto"), // Sprache und Währung nach Standort der Kundin/des Kunden
		SuccessURL:               stripe.String(b.appURL + "/abo?installation=erfolg"),
		CancelURL:                stripe.String(b.appURL + "/abo?installation=abgebrochen"),
	})
	if err != nil {
		return "", customerID, err
	}
	return s.URL, customerID, nil
}

// Checkout erzeugt eine Stripe-Checkout-Seite und liefert ihre URL und die Kunden-ID.
func (b *Billing) Checkout(ctx context.Context, p CheckoutParams) (url, customerID string, err error) {
	if customerID, err = b.customer(ctx, p); err != nil {
		return "", "", err
	}
	var lines []*stripe.CheckoutSessionCreateLineItemParams
	for _, it := range ItemsFor(p.Modules) {
		lines = append(lines, &stripe.CheckoutSessionCreateLineItemParams{Price: stripe.String(b.prices[it.Key]), Quantity: stripe.Int64(it.Quantity(p.Seats))})
	}
	sub := &stripe.CheckoutSessionCreateSubscriptionDataParams{Metadata: map[string]string{"tenant_id": p.TenantID}}
	if p.TrialEndUnix > 0 {
		sub.TrialEnd = stripe.Int64(p.TrialEndUnix)
	}
	s, err := b.sc.V1CheckoutSessions.Create(ctx, &stripe.CheckoutSessionCreateParams{
		Mode:                     stripe.String("subscription"),
		Customer:                 stripe.String(customerID),
		ClientReferenceID:        stripe.String(p.TenantID),
		LineItems:                lines,
		SubscriptionData:         sub,
		Metadata:                 map[string]string{"tenant_id": p.TenantID},
		AllowPromotionCodes:      stripe.Bool(true),
		BillingAddressCollection: stripe.String("required"),
		TaxIDCollection:          &stripe.CheckoutSessionCreateTaxIDCollectionParams{Enabled: stripe.Bool(true)},
		CustomerUpdate:           &stripe.CheckoutSessionCreateCustomerUpdateParams{Address: stripe.String("auto"), Name: stripe.String("auto")},
		Locale:                   stripe.String("auto"), // Sprache und Währung nach Standort der Kundin/des Kunden
		SuccessURL:               stripe.String(b.appURL + "/abo?checkout=erfolg"),
		CancelURL:                stripe.String(b.appURL + "/abo?checkout=abgebrochen"),
	})
	if err != nil {
		return "", customerID, err
	}
	return s.URL, customerID, nil
}

// Portal öffnet das Stripe-Kundenportal (Zahlungsweise, Rechnungen, Kündigung).
func (b *Billing) Portal(ctx context.Context, customerID string) (string, error) {
	s, err := b.sc.V1BillingPortalSessions.Create(ctx, &stripe.BillingPortalSessionCreateParams{
		Customer:      stripe.String(customerID),
		ReturnURL:     stripe.String(b.appURL + "/abo"),
		Locale:        stripe.String("auto"),
		Configuration: stripe.String(b.portalConfig),
	})
	if err != nil {
		return "", err
	}
	return s.URL, nil
}

// Sync gleicht die Positionen eines laufenden Abos an Module und Benutzerzahl an (anteilig).
func (b *Billing) Sync(ctx context.Context, subscriptionID string, modules []string, seats int64) error {
	sub, err := b.sc.V1Subscriptions.Retrieve(ctx, subscriptionID, nil)
	if err != nil {
		return err
	}
	want := map[string]int64{} // Baustein → Menge
	for _, it := range ItemsFor(modules) {
		want[it.Key] = it.Quantity(seats)
	}
	have := map[string]bool{}
	for _, si := range sub.Items.Data {
		key := b.keyOf[si.Price.ID]
		if key == "" {
			continue // fremde Position nicht anfassen
		}
		have[key] = true
		qty, ok := want[key]
		if ok && si.Quantity != qty {
			if _, err := b.sc.V1SubscriptionItems.Update(ctx, si.ID, &stripe.SubscriptionItemUpdateParams{
				Quantity:          stripe.Int64(qty),
				ProrationBehavior: stripe.String("create_prorations"),
			}); err != nil {
				return err
			}
		}
		if !ok {
			if _, err := b.sc.V1SubscriptionItems.Delete(ctx, si.ID, &stripe.SubscriptionItemDeleteParams{
				ProrationBehavior: stripe.String("create_prorations"),
			}); err != nil {
				return err
			}
		}
	}
	for key, qty := range want {
		if !have[key] {
			if _, err := b.sc.V1SubscriptionItems.Create(ctx, &stripe.SubscriptionItemCreateParams{
				Subscription:      stripe.String(subscriptionID),
				Price:             stripe.String(b.prices[key]),
				Quantity:          stripe.Int64(qty),
				ProrationBehavior: stripe.String("create_prorations"),
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// WebhookSecret liefert das Signatur-Geheimnis für eingehende Stripe-Events.
func (b *Billing) WebhookSecret() string { return b.webhookSecret }
