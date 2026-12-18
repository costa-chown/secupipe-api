package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

// Config wird aus der Umgebung gelesen (und optional aus einer .env neben dem Binary).
type Config struct {
	Addr           string   // z. B. 127.0.0.1:8090
	DatabaseURL    string   // postgres://user:pass@host:5432/db?sslmode=disable
	AllowedOrigins []string // CORS-Origins der Web-App
	PublicOrigins  []string // Adressen der Website, die den öffentlichen SBOM-Check aufrufen dürfen

	SelfHosted bool // Selbstbetrieb: eigene Anmeldung mit E-Mail und Passwort, keine Abrechnung, keine Limits

	Seed bool // legt die Beispielfirmen mit frischen Beispieldaten an; neue Nutzer werden ihnen zugeordnet

	SampleAccess bool   // jeder angemeldete Nutzer bekommt zusätzlich Zugriff auf die Beispielfirmen (lokal, Demo)
	AppURL       string // Adresse der Web-App, für Einladungslinks

	WorkOSClientID string // öffentliche Client-ID der WorkOS-Anwendung; leer = Anmeldung über WorkOS aus
	WorkOSAPIKey   string // geheimer API-Schlüssel (sk_…) für die Anmeldung über die API (Cookie-Sitzungen)
	WorkOSBaseURL  string // https://api.workos.com (in Tests ein Fake)
	PublicAPIURL   string // öffentliche Adresse der API, z. B. https://api.secupipe.com (Rückkehr nach der Anmeldung)
	AllowDevTokens bool   // feste Tokens dev-a … dev-d zulassen (nur lokal und in Tests)

	StripeSecretKey     string // leer = Abrechnung aus; Testmodus mit sk_test_…
	StripeWebhookSecret string // whsec_… des Webhook-Endpunkts /v1/stripe/webhook

	Scan ScanIntervals // Abstand der Neuprüfung abgeglichener SBOMs je Plan

	InternalTenants []string // Firmen-IDs ohne Limits (eigene Firma), kommagetrennt in INTERNAL_TENANTS

	AllowPrivateTargets bool // Alarme und Jira auch an Adressen im eigenen Netz (nur Tests und Self-Hosting)

	// Mails an uns selbst über Microsoft 365 (Graph, App-Registrierung mit Mail.Send); leer = keine Mails
	MailTenantID, MailClientID, MailClientSecret string
	MailFrom                                     string   // Absender-Postfach
	SignupNotifyTo                               []string // Empfänger der Mail »Neuer Nutzer«, kommagetrennt in SIGNUP_NOTIFY_TO
}

// ScanIntervals legt fest, wie oft abgeglichene SBOMs je Plan neu geprüft werden.
// Free alle 6 Stunden, Team alle 3 Stunden, Enterprise laufend; SCAN_INTERVAL=0 schaltet die Neuprüfung ab.
type ScanIntervals struct {
	Free, Team, Enterprise time.Duration
	Off                    bool
}

// WorkOSIssuer ist der Aussteller der AuthKit-Access-Tokens.
func (c Config) WorkOSIssuer() string {
	return "https://api.workos.com/user_management/" + c.WorkOSClientID
}

func Load() (Config, error) {
	loadDotEnv(".env")
	c := Config{
		Addr:                env("ADDR", "127.0.0.1:8090"),
		DatabaseURL:         os.Getenv("DATABASE_URL"),
		AllowedOrigins:      split(env("ALLOWED_ORIGINS", "http://localhost:4300")),
		PublicOrigins:       split(env("PUBLIC_ORIGINS", "https://secupipe.com,http://localhost:4400,http://127.0.0.1:4410")),
		SelfHosted:          env("SELF_HOSTED", "false") == "true",
		Seed:                env("SEED", "false") == "true",
		SampleAccess:        env("SAMPLE_ACCESS", "false") == "true",
		AppURL:              env("APP_URL", "http://localhost:4300"),
		WorkOSClientID:      os.Getenv("WORKOS_CLIENT_ID"),
		WorkOSAPIKey:        os.Getenv("WORKOS_API_KEY"),
		WorkOSBaseURL:       env("WORKOS_BASE_URL", "https://api.workos.com"),
		PublicAPIURL:        env("PUBLIC_API_URL", "http://127.0.0.1:8090"),
		AllowDevTokens:      env("ALLOW_DEV_TOKENS", "false") == "true",
		StripeSecretKey:     os.Getenv("STRIPE_SECRET_KEY"),
		StripeWebhookSecret: os.Getenv("STRIPE_WEBHOOK_SECRET"),
	}
	for _, d := range []struct {
		key, def string
		dst      *time.Duration
	}{
		{"SCAN_FREE", "6h", &c.Scan.Free},
		{"SCAN_TEAM", "3h", &c.Scan.Team},
		{"SCAN_ENTERPRISE", "5m", &c.Scan.Enterprise},
	} {
		iv, err := time.ParseDuration(env(d.key, d.def))
		if err != nil {
			return c, fmt.Errorf("%s: %w", d.key, err)
		}
		*d.dst = iv
	}
	if c.SelfHosted {
		// keine Pläne: alle Firmen werden im selben Abstand neu geprüft
		c.Scan.Team, c.Scan.Enterprise = c.Scan.Free, c.Scan.Free
	}
	c.Scan.Off = env("SCAN_INTERVAL", "") == "0"
	c.InternalTenants = split(os.Getenv("INTERNAL_TENANTS"))
	c.AllowPrivateTargets = env("ALLOW_PRIVATE_TARGETS", "false") == "true"
	c.MailTenantID = os.Getenv("MAIL_TENANT_ID")
	c.MailClientID = os.Getenv("MAIL_CLIENT_ID")
	c.MailClientSecret = os.Getenv("MAIL_CLIENT_SECRET")
	c.MailFrom = os.Getenv("MAIL_FROM")
	c.SignupNotifyTo = split(os.Getenv("SIGNUP_NOTIFY_TO"))
	if c.DatabaseURL == "" {
		return c, fmt.Errorf("DATABASE_URL fehlt")
	}
	return c, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// loadDotEnv setzt Variablen aus einer .env-Datei, ohne bereits gesetzte zu überschreiben.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, strings.Trim(strings.TrimSpace(v), `"'`))
		}
	}
}
