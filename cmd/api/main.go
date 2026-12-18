package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // Zeitzone Europe/Berlin für den Tagesbericht, auch ohne tzdata auf dem Server

	"github.com/costa-chown/secupipe-api/internal/api"
	"github.com/costa-chown/secupipe-api/internal/billing"
	"github.com/costa-chown/secupipe-api/internal/config"
	"github.com/costa-chown/secupipe-api/internal/db"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil)))
	if err := run(); err != nil {
		slog.Error("abbruch", "err", err)
		os.Exit(1)
	}
}

func run() error {
	// Gesundheitsprüfung für Docker (das Image hat keine Shell und kein curl)
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		return healthcheck()
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if len(os.Args) == 3 && os.Args[1] == "reset-password" {
		return resetPassword(cfg, os.Args[2])
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}

	srv := api.New(cfg, pool)
	if cfg.SelfHosted {
		slog.Info("Selbstbetrieb: Anmeldung mit E-Mail und Passwort, keine Abrechnung", "adresse", cfg.AppURL)
	} else if cfg.WorkOSClientID != "" {
		kf, err := api.NewWorkOSKeyfunc(ctx, cfg.WorkOSClientID)
		if err != nil {
			return err
		}
		srv.SetKeyfunc(kf)
		slog.Info("Anmeldung über WorkOS aktiv", "client", cfg.WorkOSClientID)
	}
	if cfg.StripeSecretKey != "" && !cfg.SelfHosted {
		b, err := billing.New(ctx, cfg.StripeSecretKey, cfg.StripeWebhookSecret, cfg.AppURL)
		if err != nil {
			return err
		}
		srv.SetBilling(b)
	} else if !cfg.SelfHosted {
		slog.Warn("STRIPE_SECRET_KEY fehlt: Abrechnung aus, Testphasen laufen trotzdem ab")
	}
	if cfg.AllowDevTokens {
		slog.Warn("feste Tokens dev-a … dev-d sind erlaubt (nur lokal verwenden)")
	}
	if cfg.Seed {
		if err := srv.Seed(ctx); err != nil {
			return err
		}
	}
	go srv.Janitor(ctx, time.Hour)
	go srv.Rescan(ctx, cfg.Scan)
	go srv.DailyReports(ctx)
	go srv.DTSync(ctx, 10*time.Minute)
	go srv.OnboardingReminders(ctx, 15*time.Minute)

	hs := &http.Server{Addr: cfg.Addr, Handler: srv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute, // SBOM bis 25 MB
		WriteTimeout:      6 * time.Minute, // längster synchroner Handler (Upload mit Abgleich) mit Reserve
		IdleTimeout:       2 * time.Minute,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(shutdown)
	}()
	slog.Info("Secupipe-API läuft", "addr", cfg.Addr)
	if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// resetPassword setzt im Selbstbetrieb ein neues Passwort für ein Konto und gibt es aus:
//
//	docker compose exec api secupipe-api reset-password anna@example.com
func resetPassword(cfg config.Config, email string) error {
	if !cfg.SelfHosted {
		return errors.New("reset-password gibt es nur im Selbstbetrieb (SELF_HOSTED=true)")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	pw, err := api.ResetLocalPassword(ctx, pool, email)
	if err != nil {
		return err
	}
	fmt.Printf("Neues Passwort für %s: %s\n", email, pw)
	return nil
}

// healthcheck fragt /healthz der laufenden API ab (Port aus ADDR, Standard 8090).
func healthcheck() error {
	port := "8090"
	if a := os.Getenv("ADDR"); a != "" {
		if i := strings.LastIndex(a, ":"); i >= 0 && i < len(a)-1 {
			port = a[i+1:]
		}
	}
	c := http.Client{Timeout: 3 * time.Second}
	res, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("healthz: %d", res.StatusCode)
	}
	return nil
}
