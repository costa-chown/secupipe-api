package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/costa-chown/secupipe-api/internal/billing"
	"github.com/costa-chown/secupipe-api/internal/config"
	"github.com/costa-chown/secupipe-api/internal/debhash"
	"github.com/costa-chown/secupipe-api/internal/mail"
	"github.com/costa-chown/secupipe-api/internal/notify"
	"github.com/costa-chown/secupipe-api/internal/scan"
)

type Server struct {
	cfg      config.Config
	db       *pgxpool.Pool
	keyfunc  jwt.Keyfunc       // öffentliche Schlüssel von WorkOS; nil = Anmeldung über WorkOS aus
	billing  *billing.Billing  // Stripe; nil = Abrechnung aus
	scanner  *scan.Client      // OSV, EPSS und KEV für den SBOM-Abgleich
	notifier *notify.Sender    // Alarme an Chat-Dienste, Webhooks und Jira
	debs     *debhash.Resolver // Prüfsummen von Debian- und Ubuntu-Paketen aus den Paketarchiven
	mailer   mailSender        // Mails an uns (neue Registrierungen); nil = aus
	checks   *checkLimiter     // öffentlicher SBOM-Check der Website: Begrenzung je Adresse
}

func New(cfg config.Config, db *pgxpool.Pool) *Server {
	s := &Server{cfg: cfg, db: db, scanner: scan.NewClient(), notifier: notify.New(cfg.AllowPrivateTargets), debs: debhash.New(), checks: newCheckLimiter()}
	if cfg.MailClientSecret != "" && cfg.MailFrom != "" {
		g := &mail.Graph{TenantID: cfg.MailTenantID, ClientID: cfg.MailClientID, ClientSecret: cfg.MailClientSecret, From: cfg.MailFrom}
		s.notifier.Mail = g // Alarm-Kanäle der Art E-Mail
		if len(cfg.SignupNotifyTo) > 0 {
			s.mailer = g
		}
	}
	return s
}

func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()
	r.Use(proxyIP, middleware.RequestID, middleware.Recoverer, requestLog)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   s.cfg.AllowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type", tenantHeader},
		AllowCredentials: true, // Cookie-Sitzung der Web-App
		ExposedHeaders:   []string{"Content-Disposition"},
		MaxAge:           600,
	}))

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.db.Ping(r.Context()); err != nil {
			writeErr(w, &HTTPError{503, "Datenbank nicht erreichbar"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})

	r.Route("/v1", func(r chi.Router) {
		// öffentlich: zeigt vor der Anmeldung, zu welcher Firma eine Einladung gehört
		r.Get("/invite/{token}", s.previewInvitation)
		// Stripe meldet Abo-Änderungen; geprüft über die Signatur
		r.Post("/stripe/webhook", s.stripeWebhook)
		// öffentlich: SBOM-Check der Website, ohne Anmeldung und ohne Speicherung
		r.Post("/public/sbom-check", s.publicCheck)
		if s.cfg.SelfHosted {
			r.Get("/auth/login", s.localLoginPage)
			r.Post("/auth/login", s.localLogin)
			r.Post("/auth/logout", s.localLogout)
		} else {
			r.Get("/auth/login", s.authLogin)
			r.Get("/auth/callback", s.authCallback)
			r.Post("/auth/logout", s.authLogout)
		}

		// CI/CD-Pipelines: SBOM hochladen mit Pipeline-Token (nur diese Route)
		r.Group(func(r chi.Router) {
			r.Use(s.requireCIToken, s.requirePlan)
			r.Post("/ci/sboms", s.uploadSbom)
		})
		// Fix-Aufträge für die Vorlage secupipe-autofix (ab Team)
		r.Group(func(r chi.Router) {
			r.Use(s.requireCIToken, s.requirePlan, s.requirePaid)
			r.Post("/ci/fixes/claim", s.claimFixes)
			r.Post("/ci/fixes/auto", s.autoFixes)
			r.Put("/ci/fixes/{id}", s.reportFix)
			// KI-Code-Scan (Vorlage secupipe-codescan, Modul KI): bekannte Befunde holen, Ergebnis melden
			r.Get("/ci/codescan", s.knownCodeFindings)
			r.Post("/ci/codescan", s.reportCodeScan)
			// Architektur-Review (Vorlage secupipe-archreview, Modul KI): letzter Stand, Ergebnis melden
			r.Get("/ci/architektur", s.ciArchitektur)
			r.Post("/ci/architektur", s.reportArchitektur)
			r.Get("/ci/architektur/projekt", s.ciProjekt)
			r.Post("/ci/architektur/projekt", s.reportProjekt)
			r.Post("/ci/architektur/fixes/claim", s.claimArchFixes)
			r.Post("/ci/architektur/fixes/auto", s.autoArchFixes)
			r.Put("/ci/architektur/fixes/{id}", s.reportArchFix)
		})

		// angemeldet, auch ohne Firma (Onboarding)
		r.Group(func(r chi.Router) {
			r.Use(s.requireSession)
			r.Get("/me", s.getMe)
			r.Get("/tenants", s.listTenants)
			r.Post("/tenants", s.createTenant)
			r.Put("/me/profile", s.putProfile)
			r.Post("/me/password-reset", s.requestPasswordReset)
			r.Post("/invite/{token}/accept", s.acceptInvitation)
		})

		// nur Administratoren der gewählten Firma
		r.Group(func(r chi.Router) {
			r.Use(s.requireSession, requireTenant, requireAdmin)
			r.Put("/modules", s.setModules)
			r.Put("/members/{userId}", s.updateMember)
			r.Delete("/members/{userId}", s.removeMember)
			r.Get("/invitations", s.listInvitations)
			r.Get("/herkunft", s.listHerkunft)
			r.Post("/invitations", s.createInvitation)
			r.Delete("/invitations/{id}", s.revokeInvitation)
			r.Post("/billing/checkout", s.checkout)
			r.Post("/billing/installation", s.installation)
			r.Post("/billing/portal", s.portal)
			r.Post("/ci-tokens", s.createCIToken)
			r.Delete("/ci-tokens/{id}", s.revokeCIToken)
			r.With(s.requirePaid).Post("/channels", s.createChannel)
			r.With(s.requirePaid).Put("/channels/{id}", s.updateChannel)
			r.Delete("/channels/{id}", s.deleteChannel)
			r.With(s.requirePaid).Post("/channels/{id}/test", s.testChannel)
			r.With(s.requirePaid).Post("/channels/{id}/bericht", s.reportNow)
			r.With(s.requirePaid).Put("/jira", s.putJira)
			r.Delete("/jira", s.deleteJira)
			r.Put("/dependency-track", s.putDT)
			r.Delete("/dependency-track", s.deleteDT)
			r.Post("/dependency-track/abgleich", s.syncDT)
			r.Put("/einstellungen/fix", s.putFixModus)
		})

		// Abo-Status für alle Mitglieder, auch nach Ablauf der Testphase
		r.Group(func(r chi.Router) {
			r.Use(s.requireSession, requireTenant)
			r.Get("/billing", s.getBilling)
		})

		// fachliche Daten der gewählten Firma; Prüfer nur lesend
		r.Group(func(r chi.Router) {
			r.Use(s.requireSession, requireTenant, requireWriter, s.requirePlan)
			r.Delete("/session", s.endSession)
			r.Get("/members", s.listMembers)

			r.Get("/findings", s.listFindings)
			r.Get("/findings/seite", s.pageFindings)
			r.Get("/findings/kennzahlen", s.findingStats)
			r.Get("/findings/{id}", s.getFinding)
			r.Get("/sboms/seite", s.pageSboms)
			r.Put("/findings/{id}/vex", s.setVex)
			r.With(s.requirePaid).Post("/findings/{id}/jira", s.findingToJira)
			r.With(s.requirePaid).Post("/findings/{id}/fix", s.requestFix)
			r.Get("/findings/{id}/fixes", s.listFixes)
			r.Get("/einstellungen/fix", s.getFixModus)
			r.Get("/architektur", s.listArchitektur)
			r.Put("/architektur/hingenommen", s.hinnehmen)
			r.Delete("/architektur/hingenommen", s.nichtHinnehmen)
			r.Get("/architektur/fixes", s.listArchFixes)
			r.With(s.requirePaid).Post("/architektur/fix", s.requestArchFix)
			r.Get("/channels", s.listChannels)
			r.Get("/jira", s.getJira)
			r.Get("/dependency-track", s.getDT)
			r.Post("/findings/{id}/ki/dismiss", s.dismissAI)

			r.Get("/reports", s.listReports)
			r.Put("/reports/{id}/draft", s.saveDraft)
			r.Post("/reports/{id}/stages/{n}/send", s.sendStage)

			r.Get("/products", s.listProducts)
			r.Get("/infra", s.listInfra)
			r.Get("/sboms", s.listSboms)
			r.Get("/komponenten", s.searchKomponenten)
			r.Get("/sboms/{id}", s.getSbom)
			r.Get("/sboms/{id}/cyclonedx", s.exportCycloneDX)
			r.Get("/sboms/{id}/vex", s.exportVEX)
			r.Get("/sboms/{id}/csaf", s.exportCSAF)
			r.Post("/vex/import", s.importVEX)
			r.Get("/sboms/{id}/bericht", s.exportReport)
			r.Get("/ci-tokens", s.listCITokens)
			r.Post("/sboms", s.uploadSbom)
			r.Post("/sboms/{id}/abgleich", s.rescanSbom)
			r.Get("/requirements", s.listRequirements)

			r.Get("/policies", s.listPolicies)
			r.Post("/policies/{id}/toggle", s.togglePolicy)
			r.Post("/policies", s.savePolicy)
			r.Put("/policies/{id}", s.savePolicy)
			r.Delete("/policies/{id}", s.deletePolicy)
			r.Get("/policies/verstoesse", s.listVerstoesse)
			r.Get("/lizenzgruppen", s.listLizenzgruppen)
			r.Post("/lizenzgruppen", s.saveLizenzgruppe)
			r.Put("/lizenzgruppen/{id}", s.saveLizenzgruppe)
			r.Delete("/lizenzgruppen/{id}", s.deleteLizenzgruppe)

			r.Get("/projects", s.listProjects)
			r.Post("/projects/{id}/deliver", s.deliverProject)

			r.Get("/suppliers", s.listSuppliers)
			r.Post("/suppliers/{id}/request", s.requestEvidence)

			r.Get("/evidence", s.listEvidence)
			r.Post("/evidence/packages", s.buildPackage)
			r.Get("/evidence/{id}/datei", s.downloadPackage)

			r.Get("/audit", s.listAudit)
			r.Get("/audit/suche", s.searchAudit)
			r.Get("/audit/export.csv", s.exportAudit)
		})
	})
	return r
}

// ---------- Hilfsfunktionen ----------

type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string { return e.Message }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeRaw(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}

func writeErr(w http.ResponseWriter, err error) {
	var he *HTTPError
	if errors.As(err, &he) {
		writeJSON(w, he.Status, map[string]string{"error": he.Message})
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 404, map[string]string{"error": "nicht gefunden"})
		return
	}
	slog.Error("request failed", "err", err)
	writeJSON(w, 500, map[string]string{"error": "interner Fehler"})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &HTTPError{400, "ungültiger Request: " + err.Error()}
	}
	return nil
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// proxyIP setzt die Adresse des Aufrufers aus X-Real-IP, aber nur, wenn die Anfrage vom Proxy auf demselben
// Rechner kommt (nginx setzt den Header selbst). Header, die ein Aufrufer mitschicken kann (True-Client-IP,
// X-Forwarded-For), zählen nicht: sonst ließe sich jede Begrenzung je Adresse umgehen.
func proxyIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			if peer := net.ParseIP(host); peer != nil && peer.IsLoopback() {
				if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
					r.RemoteAddr = net.JoinHostPort(ip.String(), "0")
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requestLog schreibt je Anfrage eine Zeile ins Zugriffsprotokoll. Als Pfad steht dort das Muster der Route
// (/v1/invite/{token}), nicht der aufgerufene Pfad: Einladungs-Tokens und andere Geheimnisse im Pfad gehören
// nicht ins Log. Trifft keine Route zu, wird der Pfad mit maskierten langen Kennungen geschrieben.
func requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		slog.Info("http", "method", r.Method, "path", logPath(r), "status", ww.Status(), "ms", time.Since(start).Milliseconds())
	})
}

var geheimImPfad = regexp.MustCompile(`[A-Za-z0-9_-]{20,}`)

func logPath(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); p != "" && !strings.HasSuffix(p, "*") {
			return p
		}
	}
	return geheimImPfad.ReplaceAllString(r.URL.Path, "…")
}

// ---------- Sitzung ----------

type ctxKey struct{}

type session struct {
	TenantID string // leer, wenn der Nutzer noch keiner Firma zugeordnet ist
	UserID   string // WorkOS user id oder dev:<token>
	UserName string
	Rolle    string // admin, mitglied oder pruefer in der gewählten Firma
	Token    string // nur bei festen Tokens der Beispielfirmen
}

func sess(ctx context.Context) session { return ctx.Value(ctxKey{}).(session) }

// clean entfernt Steuerzeichen und kürzt Texte aus Requests.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len([]rune(s)) > max {
		s = string([]rune(s)[:max])
	}
	return s
}
