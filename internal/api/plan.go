package api

import (
	"context"
	"net/http"
	"slices"
	"time"
)

// Limits im Plan Free (ohne bezahltes Abo). Team und Enterprise haben keine Limits.
const (
	freeProjekte  = 1
	freePipelines = 1
	freeBenutzer  = 3 // Administratoren und Mitglieder; Prüfer zählen nicht
)

// paid sagt, ob die Firma ein bezahltes Abo hat (Team oder Enterprise).
func (p planState) paid() bool {
	return p.Internal || p.Enterprise || p.Status == "active" || p.Status == "past_due" || p.teamInklusive()
}

// teamInklusive: die im Startpaket enthaltenen Team-Monate laufen noch.
func (p planState) teamInklusive() bool {
	return p.TeamBis != nil && time.Now().Before(*p.TeamBis)
}

// name ist der Plan für die Anzeige: free, team oder enterprise (eigene Firma zählt als Enterprise).
func (p planState) name() string {
	switch {
	case p.Internal || p.Enterprise:
		return "enterprise"
	case p.paid():
		return "team"
	}
	return "free"
}

type nutzung struct {
	Projekte  int `json:"projekte"`
	Pipelines int `json:"pipelines"`
	Benutzer  int `json:"benutzer"` // Mitglieder und offene Einladungen, ohne Prüfer
}

func (s *Server) nutzung(ctx context.Context, tenantID string) (nutzung, error) {
	var n nutzung
	err := s.db.QueryRow(ctx, `SELECT
		(SELECT count(DISTINCT asset) FROM sboms WHERE tenant_id::text = $1),
		(SELECT count(*) FROM ci_tokens WHERE tenant_id::text = $1 AND revoked_at IS NULL),
		(SELECT count(*) FROM memberships WHERE tenant_id::text = $1 AND rolle IN ('admin', 'mitglied'))
		 + (SELECT count(*) FROM invitations WHERE tenant_id::text = $1 AND rolle IN ('admin', 'mitglied')
		    AND accepted_at IS NULL AND expires_at > now())`, tenantID).Scan(&n.Projekte, &n.Pipelines, &n.Benutzer)
	return n, err
}

// limitErr ist die Antwort, wenn ein Limit des Plans Free erreicht ist (402 Payment Required).
func limitErr(msg string) error { return &HTTPError{http.StatusPaymentRequired, msg} }

// checkFree prüft vor einer Änderung, ob der Plan Free sie erlaubt. was: projekt, pipeline, benutzer.
func (s *Server) checkFree(ctx context.Context, tenantID, was string) error {
	p, err := s.plan(ctx, tenantID)
	if err != nil || p.paid() {
		return err
	}
	n, err := s.nutzung(ctx, tenantID)
	if err != nil {
		return err
	}
	switch was {
	case "projekt":
		if n.Projekte >= freeProjekte {
			return limitErr("Im kostenlosen Plan ist ein Projekt enthalten. Für weitere Projekte bitte auf Team wechseln.")
		}
	case "pipeline":
		if n.Pipelines >= freePipelines {
			return limitErr("Im kostenlosen Plan ist eine Pipeline enthalten. Für weitere Pipelines bitte auf Team wechseln.")
		}
	case "benutzer":
		if n.Benutzer >= freeBenutzer {
			return limitErr("Im kostenlosen Plan sind drei Benutzer enthalten. Prüfer mit Lesezugriff sind unbegrenzt; für weitere Benutzer bitte auf Team wechseln.")
		}
	}
	return nil
}

// integrationenNurBezahlt ist die Meldung, wenn Free Alarme oder Jira nutzen will.
const integrationenNurBezahlt = "Alarme in Slack, Teams und Co. sowie Jira gibt es ab dem Plan Team."

// requirePaid schützt Integrationen (Alarm-Kanäle, Jira): nur mit bezahltem Abo, Enterprise oder eigener Firma.
func (s *Server) requirePaid(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.plan(r.Context(), sess(r.Context()).TenantID)
		if err != nil {
			writeErr(w, err)
			return
		}
		if !p.paid() {
			writeErr(w, limitErr(integrationenNurBezahlt))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isPaid sagt für Hintergrundaufgaben, ob die Firma Integrationen nutzen darf.
func (s *Server) isPaid(ctx context.Context, tenantID string) bool {
	p, err := s.plan(ctx, tenantID)
	return err == nil && p.paid()
}

// checkModules verhindert, dass im Plan Free neue Module freigeschaltet werden.
func (s *Server) checkModules(ctx context.Context, tenantID string, want []string) error {
	p, err := s.plan(ctx, tenantID)
	if err != nil || p.paid() {
		return err
	}
	for _, m := range want {
		if !slices.Contains(p.Modules, m) {
			return limitErr("Module gibt es ab dem Plan Team.")
		}
	}
	return nil
}
