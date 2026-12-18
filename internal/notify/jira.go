package notify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Jira ist die Verbindung einer Firma zu Jira Cloud (E-Mail + API-Token) oder Jira Data Center (persönliches Zugriffstoken).
type Jira struct {
	URL     string // z. B. https://firma.atlassian.net
	Email   string // leer = Data Center mit Bearer-Token
	Token   string
	Projekt string // Projektschlüssel, z. B. SEC
	Typ     string // Vorgangstyp, z. B. Task oder Bug
}

// Issue ist ein angelegtes Ticket.
type Issue struct {
	Key string `json:"key"`
	URL string `json:"url"`
}

func (j Jira) cloud() bool { return j.Email != "" }

func (j Jira) api() string {
	if j.cloud() {
		return strings.TrimRight(j.URL, "/") + "/rest/api/3"
	}
	return strings.TrimRight(j.URL, "/") + "/rest/api/2"
}

func (s *Sender) jira(ctx context.Context, j Jira, method, path string, body any, out any) error {
	if _, err := s.CheckURL(j.URL); err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, j.api()+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if j.cloud() {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(j.Email+":"+j.Token)))
	} else {
		req.Header.Set("Authorization", "Bearer "+j.Token)
	}
	res, err := s.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("Jira nicht erreichbar: %s", netError(err, j.URL))
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	switch {
	case res.StatusCode == 401 || res.StatusCode == 403:
		return errors.New("Jira lehnt die Anmeldung ab. Bitte E-Mail und API-Token prüfen.")
	case res.StatusCode == 404:
		return errors.New("Jira-Projekt oder Adresse nicht gefunden.")
	case res.StatusCode >= 300:
		var e struct {
			ErrorMessages []string          `json:"errorMessages"`
			Errors        map[string]string `json:"errors"`
		}
		json.Unmarshal(data, &e)
		msgs := e.ErrorMessages
		for k, v := range e.Errors {
			msgs = append(msgs, k+": "+v)
		}
		if len(msgs) == 0 {
			msgs = []string{fmt.Sprintf("Status %d", res.StatusCode)}
		}
		return errors.New("Jira: " + strings.Join(msgs, "; "))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// TestJira prüft Anmeldung und Projekt.
func (s *Sender) TestJira(ctx context.Context, j Jira) error {
	var p struct {
		Key string `json:"key"`
	}
	return s.jira(ctx, j, http.MethodGet, "/project/"+j.Projekt, nil, &p)
}

// CreateIssue legt ein Ticket für einen Befund an.
func (s *Sender) CreateIssue(ctx context.Context, j Jira, it Item, artefakte []string, beschreibung string) (Issue, error) {
	summary := truncate(fmt.Sprintf("%s in %s %s", it.CVE, it.Komponente, it.Version), 250)
	lines := []string{
		fmt.Sprintf("Schwere: %s%s", it.Schwere, map[bool]string{true: " · aktiv ausgenutzt (CISA KEV)"}[it.KEV]),
		fmt.Sprintf("Komponente: %s %s", it.Komponente, it.Version),
	}
	if it.Fix != "" {
		lines = append(lines, "Behoben in: "+it.Fix)
	}
	if len(artefakte) > 0 {
		lines = append(lines, "Betroffen: "+strings.Join(artefakte, ", "))
	}
	if it.Titel != "" {
		lines = append(lines, "", it.Titel)
	}
	if beschreibung != "" {
		lines = append(lines, "", truncate(beschreibung, 3000))
	}
	lines = append(lines, "", "In Secupipe: "+it.Link)
	typ := j.Typ
	if typ == "" {
		typ = "Task"
	}
	fields := map[string]any{
		"project":   map[string]string{"key": j.Projekt},
		"issuetype": map[string]string{"name": typ},
		"summary":   summary,
		"labels":    []string{"secupipe", "schwachstelle"},
	}
	if j.cloud() {
		var content []any
		for _, l := range lines {
			p := map[string]any{"type": "paragraph"}
			if l != "" {
				p["content"] = []any{map[string]any{"type": "text", "text": l}}
			}
			content = append(content, p)
		}
		fields["description"] = map[string]any{"type": "doc", "version": 1, "content": content}
	} else {
		fields["description"] = strings.Join(lines, "\n")
	}
	var out struct {
		Key string `json:"key"`
	}
	if err := s.jira(ctx, j, http.MethodPost, "/issue", map[string]any{"fields": fields}, &out); err != nil {
		return Issue{}, err
	}
	return Issue{Key: out.Key, URL: strings.TrimRight(j.URL, "/") + "/browse/" + out.Key}, nil
}
