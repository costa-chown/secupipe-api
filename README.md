# Secupipe API

Go-Backend (chi, pgx) mit Postgres für das Secupipe-Frontend. Mandantenfähig, mit Beispieldaten.
Open Source unter der GNU Affero General Public License v3.0 (siehe `LICENSE`).

## Lokal starten

```bash
docker compose up -d --wait        # Postgres auf 127.0.0.1:5433
cp .env.example .env               # einmalig
go run ./cmd/api                   # API auf 127.0.0.1:8090, Migrationen laufen automatisch
```

Mit `SEED=true` werden vier Beispielfirmen (nur für die Tokens dev-a … dev-d und Tests) angelegt und bei jedem Start mit frischen Beispieldaten ihrer
Module gefüllt. Das Frontend (Repo secupipe-web, `ng serve --port 4300`) wechselt über die Firmenauswahl in der Seitenleiste
zwischen ihnen (Tokens im Repo secupipe-web unter `src/app/core/data/api-config.ts`):

| Token   | Firma                              | Module                                          |
|---------|------------------------------------|-------------------------------------------------|
| `dev-a` | Mustermann Steuerungstechnik GmbH  | produkte, lieferanten, ki                       |
| `dev-b` | Stadtwerke Beispielstadt           | infrastruktur, lieferanten, ki                  |
| `dev-c` | Codewerk Nord GmbH                 | kundenprojekte, lieferanten, ki                 |
| `dev-d` | Nordstern Anlagenbau AG            | produkte, infrastruktur, lieferanten, ki        |

## Module

Ein Produkt mit Modulen. Der Kern (Schwachstellen, SBOMs, Policies, Anforderungen, Nachweise, Protokoll) ist
immer aktiv; zubuchbar sind `produkte`, `infrastruktur`, `kundenprojekte`, `lieferanten` und `ki`.
`GET /v1/me` liefert die aktiven Module, `PUT /v1/modules` mit `{"modules":[...]}` schaltet sie um
(protokolliert; Daten bleiben beim Abschalten erhalten).

```bash
curl -H 'Authorization: Bearer dev-a' http://127.0.0.1:8090/v1/findings
```

## Beispieldaten

Alle Beispieldaten stehen in `internal/db/migrations/002_seed.sql` als Funktion.
`seed_tenant(tenant, module[])` löscht die Fachdaten eines Mandanten und legt die Beispieldaten seiner Module neu an. Alle Zeitpunkte
sind relativ zu `now()`, damit Fristen realistisch laufen. Firmen, Produkte und CVE-Nummern sind erfunden.
Zurücksetzen: API neu starten (mit `SEED=true`).

## Endpunkte (alle mit `Authorization: Bearer <token>`)

`GET /v1/me` · `PUT /v1/modules` · `DELETE /v1/session` · `GET /v1/findings` · `PUT /v1/findings/{id}/vex` · `POST /v1/findings/{id}/ki/dismiss` ·
`GET /v1/reports` · `PUT /v1/reports/{id}/draft` · `POST /v1/reports/{id}/stages/{n}/send` ·
`GET /v1/products` · `GET /v1/infra` · `GET /v1/sboms` · `GET /v1/sboms/{id}` · `GET /v1/requirements` ·
`GET /v1/policies` · `POST /v1/policies/{id}/toggle` · `GET /v1/projects` · `POST /v1/projects/{id}/deliver` ·
`GET /v1/suppliers` · `POST /v1/suppliers/{id}/request` · `GET /v1/evidence` · `POST /v1/evidence/packages` ·
`GET /v1/audit`

Pipelines (Pipeline-Token `sp_…`): `POST /v1/ci/sboms` · `POST /v1/ci/fixes/claim` · `POST /v1/ci/fixes/auto` · `PUT /v1/ci/fixes/{id}` ·
`GET /v1/ci/codescan?repo=…` (bekannte Code-Befunde) · `POST /v1/ci/codescan?repo=…` (Ergebnis des KI-Code-Scans, Modul KI).
Code-Befunde liegen in `findings` mit `art = 'code'` (CWE in `cve`, dazu `repo`, `datei`, `zeile`, `funktion`, `empfehlung`);
`GET /v1/findings/seite?art=code` filtert sie.

Jede Änderung schreibt einen Eintrag ins Protokoll (`audit`) mit Name und Zeit.

## Tests

Die Tests setzen die Beispieldaten vorher und nachher zurück.

```bash
TEST_DATABASE_URL='postgres://secupipe:secupipe@127.0.0.1:5433/secupipe?sslmode=disable' go test ./...
```

## Selbst betreiben

Mit `SELF_HOSTED=true` läuft die API ohne WorkOS und ohne Stripe: Konten mit E-Mail und Passwort in der eigenen
Datenbank (PBKDF2), die Anmeldeseite liefert die API unter `/v1/auth/login` selbst aus. Das erste Konto richtet die
Installation ein; weitere Personen kommen über eine Einladung dazu. Es gibt keine Pläne und keine Limits.
Den fertigen Aufbau mit Docker Compose (Datenbank, API, Web-App) beschreibt das Repo `secupipe`.

Passwort vergessen: `docker compose exec api secupipe-api reset-password anna@example.com` setzt ein neues und gibt es aus.

## Container

`Dockerfile` baut ein statisches Binary auf `gcr.io/distroless/static-debian13:nonroot` (ohne Shell, Nutzer nonroot)
für linux/amd64 und linux/arm64. `secupipe-api healthcheck` dient Docker als Gesundheitsprüfung.
In der CI baut der Job **Container bauen und testen** das Image, startet es mit einer frischen Postgres
(`.github/scripts/container-test.sh`: Healthcheck, 401 ohne Anmeldung, Migrationen, kein root, keine Shell).

```bash
docker build -t secupipe-api:local .
.github/scripts/container-test.sh secupipe-api:local
```

## SBOM-Upload und Schwachstellenabgleich

`POST /v1/sboms?asset=…&version=…&produkt=…` nimmt eine CycloneDX- oder SPDX-SBOM als JSON (bis 25 MB) entgegen
(`internal/scan`). Komponenten mit Paket-URL und Version werden sofort mit [OSV](https://osv.dev) abgeglichen,
ergänzt um EPSS (FIRST) und den CISA-KEV-Katalog. Jede Schwachstelle wird je Paket einmal als Befund angelegt
(Status »in Prüfung«); weitere betroffene Assets werden ergänzt. Bewertungsfrist: 24 h bei aktiv ausgenutzten Lücken,
sonst 7/14/30/90 Tage je nach Schweregrad.

Abgeglichene SBOMs prüft die API alle `SCAN_INTERVAL` (Standard `6h`, `0` = aus) erneut, damit neu veröffentlichte
Lücken auch ohne neuen Upload als Befund erscheinen. `POST /v1/sboms/{id}/abgleich` startet die Prüfung sofort.
Der Server braucht dafür ausgehend HTTPS zu `api.osv.dev`, `api.first.org` und `www.cisa.gov`.

### Upload aus CI/CD-Pipelines

Administratoren legen in der App unter **Pipelines** ein Pipeline-Token an (`sp_…`, nur der SHA-256 wird gespeichert).
Es gilt ausschließlich für `POST /v1/ci/sboms` und sieht keine anderen Daten:

```bash
curl --fail-with-body -sS -X POST \
  -H "Authorization: Bearer $SECUPIPE_TOKEN" -H "Content-Type: application/json" \
  --data-binary @sbom.cdx.json \
  "https://api.secupipe.com/v1/ci/sboms?asset=mein-produkt&version=1.2.3&fail_on=kritisch"
```

Die Antwort enthält die offenen Befunde je Schweregrad (`offen`) und den Link zur SBOM. Mit `fail_on`
(`kritisch`/`critical`, `hoch`/`high`, `mittel`/`medium`, `niedrig`/`low`) antwortet die API mit **422**, wenn offene
Befunde ab diesem Schweregrad vorliegen; `curl --fail-with-body` lässt den Pipeline-Schritt dann fehlschlagen.

## Abrechnung (Stripe)

Kern plus ein Preis pro Modul, monatlich, netto (`internal/billing/billing.go`). Produkte und Preise legt die API beim
Start selbst in Stripe an (Lookup-Keys `secupipe_<baustein>_monthly`). Neue Firmen haben 14 Tage Testphase; danach
bleiben Daten lesbar, Änderungen sind bis zum Abo gesperrt (HTTP 402).

| Variable | Wert |
|---|---|
| `STRIPE_SECRET_KEY` | `sk_test_…` (Testmodus) bzw. `sk_live_…`; leer = Abrechnung aus |
| `STRIPE_WEBHOOK_SECRET` | `whsec_…` des Webhook-Endpunkts `https://api.secupipe.com/v1/stripe/webhook` |

Webhook-Ereignisse: `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`,
`customer.subscription.deleted`. In GitHub liegen beide als Secrets der Umgebung `production` (Platzhalter `REPLACE_ME`).
