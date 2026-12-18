-- Secupipe: mandantenfähiges Schema. Jede fachliche Tabelle hängt an tenants und wird mit ihr gelöscht.

CREATE TABLE tenants (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    kurz        text NOT NULL,
    rolle       text NOT NULL,                                   -- Beschreibung, z. B. »Hersteller · Betreiber«
    -- freigeschaltete Module; der Kern ist immer aktiv
    modules     text[] NOT NULL DEFAULT '{}'
                CHECK (modules <@ ARRAY['produkte', 'infrastruktur', 'kundenprojekte', 'lieferanten', 'ki']),
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token       text PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    user_name   text NOT NULL,
    user_rolle  text NOT NULL DEFAULT 'Security Engineer',
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

CREATE TABLE findings (
    tenant_id       uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id              text NOT NULL,
    cve             text NOT NULL,
    titel           text NOT NULL,
    beschreibung    text NOT NULL,
    komponente      text NOT NULL,
    version         text NOT NULL,
    fix_version     text,
    purl            text NOT NULL,
    schwere         text NOT NULL CHECK (schwere IN ('kritisch', 'hoch', 'mittel', 'niedrig')),
    cvss            numeric(3,1) NOT NULL,
    epss            numeric(4,3) NOT NULL,
    kev             boolean NOT NULL DEFAULT false,
    erreichbar      boolean,
    assets          text[] NOT NULL DEFAULT '{}',
    vex             text NOT NULL CHECK (vex IN ('in_pruefung', 'betroffen', 'nicht_betroffen', 'behoben')),
    justification   text,
    vex_begruendung text,
    frist           timestamptz NOT NULL,
    zustaendig      text NOT NULL,
    ki              jsonb,  -- offener KI-Vorschlag: {status, justification, begruendung, konfidenz, quellen}
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE reports (
    tenant_id   uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id          text NOT NULL,
    regelwerk   text NOT NULL,
    anlass      text NOT NULL,
    cve         text,
    produkt     text NOT NULL,
    erkannt     timestamptz NOT NULL,
    empfaenger  text NOT NULL,
    stufen      jsonb NOT NULL,  -- [{typ, label, frist, status, gesendet}]
    entwurf     text,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE products (
    tenant_id     uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id            text NOT NULL,
    name          text NOT NULL,
    beschreibung  text NOT NULL,
    klasse        text NOT NULL,
    support_bis   date NOT NULL,
    versionen     jsonb NOT NULL,      -- [{version, release, sbomId, offene, signiert}]
    dokumentation jsonb NOT NULL,      -- [{punkt, erledigt}]
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE infra_assets (
    tenant_id        uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id               text NOT NULL,
    name             text NOT NULL,
    typ              text NOT NULL,
    umgebung         text NOT NULL,
    standort         text NOT NULL,
    system           text NOT NULL,
    pakete           int NOT NULL,
    offene           int NOT NULL,
    kritisch         int NOT NULL,
    patch_alter_tage int NOT NULL,
    cis              int NOT NULL,
    erreichbar       boolean NOT NULL,
    bausteine        text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE sboms (
    tenant_id        uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id               text NOT NULL,
    asset            text NOT NULL,
    version          text NOT NULL,
    format           text NOT NULL,
    erstellt         timestamptz NOT NULL,
    quelle           text NOT NULL,
    signiert         boolean NOT NULL,
    vollstaendigkeit int NOT NULL,
    komponenten      jsonb NOT NULL,   -- [{name, version, purl, lizenz, herkunft, eol, befunde, diff, vorher}]
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE requirements (
    tenant_id   uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id          text NOT NULL,
    framework   text NOT NULL,
    gruppe      text NOT NULL,
    titel       text NOT NULL,
    referenz    text NOT NULL,
    nachweise   text[] NOT NULL DEFAULT '{}',
    status      text NOT NULL CHECK (status IN ('erfuellt', 'teilweise', 'offen', 'nicht_bewertet')),
    automatisch boolean NOT NULL,
    sort        int NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE policies (
    tenant_id  uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id         text NOT NULL,
    name       text NOT NULL,
    regel      text NOT NULL,
    geltung    text NOT NULL,
    modus      text NOT NULL CHECK (modus IN ('blockieren', 'warnen')),
    aktiv      boolean NOT NULL,
    verstoesse int NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE projects (
    tenant_id       uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id              text NOT NULL,
    kunde           text NOT NULL,
    projekt         text NOT NULL,
    letzter_release text NOT NULL,
    release_datum   timestamptz NOT NULL,
    wartung_bis     timestamptz NOT NULL,
    offene          int NOT NULL,
    paket           text NOT NULL CHECK (paket IN ('bereit', 'unvollstaendig', 'ausgeliefert')),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE suppliers (
    tenant_id        uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id               text NOT NULL,
    name             text NOT NULL,
    produkt          text NOT NULL,
    kategorie        text NOT NULL,
    sbom             text NOT NULL CHECK (sbom IN ('aktuell', 'veraltet', 'fehlt')),
    letzte_lieferung timestamptz,
    offene           int NOT NULL,
    ampel            text NOT NULL CHECK (ampel IN ('gruen', 'gelb', 'rot')),
    fragebogen       text NOT NULL CHECK (fragebogen IN ('beantwortet', 'offen', 'angefordert')),
    dora             boolean NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE evidence (
    tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    id        text NOT NULL,
    titel     text NOT NULL,
    typ       text NOT NULL,
    framework text NOT NULL,
    erstellt  timestamptz NOT NULL DEFAULT now(),
    quelle    text NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE audit (
    id        bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants ON DELETE CASCADE,
    zeit      timestamptz NOT NULL DEFAULT now(),
    wer       text NOT NULL,
    aktion    text NOT NULL,
    objekt    text NOT NULL,
    ki        boolean NOT NULL DEFAULT false
);
CREATE INDEX audit_tenant_zeit_idx ON audit (tenant_id, zeit DESC);
