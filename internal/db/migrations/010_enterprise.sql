-- Enterprise wird individuell vereinbart und von uns gesetzt; Enterprise-Firmen werden laufend (Echtzeit) neu abgeglichen.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS enterprise boolean NOT NULL DEFAULT false;
-- Installationspaket (einmalig): wir richten bis zu fünf Pipelines ein. Zeitpunkt der Zahlung.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS installation_gebucht timestamptz;
