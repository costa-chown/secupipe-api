-- Server: laufender Kernel (uname -r) und Warnungen zur SBOM, z. B. »neuerer Kernel installiert, Neustart nötig«.
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS kernel text;
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS hinweise jsonb NOT NULL DEFAULT '[]';
