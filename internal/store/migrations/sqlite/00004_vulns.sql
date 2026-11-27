-- NetDesk - Guido Cauli <guido.cauli@gmail.com>
-- Vulnerabilità note: pacchetti installati sugli asset, corrispondenze con
-- il database OSV e storico dei controlli. Dialetto PostgreSQL.

-- +goose Up
ALTER TABLE asset ADD COLUMN pkg_ecosystem TEXT;
ALTER TABLE asset ADD COLUMN pkg_ref TEXT;
ALTER TABLE asset ADD COLUMN pkg_seen TEXT;
CREATE TABLE package (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id       TEXT NOT NULL REFERENCES asset(id),
  name           TEXT NOT NULL,
  arch           TEXT NOT NULL,
  version        TEXT NOT NULL,
  source         TEXT,
  source_version TEXT
);
CREATE INDEX package_asset ON package (asset_id);
CREATE TABLE vuln_match (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id     TEXT NOT NULL REFERENCES asset(id),
  package      TEXT NOT NULL,
  version      TEXT NOT NULL,
  vuln_id      TEXT NOT NULL,
  cves         TEXT,
  severity     TEXT NOT NULL,
  score        DOUBLE PRECISION,
  fixed        TEXT,
  summary      TEXT,
  note         TEXT,
  ref_url      TEXT,
  first_seen   TEXT NOT NULL
);
CREATE INDEX vuln_match_asset ON vuln_match (asset_id);
CREATE TABLE vuln_check (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  checked_at   TEXT NOT NULL,
  actor        TEXT NOT NULL,
  assets       INTEGER NOT NULL,
  packages     INTEGER NOT NULL,
  matches      INTEGER NOT NULL,
  detail       TEXT
);

-- +goose Down
-- Gli indici se ne vanno con le tabelle (MySQL non elimina quelli usati da una chiave esterna).
DROP TABLE vuln_check;
DROP TABLE vuln_match;
DROP TABLE package;
ALTER TABLE asset DROP COLUMN pkg_seen;
ALTER TABLE asset DROP COLUMN pkg_ref;
ALTER TABLE asset DROP COLUMN pkg_ecosystem;
