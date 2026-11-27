-- NetDesk - Guido Cauli <guido.cauli@gmail.com>
-- Vulnerabilità note: pacchetti installati sugli asset, corrispondenze con
-- il database OSV e storico dei controlli. Dialetto PostgreSQL.

-- +goose Up
ALTER TABLE asset ADD COLUMN pkg_ecosystem VARCHAR(255);
ALTER TABLE asset ADD COLUMN pkg_ref VARCHAR(255);
ALTER TABLE asset ADD COLUMN pkg_seen DATETIME(6);
CREATE TABLE package (
  id             BIGINT AUTO_INCREMENT PRIMARY KEY,
  asset_id       CHAR(36) NOT NULL,
  name           VARCHAR(255) NOT NULL,
  arch           VARCHAR(255) NOT NULL,
  version        VARCHAR(255) NOT NULL,
  source         VARCHAR(255),
  source_version VARCHAR(255),
  FOREIGN KEY (asset_id) REFERENCES asset(id)
);
CREATE INDEX package_asset ON package (asset_id);
CREATE TABLE vuln_match (
  id           BIGINT AUTO_INCREMENT PRIMARY KEY,
  asset_id     CHAR(36) NOT NULL,
  package      VARCHAR(255) NOT NULL,
  version      VARCHAR(255) NOT NULL,
  vuln_id      VARCHAR(255) NOT NULL,
  cves         TEXT,
  severity     VARCHAR(255) NOT NULL,
  score        DOUBLE PRECISION,
  fixed        VARCHAR(255),
  summary      TEXT,
  note         TEXT,
  ref_url      TEXT,
  first_seen   DATETIME(6) NOT NULL,
  FOREIGN KEY (asset_id) REFERENCES asset(id)
);
CREATE INDEX vuln_match_asset ON vuln_match (asset_id);
CREATE TABLE vuln_check (
  id           BIGINT AUTO_INCREMENT PRIMARY KEY,
  checked_at   DATETIME(6) NOT NULL,
  actor        VARCHAR(255) NOT NULL,
  assets       INTEGER NOT NULL,
  packages     INTEGER NOT NULL,
  matches      INTEGER NOT NULL,
  detail       JSON
);

-- +goose Down
-- Gli indici se ne vanno con le tabelle (MySQL non elimina quelli usati da una chiave esterna).
DROP TABLE IF EXISTS vuln_check;
DROP TABLE IF EXISTS vuln_match;
DROP TABLE IF EXISTS package;
ALTER TABLE asset DROP COLUMN pkg_seen;
ALTER TABLE asset DROP COLUMN pkg_ref;
ALTER TABLE asset DROP COLUMN pkg_ecosystem;
