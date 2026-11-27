-- NetDesk - Guido Cauli <guido.cauli@gmail.com>
-- Schema iniziale, dialetto MySQL/MariaDB.

-- +goose Up
CREATE TABLE scan (
  id           CHAR(36) PRIMARY KEY,
  collector    VARCHAR(255) NOT NULL,
  target       VARCHAR(255) NOT NULL,
  profile      VARCHAR(255),
  started_at   DATETIME(6) NOT NULL,
  finished_at  DATETIME(6),
  status       VARCHAR(255) NOT NULL,
  stats        JSON
);

CREATE TABLE network (
  id           CHAR(36) PRIMARY KEY,
  cidr         VARCHAR(49) NOT NULL UNIQUE,
  net_start    VARBINARY(16) NOT NULL,
  net_end      VARBINARY(16) NOT NULL,
  family       SMALLINT NOT NULL CHECK (family IN (4, 6)),
  vlan_id      INTEGER,
  name         VARCHAR(255),
  site         VARCHAR(255),
  gateway      VARCHAR(45),
  origin       VARCHAR(255) NOT NULL
);

CREATE TABLE asset (
  id           CHAR(36) PRIMARY KEY,
  kind         VARCHAR(255) NOT NULL,
  display_name VARCHAR(255) NOT NULL,
  vm_uuid      CHAR(36),
  bios_uuid    CHAR(36),
  serial       VARCHAR(255),
  os_family    VARCHAR(255),
  os_name      VARCHAR(255),
  os_version   VARCHAR(255),
  vendor       VARCHAR(255),
  model        VARCHAR(255),
  owner        VARCHAR(255),
  status       VARCHAR(255) NOT NULL DEFAULT 'active',
  hosted_on    CHAR(36),
  first_seen   DATETIME(6) NOT NULL,
  last_seen    DATETIME(6) NOT NULL,
  FOREIGN KEY (hosted_on) REFERENCES asset(id)
);
CREATE INDEX asset_vm_uuid ON asset (vm_uuid);

-- Riferimento stabile di ogni sorgente all'asset (es. proxmox:pve07/qemu/142).
CREATE TABLE asset_ref (
  ref          VARCHAR(255) PRIMARY KEY,
  asset_id     CHAR(36) NOT NULL,
  collector    VARCHAR(255) NOT NULL,
  last_seen    DATETIME(6) NOT NULL,
  FOREIGN KEY (asset_id) REFERENCES asset(id)
);
CREATE INDEX asset_ref_asset ON asset_ref (asset_id);
CREATE INDEX asset_serial ON asset (serial);

CREATE TABLE interface (
  id           CHAR(36) PRIMARY KEY,
  asset_id     CHAR(36) NOT NULL,
  name         VARCHAR(255),
  mac          VARCHAR(17),
  kind         VARCHAR(255),
  vlan_id      INTEGER,
  mtu          INTEGER,
  oper_status  VARCHAR(255),
  FOREIGN KEY (asset_id) REFERENCES asset(id)
);
CREATE INDEX interface_mac ON interface (mac);

CREATE TABLE ip_address (
  id           CHAR(36) PRIMARY KEY,
  interface_id CHAR(36) NOT NULL,
  address      VARBINARY(16) NOT NULL,
  family       SMALLINT NOT NULL CHECK (family IN (4, 6)),
  prefix_len   SMALLINT,
  network_id   CHAR(36),
  scope        VARCHAR(255) NOT NULL,
  is_primary   BOOLEAN NOT NULL DEFAULT FALSE,
  source       VARCHAR(255) NOT NULL,
  first_seen   DATETIME(6) NOT NULL,
  last_seen    DATETIME(6) NOT NULL,
  UNIQUE (interface_id, address),
  FOREIGN KEY (interface_id) REFERENCES interface(id),
  FOREIGN KEY (network_id) REFERENCES network(id)
);
CREATE INDEX ip_address_addr ON ip_address (family, address);

CREATE TABLE dns_record (
  id           CHAR(36) PRIMARY KEY,
  server       VARCHAR(255) NOT NULL,
  zone         VARCHAR(255) NOT NULL,
  name         VARCHAR(255) NOT NULL,
  type         VARCHAR(255) NOT NULL,
  value        VARCHAR(512) NOT NULL,
  ttl          INTEGER,
  rec_key      CHAR(64) NOT NULL UNIQUE,  -- sha256(server|zone|name|type|value), calcolato dall'applicazione
  first_seen   DATETIME(6) NOT NULL,
  last_seen    DATETIME(6) NOT NULL
);
CREATE INDEX dns_record_name ON dns_record (name);

CREATE TABLE service (
  id            CHAR(36) PRIMARY KEY,
  asset_id      CHAR(36) NOT NULL,
  ip_address_id CHAR(36),
  proto         VARCHAR(255) NOT NULL,
  port          INTEGER NOT NULL,
  state         VARCHAR(255) NOT NULL,
  product       VARCHAR(255),
  version       VARCHAR(255),
  banner        TEXT,
  first_seen    DATETIME(6) NOT NULL,
  last_seen     DATETIME(6) NOT NULL,
  FOREIGN KEY (asset_id) REFERENCES asset(id),
  FOREIGN KEY (ip_address_id) REFERENCES ip_address(id)
);

CREATE TABLE directory (
  id           CHAR(36) PRIMARY KEY,
  name         VARCHAR(255) NOT NULL UNIQUE,
  flavor       VARCHAR(255) NOT NULL,
  url          VARCHAR(255) NOT NULL,
  base_dn      VARCHAR(255) NOT NULL
);

CREATE TABLE directory_object (
  id           CHAR(36) PRIMARY KEY,
  directory_id CHAR(36) NOT NULL,
  asset_id     CHAR(36),
  dn           VARCHAR(512) NOT NULL,
  cn           VARCHAR(255),
  fqdn         VARCHAR(255),
  os_attr      VARCHAR(255),
  enabled      BOOLEAN,
  last_logon   DATETIME(6),
  attributes   JSON,
  UNIQUE (directory_id, dn),
  FOREIGN KEY (directory_id) REFERENCES directory(id),
  FOREIGN KEY (asset_id) REFERENCES asset(id)
);

CREATE TABLE link_l2 (
  id                  CHAR(36) PRIMARY KEY,
  local_interface_id  CHAR(36) NOT NULL,
  remote_interface_id CHAR(36) NOT NULL,
  method              VARCHAR(255) NOT NULL,
  vlan_id             INTEGER,
  last_seen           DATETIME(6) NOT NULL,
  FOREIGN KEY (local_interface_id) REFERENCES interface(id),
  FOREIGN KEY (remote_interface_id) REFERENCES interface(id)
);

CREATE TABLE observation (
  id           BIGINT AUTO_INCREMENT PRIMARY KEY,
  scan_id      CHAR(36) NOT NULL,
  collector    VARCHAR(255) NOT NULL,
  target_ref   VARCHAR(255) NOT NULL,
  payload      JSON NOT NULL,
  observed_at  DATETIME(6) NOT NULL,
  FOREIGN KEY (scan_id) REFERENCES scan(id)
);
CREATE INDEX observation_time ON observation (observed_at);

CREATE TABLE change_log (
  id           BIGINT AUTO_INCREMENT PRIMARY KEY,
  scan_id      CHAR(36),
  entity       VARCHAR(255) NOT NULL,
  entity_id    CHAR(36) NOT NULL,
  field        VARCHAR(255) NOT NULL,
  old_value    TEXT,
  new_value    TEXT,
  changed_at   DATETIME(6) NOT NULL,
  FOREIGN KEY (scan_id) REFERENCES scan(id)
);

CREATE TABLE snapshot (
  id           CHAR(36) PRIMARY KEY,
  name         VARCHAR(255) NOT NULL UNIQUE,
  created_at   DATETIME(6) NOT NULL,
  scan_ids     JSON NOT NULL
);

CREATE TABLE correlation_override (
  id           CHAR(36) PRIMARY KEY,
  left_ref     VARCHAR(255) NOT NULL,
  right_ref    VARCHAR(255) NOT NULL,
  decision     VARCHAR(255) NOT NULL,
  author       VARCHAR(255),
  created_at   DATETIME(6) NOT NULL,
  UNIQUE (left_ref, right_ref)
);

CREATE TABLE finding (
  id           CHAR(36) PRIMARY KEY,
  rule         VARCHAR(255) NOT NULL,
  severity     VARCHAR(255) NOT NULL,
  subject_ref  VARCHAR(255) NOT NULL,
  detail       JSON,
  opened_at    DATETIME(6) NOT NULL,
  closed_at    DATETIME(6)
);

CREATE TABLE action_log (
  id           BIGINT AUTO_INCREMENT PRIMARY KEY,
  actor        VARCHAR(255) NOT NULL,
  action       VARCHAR(255) NOT NULL,
  target_ref   VARCHAR(255) NOT NULL,
  request      JSON,
  result       VARCHAR(255) NOT NULL,
  at           DATETIME(6) NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS action_log;
DROP TABLE IF EXISTS finding;
DROP TABLE IF EXISTS correlation_override;
DROP TABLE IF EXISTS snapshot;
DROP TABLE IF EXISTS change_log;
DROP TABLE IF EXISTS observation;
DROP TABLE IF EXISTS link_l2;
DROP TABLE IF EXISTS directory_object;
DROP TABLE IF EXISTS directory;
DROP TABLE IF EXISTS service;
DROP TABLE IF EXISTS dns_record;
DROP TABLE IF EXISTS ip_address;
DROP TABLE IF EXISTS interface;
DROP TABLE IF EXISTS asset_ref;
DROP TABLE IF EXISTS asset;
DROP TABLE IF EXISTS network;
DROP TABLE IF EXISTS scan;
