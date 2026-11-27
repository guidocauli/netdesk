-- NetDesk - Guido Cauli <guido.cauli@gmail.com>
-- Schema iniziale, dialetto PostgreSQL.

-- +goose Up
CREATE TABLE scan (
  id           UUID PRIMARY KEY,
  collector    TEXT NOT NULL,
  target       TEXT NOT NULL,
  profile      TEXT,
  started_at   TIMESTAMPTZ NOT NULL,
  finished_at  TIMESTAMPTZ,
  status       TEXT NOT NULL,
  stats        JSONB
);

CREATE TABLE network (
  id           UUID PRIMARY KEY,
  cidr         CIDR NOT NULL UNIQUE,
  family       SMALLINT NOT NULL CHECK (family IN (4, 6)),
  vlan_id      INTEGER,
  name         TEXT,
  site         TEXT,
  gateway      INET,
  origin       TEXT NOT NULL
);

CREATE TABLE asset (
  id           UUID PRIMARY KEY,
  kind         TEXT NOT NULL,
  display_name TEXT NOT NULL,
  vm_uuid      UUID,
  bios_uuid    UUID,
  serial       TEXT,
  os_family    TEXT,
  os_name      TEXT,
  os_version   TEXT,
  vendor       TEXT,
  model        TEXT,
  owner        TEXT,
  status       TEXT NOT NULL DEFAULT 'active',
  hosted_on    UUID REFERENCES asset(id),
  first_seen   TIMESTAMPTZ NOT NULL,
  last_seen    TIMESTAMPTZ NOT NULL
);
CREATE INDEX asset_vm_uuid ON asset (vm_uuid);

-- Riferimento stabile di ogni sorgente all'asset (es. proxmox:pve07/qemu/142).
CREATE TABLE asset_ref (
  ref          TEXT PRIMARY KEY,
  asset_id     UUID NOT NULL REFERENCES asset(id),
  collector    TEXT NOT NULL,
  last_seen    TIMESTAMPTZ NOT NULL
);
CREATE INDEX asset_ref_asset ON asset_ref (asset_id);
CREATE INDEX asset_serial ON asset (serial);

CREATE TABLE interface (
  id           UUID PRIMARY KEY,
  asset_id     UUID NOT NULL REFERENCES asset(id),
  name         TEXT,
  mac          MACADDR,
  kind         TEXT,
  vlan_id      INTEGER,
  mtu          INTEGER,
  oper_status  TEXT
);
CREATE INDEX interface_mac ON interface (mac);

CREATE TABLE ip_address (
  id           UUID PRIMARY KEY,
  interface_id UUID NOT NULL REFERENCES interface(id),
  address      INET NOT NULL,
  family       SMALLINT NOT NULL CHECK (family IN (4, 6)),
  prefix_len   SMALLINT,
  network_id   UUID REFERENCES network(id),
  scope        TEXT NOT NULL,
  is_primary   BOOLEAN NOT NULL DEFAULT FALSE,
  source       TEXT NOT NULL,
  first_seen   TIMESTAMPTZ NOT NULL,
  last_seen    TIMESTAMPTZ NOT NULL,
  UNIQUE (interface_id, address)
);
CREATE INDEX ip_address_addr ON ip_address USING gist (address inet_ops);

CREATE TABLE dns_record (
  id           UUID PRIMARY KEY,
  server       TEXT NOT NULL,
  zone         TEXT NOT NULL,
  name         TEXT NOT NULL,
  type         TEXT NOT NULL,
  value        TEXT NOT NULL,
  ttl          INTEGER,
  rec_key      CHAR(64) NOT NULL UNIQUE,  -- sha256(server|zone|name|type|value), calcolato dall'applicazione
  first_seen   TIMESTAMPTZ NOT NULL,
  last_seen    TIMESTAMPTZ NOT NULL
);
CREATE INDEX dns_record_name ON dns_record (name);

CREATE TABLE service (
  id            UUID PRIMARY KEY,
  asset_id      UUID NOT NULL REFERENCES asset(id),
  ip_address_id UUID REFERENCES ip_address(id),
  proto         TEXT NOT NULL,
  port          INTEGER NOT NULL,
  state         TEXT NOT NULL,
  product       TEXT,
  version       TEXT,
  banner        TEXT,
  first_seen    TIMESTAMPTZ NOT NULL,
  last_seen     TIMESTAMPTZ NOT NULL
);

CREATE TABLE directory (
  id           UUID PRIMARY KEY,
  name         TEXT NOT NULL UNIQUE,
  flavor       TEXT NOT NULL,
  url          TEXT NOT NULL,
  base_dn      TEXT NOT NULL
);

CREATE TABLE directory_object (
  id           UUID PRIMARY KEY,
  directory_id UUID NOT NULL REFERENCES directory(id),
  asset_id     UUID REFERENCES asset(id),
  dn           TEXT NOT NULL,
  cn           TEXT,
  fqdn         TEXT,
  os_attr      TEXT,
  enabled      BOOLEAN,
  last_logon   TIMESTAMPTZ,
  attributes   JSONB,
  UNIQUE (directory_id, dn)
);

CREATE TABLE link_l2 (
  id                  UUID PRIMARY KEY,
  local_interface_id  UUID NOT NULL REFERENCES interface(id),
  remote_interface_id UUID NOT NULL REFERENCES interface(id),
  method              TEXT NOT NULL,
  vlan_id             INTEGER,
  last_seen           TIMESTAMPTZ NOT NULL
);

CREATE TABLE observation (
  id           BIGSERIAL PRIMARY KEY,
  scan_id      UUID NOT NULL REFERENCES scan(id),
  collector    TEXT NOT NULL,
  target_ref   TEXT NOT NULL,
  payload      JSONB NOT NULL,
  observed_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX observation_time ON observation (observed_at);

CREATE TABLE change_log (
  id           BIGSERIAL PRIMARY KEY,
  scan_id      UUID REFERENCES scan(id),
  entity       TEXT NOT NULL,
  entity_id    UUID NOT NULL,
  field        TEXT NOT NULL,
  old_value    TEXT,
  new_value    TEXT,
  changed_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE snapshot (
  id           UUID PRIMARY KEY,
  name         TEXT NOT NULL UNIQUE,
  created_at   TIMESTAMPTZ NOT NULL,
  scan_ids     JSONB NOT NULL
);

CREATE TABLE correlation_override (
  id           UUID PRIMARY KEY,
  left_ref     TEXT NOT NULL,
  right_ref    TEXT NOT NULL,
  decision     TEXT NOT NULL,
  author       TEXT,
  created_at   TIMESTAMPTZ NOT NULL,
  UNIQUE (left_ref, right_ref)
);

CREATE TABLE finding (
  id           UUID PRIMARY KEY,
  rule         TEXT NOT NULL,
  severity     TEXT NOT NULL,
  subject_ref  TEXT NOT NULL,
  detail       JSONB,
  opened_at    TIMESTAMPTZ NOT NULL,
  closed_at    TIMESTAMPTZ
);

CREATE TABLE action_log (
  id           BIGSERIAL PRIMARY KEY,
  actor        TEXT NOT NULL,
  action       TEXT NOT NULL,
  target_ref   TEXT NOT NULL,
  request      JSONB,
  result       TEXT NOT NULL,
  at           TIMESTAMPTZ NOT NULL
);

-- +goose Down
DROP TABLE action_log;
DROP TABLE finding;
DROP TABLE correlation_override;
DROP TABLE snapshot;
DROP TABLE change_log;
DROP TABLE observation;
DROP TABLE link_l2;
DROP TABLE directory_object;
DROP TABLE directory;
DROP TABLE service;
DROP TABLE dns_record;
DROP TABLE ip_address;
DROP TABLE interface;
DROP TABLE asset_ref;
DROP TABLE asset;
DROP TABLE network;
DROP TABLE scan;
