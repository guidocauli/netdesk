-- NetDesk - Guido Cauli <guido.cauli@gmail.com>
-- VLAN, VXLAN, MLAG e gerarchia delle interfacce, dialetto PostgreSQL.

-- +goose Up
ALTER TABLE interface ADD COLUMN parent_id UUID;
CREATE INDEX interface_parent ON interface (parent_id);
ALTER TABLE network ADD COLUMN vni INTEGER;

-- VLAN definite su un apparato o un hypervisor.
CREATE TABLE vlan (
  id           UUID PRIMARY KEY,
  asset_id     UUID NOT NULL REFERENCES asset(id),
  vlan_id      INTEGER NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094),
  name         TEXT,
  last_seen    TIMESTAMPTZ NOT NULL,
  UNIQUE (asset_id, vlan_id)
);

-- Appartenenza di una porta o scheda a una VLAN: access, tagged (trunk) o native.
CREATE TABLE interface_vlan (
  id           UUID PRIMARY KEY,
  interface_id UUID NOT NULL REFERENCES interface(id),
  vlan_id      INTEGER NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094),
  mode         TEXT NOT NULL,
  UNIQUE (interface_id, vlan_id)
);
CREATE INDEX interface_vlan_vlan ON interface_vlan (vlan_id);

-- VNI configurati su un VTEP, con la VLAN o il VRF a cui sono legati.
CREATE TABLE vxlan_vni (
  id           UUID PRIMARY KEY,
  asset_id     UUID NOT NULL REFERENCES asset(id),
  vni          INTEGER NOT NULL CHECK (vni BETWEEN 1 AND 16777215),
  vlan_id      INTEGER,
  vrf          TEXT,
  source_ip    TEXT,
  remote_vteps TEXT,              -- elenco JSON degli indirizzi dei VTEP remoti
  last_seen    TIMESTAMPTZ NOT NULL,
  UNIQUE (asset_id, vni)
);
CREATE INDEX vxlan_vni_vni ON vxlan_vni (vni);

-- Stato MLAG di un apparato: i due membri di una coppia hanno lo stesso domain_id.
CREATE TABLE mlag (
  id           UUID PRIMARY KEY,
  asset_id     UUID NOT NULL UNIQUE REFERENCES asset(id),
  domain_id    TEXT NOT NULL,
  peer_address TEXT,
  peer_link    TEXT,
  local_interface TEXT,
  state        TEXT,
  last_seen    TIMESTAMPTZ NOT NULL
);

-- +goose Down
DROP TABLE mlag;
DROP TABLE vxlan_vni;
DROP TABLE interface_vlan;
DROP TABLE vlan;
ALTER TABLE network DROP COLUMN vni;
DROP INDEX interface_parent;
ALTER TABLE interface DROP COLUMN parent_id;
