-- NetDesk - Guido Cauli <guido.cauli@gmail.com>
-- VLAN, VXLAN, MLAG e gerarchia delle interfacce, dialetto MySQL/MariaDB.

-- +goose Up
ALTER TABLE interface ADD COLUMN parent_id CHAR(36);
CREATE INDEX interface_parent ON interface (parent_id);
ALTER TABLE network ADD COLUMN vni INTEGER;

-- VLAN definite su un apparato o un hypervisor.
CREATE TABLE vlan (
  id           CHAR(36) PRIMARY KEY,
  asset_id     CHAR(36) NOT NULL,
  vlan_id      INTEGER NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094),
  name         VARCHAR(255),
  last_seen    DATETIME(6) NOT NULL,
  UNIQUE (asset_id, vlan_id),
  FOREIGN KEY (asset_id) REFERENCES asset(id)
);

-- Appartenenza di una porta o scheda a una VLAN: access, tagged (trunk) o native.
CREATE TABLE interface_vlan (
  id           CHAR(36) PRIMARY KEY,
  interface_id CHAR(36) NOT NULL,
  vlan_id      INTEGER NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094),
  mode         VARCHAR(255) NOT NULL,
  UNIQUE (interface_id, vlan_id),
  FOREIGN KEY (interface_id) REFERENCES interface(id)
);
CREATE INDEX interface_vlan_vlan ON interface_vlan (vlan_id);

-- VNI configurati su un VTEP, con la VLAN o il VRF a cui sono legati.
CREATE TABLE vxlan_vni (
  id           CHAR(36) PRIMARY KEY,
  asset_id     CHAR(36) NOT NULL,
  vni          INTEGER NOT NULL CHECK (vni BETWEEN 1 AND 16777215),
  vlan_id      INTEGER,
  vrf          VARCHAR(255),
  source_ip    VARCHAR(255),
  remote_vteps TEXT,              -- elenco JSON degli indirizzi dei VTEP remoti
  last_seen    DATETIME(6) NOT NULL,
  UNIQUE (asset_id, vni),
  FOREIGN KEY (asset_id) REFERENCES asset(id)
);
CREATE INDEX vxlan_vni_vni ON vxlan_vni (vni);

-- Stato MLAG di un apparato: i due membri di una coppia hanno lo stesso domain_id.
CREATE TABLE mlag (
  id           CHAR(36) PRIMARY KEY,
  asset_id     CHAR(36) NOT NULL UNIQUE,
  domain_id    VARCHAR(255) NOT NULL,
  peer_address VARCHAR(255),
  peer_link    VARCHAR(255),
  local_interface VARCHAR(255),
  state        VARCHAR(255),
  last_seen    DATETIME(6) NOT NULL,
  FOREIGN KEY (asset_id) REFERENCES asset(id)
);

-- +goose Down
DROP TABLE IF EXISTS mlag;
DROP TABLE IF EXISTS vxlan_vni;
DROP TABLE IF EXISTS interface_vlan;
DROP TABLE IF EXISTS vlan;
ALTER TABLE network DROP COLUMN vni;
DROP INDEX interface_parent ON interface;
ALTER TABLE interface DROP COLUMN parent_id;
