Fixture di test per il collettore Arista eAPI.

- show_version, show_hostname, show_interfaces, show_vlan, show_lldp_neighbors_detail,
  show_mac_address-table, show_arp_vrf_all: risposte reali di EOS prese dai test di
  NAPALM (https://github.com/napalm-automation/napalm, licenza Apache 2.0, vedi
  LICENSE-napalm). A show_interfaces sono stati aggiunti Loopback1, Vlan100 e
  Port-Channel1.
- show_interfaces_switchport, show_port-channel, show_mlag, show_vxlan_vni,
  show_vxlan_vtep, show_interfaces_Vxlan1: costruite sui campi usati da ANTA
  (https://github.com/aristanetworks/anta) e OpenL2M.
