# Sorgenti

Ogni sorgente è una voce di `sources` nella [configurazione](help:configurazione).
Le opzioni vanno in `options`, come testo (`"true"`, `"8"`).
Dalla GUI si gestiscono con *Scansioni › Gestisci sorgenti…*, e con
*Scansioni › Nuova scansione…* si fa anche una scansione puntuale di
qualsiasi tipo senza aggiungerla alla configurazione (vedi
[Interfaccia grafica](help:gui)).

## proxmox — Proxmox VE 8+

Nodi (con le interfacce, bond, bridge e VLAN), VM e container LXC con
**tutti** gli indirizzi dal QEMU guest agent; i template sono esclusi.

- `target`: `https://pve01.dominio:8006`
- credenziale: token API con ruolo **PVEAuditor** più **VM.Monitor** su
  `/vms` (per il guest agent)
- `import_sdn` (vero): importa le zone e le reti di Proxmox SDN (VLAN, VXLAN, EVPN)

I riferimenti non contengono il nodo: una VM migrata resta lo stesso asset.

## vsphere — vCenter o ESXi

Host ESXi con le interfacce VMkernel e VM con tutti gli indirizzi dai VMware
Tools; VLAN dei port group standard e distribuiti.

- `target`: `https://vcenter.dominio/sdk`
- credenziale: account con ruolo in sola lettura

## nmap — reti fisiche

Scopre gli host attivi, i servizi e (come root, profilo full) il sistema
operativo. IPv4 e IPv6 (reti IPv6 non più ampie di /112).

- `target`: reti o host, separati da virgole
- `profile`: `discovery` (solo host attivi), `quick` (predefinito: 100 porte
  più usate e versioni), `full` (1000 porte, versioni e SO)
- opzioni: `timing` (0-5, predefinito 3), `max_rate` (pacchetti al secondo),
  `ports` (sostituisce le porte del profilo, es. `22,80,443`), `exclude`
  (host o reti da saltare), `nmap_path`

Un indirizzo visto solo da nmap diventa un **asset provvisorio**.

## dns — trasferimento di zona

Record di zone dirette e inverse con AXFR, TSIG facoltativo. I record spariti
vengono rimossi e registrati.

- `target`: il server DNS
- opzioni: `zones` (obbligatoria: elenco separato da virgole, anche zone in-addr.arpa e ip6.arpa)
- credenziale facoltativa: chiave TSIG

Il server deve permettere l'AXFR all'indirizzo di NetDesk.

## ldap — Active Directory, FreeIPA, OpenLDAP

Computer registrati in directory, con FQDN, sistema operativo, stato
(abilitato o no) e ultimo accesso.

- `target`: `ldaps://dc01.dominio:636`, oppure `ldap://` con `starttls: "true"`
- opzioni: `flavor` (`ad`, `freeipa`, `openldap`; vuoto = automatico),
  `base_dn` (vuoto = dal RootDSE), `filter`, `page_size` (500),
  `allow_plaintext` (`"true"` per permettere un bind con password su LDAP in
  chiaro: sconsigliato)

## snmp — switch e router

Sistema, interfacce, indirizzi, vicini LLDP e CDP, tabella MAC (FDB), ARP,
VLAN (Q-BRIDGE-MIB). È la base della [mappa](help:mappa).

- `target`: uno o più apparati
- credenziale: v2c o v3 (vedi [Credenziali](help:credenziali))
- opzioni: `port` (161), `timeout_s` (5), `fdb_max_macs` (8: le porte con
  più MAC sono uplink o hypervisor e non generano collegamenti), `arp`
  (`"false"` per ignorare la tabella ARP), `arp_unknown` (`ignore`: gli IP
  sconosciuti in ARP non diventano provvisori)

## arista — Arista EOS via eAPI

Solo comandi `show` su HTTPS: interfacce, switchport e VLAN, LLDP, MAC, ARP
di tutti i VRF, port-channel, MLAG, VXLAN (VNI, VTEP locale e remoti).

- `target`: uno o più switch
- sugli switch: `management api http-commands` con `protocol https`
- credenziale: utente in sola lettura
- opzioni: `fdb_max_macs` e `arp_unknown` come per SNMP

## dhcp — lease

Associazioni IP-MAC dai lease attivi.

- `format`: `kea` (target = URL del Kea Control Agent, hook lease_cmds;
  `v6: "true"` per i lease IPv6), `isc` (target = file dhcpd.leases),
  `dnsmasq` (target = file dnsmasq.leases)
- `unknown: ignore`: i client sconosciuti non diventano provvisori (utile
  sulle reti dei client)

## opnsense — firewall

Interfacce del firewall (che diventano reti importate), ARP e lease DHCP.

- `target`: `https://firewall`
- credenziale: API key e secret di un utente con sola lettura su
  Diagnostics, Status: Interfaces e servizi DHCP
- `unknown: ignore` come per DHCP

## ssh — server Linux

Sistema operativo, interfacce e **pacchetti installati** (dpkg o rpm) dei
server, per il controllo delle [vulnerabilità note](help:vulnerabilita).
Esegue solo comandi di lettura (os-release, ip, dpkg-query, rpm -qa) con
un utente qualsiasi: non servono sudo né root. Ogni host diventa un asset
che la correlazione unisce alla VM di Proxmox o vSphere (stesso MAC, UUID
della VM se leggibile).

- `target`: uno o più host (nome, IP o `host:porta`)
- credenziale: kind ssh (vedi [Credenziali](help:credenziali))
- opzioni: `port` (22), `timeout_s` (30), `parallel` (8 host alla volta),
  `known_hosts` (file delle chiavi degli host; predefinito
  `~/.ssh/known_hosts`), `host_key` (`strict`, predefinito: gli host
  sconosciuti sono rifiutati; `accept-new`: la chiave di un host nuovo viene
  registrata nel file, una chiave **cambiata** è sempre rifiutata)

Un host irraggiungibile diventa un avviso della scansione, gli altri vengono
letti lo stesso.

## Certificati

Per i certificati interni usare `ca_file` sulla sorgente. `insecure_tls`
disattiva la verifica: solo per prove.
