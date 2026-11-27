# NetDesk

**NetDesk** - Guido Cauli <guido.cauli@gmail.com>

Mappatura completa della rete per amministratori di sistema: inventario di
asset fisici e virtuali, tutti gli indirizzi IPv4 e IPv6, nomi DNS, sistemi
operativi, identità di directory, collegamenti L2, vulnerabilità note (CVE) dei
pacchetti, riconciliazione delle incongruenze ed evidenze ISO 27001.

Stato: **0.6.0-dev** (ultima release 0.5.0): tutte le sorgenti previste, mappa L2, VLAN e VXLAN, interfaccia
grafica nativa (netdesk-gui) e interfaccia web facoltativa, funzioni di gestione con
registro delle azioni, guida in linea, programmi di installazione, vulnerabilità note
dei server Linux e di NetDesk stesso. Il modello dati completo è nel
documento "NetDesk — Modello dati".

## Cosa funziona già

| Parte | Stato |
| --- | --- |
| Database SQLite, MySQL/MariaDB, PostgreSQL | schema completo, migrazioni, test su tutti e tre |
| Collettore Proxmox VE 8+ | nodi con i loro IP, VM e container LXC (template esclusi), UUID SMBIOS, **tutti** gli IP dal guest agent, sistema operativo, reti SDN |
| Collettore vSphere | host ESXi con le interfacce VMkernel, VM con **tutti** gli IP dai VMware Tools |
| Collettore LDAP | Active Directory, FreeIPA, OpenLDAP; rilevamento automatico, ricerca paginata, LDAPS o StartTLS |
| Collettore SNMP | v2c e v3; sistema, interfacce, IP, vicini LLDP e CDP, tabella MAC (FDB), ARP, VLAN (Q-BRIDGE-MIB) |
| Collettore Arista eAPI | solo comandi `show` su HTTPS: interfacce, switchport, VLAN, LLDP, MAC, ARP di tutti i VRF, port-channel, MLAG, VXLAN |
| VLAN | VLAN per apparato; porte e schede access, tagged, native (switch, VM Proxmox e vSphere, nodi, firewall); gerarchia bond/port-channel/bridge/VLAN |
| VXLAN | VNI con VLAN o VRF, VTEP locale e remoti (Arista); zone VXLAN/EVPN di Proxmox SDN |
| Collettore DHCP | Kea (Control Agent), ISC dhcpd.leases, dnsmasq.leases |
| Collettore OPNsense | interfacce (reti importate), ARP, lease Kea/Dnsmasq/ISC |
| Mappa L2 | collegamenti porta-porta (LLDP, CDP) e porta-dispositivo (FDB), con rimozione di quelli spariti |
| Collettore nmap | profili discovery, quick, full; servizi e versioni; SO stimato (come root); IPv4 e IPv6 |
| Collettore DNS | AXFR di zone dirette e reverse, TSIG facoltativo; i record spariti vengono rimossi e registrati |
| Correlazione | punteggio e soglie (unione 0,80, candidato 0,50) |
| Host scansionati | agganciati all'asset noto per MAC o per indirizzo già registrato; altrimenti asset provvisorio |
| Riconciliazione | finding aperti e chiusi in automatico (vedi sotto); oggetti di directory collegati agli asset |
| Credenziali | file cifrato age: passphrase o file di chiave 0600 |
| Retention | osservazioni grezze 14 giorni (configurabile) |
| Interfaccia grafica | `netdesk-gui`, nativa (Fyne), senza browser: in locale sul database o in remoto su `netdesk serve`; menu con tutte le funzioni della riga di comando, scansioni (anche puntuali) con avanzamento, sorgenti e credenziali, mappa, inventario con scheda, indirizzi, VLAN, VXLAN, incongruenze, collegamenti, esportazione CSV |
| Interfaccia web | facoltativa, incorporata in `netdesk serve` (`--no-web` o `api.web: false` per disattivarla) |
| Correlazione | doppioni fra sorgenti diverse uniti in automatico sopra 0,80, proposti fra 0,50 e 0,80 |
| Gestione | modifica (nome bloccato, proprietario, note, tipo), conferma dei provvisori, ritiro, unione, separazione, "sono distinti", accettazione del rischio con scadenza, reti a mano; tutto nel registro delle azioni |
| Collettore SSH | server Linux senza privilegi: sistema, interfacce, pacchetti dpkg/rpm (solo il kernel in uso); known_hosts con `strict` o `accept-new` |
| Vulnerabilità note | database OSV locale (Debian, Ubuntu, RHEL, AlmaLinux, Rocky; anche da mirror senza Internet), confronto con gli algoritmi di dpkg e rpm, gravità della distribuzione o CVSS, incongruenze per pacchetto con accettazione revocata se compaiono CVE nuove, storico dei controlli e degli aggiornamenti; controllo di NetDesk stesso con il database di Go |
| Guida in linea | 19 argomenti: GUI (F1, ricerca), `netdesk help`, `/help/` sul server; test che la legano al codice |
| Installazione | .deb, .rpm, .tar.gz con install.sh, setup Windows (NSIS), .app/.dmg per macOS; voce di menu, icone, servizio systemd |
| REST API | `/api/v1/` health, summary, scans, assets, assets/{id}, assets/{id}/packages, map, ips, findings, links, vlans, vxlan, networks, actions, vulns, vulns/status, vulns/self; gestione con `api.write: true` |

## Avvio rapido

```sh
netdesk init                 # crea ~/.config/netdesk/netdesk.yaml
netdesk migrate              # crea lo schema
netdesk creds set pve-cluster --kind proxmox --user 'netdesk@pve!ro'
netdesk networks sync        # importa le reti dichiarate
netdesk scan all             # tutte le sorgenti, poi la riconciliazione
netdesk findings             # report delle incongruenze
netdesk links --method lldp  # mappa L2
netdesk vlans --vlan 1008    # chi sta nella VLAN 1008
netdesk vxlan                # VNI per VTEP
netdesk ips --vlan 1008      # indirizzi della VLAN
netdesk ips --family 6 --network 2001:db8:10::/48
netdesk ips --kind vm --link-local --json
netdesk-gui -c ~/.config/netdesk/netdesk.yaml   # interfaccia grafica, senza browser
netdesk serve                # API e interfaccia web su http://127.0.0.1:8470/
netdesk serve --no-web       # solo API (per netdesk-gui remota e i report)
```

### Token Proxmox

Crea un token API in sola lettura (ruolo `PVEAuditor` più `VM.Monitor`
sul percorso `/vms` per leggere il guest agent). In NetDesk l'utente è
`utente@realm!tokenid` e il segreto è il valore del token. Per il certificato
del cluster usa `ca_file` nella sorgente; `insecure_tls: true` solo in prova.

### Interfaccia grafica (netdesk-gui)

`netdesk-gui` è un programma a sé, nativo, che non usa il browser. Lavora in
due modi:

- **locale**: apre direttamente il database della configurazione di
  `netdesk` (`-c file.yaml`), senza server. Un database SQLite inesistente non
  viene creato e il file resta con permessi 0600;
- **remoto**: si collega a un `netdesk serve` (`-url https://host:8470`), con
  il token preso da `-token-file` (file 0600) o da `NETDESK_TOKEN`, mai dalla
  riga di comando. Verso un server non locale il token viaggia solo su https;
  `-ca` aggiunge la CA interna. I redirect non vengono seguiti.

Senza opzioni chiede come connettersi e ricorda l'ultima scelta, mai il token.
Le schede sono le stesse dell'interfaccia web. La mappa è disegnata in modo
nativo: rotella per lo zoom, trascinamento, clic per i dettagli e i
collegamenti con le porte, doppio clic per la scheda, ricerca per nome o IP,
disposizione a forze, ad anelli per tipo o a griglia. Disegna solo quello che
è in vista ed evita le etichette sovrapposte, quindi regge il limite di 2000
nodi. Ogni tabella si ordina cliccando l'intestazione (IP e numeri per
valore), si filtra, copia la riga scelta negli appunti ed esporta in CSV
quello che si vede, con le celle che un foglio di calcolo eseguirebbe come
formula neutralizzate. F5 o Ctrl+R ricaricano, Ctrl+F va al filtro.

La GUI fa tutto quello che fa la riga di comando, dalla barra dei menu
(File, Visualizza, Scansioni, Gestione con le credenziali, Vulnerabilità, Aiuto):

- **scansioni** delle sorgenti configurate (tutte, alcune o una sola) e
  **scansioni puntuali** su qualsiasi tipo di asset o dispositivo (reti con
  nmap, server SSH, switch e router SNMP, Arista, Proxmox, vSphere, LDAP,
  DNS, lease DHCP, OPNsense), da salvare volendo come sorgenti; Ctrl+N o ▶;
- **riconciliazione, retention, import delle reti** e **aggiornamento del
  database delle vulnerabilità**, in una finestra con l'avanzamento riga per
  riga e il pulsante per interromperle;
- **gestione delle sorgenti** della configurazione (il file resta com'è,
  commenti compresi) e **delle credenziali** cifrate, con creazione del file
  di chiave;
- stato e password del database.

Tutti gli input vengono controllati prima di partire (destinazioni,
credenziali del tipo giusto, opzioni, nomi). In remoto le operazioni girano
sul server (`api.write: true`; per le sorgenti con credenziali serve
`credentials.key_file` sul server).

### Interfaccia web (facoltativa)

`netdesk serve` serve l'interfaccia e l'API dallo stesso indirizzo, senza
dipendenze esterne (Cytoscape.js è incorporato). La mappa mostra apparati di
rete e hypervisor, gli host collegati via LLDP/CDP o tabella MAC e le VM; si
filtra per VLAN. Con `api.token` impostato l'interfaccia chiede il token e lo
conserva solo per la sessione del browser. La pagina usa una Content Security
Policy rigida (nessuno script o stile in linea, nessuna risorsa esterna) e i
dati arrivano sempre come testo, mai come HTML: un nome ostile in DNS, LLDP o
directory non può eseguire codice. Le prove in Chrome sono in `tools/uitest`.
Con `netdesk serve --no-web` (o `api.web: false`) il server espone solo la
REST API: la pagina risponde 404 e il token resta obbligatorio.

### Gestione

Dalla GUI (pulsanti della scheda asset, delle incongruenze e delle reti), dalla
riga di comando (`netdesk asset`, `netdesk finding`, `netdesk networks`,
`netdesk actions`) o dall'API (con `api.write: true`). Ogni azione, anche fallita,
è nel registro con autore, data, richiesta ed esito. Un nome cambiato a mano
resta bloccato contro le scansioni; un'incongruenza accettata (nota obbligatoria,
scadenza facoltativa) esce dalle aperte finché la condizione resta. I dettagli
sono nella guida: `netdesk help gestione`.

### Creare il database

```sh
netdesk db create             # procedura guidata: SQLite, MySQL/MariaDB o PostgreSQL;
                              # crea database e utente sul server (con un amministratore),
                              # applica lo schema e scrive la configurazione
netdesk db status             # database in uso, versione dello schema, contenuto
netdesk db password           # cambia la password dell'utente di NetDesk (o --account admin);
                              # serve la passphrase delle credenziali o il file di chiave
```

La password dell'amministratore si salva solo se lo si sceglie (`--save-admin`,
o la casella nella procedura grafica), cifrata nell'archivio delle credenziali.
Nel cambio password, se la nuova non si può registrare, sul server torna
quella di prima. Nella GUI: pulsante con la persona nella barra in alto.

Al primo avvio `netdesk-gui` propone la stessa procedura (e la offre nel
dialogo di connessione con *Nuovo database…*). Un database che contiene già
tabelle di altri programmi non viene toccato. Dettagli: `netdesk help database`.

### Vulnerabilità note

```sh
netdesk scan server-linux     # sorgente ssh: pacchetti installati
netdesk vulns update          # database OSV delle distribuzioni usate
netdesk vulns check           # confronto e incongruenze vulnerable_package
netdesk vulns list            # le vulnerabilità da segnalare, dalla più grave
netdesk vulns self            # NetDesk stesso, con il database di Go
```

Dopo ogni scansione il confronto è automatico se il database c'è. Il timer
`netdesk-vulns.timer` aggiorna e controlla ogni notte. Senza Internet si usa
una copia degli archivi (`vulns.mirror`, `--from`). Dettagli: `netdesk help
vulnerabilita`.

### Guida in linea

`netdesk help` elenca gli argomenti, `netdesk help ARGOMENTO` ne mostra uno,
`netdesk help --search PAROLE` cerca. Nella GUI F1 apre l'argomento della scheda
corrente; il server la serve su `/help/`. I sorgenti sono in `internal/help/it/`;
i test falliscono se un comando, un'opzione, una regola o un endpoint non sono
documentati.

### Report degli orfani

| Regola | Significato | Gravità |
| --- | --- | --- |
| `dns_orphan` | record A/AAAA verso un IP che nessun asset attivo ha avuto negli ultimi `stale_days` giorni | warning |
| `ptr_mismatch` | PTR verso un nome i cui record diretti non contengono quell'IP | warning |
| `provisional_asset` | IP visto solo in scansione; si chiude da solo quando un'altra sorgente lo riconosce | warning |
| `no_dns` | asset attivo con indirizzi ma senza record diretto (solo se almeno una zona è stata trasferita) | info |
| `stale_asset` | asset non visto da nessuna sorgente da `stale_days` giorni | info |
| `directory_not_seen` | computer attivo in AD/FreeIPA/LDAP mai visto in rete | info |
| `directory_disabled_active` | account computer disabilitato ma asset attivo in rete | warning |
| `native_vlan_mismatch` | VLAN non taggata (access o nativa) diversa ai due capi di un collegamento LLDP/CDP | warning |
| `trunk_vlan_mismatch` | VLAN taggate diverse ai due capi di un trunk | info |
| `vxlan_vni_missing` | un VTEP invia un VNI a un VTEP noto che non lo ha configurato | warning |
| `mlag_domain_mismatch` | i due membri di una coppia MLAG hanno domini diversi | warning |
| `duplicate_candidate` | due asset che potrebbero essere la stessa macchina | warning |
| `vulnerable_package` | pacchetto con vulnerabilità note corrette dalla distribuzione (una per asset e pacchetto) | critical, warning o info |

I finding si aprono e si chiudono a ogni riconciliazione: restano aperti finché
il problema esiste, e la storia resta consultabile con `netdesk findings --all`.

### nmap e DNS

nmap deve essere installato (`options.nmap_path` per un percorso diverso).
Senza privilegi di root si usa la scansione TCP connect e il sistema operativo
non viene stimato. Le scansioni attive fanno scattare gli IDS (Wazuh compreso):
usa `max_rate`, `timing` ed `exclude` e concorda una finestra con chi gestisce
la rete.

Per il DNS il server deve consentire il trasferimento di zona (AXFR) all'host
di NetDesk, meglio se con una chiave TSIG:

```sh
netdesk creds set tsig-netdesk --kind dns --user netdesk-key   # segreto base64
```

### Directory, vSphere, SNMP, DHCP, OPNsense

- **LDAP**: un bind con password su `ldap://` senza StartTLS è rifiutato
  (`allow_plaintext: "true"` solo in laboratorio). Gli oggetti si collegano
  agli asset per MAC, IP dichiarato, FQDN risolto dal DNS o nome univoco.
- **vSphere**: account in sola lettura; le schede prendono il nome
  dall'hardware ("Network adapter 1").
- **SNMP v3**: `netdesk creds set switch-v3 --kind snmp --user netdesk
  --extra auth_proto=SHA256 --extra priv_proto=AES`; la password di
  autenticazione e quella di cifratura vengono chieste al prompt.
- **TSIG**: `netdesk creds set tsig-netdesk --kind dns --user netdesk-key
  --extra algorithm=hmac-sha512` (predefinito hmac-sha256).
- **Arista**: sugli switch `management api http-commands` con `protocol https`
  e un utente con privilegi di sola lettura; NetDesk invia solo comandi `show`
  e rifiuta eAPI in chiaro.
- **VLAN su vSphere**: un port group standard con VLAN 4095 (tutte, taggate dal
  guest) è registrato come scheda `vgt`, senza elencare le 4094 VLAN.
- **DHCP** (`isc`, `dnsmasq`): i file vanno letti sull'host di NetDesk.
- **OPNsense**: utente API con privilegi di sola lettura su Diagnostics,
  Status: Interfaces e il servizio DHCP in uso.

### Database

| DSN | Database |
| --- | --- |
| `sqlite:///var/lib/netdesk/netdesk.db` | SQLite (uso locale, un solo scrittore) |
| `mysql://utente:password@tcp(host:3306)/netdesk` | MySQL 8 / MariaDB 10.5+ |
| `postgres://utente:password@host:5432/netdesk?sslmode=require` | PostgreSQL 13+ |

Gli indirizzi sono salvati in 16 byte in SQLite e MySQL (IPv4 come
IPv4-mapped) e come `inet`/`cidr` nativi in PostgreSQL. Le migrazioni MySQL e
SQLite si generano da quelle PostgreSQL con `tools/genmig.py`.

### Credenziali in modalità server

```sh
netdesk creds keygen /etc/netdesk/netdesk.key   # permessi 0600
```

Imposta `credentials.key_file` nella configurazione: il servizio parte senza
passphrase e rifiuta il file di chiave se i permessi sono più larghi di 0600.
Per l'API esposta fuori da localhost è obbligatorio `api.token`.

## Compilazione

Serve Go 1.26 o successivo: `go.mod` chiede il toolchain go1.26.11, che Go
scarica da solo (lasciare `GOTOOLCHAIN=auto`). Le versioni precedenti di Go 1.26
hanno vulnerabilità note nella libreria standard. Alla fine `build_all.sh`
controlla i binari con il database delle vulnerabilità di Go
(`tools/vulncheck.sh`) e stampa un avviso per ogni modulo da aggiornare, con
versione, correzione e identificativi; la build prosegue. Con
`./build_all.sh --strict-vulns` (o `NETDESK_STRICT_VULNS=1`; anche
`build_installers.sh --strict-vulns`) si ferma se un modulo vulnerabile ha
codice usato dai programmi. `NETDESK_SKIP_VULNCHECK=1` salta il controllo,
`NETDESK_GO_DB=file:///cartella` usa una copia locale del database di Go; un
controllo che non può partire (rete, database) è solo un avviso.

```sh
go build ./cmd/netdesk        # CLI, API e web: nessun cgo, si compila ovunque
go build ./cmd/netdesk-gui    # GUI: richiede un compilatore C e le librerie grafiche
go test ./...
./build_all.sh                # CLI per Linux, Windows, macOS su amd64 e arm64,
                              # GUI dove c'è il compilatore C (NETDESK_NO_GUI=1 la salta)
```

La GUI usa OpenGL (Fyne) e va compilata con cgo. Pacchetti per compilarla:

| Sistema | Pacchetti |
| --- | --- |
| Debian/Ubuntu | `gcc libgl1-mesa-dev xorg-dev libxkbcommon-dev libwayland-dev wayland-protocols` |
| RHEL/AlmaLinux/Fedora | `gcc libX11-devel libXcursor-devel libXrandr-devel libXinerama-devel libXi-devel libXxf86vm-devel mesa-libGL-devel libxkbcommon-devel wayland-devel wayland-protocols-devel` (su RHEL/Alma serve CRB/EPEL) |
| Arch | `gcc libx11 libxcursor libxrandr libxinerama libxi mesa libxkbcommon wayland wayland-protocols` |

Per eseguirla bastano le librerie grafiche di una normale installazione
desktop (X11 e Wayland):

| Sistema | Librerie |
| --- | --- |
| Debian/Ubuntu | `libgl1 libegl1 libx11-6 libxcursor1 libxrandr2 libxinerama1 libxi6 libxxf86vm1 libwayland-client0 libwayland-cursor0 libwayland-egl1 libxkbcommon0` |
| RHEL/AlmaLinux/Fedora | `mesa-libGL mesa-libEGL libX11 libXcursor libXrandr libXinerama libXi libXxf86vm libwayland-client libwayland-cursor libwayland-egl libxkbcommon` |
| Arch | `mesa libglvnd libx11 libxcursor libxrandr libxinerama libxi libxxf86vm wayland libxkbcommon` |

Lo stesso programma gira su X11 e in Wayland nativo: sui compositor a
tiling (niri, Hyprland, sway, river…) sceglie da solo Wayland nativo, e si
può forzare da *Visualizza › Sistema grafico* o con
`FYNE_PLATFORM=wayland|x11`. Sui tiling la dimensione la decide il
compositor e ogni finestra si stringe fino a 420×300; su GNOME, per la barra
del titolo in Wayland nativo serve un plugin di libdecor
(`libdecor-0-plugin-1-gtk` su Debian/Ubuntu). Dettagli nella guida
(Interfaccia grafica). Da Linux si ottiene anche la versione Windows amd64 con
`gcc-mingw-w64-x86-64`, e `build_all.sh` la crea da solo se lo trova. Anche
Linux arm64 si compila da amd64, con `gcc-aarch64-linux-gnu` e le librerie
arm64 (multiarch: `dpkg --add-architecture arm64`, poi `libgl1-mesa-dev:arm64
libx11-dev:arm64 libxcursor-dev:arm64 libxrandr-dev:arm64 libxinerama-dev:arm64
libxi-dev:arm64 libxxf86vm-dev:arm64 libwayland-dev:arm64
libxkbcommon-dev:arm64`; su Ubuntu i pacchetti arm64 vengono da
ports.ubuntu.com). Per macOS la GUI va compilata su un Mac, con gli strumenti
da riga di comando di Xcode.

Test d'integrazione facoltativi: `NETDESK_TEST_LDAP=ldap://host` (OpenLDAP con
`dc=netdesk,dc=test`), `NETDESK_TEST_SNMP=host` (agente su porta 1161) e
`NETDESK_TEST_SSH=host:porta` con `NETDESK_TEST_SSH_PASSWORD` (utente ndscan) e
`NETDESK_TEST_SSH_KEY` (chiave con passphrase "frase segreta").

Test sugli altri database:

```sh
NETDESK_TEST_DSN='postgres://nd:pw@127.0.0.1/netdesk_test?sslmode=disable' go test ./internal/store/
NETDESK_TEST_DSN='mysql://nd:pw@tcp(127.0.0.1:3306)/netdesk_test' go test ./internal/store/
```

## Programmi di installazione

```sh
./build_installers.sh         # compila (build_all.sh) e crea dist/installers/
```

- **Linux** (amd64 e arm64): `netdesk_VERSIONE_ARCH.deb`,
  `netdesk-VERSIONE.x86_64.rpm` / `.aarch64.rpm` e
  `netdesk-VERSIONE-linux-ARCH.tar.gz` con `install.sh` (sistema, `--user` o
  `--prefix`, `--uninstall`). Installano netdesk e netdesk-gui, la voce di menu
  (`io.netdesk.gui.desktop`), le icone in tutte le misure, le pagine man e il
  servizio `netdesk.service` e il timer `netdesk-vulns.timer` (non attivi;
  utente di sistema `netdesk`).
  Dipendenze dichiarate comprese le librerie grafiche caricate a runtime.
  Requisito: glibc 2.34 o successiva (AlmaLinux/RHEL 9, Ubuntu 22.04, Debian 12);
  `build_all.sh` si ferma se la GUI ne richiede una più recente.
- **Windows**: `netdesk-VERSIONE-setup-x64.exe` (NSIS): per l'utente o per tutti,
  menu Start, icona sul desktop facoltativa, prompt con netdesk pronto (senza
  toccare il PATH), disinstallazione da "App installate". Gli eseguibili hanno
  icona, versione e manifest (go-winres).
- **macOS**: `packaging/macos/build-macos.sh` su un Mac crea `NetDesk.app`
  universale (Intel e Apple silicon) e il DMG.

Strumenti: dpkg-deb, rpmbuild, makensis; un formato senza il suo strumento
viene saltato con un avviso. Per icona e versione degli eseguibili Windows
serve go-winres: se non è installato lo script lo prende da solo con
`go run github.com/tc-hib/go-winres@v0.3.3` (la prima volta serve la rete);
per installarlo: `go install github.com/tc-hib/go-winres@v0.3.3`. I file sono in `packaging/`.

### Release

```sh
tools/release.sh              # build con --strict-vulns, installer, archivi dei
                              # binari per piattaforma, sorgenti, SHA256SUMS
```

Il risultato è in `dist/release/netdesk-VERSIONE/`: installer, un archivio dei
binari per ogni piattaforma (.tar.gz per Linux e macOS, .zip per Windows), i
sorgenti, le note di rilascio e i checksum.

## Struttura

```
cmd/netdesk/            riga di comando
cmd/netdesk-gui/        interfaccia grafica nativa
internal/api/           REST API
internal/backend/       accesso ai dati per la GUI: locale (database) o remoto (API)
internal/graphlayout/   disposizione della mappa (forze, anelli, griglia)
internal/help/          guida in linea (markdown in it/)
internal/gui/           interfaccia Fyne
internal/web/           interfaccia web incorporata
internal/collector/     collettori (proxmox, vsphere, nmap, dns, ldap, snmp, arista, dhcp, opnsense, ssh)
internal/vuln/          vulnerabilità: database OSV, confronto versioni dpkg/rpm, CVSS, controllo di Go
internal/vulnops/       aggiornamento, controllo e stato delle vulnerabilità (CLI, API, GUI)
internal/ops/           operazioni comuni a CLI, GUI e server: scansioni, riconciliazione, retention, reti
internal/config/        configurazione YAML
internal/correlate/     correlazione e soglie
internal/creds/         credenziali cifrate (age)
internal/ipaddr/        normalizzazione degli indirizzi
internal/model/         entità
internal/store/         database, dialetti, migrazioni, ingest
assets/icon/            icona (SVG, PNG, ICO)
tools/genmig.py         genera le migrazioni SQLite e MySQL
tools/uitest/           prove dell'interfaccia web in Chrome
packaging/              .desktop, icone, servizio systemd, install.sh, NSIS, macOS, man
build_installers.sh     programmi di installazione
```

Report bugs to: Guido Cauli <guido.cauli@gmail.com>
