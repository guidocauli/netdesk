# Interfaccia grafica

`netdesk-gui` è un programma nativo: non serve un browser.

## Connessione

All'avvio chiede come connettersi e ricorda l'ultima scelta (mai il token).
Si cambia con il pulsante del computer nella barra in alto. Al primo avvio,
senza configurazione, propone di creare il database: la stessa procedura
è nel dialogo di connessione con *Nuovo database…* (vedi
[Database](help:database)).

Il pulsante con la persona, nella barra in alto, cambia la password
dell'utente di NetDesk o dell'amministratore del database (MySQL/MariaDB,
PostgreSQL), con il codice di sicurezza delle credenziali; vedi
[Database](help:database).

I dialoghi (connessione, nuovo database, modifiche, conferme, errori,
scelta dei file) sono finestre vere: si spostano e si ridimensionano, e
**Esc** li chiude. Mentre un dialogo è aperto la finestra da cui viene resta
nitida, senza sfocatura né scurimento, ma non accetta clic: un clic riporta
in primo piano il dialogo.

- **Database locale**: il file di configurazione di netdesk; legge e scrive
  direttamente il database, senza server. Da riga di comando: `-c file.yaml`.
- **Server NetDesk remoto**: l'indirizzo di `netdesk serve`, il token e,
  se serve, la CA interna. Da riga di comando: `-url https://host:8470`, con il
  token da `-token-file` (file 0600) o dalla variabile `NETDESK_TOKEN`.
  Verso un server non locale il token viaggia solo su https.

## Menu

La barra dei menu porta a tutte le funzioni di NetDesk, senza riga di
comando. Le voci che non si possono usare (senza connessione, con un server
in sola lettura, o che riguardano solo la configurazione locale) sono spente.

- **File**: connessione, nuovo database, stato del database (come
  `netdesk db status`), password del database, copia della riga ed
  esportazione in CSV della tabella visibile.
- **Visualizza**: tutte le schede; *Aggiorna* (F5); su Linux *Sistema
  grafico* (vedi sotto).
- **Scansioni**: *Nuova scansione…* (Ctrl+N, o il pulsante ▶ nella barra),
  *Scansiona tutte le sorgenti attive*, *Scansiona una sorgente* con
  l'elenco delle sorgenti, *Gestisci sorgenti…*, poi *Riconcilia*, *Applica
  la retention* e *Importa le reti dalla configurazione* (come `netdesk
  reconcile`, `prune` e `networks sync`).
- **Gestione**: nuova rete, incongruenze, registro delle azioni; poi le
  credenziali: gestione dell'archivio cifrato, creazione del file di chiave,
  *Blocca le credenziali* per dimenticare la passphrase.
- **Vulnerabilità**: aggiornamento del database (come `netdesk vulns
  update`), controllo dei pacchetti, stato, controllo di NetDesk stesso.
- **Aiuto**: questa guida e le informazioni sul programma.

## Wayland e compositor a tiling

Su Linux la GUI funziona su X11 e, in modo nativo, su Wayland: è lo stesso
programma, la scelta avviene all'avvio.

- **Automatico** (predefinito): sui compositor a tiling (niri, Hyprland,
  sway, river…) NetDesk usa Wayland nativo; altrove decide il sistema (su
  GNOME, che non offre le decorazioni lato server, si passa a XWayland per
  avere la barra del titolo).
- *Visualizza › Sistema grafico* forza *Wayland nativo* o *X11* (vale dal
  riavvio); la variabile `FYNE_PLATFORM=wayland|x11` ha la precedenza su
  tutto. *Informazioni* (pulsante ⓘ) dice cosa è in uso.
- In Wayland l'identificativo delle finestre è `io.netdesk.gui`, come il
  file .desktop: icona e regole del compositor lo riconoscono.
  `NETDESK_DEBUG_DISPLAY=1` scrive sul terminale sistema grafico, scala e
  spazio dello schermo visti all'apertura delle finestre.
- Dimensioni: all'avvio nessuna finestra supera lo schermo (un compositor
  Wayland taglierebbe la parte in più); sui compositor a tiling la
  dimensione della finestra principale la decide il compositor (non viene
  ripristinata né salvata), altrove si ricorda quella dell'ultima volta.
  Ogni finestra si stringe fino a 420×300 (i dialoghi fino a 360×220), così
  entra anche in una colonna stretta: le schede in più vanno nel menu ….
- I dialoghi sono finestre con lo stesso identificativo e il titolo del
  dialogo (la finestra principale e quelle degli asset cominciano con
  «NetDesk —»): per farli galleggiare, in niri
  `window-rule { match app-id="^io\\.netdesk\\.gui$"; exclude title="^NetDesk"; open-floating true; }`,
  in Hyprland
  `windowrulev2 = float, class:^(io\.netdesk\.gui)$, title:negative:^NetDesk`.

## Scansioni

*Nuova scansione…* ha due schede:

- **Sorgenti configurate**: si spuntano le sorgenti della configurazione
  (all'apertura quelle attive) e si avvia.
- **Scansione puntuale**: una scansione al volo su qualsiasi tipo di asset o
  dispositivo, senza toccare la configurazione: si sceglie il tipo (rete con
  nmap, server via SSH, switch e router via SNMP, switch Arista, Proxmox,
  vSphere, directory LDAP, DNS, lease DHCP, firewall OPNsense), la
  destinazione, la credenziale e le opzioni. Per ogni tipo il dialogo dice
  cosa mettere e dà un esempio. Con *Salva anche come sorgente* diventa una
  sorgente della configurazione.

Prima di partire tutto viene controllato: nome, destinazione nel formato
giusto (URL, host, reti CIDR, intervalli; niente opzioni di nmap nascoste
nella destinazione), profilo, opzioni `chiave=valore`, credenziale esistente
e del tipo giusto (obbligatoria per i tipi che la richiedono, esclusa per
nmap). Se una sorgente usa credenziali, la GUI chiede la passphrase
dell'archivio una volta per connessione (con `credentials.key_file` non la
chiede).

La scansione gira in una finestra che ne mostra l'avanzamento riga per riga,
come la riga di comando: raccolta, controllo delle vulnerabilità,
riconciliazione, retention. *Interrompi* la ferma; chiudere la finestra no
(l'esito resta nella barra di stato). Ne gira una alla volta; alla fine le
schede si ricaricano.

Con un server remoto le operazioni girano sul server, con la sua
configurazione e le sue credenziali: servono `api.write: true` e, per le
sorgenti con credenziali, `credentials.key_file` sul server.

## Sorgenti e credenziali

*Scansioni › Gestisci sorgenti…* elenca le sorgenti della configurazione
locale: *Nuova…*, *Modifica…*, *Attiva/disattiva*, *Elimina* e
*Scansiona*. Le modifiche si scrivono subito nel file, lasciando com'è il
resto (commenti compresi), e il file resta valido: una sorgente con lo
stesso nome o non valida non viene salvata.

*Gestione › Gestisci le credenziali…* apre l'archivio cifrato e ne
elenca le voci senza segreti (vedi [Credenziali](help:credenziali)): si
aggiungono, si modificano (un segreto lasciato vuoto resta quello di prima)
e si eliminano; eliminando una credenziale usata da una sorgente la GUI lo
dice. *Crea un file di chiave…* crea il file X25519 e, se richiesto, ci
ricifra l'archivio e lo scrive in `credentials.key_file`: da quel momento la
passphrase non serve più (e non apre più l'archivio). Se un passaggio non
riesce, tutto torna com'era.

In remoto sorgenti e credenziali si vedono (senza segreti) ma si cambiano
sul server.

## Schede

- **Riepilogo**: conteggi per tipo, stato, incongruenze e rete; ogni casella
  porta alla scheda con il dettaglio.
- **Mappa**: vedi [Mappa](help:mappa).
- **Inventario**: tutti gli asset, filtrabili per tipo, stato e nome o
  indirizzo; un clic apre la scheda nel pannello a destra, *Finestra* la apre
  in una finestra a sé, con le azioni di [gestione](help:gestione).
- **Indirizzi**: tutti gli IP, filtrabili per famiglia, rete, VLAN, tipo di
  asset, link-local.
- **Reti**: reti dichiarate, importate e create a mano, con il numero di
  indirizzi; *Indirizzi* mostra quelli della rete scelta.
- **VLAN** e **VXLAN**: VLAN con apparati, reti e membri; VNI con VTEP.
- **Incongruenze**: vedi [Riconciliazione](help:riconciliazione).
- **Vulnerabilità**: le vulnerabilità note dei pacchetti, dalla più grave;
  *Mostra* sceglie fra quelle da segnalare, quelle con correzione e tutte.
  *Controlla ora* confronta i pacchetti con il database (in remoto quello
  del server), *Controllo di NetDesk* controlla i programmi stessi,
  *Database* mostra lo stato del database e lo storico dei controlli. Nella
  scheda di un asset con inventario, il pulsante *Vulnerabilità* apre la
  finestra con vulnerabilità, pacchetti e aggiornamenti. Vedi
  [Vulnerabilità note](help:vulnerabilita).
- **Collegamenti**: collegamenti L2 da LLDP, CDP e tabella MAC.
- **Scansioni**: lo storico delle raccolte.
- **Registro**: le azioni di gestione.

## Tabelle

Un clic sull'intestazione ordina (IP e numeri per valore), un secondo clic
inverte. Il campo *Filtra…* cerca in tutte le colonne. Dalla barra in alto:
copia della riga scelta negli appunti e **esportazione CSV** di ciò che si
vede (le celle che un foglio di calcolo eseguirebbe come formula sono
neutralizzate).

## Tasti

- **F1**: guida dell'argomento della scheda corrente
- **F5** o **Ctrl+R**: ricarica
- **Ctrl+F**: vai al filtro della tabella
