# Installazione

## Linux

- **Debian, Ubuntu**: `sudo apt install ./netdesk_VERSIONE_amd64.deb`
- **RHEL, AlmaLinux, Fedora**: `sudo dnf install ./netdesk-VERSIONE.x86_64.rpm`
- **Altre distribuzioni**: estrarre l'archivio `netdesk-VERSIONE-linux-amd64.tar.gz`
  ed eseguire `sudo ./install.sh` (in /usr/local) oppure `./install.sh --user`
  (in ~/.local, senza privilegi). `install.sh --uninstall` rimuove tutto.

I pacchetti installano `netdesk` e `netdesk-gui` in /usr/bin (o /usr/local/bin),
la voce **NetDesk** nel menu delle applicazioni (file .desktop) con l'icona
in tutte le misure, e il servizio systemd facoltativo `netdesk.service`.

Requisiti: Linux x86-64 con glibc 2.34 o successiva (AlmaLinux/RHEL 9,
Ubuntu 22.04, Debian 12 e successive). La GUI ha bisogno delle librerie
grafiche di una normale installazione desktop (OpenGL o EGL, X11 o Wayland),
che i pacchetti dichiarano come dipendenze.

### Servizio (netdesk serve)

Il servizio non è attivo dopo l'installazione. I pacchetti creano l'utente di
sistema **netdesk** e la cartella /etc/netdesk. Per usarlo:

1. creare la configurazione come utente netdesk:
   `sudo -u netdesk env NETDESK_HOME=/etc/netdesk netdesk init`, poi in
   /etc/netdesk/netdesk.yaml mettere `database.dsn` sotto /var/lib/netdesk
   (es. `sqlite:///var/lib/netdesk/netdesk.db`), `vulns.dir:
   /var/lib/netdesk/vulndb` e `credentials.key_file`;
2. creare il file di chiave e le credenziali, sempre come utente netdesk:
   `sudo -u netdesk env NETDESK_HOME=/etc/netdesk netdesk creds keygen`
   (vedi [Credenziali](help:credenziali));
3. `sudo systemctl enable --now netdesk`.

Per le [vulnerabilità note](help:vulnerabilita) c'è anche il timer
`netdesk-vulns.timer`: ogni notte aggiorna il database e confronta i
pacchetti (`netdesk vulns update` e `netdesk vulns check`, come utente
netdesk). Si attiva con `sudo systemctl enable --now netdesk-vulns.timer`.

Il servizio gira come utente netdesk, con il sistema in sola lettura salvo
/var/lib/netdesk e le protezioni di systemd attive. Disinstallando il
pacchetto, configurazione e dati restano: si tolgono a mano.

## Windows

`netdesk-VERSIONE-setup-x64.exe` installa NetDesk per l'utente corrente
(senza privilegi) o per tutti gli utenti, con la voce nel menu Start, l'icona
sul desktop facoltativa e il disinstallatore in "App installate".
`netdesk.exe` (riga di comando) si trova nella cartella di installazione; la
voce **NetDesk (riga di comando)** del menu Start apre un prompt pronto per
usarlo, senza modificare il PATH del sistema. Configurazione e dati
dell'utente restano anche dopo la disinstallazione.

## macOS

Aprire `NetDesk-VERSIONE.dmg` e trascinare **NetDesk** in Applicazioni. La
riga di comando è dentro il pacchetto:
`/Applications/NetDesk.app/Contents/MacOS/netdesk`.
Il programma non è firmato da Apple: la prima volta aprirlo con clic destro →
Apri.

## Configurazione iniziale

Vedi [Avvio rapido](help:avvio-rapido) e [Configurazione](help:configurazione).
