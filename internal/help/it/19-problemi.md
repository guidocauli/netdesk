# Risoluzione dei problemi

- **"database inesistente"** (GUI): il percorso della configurazione punta a
  un SQLite che non esiste ancora; eseguire `netdesk migrate` o una scansione.
- **"token mancante o errato"**: controllare `api.token` sul server e il
  token in GUI (non viene salvato: va reinserito a ogni connessione).
- **"il token viaggerebbe in chiaro"**: per un server non locale usare
  https (`api.tls_cert`, `api.tls_key`).
- **"il server è in sola lettura"**: sul server serve `api.write: true`.
- **Certificato non riconosciuto**: indicare la CA interna (`ca_file` nella
  sorgente, *CA* nella connessione della GUI, `-ca` da riga di comando).
- **Proxmox senza indirizzi delle VM**: il QEMU guest agent deve essere
  installato e attivo nella VM, e il token deve avere VM.Monitor.
- **AXFR rifiutato**: il server DNS deve permettere il trasferimento
  all'indirizzo di NetDesk (o con la chiave TSIG).
- **nmap senza sistema operativo**: il profilo full lo rileva solo se
  NetDesk gira come root.
- **Troppi asset provvisori** su reti di client: `arp_unknown: ignore`
  (SNMP, Arista) o `unknown: ignore` (DHCP, OPNsense).
- **Due asset che sono la stessa macchina**: unirli (vedi
  [Correlazione](help:correlazione)); se vengono uniti per errore, *Separa*.
- **Mappa troncata a 2000 nodi**: filtrare per VLAN o togliere le VM.
- **ssh: "host sconosciuto"**: la chiave dell'host non è in `known_hosts`.
  Aggiungerla (`ssh-keyscan -H host >> file`, verificando l'impronta) o
  usare una volta `host_key: accept-new`.
- **ssh: "la chiave dell'host è cambiata"**: l'host è stato reinstallato o
  qualcuno si sta interponendo. Verificare l'impronta, poi togliere la riga
  vecchia (`ssh-keygen -R host -f file`).
- **"database delle vulnerabilità vuoto"**: eseguire `netdesk vulns update`;
  senza Internet usare un mirror (vedi [Vulnerabilità note](help:vulnerabilita)).
- **"sistema non supportato per il controllo delle vulnerabilità"**: la
  distribuzione non è fra quelle coperte da OSV in NetDesk (es. Alpine,
  Oracle Linux): i pacchetti vengono comunque inventariati.
- **Un aggiornamento di sicurezza appena uscito non è segnalato**: il
  database OSV lo recepisce con qualche ora o giorno di ritardo.
- **GUI su Linux senza finestra**: servono le librerie OpenGL e X11 o
  Wayland della sessione grafica.

Per segnalare un problema: Guido Cauli <guido.cauli@gmail.com>.
