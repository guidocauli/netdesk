# Sicurezza

- **Account in sola lettura** sulle sorgenti: NetDesk non le modifica mai.
- **Credenziali** cifrate (age), mai nella configurazione né in riga di
  comando; il file di chiave deve avere permessi 0600.
- **Database** SQLite con permessi 0600; nei messaggi le password dei DSN non
  compaiono. La password dell'amministratore del database si salva solo se
  richiesto, cifrata nell'archivio delle credenziali; per cambiare le
  password del database serve la passphrase o il file di chiave, e se la
  nuova password non si può registrare sul server torna quella di prima.
- **Server**: su un indirizzo non locale `netdesk serve` richiede il token;
  usare l'HTTPS (`api.tls_cert`, `api.tls_key`). La gestione via API è spenta
  finché non si imposta `api.write: true`; le scritture vogliono JSON e
  rifiutano le richieste da altre origini, così una pagina web non può
  pilotare un server locale.
- **GUI remota**: il token non viene salvato; da riga di comando si legge da
  un file 0600 o da `NETDESK_TOKEN`, non da un argomento (visibile agli altri
  utenti). Verso un server non locale il token viaggia solo su https; i
  redirect non vengono seguiti.
- **Dati ostili**: nomi e testi raccolti (DNS, LLDP, SNMP, directory) sono
  sempre mostrati come testo, mai interpretati; nell'esportazione CSV le celle
  che inizierebbero una formula sono neutralizzate.
- **Registro**: ogni azione di gestione, anche fallita, è registrata.
- **SSH**: la sorgente ssh esegue solo comandi di lettura con un utente senza
  privilegi. Le chiavi degli host sono verificate con known_hosts: con
  `host_key: strict` un host sconosciuto è rifiutato, con `accept-new` viene
  registrato la prima volta, e una chiave cambiata è **sempre** rifiutata
  (possibile attacco man-in-the-middle). Un file di chiave privata leggibile
  da altri utenti viene rifiutato, come fa OpenSSH.
- **NetDesk stesso**: `netdesk vulns self` controlla che i programmi non
  contengano vulnerabilità note di Go o delle librerie usate.
