# Credenziali

Le credenziali delle sorgenti stanno in un file locale cifrato con age, mai
nella configurazione.

- `netdesk creds set NOME --kind TIPO [--user U] [--extra chiave=valore ...]`
  aggiunge o sostituisce una credenziale; il segreto viene chiesto a terminale.
- `netdesk creds list` le elenca senza segreti.
- `netdesk creds rm NOME` ne rimuove una.

Nella GUI: menu *Gestione › Gestisci le credenziali…* (vedi
[Interfaccia grafica](help:gui)).

## Passphrase o file di chiave

- **Uso interattivo**: il file è cifrato con una passphrase chiesta all'avvio.
- **Servizio o cron**: `netdesk creds keygen` crea un file di chiave X25519
  con permessi 0600, da indicare in `credentials.key_file`. Un file di
  chiave leggibile da altri viene rifiutato. Nella GUI, *Gestione › Crea
  un file di chiave…* lo crea e ci ricifra l'archivio esistente.
- **netdesk serve**: per le scansioni avviate dalla GUI remota il server
  apre le credenziali con `credentials.key_file` (o con `NETDESK_PASSPHRASE`);
  senza, funzionano solo le sorgenti che non ne usano.

La variabile `NETDESK_PASSPHRASE` funziona ma è sconsigliata (resta
nell'ambiente del processo).

La passphrase (o il file di chiave) è anche il **codice di sicurezza** per
cambiare le password del database: vedi [Database](help:database).

## Cosa mettere per ogni tipo

- **proxmox**: `--user 'utente@realm!tokenid'`, segreto = valore del token.
- **vsphere**, **arista**, **opnsense**: utente e password (per OPNsense:
  API key e API secret).
- **ldap**: `--user` = DN o UPN di bind, segreto = password; senza
  credenziale il bind è anonimo.
- **snmp**: v2c → segreto = community; v3 → `--user` = utente, segreto =
  password di autenticazione, `--extra auth_proto=SHA256` (SHA, SHA256,
  SHA512), `--extra priv_proto=AES` (AES, AES256); la password di cifratura
  `priv_secret` viene chiesta a parte. Senza priv_secret: authNoPriv.
- **dns** (TSIG): `--user` = nome della chiave, segreto = chiave in base64,
  `--extra algorithm=hmac-sha256`.
- **dhcp** (Kea): utente e password dell'autenticazione basic, se attiva.
- **ssh**: `--user` = utente sui server (senza privilegi), segreto =
  password; oppure `--extra key_file=/percorso/chiave` con una chiave
  privata OpenSSH e, se la chiave è cifrata, segreto = passphrase. Senza
  password né chiave si usa l'agente SSH. Il file della chiave deve essere
  leggibile solo dall'utente che esegue NetDesk.
- **dbadmin**: l'amministratore del server del database, con il nome
  `database-admin`. Non si scrive a mano: lo salvano la creazione del
  database (*Salva la password dell'amministratore*, `--save-admin`) e
  `netdesk db password`.

Usare sempre account in **sola lettura**: NetDesk non modifica mai le sorgenti.
