# Database

NetDesk supporta in modo nativo tre database; lo schema è lo stesso e le
migrazioni sono automatiche (`netdesk migrate`, o all'avvio dei comandi).

- **SQLite** (predefinito, per uso personale): `sqlite:///percorso/netdesk.db`.
  Il file e i suoi file -wal e -shm sono resi leggibili solo dal proprietario
  (0600): l'inventario della rete è un dato sensibile.
- **MySQL / MariaDB**: `mysql://utente:password@tcp(host:3306)/netdesk`.
- **PostgreSQL**: `postgres://utente:password@host:5432/netdesk?sslmode=require`.
  Gli indirizzi usano i tipi nativi inet/cidr.

Con MySQL e PostgreSQL l'utente deve poter creare tabelle e indici nel
database indicato (le migrazioni). Nei messaggi la password non compare mai.

## Creare un database

La procedura guidata crea un database vuoto e lo collega a NetDesk: nella
GUI parte da sola al primo avvio ed è nel dialogo di connessione (*Nuovo
database…*); da riga di comando è `netdesk db create`.

1. **Tipo**: SQLite, MySQL/MariaDB o PostgreSQL.
2. **Parametri**:
   - SQLite: il file; cartella e file vengono creati leggibili solo dal
     proprietario (0700 e 0600).
   - Server: host, porta, nome del database, utente con cui NetDesk lavora,
     la sua password (o *Genera*: 24 caratteri casuali, che restano solo
     nella configurazione), la cifratura della connessione (PostgreSQL
     sslmode, MySQL tls). Con *Crea database e utente sul server* servono
     anche utente e password di un amministratore (root, postgres, o un
     utente con CREATEDB e CREATEROLE). La sua password si salva solo se si
     sceglie *Salva la password dell'amministratore*: cifrata nell'archivio
     delle credenziali (vedi [Credenziali](help:credenziali)), serve per
     cambiare poi le password senza doverla ridigitare.
     Per MySQL si indica anche da quali host l'utente può collegarsi (`%` =
     ovunque).
3. **Configurazione**: il file in cui scrivere la connessione. Se esiste,
   cambia solo `database.dsn` e tutto il resto resta com'è, commenti
   compresi; se non esiste viene creato dall'esempio. Il file resta
   leggibile solo dal proprietario, perché la DSN contiene la password.
4. **Creazione**: il resoconto dei passi; *Apri il database* si collega.

Cosa viene creato sul server, solo se manca:

- **MySQL/MariaDB**: il database con `utf8mb4`, l'utente
  `utente@host` e i permessi su quel database (`GRANT ALL ON db.*`).
- **PostgreSQL**: l'utente (ruolo con login) e il database in UTF8, con
  l'utente come proprietario. Se il database esiste già con un altro
  proprietario, l'utente riceve i permessi sul database e sullo schema
  `public`.

Un utente che esiste già mantiene la sua password: se non è quella indicata,
la connessione finale fallisce con un messaggio chiaro. Un database che
contiene già tabelle di altri programmi **non viene toccato**: il controllo
avviene prima di qualsiasi modifica. Un database che è già di NetDesk viene
riconosciuto: lo schema si aggiorna, i dati restano.

Senza domande, per gli script:

```
NETDESK_DB_ADMIN_PASSWORD=... netdesk db create --driver postgres \
  --host db.elixirservices.lan --name netdesk --user netdesk \
  --generate-password --tls require --create-on-server --admin-user postgres
netdesk db create --driver sqlite --path /var/lib/netdesk/netdesk.db
```

Le password non si passano mai in riga di comando: `NETDESK_DB_PASSWORD`,
`NETDESK_DB_ADMIN_PASSWORD` o `--generate-password`. Con `--no-config` la
DSN viene solo mostrata. `netdesk db status` dice quale database è in uso,
la versione dello schema e quanti dati contiene. Con `--save-admin`
l'amministratore viene salvato cifrato (passphrase chiesta a terminale, da
`NETDESK_PASSPHRASE` o dal file `credentials.key_file`).

## Cambiare le password

Per MySQL/MariaDB e PostgreSQL si possono cambiare due password:

- quella dell'**utente di NetDesk** (quello della DSN): cambia sul server e
  nella configurazione;
- quella dell'**amministratore salvato**: cambia sul server e nell'archivio
  cifrato.

Serve il **codice di sicurezza**: la passphrase dell'archivio delle
credenziali, o il suo file di chiave (`credentials.key_file`). L'archivio
si apre prima di toccare il server: con una passphrase sbagliata non
cambia nulla. L'amministratore è quello salvato; se non lo è, si indicano
nome e password (e si può salvarlo in quell'occasione).

Ogni cambio segue questi passi: nuova password sul server, verifica
dell'accesso con la nuova password, registrazione (configurazione o
archivio). Se la verifica o la registrazione falliscono, sul server torna
la password di prima. Il cambio finisce nel registro delle azioni
(`db.password`), senza password. Per MySQL la password dell'utente di
NetDesk cambia su tutti gli host da cui l'utente può collegarsi.

- GUI: pulsante con la persona nella barra in alto (*Password del
  database*), con il database locale; dopo il cambio la GUI si ricollega.
- Riga di comando:

```
netdesk db password                     # utente di NetDesk, nuova password chiesta due volte
netdesk db password --generate          # nuova password generata (resta nella configurazione)
netdesk db password --account admin     # amministratore salvato
netdesk db password --admin-user root --save-admin   # amministratore non ancora salvato
```

Senza terminale la nuova password si legge da `NETDESK_DB_NEW_PASSWORD`,
quella dell'amministratore non salvato da `NETDESK_DB_ADMIN_PASSWORD`. Dopo
il cambio vanno riavviati i servizi già avviati (`netdesk serve`, i timer),
che usano ancora la DSN vecchia. Con SQLite non ci sono password: il file è
protetto dai permessi.

## Dati raccolti da fuori

Nomi e testi arrivano da apparati e servizi esterni (LLDP, SNMP, DNS,
directory) e possono contenere byte non validi: prima della scrittura
vengono tolti i caratteri NUL e sostituito l'UTF-8 non valido, così un solo
nome malformato non blocca la raccolta.
