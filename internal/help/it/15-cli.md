# Riga di comando

`netdesk [-c file.yaml] COMANDO [opzioni]`. Le opzioni si possono mettere
anche dopo gli argomenti (`netdesk asset edit web01 --owner bioinfo`).

## Installazione e configurazione

- `init`: crea la configurazione di esempio
- `db create`: crea un database vuoto (procedura guidata o, con
  `--driver`, senza domande) e lo scrive nella configurazione; vedi
  [Database](help:database)
- `db password [--account netdesk|admin] [--generate] [--admin-user A] [--save-admin]`:
  cambia la password dell'utente di NetDesk (e la DSN) o dell'amministratore
  salvato; serve la passphrase delle credenziali o il file di chiave
- `db status [--json]`: database in uso, versione dello schema, contenuto
- `migrate`: crea o aggiorna lo schema
- `creds keygen [file]`, `creds list`, `creds set NOME --kind K [--user U] [--extra k=v]`, `creds rm NOME`
- `networks sync`: registra le reti della configurazione

## Raccolta e analisi

- `scan NOME|all`: raccolta e riconciliazione
- `reconcile`: solo la riconciliazione
- `findings [--state open|accepted|active|closed|all] [--rule R] [--json]`
- `ips [--family 4|6] [--network CIDR] [--vlan N] [--scope S] [--link-local] [--kind K] [--json]`
- `vlans [--vlan N] [--json]`, `vxlan [--json]`, `links [--method lldp|cdp|fdb] [--json]`
- `prune`: applica la retention delle osservazioni

## Vulnerabilità

- `vulns update [--from CARTELLA]`: scarica il database OSV delle
  distribuzioni usate dagli asset (o lo importa da un mirror)
- `vulns check`: confronta i pacchetti con il database e riconcilia
- `vulns list [--asset A] [--min S] [--fixable] [--all] [--q TESTO] [--json]`:
  vulnerabilità trovate; senza `--all` solo quelle sopra la soglia
- `vulns status [--json]`: database locale e storico dei controlli
- `vulns self [--db URL] [--summary] [--json] [ESEGUIBILE...]`: controlla
  NetDesk stesso (`--summary`: una riga per modulo); esce con errore se c'è
  codice usato vulnerabile
- `asset packages ASSET [--changes] [--json]`: pacchetti installati e, con
  `--changes`, gli aggiornamenti registrati

Vedi [Vulnerabilità note](help:vulnerabilita).

## Gestione

- `asset show ASSET [--json]`
- `asset edit ASSET [--name N] [--unlock] [--owner O] [--notes T] [--kind K]`
- `asset confirm ASSET [--kind K] [--name N]`
- `asset retire ASSET`, `asset reactivate ASSET`
- `asset merge ASSET --into ASSET`
- `asset split ASSET --ref RIFERIMENTO`
- `asset distinct ASSET ASSET`
- `finding accept ID --note "motivo" [--until AAAA-MM-GG]`, `finding unaccept ID`
- `networks list [--json]`, `networks add CIDR [--vlan N] [--vni N] [--name N] [--site S] [--gateway IP]`
- `networks edit CIDR|ID [...]`, `networks rm CIDR|ID`
- `actions [--limit N] [--target T] [--json]`: registro

ASSET è un ID o un nome univoco.

## Server e guida

- `serve [--no-web]`: REST API e interfaccia web
- `help [ARGOMENTO]`: questa guida; `help --search PAROLA` cerca
- `version`

## Variabili d'ambiente

- `NETDESK_HOME`: cartella di configurazione
- `NETDESK_PASSPHRASE`: passphrase delle credenziali (sconsigliata)
- `NETDESK_TOKEN`: token per `netdesk-gui -url`
- `NETDESK_DB_PASSWORD`, `NETDESK_DB_ADMIN_PASSWORD`: password per
  `netdesk db create` senza domande
- `NETDESK_DB_NEW_PASSWORD`: nuova password per `netdesk db password`
