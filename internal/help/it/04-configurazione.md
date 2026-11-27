# Configurazione

Il file YAML (predefinito `netdesk.yaml` nella cartella di configurazione,
oppure `netdesk -c file.yaml`) ha queste sezioni.

## database

- `dsn`: dove stanno i dati. Vedi [Database](help:database).

## credentials

- `file`: il file cifrato delle credenziali (age).
- `key_file`: file di chiave per l'uso senza operatore (servizio, cron);
  vuoto = passphrase chiesta all'avvio. Vedi [Credenziali](help:credenziali).

## retention

- `observation_days` (14): per quanti giorni tenere le osservazioni grezze
  delle sorgenti. `netdesk prune` applica la retention.

## correlation

- `merge` (0,80): sopra questo punteggio due asset sono la stessa macchina e
  vengono uniti in automatico.
- `candidate` (0,50): fra le due soglie sono proposti come doppioni.
- `manual_only` (false): con true niente unioni automatiche, solo proposte.

Vedi [Correlazione e doppioni](help:correlazione).

## reconcile

- `stale_days` (7): giorni senza avvistamenti prima che un asset diventi
  "non più visto".

## vulns

Il controllo delle [vulnerabilità note](help:vulnerabilita):

- `dir`: cartella del database locale (con il servizio
  `/var/lib/netdesk/vulndb`).
- `mirror`: copia locale degli archivi OSV, per le reti senza Internet
  (vuoto = archivio pubblico).
- `go_db`: database di Go per `netdesk vulns self` (vuoto = vuln.go.dev;
  `file:///cartella` per una copia locale).
- `ecosystems`: distribuzioni da scaricare anche prima che un asset le usi
  (es. `Debian:12`, `Ubuntu:24.04:LTS`, `AlmaLinux:9`, `Rocky Linux:9`,
  `Red Hat:enterprise_linux:9`).
- `min_severity` (low): gravità minima che apre un'incongruenza.
- `include_unfixed` (false): segnala anche le vulnerabilità senza correzione.
- `auto` (true): confronta i pacchetti con il database dopo ogni scansione.

## api

- `listen` (127.0.0.1:8470): indirizzo di `netdesk serve`. Un indirizzo non
  locale richiede `token`.
- `token`: il token delle richieste (intestazione `Authorization: Bearer`).
- `tls_cert`, `tls_key`: certificato e chiave per servire in HTTPS.
- `web` (true): l'interfaccia per il browser; false = solo API.
- `write` (false): le funzioni di gestione via API (necessarie a
  netdesk-gui in remoto per modificare). Vedi [API](help:api).

## networks

Reti dichiarate: `cidr`, `name`, `vlan_id`, `vni`, `site`, `gateway` e
`origin` (facoltativo, predefinito `declared`).
`netdesk networks sync` le registra nel database. Si possono anche creare a
mano dalla GUI o con `netdesk networks add`: vedi [Gestione](help:gestione).

## sources

Una voce per sorgente:

- `name`: nome univoco (usato da `netdesk scan NOME` e nei riferimenti);
- `kind`: tipo di collettore;
- `target`: indirizzo, URL, rete o file, secondo il tipo;
- `credential`: nome della credenziale nel file cifrato;
- `profile`: solo per nmap;
- `ca_file`, `insecure_tls`: certificato della sorgente (insecure solo in prova);
- `enabled`: false la esclude da `scan all`;
- `options`: opzioni del collettore.

I dettagli per tipo sono in [Sorgenti](help:sorgenti).
