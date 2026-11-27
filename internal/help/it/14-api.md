# REST API

Tutte le risposte sono JSON. Con `api.token` ogni richiesta sotto /api/
vuole l'intestazione `Authorization: Bearer TOKEN`.

## Lettura

- `GET /api/v1/health`: versione, database, schema, `write` (gestione attiva)
- `GET /api/v1/summary`: conteggi del riepilogo e ultime scansioni
- `GET /api/v1/scans?limit=50`
- `GET /api/v1/assets?kind=vm&status=active&q=testo&limit=N`
- `GET /api/v1/assets/{id}`: scheda completa
- `GET /api/v1/map?vlan=N&vms=0`
- `GET /api/v1/ips?family=4|6&network=CIDR&vlan=N&scope=global&link_local=1&kind=vm&limit=N`
- `GET /api/v1/findings?state=open|accepted|active|closed|all&rule=REGOLA`
- `GET /api/v1/links?method=lldp|cdp|fdb`
- `GET /api/v1/vlans?vlan=N` e `GET /api/v1/vxlan`
- `GET /api/v1/networks`
- `GET /api/v1/actions?limit=500&target=asset:ID`
- `GET /api/v1/vulns?asset=ID&min=high&fixable=1&q=testo&all=1&limit=N`:
  vulnerabilità trovate, dalla più grave; senza `all=1` solo quelle che
  superano la soglia (`reported`)
- `GET /api/v1/vulns/status`: database locale, distribuzioni mancanti,
  ultimi controlli, soglie
- `GET /api/v1/vulns/self?fresh=1`: controllo degli eseguibili del server
  con il database di Go (resta in memoria un'ora)
- `GET /api/v1/assets/{id}/packages`: pacchetti installati e ultimi
  aggiornamenti

## Gestione (con api.write attivo)

Tutte le scritture vogliono `Content-Type: application/json` (anche con corpo
vuoto) e rifiutano i campi sconosciuti; l'intestazione facoltativa
`X-NetDesk-Actor` dà il nome registrato come autore.

- `POST /api/v1/assets/{id}/edit` `{"name", "name_locked", "owner", "notes", "kind"}`
- `POST /api/v1/assets/{id}/confirm` `{"kind", "name"}`
- `POST /api/v1/assets/{id}/retire` e `.../reactivate`
- `POST /api/v1/assets/{id}/merge` `{"into": ID}` (l'asset {id} confluisce in `into`)
- `POST /api/v1/assets/{id}/split` `{"ref": RIFERIMENTO}` → `{"id": nuovo}`
- `POST /api/v1/distinct` `{"a": ID, "b": ID}`
- `POST /api/v1/findings/{id}/accept` `{"note", "until": "2027-01-31T23:59:59Z"}`
- `POST /api/v1/findings/{id}/unaccept`
- `POST /api/v1/networks` `{"cidr", "vlan_id", "vni", "name", "site", "gateway"}` → `{"id"}`
- `POST /api/v1/networks/{id}` (modifica) e `DELETE /api/v1/networks/{id}`
- `POST /api/v1/vulns/check` `{}`: confronta i pacchetti con il database
  del server → `{"check", "reconcile"}`; 409 se il database è vuoto

## Operazioni (con api.write attivo)

Le operazioni lunghe girano sul server, una alla volta, con la sua
configurazione e le sue credenziali (`credentials.key_file`, o
`NETDESK_PASSPHRASE` all'avvio di `netdesk serve`).

- `GET /api/v1/sources` → `{"sources", "kinds", "credentials"}`: sorgenti
  della configurazione (le credenziali solo per nome), tipi disponibili e se
  il server può aprire le credenziali
- `POST /api/v1/jobs` `{"op", "sources", "adhoc"}` → 202 `{"id"}`; `op` è
  `scan`, `reconcile`, `prune`, `networks-sync`, `vulns-update` o
  `vulns-check`; per `scan` si indicano i nomi delle sorgenti (o `"all"`)
  oppure una sorgente puntuale in `adhoc` (stessi campi della
  configurazione). 409 se un'operazione è già in corso, 400 se la richiesta
  non è valida
- `GET /api/v1/jobs/{id}?from=N` → `{"state", "lines", "next", "error"}`:
  `state` è `running`, `ok`, `failed` o `canceled`; `lines` sono le righe di
  avanzamento dalla N-esima, `next` il valore di `from` per la richiesta
  seguente
- `POST /api/v1/jobs/{id}/cancel` `{}`: interrompe l'operazione

Ogni operazione finisce nel registro delle azioni (`job.scan`, ...).

## Codici

- 200 riuscita; 400 richiesta non valida (il messaggio spiega perché);
  401 token mancante o errato; 403 scrittura disattivata o richiesta da
  un'altra origine; 404 non trovato; 413 corpo oltre 64 KB; 415 manca il
  Content-Type JSON.

## Esempio

```
curl -s -H "Authorization: Bearer $TOKEN" \
  'https://netdesk.lan:8470/api/v1/ips?family=6&network=2001:db8:10::/48'
```
