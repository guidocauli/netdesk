# Gestione

Le correzioni manuali si fanno dalla GUI (pulsanti della scheda asset, delle
incongruenze e delle reti), dalla riga di comando o dalla REST API. Ogni
azione, riuscita o no, finisce nel **registro** con chi, quando, cosa e con
quali dati.

## Asset

- **Modifica**: nome, tipo, proprietario, note. Un nome cambiato a mano
  resta **bloccato**: le scansioni non lo sovrascrivono finché non si toglie
  il blocco. CLI: `netdesk asset edit ASSET --name N --owner O --notes T --kind K`
  (`--unlock` toglie il blocco; `-` svuota proprietario e note).
- **Conferma** (solo provvisori): diventa un asset attivo, con tipo e nome;
  l'avviso si chiude e le scansioni successive lo riconoscono.
  CLI: `netdesk asset confirm ASSET --kind physical --name stampante-2p`.
- **Ritira**: dismesso; esce da inventario e mappa ma resta nello storico.
  Se una sorgente lo vede ancora, torna attivo alla scansione successiva.
  CLI: `netdesk asset retire ASSET`; `reactivate` lo riattiva.
- **Unisci**: due asset che sono la stessa macchina (vedi
  [Correlazione](help:correlazione)). CLI: `netdesk asset merge DA --into A`.
- **Separa**: stacca un riferimento in un asset nuovo.
  CLI: `netdesk asset split ASSET --ref RIFERIMENTO`.
- **Distinti**: due asset che non vanno uniti.
  CLI: `netdesk asset distinct ASSET1 ASSET2`.

Nella riga di comando ASSET è un ID o un nome univoco; `netdesk asset show`
mostra la scheda con riferimenti e incongruenze.

## Incongruenze: accettazione del rischio

Serve una **nota** che motivi la decisione; la **scadenza** è facoltativa
(fino a fine giornata, ora locale). L'accettazione si revoca in ogni momento.

- GUI: scheda Incongruenze, pulsanti *Accetta…* e *Revoca accettazione*;
  il menu a destra mostra aperte, accettate, chiuse o tutte.
- CLI: `netdesk finding accept ID --note "motivo" --until 2027-01-31`,
  `netdesk finding unaccept ID`; `netdesk findings --state accepted`.

## Reti

Le reti dichiarate a mano si creano, modificano ed eliminano dalla scheda
**Reti** o con `netdesk networks add|edit|rm`. Gli indirizzi già noti
vengono assegnati alla rete più specifica che li contiene. Il CIDR di una
rete non si cambia (si elimina e si ricrea); una rete importata da OPNsense
o Proxmox SDN si elimina alla sorgente.

## Registro

Scheda **Registro**, `netdesk actions` o `GET /api/v1/actions`. L'autore è
`gui:UTENTE` (GUI locale), `cli:UTENTE` (riga di comando),
`api:NOME@INDIRIZZO` (API: il nome è quello dichiarato dal client),
`riconciliazione` (unioni automatiche). Lo storico delle modifiche di un
asset è anche nella sua scheda (Modifiche).

## Sola lettura

Con la GUI collegata a un server senza `api.write: true` i pulsanti di
gestione sono spenti e la barra di stato indica *sola lettura*.
