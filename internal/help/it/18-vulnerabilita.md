# Vulnerabilità note (CVE)

NetDesk confronta i pacchetti installati sui server Linux con il database
pubblico **OSV**, che raccoglie gli avvisi di sicurezza delle distribuzioni,
e controlla sé stesso con il database delle vulnerabilità di Go. Ogni
pacchetto con vulnerabilità corrette dalla distribuzione diventa
un'incongruenza **vulnerable_package**, da risolvere aggiornando o da
accettare con una nota.

## Cosa copre

- **Debian**, **Ubuntu**, **Red Hat Enterprise Linux**, **AlmaLinux**,
  **Rocky Linux**. Le versioni si confrontano con gli stessi algoritmi di
  dpkg e rpm e con gli avvisi della distribuzione: una correzione portata
  indietro (backport) è riconosciuta anche se il numero di versione
  originale non cambia.
- **Proxmox VE**: i pacchetti Debian di base. Quelli propri di Proxmox
  (pve-*, proxmox-*) non sono nel database.
- **Il kernel**: conta solo quello in esecuzione. I kernel installati ma non
  avviati vengono scartati, così non generano avvisi inutili.

Restano fuori: Alpine, SUSE, Windows, il firmware di switch e firewall, il
software installato senza il gestore di pacchetti (archivi, container, pip,
npm) e naturalmente le vulnerabilità non ancora pubblicate. Il database OSV
recepisce gli avvisi delle distribuzioni con un ritardo che va da qualche
ora a qualche giorno: un aggiornamento di sicurezza appena uscito può
comparire dopo.

## Come funziona

1. Una sorgente **ssh** legge i pacchetti dei server (vedi
   [Sorgenti](help:sorgenti)): basta un utente senza privilegi.
2. `netdesk vulns update` scarica il database delle distribuzioni che gli
   asset usano davvero.
3. `netdesk vulns check` confronta i pacchetti con il database. Con
   `vulns.auto` (predefinito) il confronto avviene anche dopo ogni scansione.
4. La riconciliazione apre un'incongruenza per ogni **asset e pacchetto**
   vulnerabile e la chiude quando il pacchetto viene aggiornato.

Ogni controllo resta nello storico (`netdesk vulns status`) e nel
[registro](help:gestione), con data, autore e numeri: è l'evidenza per la
gestione delle vulnerabilità tecniche di [ISO 27001](help:iso27001).

## Il database locale

`netdesk vulns update` scarica gli archivi generali di ogni distribuzione e
tiene solo un indice compatto delle versioni usate, nella cartella
`vulns.dir`. Gli archivi pesano circa 800 MB per Ubuntu, 85 MB per Debian,
30 MB per Red Hat e meno di 10 MB per AlmaLinux e Rocky: il primo download
di Ubuntu richiede qualche minuto. Conviene aggiornare ogni giorno, per
esempio con un timer di systemd (vedi [Installazione](help:installazione)).

Per una rete **senza accesso a Internet** si prepara una copia degli archivi
su un'altra macchina e la si indica con `vulns.mirror` o con
`netdesk vulns update --from CARTELLA`. La struttura è
`CARTELLA/<distribuzione>/all.zip`, con le cartelle `Debian`, `Ubuntu`,
`Red Hat`, `AlmaLinux`, `Rocky Linux`. I file si scaricano da
`https://osv-vulnerabilities.storage.googleapis.com/<distribuzione>/all.zip`.

Lo stato segnala un database più vecchio di 7 giorni e un **archivio fermo**,
cioè senza voci nuove da 60 giorni: di solito significa che la sorgente è
cambiata e il database va controllato.

## Gravità

Conta la valutazione della distribuzione, che tiene conto di come il
pacchetto è costruito e usato:

- Debian (urgency) e Ubuntu (priority): high, medium, low; unimportant e
  negligible diventano **trascurabili**;
- Red Hat, AlmaLinux, Rocky: il titolo dell'avviso (Critical, Important,
  Moderate, Low).

Se la distribuzione non la indica si usa il punteggio **CVSS v3**: da 9
critica, da 7 alta, da 4 media, sotto bassa. Senza nessuna delle due la
gravità è **non valutata**.

Nelle incongruenze una vulnerabilità critica dà gravità *critica*, una alta
dà *avviso*, le altre *info*. Un pacchetto con più vulnerabilità prende la
più grave e indica la versione da installare: la più alta fra le correzioni.

## Soglie

- `vulns.min_severity` (`low`): la gravità minima che apre un'incongruenza
  (critical, high, medium, low, unknown). Le trascurabili non la aprono mai.
- `vulns.include_unfixed` (false): con true anche le vulnerabilità senza una
  correzione della distribuzione diventano incongruenze. Di solito non c'è
  niente da installare, ma può servire per valutare un rischio.

Tutte le vulnerabilità trovate restano comunque consultabili:
`netdesk vulns list --all`, la scheda Vulnerabilità con "Tutte".

## Accettare una vulnerabilità

L'accettazione vale per **un pacchetto su un asset**, con una nota
obbligatoria e una scadenza facoltativa, come per le altre incongruenze
(vedi [Gestione](help:gestione)). Se sullo stesso pacchetto compaiono
vulnerabilità **nuove**, l'accettazione viene **revocata** in automatico: il
rischio non è più quello valutato. La revoca finisce nel registro come
"revoca accettazione" fatta dalla riconciliazione.

## Unioni e separazioni

Se l'asset letto via SSH confluisce in quello di Proxmox o vSphere,
pacchetti, vulnerabilità, storico degli aggiornamenti e incongruenze (con le
accettazioni) lo seguono. Se l'asset di destinazione ha già un suo
inventario, quello dell'altro si scarta. Separando il riferimento ssh,
l'inventario passa al nuovo asset.

## Storico degli aggiornamenti

Dal secondo inventario in poi ogni pacchetto installato, aggiornato o
rimosso finisce nello storico dell'asset (`netdesk asset packages NOME
--changes`, finestra Pacchetti della GUI): mostra quando una patch è stata
applicata.

## NetDesk stesso

`netdesk vulns self` controlla gli eseguibili di NetDesk (netdesk e
netdesk-gui nella stessa cartella) con il database ufficiale di Go,
compresa la versione di Go con cui sono stati compilati. Per ogni
vulnerabilità indica se il codice vulnerabile è **usato** (le funzioni
chiamate) o solo presente. Il comando esce con errore se c'è codice usato
vulnerabile, così può stare in uno script di build; `--summary` dà una riga
per modulo da aggiornare (versione attuale, versione che corregge,
identificativi). Il builder di NetDesk lo usa così: un avviso per modulo e,
con `--strict-vulns`, l'arresto della build.

Senza Internet: si scarica `https://vuln.go.dev/vulndb.zip`, lo si scompatta
in una cartella e si indica `vulns.go_db: file:///cartella`.

In remoto, il pulsante della GUI e `GET /api/v1/vulns/self` controllano gli
eseguibili del server.
