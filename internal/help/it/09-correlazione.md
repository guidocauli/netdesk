# Correlazione e doppioni

La stessa macchina può arrivare da più sorgenti con riferimenti diversi: uno
switch letto via Arista e via SNMP, una VM migrata da vSphere a Proxmox.
La riconciliazione confronta gli asset che condividono almeno una chiave e
assegna un punteggio.

## Punteggi

- UUID della VM o del BIOS uguale: **1,00**
- MAC globale in comune + nome DNS o numero di serie: **0,90**
- numero di serie + nome DNS: **0,85**
- solo numero di serie: 0,70
- solo MAC globale: 0,65
- solo nome DNS: 0,60
- MAC "locally administered" (es. generato da un hypervisor): al massimo 0,60,
  mai abbastanza per un'unione automatica

I nomi DNS vengono dai record diretti che puntano a un indirizzo dell'asset
(se l'indirizzo è di un asset solo) e dal nome dell'asset se è completo.
Non contano i MAC nulli, broadcast, multicast e quelli virtuali condivisi
fra router (VRRP, HSRP), né una chiave condivisa da più di 8 asset.

## Soglie

- sopra `correlation.merge` (0,80): **unione automatica**, registrata nel
  registro come "unione automatica" con punteggio e chiavi;
- fra `candidate` (0,50) e `merge`: **proposta** (incongruenza
  duplicate_candidate) da decidere a mano;
- sotto: nessun legame.

Non si uniscono mai in automatico: due oggetti della **stessa sorgente**
(due VM dello stesso cluster restano distinte anche se clonate), una VM e il
suo hypervisor, due asset marcati **distinti**. Con
`correlation.manual_only: true` anche le coppie certe sono solo proposte.

## Decidere una proposta

- **Unisci**: si sceglie quale asset resta; l'altro vi confluisce con
  riferimenti, interfacce (accorpate per nome o MAC), indirizzi, servizi,
  VLAN, VNI, MLAG, oggetti di directory e storico.
- **Sono distinti**: la coppia non verrà più proposta né unita.

## Correggere un'unione sbagliata

**Separa** stacca un riferimento in un asset nuovo, con gli indirizzi
raccolti da quella sorgente; il resto arriva alla scansione successiva. I due
asset restano marcati distinti.
