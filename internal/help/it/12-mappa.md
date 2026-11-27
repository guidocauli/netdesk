# Mappa

La mappa mostra apparati di rete, hypervisor, host e VM con i collegamenti:

- **blu**: collegamenti LLDP o CDP fra porte;
- **grigio**: collegamenti ricavati dalla tabella MAC;
- **verde**: una VM e il suo hypervisor.

Il colore del nodo indica il tipo (legenda a destra); un bordo rosso indica
incongruenze di tipo avviso, un bordo arancione un asset provvisorio.

## Uso

- **rotella**: zoom attorno al puntatore; pulsanti + e − per lo zoom al centro;
- **trascinamento**: sposta la vista;
- **clic** su un nodo: dettagli e collegamenti (con le porte) nel pannello;
  un clic su un collegamento del pannello porta al nodo;
- **doppio clic**: apre la scheda dell'asset;
- **Trova**: nome o IP, porta il nodo al centro;
- **Adatta**: tutto il grafo nella finestra.

## Filtri e disposizione

- **VLAN**: solo gli asset di quella VLAN.
- **VM**: senza, la mappa mostra solo la parte fisica.
- **Forze** (predefinita), **Anelli per tipo** (apparati al centro, VM
  all'esterno), **Griglia**.

La mappa mostra al massimo 2000 nodi; oltre, filtrare per VLAN o togliere le
VM. Le etichette compaiono quando c'è spazio e non si sovrappongono: con lo
zoom ne compaiono di più.
