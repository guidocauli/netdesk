# Riconciliazione e incongruenze

Dopo ogni scansione (o con `netdesk reconcile`) NetDesk confronta le
sorgenti. Prima unisce i doppioni certi ([correlazione](help:correlazione)),
poi apre le incongruenze nuove e chiude quelle risolte. Ogni incongruenza ha
una data di apertura e, quando la condizione sparisce, di chiusura: lo
storico è un'evidenza.

## Le regole

- **provisional_asset** (avviso): un IP visto solo dalle scansioni. Se è una
  macchina legittima, *confermarla*; se è un asset noto con un altro
  indirizzo, *unirla*; altrimenti indagare.
- **dns_orphan** (avviso): un record A o AAAA verso un IP che nessun asset
  attivo ha. Togliere il record o capire dove è finita la macchina.
- **no_dns** (info): un asset attivo con indirizzi ma senza record diretto.
- **ptr_mismatch** (avviso): un PTR che non corrisponde al record diretto.
- **stale_asset** (info): un asset che nessuna sorgente vede da
  `reconcile.stale_days` giorni. Se dismesso, *ritirarlo*.
- **directory_not_seen** (info): un computer abilitato in directory mai visto
  in rete.
- **directory_disabled_active** (avviso): un account computer disabilitato
  ma la macchina è attiva in rete.
- **native_vlan_mismatch** (avviso): VLAN non taggata diversa ai due capi di
  un collegamento.
- **trunk_vlan_mismatch** (avviso): VLAN taggate diverse ai due capi di un trunk.
- **vxlan_vni_missing** (avviso): un VNI inviato a un VTEP che non lo ha.
- **mlag_domain_mismatch** (avviso): due membri di una coppia MLAG con domini diversi.
- **duplicate_candidate** (avviso): due asset che potrebbero essere la stessa
  macchina: *unirli* o marcarli *distinti*.
- **vulnerable_package** (critica, avviso o info): un pacchetto installato
  con vulnerabilità note corrette dalla distribuzione; una per asset e
  pacchetto. *Aggiornare* il pacchetto o *accettare* il rischio. Vedi
  [Vulnerabilità note](help:vulnerabilita).

## Accettare un rischio

Un'incongruenza nota e voluta (un record di failover, una VLAN di servizio)
si può **accettare** con una nota obbligatoria e una scadenza facoltativa:
esce dalle aperte e dai conteggi finché la condizione resta o fino alla
scadenza, poi torna aperta. Vedi [Gestione](help:gestione).

## Stati

- **Aperte**: da risolvere.
- **Accettate**: aperte, ma con il rischio accettato e non scaduto.
- **Chiuse**: la condizione non c'è più.
