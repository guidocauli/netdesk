# Introduzione

**NetDesk** - Guido Cauli <guido.cauli@gmail.com>

NetDesk costruisce una mappa completa e univoca della rete: asset fisici e
virtuali, tutti i loro indirizzi IPv4 e IPv6, nomi DNS, sistemi operativi,
identità di directory, collegamenti fra le porte, VLAN e VXLAN. Confronta
quello che dicono le diverse sorgenti e segnala le incongruenze, che sono
anche evidenze per la ISO 27001.

## I programmi

- **netdesk**: la riga di comando. Raccoglie i dati (scansioni), riconcilia,
  produce report, gestisce asset e reti e avvia il server (`netdesk serve`).
- **netdesk-gui**: l'interfaccia grafica nativa, senza browser. Lavora sul
  database locale o su un server `netdesk serve` remoto.
- **Interfaccia web** (facoltativa): servita da `netdesk serve` insieme alla
  REST API; si spegne con `--no-web`.

## Concetti

- **Sorgente**: un sistema da cui NetDesk legge (Proxmox, vSphere, nmap, DNS,
  LDAP, SNMP, Arista, DHCP, OPNsense). Vedi [Sorgenti](help:sorgenti).
- **Scansione**: una lettura di una sorgente. Ogni scansione è registrata con
  le sue statistiche.
- **Asset**: una macchina o un apparato. Ogni sorgente lo indica con un
  **riferimento** stabile (es. `proxmox:pve/qemu/142`); un asset può averne
  più d'uno se più sorgenti lo vedono.
- **Asset provvisorio**: un indirizzo visto solo da una scansione (nmap, ARP,
  DHCP) e sconosciuto alle altre sorgenti. Va confermato o spiegato.
- **Riconciliazione**: il confronto fra le sorgenti, eseguito dopo ogni
  scansione. Produce le [incongruenze](help:riconciliazione) e unisce i
  doppioni certi ([correlazione](help:correlazione)).
- **Gestione**: le correzioni manuali (nomi, proprietari, unioni,
  accettazione del rischio, reti) registrate nel [registro](help:gestione).

## Da dove cominciare

Vedi [Avvio rapido](help:avvio-rapido).
