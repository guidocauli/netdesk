# Avvio rapido

1. **Database e configurazione**: `netdesk db create` chiede che database
   usare (SQLite, MySQL/MariaDB o PostgreSQL), lo crea vuoto, applica lo
   schema e scrive la configurazione nella cartella predefinita (su Linux
   `~/.config/netdesk/netdesk.yaml`; cambia con la variabile `NETDESK_HOME`
   o con `netdesk -c file.yaml`). Al primo avvio la GUI propone la stessa
   procedura. Vedi [Database](help:database).
2. **Sorgenti**: aggiungerle nella configurazione: vedi
   [Configurazione](help:configurazione) e [Sorgenti](help:sorgenti).
3. **Credenziali**: per ogni sorgente che ne ha bisogno,
   `netdesk creds set NOME --kind proxmox --user 'netdesk@pve!ro'`
   (il segreto viene chiesto, mai passato in riga di comando).
   Vedi [Credenziali](help:credenziali).
4. **Reti dichiarate**: `netdesk networks sync` importa quelle della
   configurazione.
5. **Raccolta**: `netdesk scan all` legge tutte le sorgenti attive e poi
   riconcilia. Una sola sorgente: `netdesk scan NOME`.
6. **Risultati**:
   - `netdesk-gui` (o `netdesk-gui -c file.yaml`): l'interfaccia grafica;
   - `netdesk findings`: le incongruenze;
   - `netdesk ips --network 10.10.0.0/16`: gli indirizzi;
   - `netdesk serve`: API e interfaccia web su http://127.0.0.1:8470/.

Per tenere la mappa aggiornata basta pianificare `netdesk scan all` (cron o
timer systemd) e consultare la GUI quando serve.
