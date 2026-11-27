# Interfaccia web

`netdesk serve` offre l'interfaccia per il browser insieme alla REST API,
dallo stesso indirizzo (predefinito http://127.0.0.1:8470/). Mostra
riepilogo, mappa, inventario con scheda, indirizzi, VLAN, VXLAN e
incongruenze, in sola lettura: la gestione si fa dalla GUI, dalla riga di
comando o dall'API. La guida è su /help/.

- Con `api.token` impostato la pagina chiede il token e lo conserva solo per
  la sessione del browser.
- La pagina usa una Content Security Policy rigida (nessuno script o stile in
  linea, nessuna risorsa esterna) e mostra i dati sempre come testo: un nome
  ostile in DNS, LLDP o directory non può eseguire codice.
- `netdesk serve --no-web` o `api.web: false`: solo API, la pagina risponde 404.
- Per l'HTTPS: `api.tls_cert` e `api.tls_key`.
