# Prove dell'interfaccia web

NetDesk - Guido Cauli <guido.cauli@gmail.com>

Prove in un Chrome reale (headless) con puppeteer-core: ogni vista, filtri,
scheda, mappa, token, nomi ostili (HTML/script dai dati), CSP, vista mobile.

```sh
# database dimostrativo (scenario dei test + nomi ostili) e rete grande
NETDESK_SEED_DB=/tmp/demo.db go test -run TestSeedDemo ./internal/store/
NETDESK_SEED_LARGE=/tmp/large.db go test -run TestSeedLarge ./internal/store/

printf 'database: {dsn: "sqlite:///tmp/demo.db"}\napi: {listen: "127.0.0.1:8470", token: "tok-ui-1"}\n' > /tmp/demo.yaml
printf 'database: {dsn: "sqlite:///tmp/large.db"}\napi: {listen: "127.0.0.1:8471"}\n' > /tmp/large.yaml
netdesk -c /tmp/demo.yaml serve &
netdesk -c /tmp/large.yaml serve &

cd tools/uitest && PUPPETEER_SKIP_DOWNLOAD=1 npm install
TOKEN=tok-ui-1 node ui.mjs     # suite completa, schermate in /tmp/uitest
node large.mjs                 # mappa con 710 nodi: tempo di disegno
BASE=http://127.0.0.1:8471/ node vulns.mjs   # pagina Vulnerabilità con dati OSV ostili
```

Per `vulns.mjs` serve un server su un database con un asset Ubuntu 24.04 (sorgente
ssh) e un database OSV preparato con `netdesk vulns update --from CARTELLA`,
dove `CARTELLA/Ubuntu/all.zip` contiene una voce con descrizione HTML e un
indirizzo `javascript:` per openssh.

Chrome atteso in /usr/bin/google-chrome.
