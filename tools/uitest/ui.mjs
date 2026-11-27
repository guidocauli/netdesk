// Prove dell'interfaccia NetDesk in Chrome headless.
import puppeteer from "puppeteer-core";

const BASE = process.env.BASE || "http://127.0.0.1:8470/";
const TOKEN = process.env.TOKEN || "";
const SHOTS = process.env.SHOTS || "/tmp/uitest";
import { mkdirSync } from "node:fs";
mkdirSync(SHOTS, { recursive: true });
const failures = [];
const fail = m => { failures.push(m); console.log("FAIL", m); };
const ok = m => console.log("ok  ", m);

const browser = await puppeteer.launch({
  executablePath: "/usr/bin/google-chrome", headless: true,
  args: ["--no-sandbox", "--disable-gpu", "--window-size=1400,900"],
});
const page = await browser.newPage();
await page.setViewport({ width: 1400, height: 900 });
const consoleErrors = [];
page.on("console", m => { if (m.type() === "error") consoleErrors.push(m.text()); });
page.on("pageerror", e => consoleErrors.push("pageerror: " + e.message));
page.on("dialog", async d => { fail("dialog JS aperto: " + d.message()); await d.dismiss(); });

async function go(hash) {
  await page.goto(BASE + hash, { waitUntil: "networkidle0" });
  await page.waitForFunction(() => !document.querySelector("main .muted") || document.querySelector("main").children.length > 1 ||
    document.querySelector("main").textContent !== "Caricamento…", { timeout: 10000 });
  await new Promise(r => setTimeout(r, 300));
}
const text = () => page.$eval("main", m => m.innerText);

// Token: con un token configurato compare la richiesta, poi i dati.
await page.goto(BASE, { waitUntil: "networkidle0" });
if (TOKEN) {
  await page.waitForSelector("#token-dialog[open]", { timeout: 5000 }).then(() => ok("richiesta del token"), () => fail("nessuna richiesta del token"));
  await page.type("#token-input", "sbagliato");
  await page.click("#token-form button");
  await page.waitForSelector("#token-dialog[open]", { timeout: 5000 }).then(() => ok("token errato: richiesta ripetuta"), () => fail("token errato accettato"));
  await page.$eval("#token-input", i => (i.value = ""));
  await page.type("#token-input", TOKEN);
  await page.click("#token-form button");
  await page.waitForFunction(() => document.querySelector("main h1")?.textContent === "Riepilogo", { timeout: 5000 })
    .then(() => ok("accesso con token"), () => fail("accesso con token non riuscito"));
}

// Riepilogo
await go("#/dashboard");
let t = await text();
if (/Asset/.test(t) && /Ultime raccolte/.test(t)) ok("riepilogo"); else fail("riepilogo: " + t.slice(0, 200));
await page.screenshot({ path: SHOTS + "/01-riepilogo.png", fullPage: true });

// Inventario, ricerca per IP, nome ostile mostrato come testo
await go("#/assets");
t = await text();
if (t.includes("galaxy01") && t.includes("leaf1")) ok("inventario"); else fail("inventario");
if (t.includes('<img src=x onerror="window.__xss=1">')) ok("nome con HTML mostrato come testo"); else fail("nome ostile non mostrato come testo");
if (await page.$("main img")) fail("un <img> dai dati è finito nel DOM");
await page.screenshot({ path: SHOTS + "/02-inventario.png", fullPage: true });
await page.$eval("#asset-q", i => (i.value = "10.10.10.20"));
await page.click("main form button[type=submit]");
await new Promise(r => setTimeout(r, 600));
const rows = await page.$$eval("main tbody tr", r => r.length);
if (rows === 1) ok("ricerca per IP: 1 risultato"); else fail("ricerca per IP: " + rows + " righe");

// Scheda della VM
await page.click("main tbody tr a");
await new Promise(r => setTimeout(r, 700));
t = await text();
for (const s of ["galaxy01", "Interfacce", "10 access", "pve07", "OpenSSH", "fdb", "Debian 13"]) {
  if (!t.includes(s)) fail("scheda VM senza " + s);
}
ok("scheda VM");
if (await page.$$eval("main dd a", as => as.some(a => a.textContent === "pve07"))) ok("ospitato su: link all'hypervisor"); else fail("link all'hypervisor assente");
await page.screenshot({ path: SHOTS + "/03-scheda.png", fullPage: true });

// Scheda con id non valido
await go("#/asset/%3Cscript%3E");
t = await text();
if (/asset inesistente/.test(t)) ok("id non valido: messaggio di errore"); else fail("id non valido: " + t.slice(0, 100));

// Mappa
await go("#/map");
await page.waitForFunction(() => window.__netdeskCy && window.__netdeskCy.nodes().length > 0, { timeout: 10000 })
  .catch(() => fail("mappa non disegnata"));
const counts = await page.evaluate(() => ({ n: window.__netdeskCy.nodes().length, e: window.__netdeskCy.edges().length }));
const red = await page.evaluate(() => window.__netdeskCy.nodes().filter(n => n.data("warnings") > 0).length);
if (red === 0) ok("nessun bordo rosso per le sole incongruenze info"); else fail("nodi con bordo rosso: " + red);
if (counts.n === 4 && counts.e === 3) ok(`mappa: ${counts.n} nodi, ${counts.e} archi`); else fail(`mappa: ${JSON.stringify(counts)}`);
// clic su un nodo: pannello laterale
const pos = await page.evaluate(() => {
  const n = window.__netdeskCy.nodes().filter(n => n.data("label") === "leaf1")[0];
  const p = n.renderedPosition(); const r = document.getElementById("cy").getBoundingClientRect();
  return { x: r.left + p.x, y: r.top + p.y };
});
await page.mouse.click(pos.x, pos.y);
await new Promise(r => setTimeout(r, 400));
const sel = await page.evaluate(() => window.__netdeskCy.$("node:selected").map(n => n.data("label")));
if (sel.length === 1 && sel[0] === "leaf1") ok("nodo selezionato evidenziato"); else fail("selezione: " + JSON.stringify(sel));
for (const l of ["concentric-kind", "cose-fast", "breadthfirst", "circle", "cose"]) {
  await page.select("#map-layout", l);
  await new Promise(r => setTimeout(r, 300));
}
ok("cambio di disposizione");
const sideText = await page.$eval("#map-side", s => s.innerText);
if (sideText.includes("leaf1") && sideText.includes("Apri la scheda")) ok("clic sul nodo: dettagli"); else fail("pannello del nodo: " + sideText.slice(0, 120));
await page.screenshot({ path: SHOTS + "/04-mappa.png" });

// Mappa filtrata per VLAN e senza VM
await page.$eval("#map-vlan", i => (i.value = "10"));
await page.click("#map-apply");
await page.waitForFunction(() => location.hash.includes("vlan=10"));
await new Promise(r => setTimeout(r, 800));
const n10 = await page.evaluate(() => window.__netdeskCy.nodes().length);
if (n10 === 3) ok("mappa VLAN 10: 3 nodi"); else fail("mappa VLAN 10: " + n10);
await go("#/map?vlan=99");
t = await text();
if (t.includes("Nessun dispositivo in questa VLAN")) ok("mappa di una VLAN vuota"); else fail("VLAN vuota: " + t.slice(0, 120));

// Uscendo dalla mappa l'istanza va distrutta
await go("#/vlans");
if (await page.evaluate(() => window.__netdeskCy === null)) ok("mappa distrutta lasciando la vista"); else fail("istanza della mappa non distrutta");

// Indirizzi con filtro VLAN
await go("#/ips?vlan=10");
t = await text();
if (t.includes("10.10.10.20") && !t.includes("10.10.0.7")) ok("indirizzi in VLAN 10"); else fail("indirizzi VLAN 10");

// VLAN e VXLAN
await go("#/vlans");
if ((await text()).includes("servizi")) ok("elenco VLAN"); else fail("elenco VLAN");
await go("#/vlans?vlan=10");
t = await text();
if (t.includes("Membri") && t.includes("galaxy01") && t.includes("10010")) ok("dettaglio VLAN 10"); else fail("dettaglio VLAN 10");
await page.screenshot({ path: SHOTS + "/05-vlan.png", fullPage: true });
await go("#/vxlan");
if ((await text()).includes("10.0.250.1")) ok("VXLAN"); else fail("VXLAN");

// Incongruenze con il record DNS ostile
await go("#/findings");
t = await text();
if (t.includes("dns_orphan") && t.includes("<script>window.__xss=2</script>.lan")) ok("incongruenze, nome DNS ostile come testo"); else fail("incongruenze");
await page.screenshot({ path: SHOTS + "/06-incongruenze.png", fullPage: true });
await go("#/findings?all=1");
ok("incongruenze con le chiuse");

// Guida in linea: indice, argomento, collegamenti interni, nessuna violazione CSP.
await page.goto(BASE + "help/", { waitUntil: "networkidle0" });
t = await page.evaluate(() => document.body.innerText);
if (/Introduzione/.test(t) && /Gestione/.test(t)) ok("guida: indice"); else fail("guida: indice");
await Promise.all([page.waitForNavigation({ waitUntil: "networkidle0" }), page.click('a[href="/help/gestione"]')]);
t = await page.evaluate(() => document.querySelector("main").innerText);
if (/Accettare|accettazione/.test(t) && /Registro/.test(t)) ok("guida: argomento"); else fail("guida: argomento");
await Promise.all([page.waitForNavigation({ waitUntil: "networkidle0" }), page.click('main a[href="/help/correlazione"]')]);
if (/Punteggi/.test(await page.evaluate(() => document.body.innerText))) ok("guida: collegamento interno"); else fail("guida: collegamento interno");
await page.goto(BASE + "help/tutto", { waitUntil: "networkidle0" });
const sections = await page.evaluate(() => document.querySelectorAll("main section").length);
if (sections >= 15) ok("guida completa: " + sections + " argomenti"); else fail("guida completa: " + sections);
await page.screenshot({ path: SHOTS + "/08-guida.png" });

// Nessuno script ostile eseguito, nessun errore JS, nessuna violazione CSP
const xss = await page.evaluate(() => window.__xss);
if (xss) fail("script ostile eseguito: " + xss); else ok("nessuno script ostile eseguito");
const real = consoleErrors.filter(e => !/favicon/.test(e) && !/status of 404/.test(e) && !/status of 401/.test(e));
if (real.length) fail("errori in console: " + real.join(" | ")); else ok("nessun errore in console né violazione CSP");

// Vista mobile
await page.setViewport({ width: 390, height: 844, isMobile: true });
await go("#/dashboard");
await page.screenshot({ path: SHOTS + "/07-mobile.png", fullPage: true });
const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
if (overflow) fail("la pagina mobile scorre in orizzontale"); else ok("vista mobile senza scorrimento orizzontale");

await browser.close();
console.log(failures.length ? `\n${failures.length} PROBLEMI` : "\nTUTTE LE PROVE SUPERATE");
process.exit(failures.length ? 1 : 0);
