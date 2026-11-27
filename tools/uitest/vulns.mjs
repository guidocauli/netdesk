// Prova della pagina Vulnerabilità con dati ostili dal database OSV.
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
import puppeteer from "puppeteer-core";

const BASE = process.env.BASE || "http://127.0.0.1:8471/";
const failures = [];
const fail = m => { failures.push(m); console.log("FAIL", m); };
const ok = m => console.log("ok  ", m);
const browser = await puppeteer.launch({ executablePath: "/usr/bin/google-chrome", headless: true, args: ["--no-sandbox", "--disable-gpu"] });
const page = await browser.newPage();
await page.setViewport({ width: 1400, height: 900 });
const errors = [];
page.on("pageerror", e => errors.push(e.message));
page.on("console", m => { if (m.type() === "error") errors.push(m.text()); });
const go = async h => { await page.goto(BASE + h, { waitUntil: "networkidle0" }); await new Promise(r => setTimeout(r, 300)); };
const text = () => page.$eval("main", m => m.innerText);

await go("#/vulns");
let t = await text();
if (t.includes("Vulnerabilità note") && t.includes("X-1") && t.includes("X-2")) ok("elenco"); else fail("elenco: " + t.slice(0, 300));
if (t.includes('<img src=x onerror="window.__xss=1">')) ok("descrizione ostile mostrata come testo"); else fail("descrizione ostile");
if (await page.$("main img")) fail("<img> dai dati nel DOM");
const hrefs = await page.$$eval("main a", as => as.map(a => a.getAttribute("href")));
if (hrefs.some(h => /^javascript:/i.test(h || ""))) fail("link javascript: nel DOM"); else ok("nessun link javascript:");
if (hrefs.includes("https://ubuntu.com/security/X-2")) ok("link https dell'avviso"); else fail("link https mancante");
if (t.indexOf("critica") < t.indexOf("alta")) ok("ordine per gravità"); else fail("ordine");
await page.screenshot({ path: "/tmp/uitest/vulns.png", fullPage: true });

await go("#/vulns?show=all&q=X-2");
t = await text();
if (t.includes("X-2") && !t.includes("X-1")) ok("ricerca"); else fail("ricerca");

await go("#/dashboard");
t = await text();
if (t.includes("Pacchetti vulnerabili")) ok("casella nel riepilogo"); else fail("riepilogo");
await page.click('a[href="#/vulns"].cardlink').catch(() => fail("casella non cliccabile"));
await new Promise(r => setTimeout(r, 500));
if ((await text()).includes("Vulnerabilità note")) ok("casella porta alla pagina"); else fail("casella");

await go("#/assets");
const vlink = await page.$('main a[href^="#/vulns?asset="]');
if (vlink) { ok("colonna vulnerabilità nell'inventario"); await vlink.click(); await new Promise(r => setTimeout(r, 600));
  t = await text(); if (t.includes("tutti gli asset") && t.includes("X-2")) ok("filtro per asset"); else fail("filtro per asset"); }
else fail("colonna vulnerabilità");

await go("#/findings");
t = await text();
if (t.includes("vulnerable_package") && t.includes("vm · openssh") && t.includes("99:1")) ok("incongruenza nella pagina incongruenze"); else fail("incongruenze: " + t.slice(0, 400));

const xss = await page.evaluate(() => window.__xss);
if (xss) fail("script eseguito: " + xss); else ok("nessuno script eseguito");
if (errors.length) fail("errori: " + errors.join(" | ")); else ok("nessun errore JS");
await browser.close();
console.log(failures.length ? `${failures.length} errori` : "tutto ok");
process.exit(failures.length ? 1 : 0);
