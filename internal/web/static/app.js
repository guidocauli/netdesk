// NetDesk - Guido Cauli <guido.cauli@gmail.com>
// Interfaccia web: viste costruite con nodi DOM e textContent, mai con HTML
// composto dai dati (i nomi arrivano da sorgenti esterne: DNS, LLDP, directory).

const main = document.getElementById("main");

// ---------- utilità DOM ----------

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === undefined || c === null || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

function clear(node) {
  while (node.firstChild) node.firstChild.remove();
}

function badge(text, cls) {
  return el("span", { class: "badge " + (cls || text) }, text);
}

function fmtTime(s) {
  if (!s) return "";
  const d = new Date(s);
  return isNaN(d) ? s : d.toLocaleString("it-IT", { dateStyle: "short", timeStyle: "short" });
}

// table costruisce una tabella da colonne {title, value(row) -> nodo o testo}.
function table(columns, rows, emptyText = "Nessun dato") {
  if (!rows || rows.length === 0) return el("div", { class: "empty" }, emptyText);
  return el("div", { class: "table-wrap" },
    el("table", {},
      el("thead", {}, el("tr", {}, columns.map(c => el("th", {}, c.title)))),
      el("tbody", {}, rows.map(r => el("tr", {}, columns.map(c => el("td", { class: c.mono ? "mono" : "" }, c.value(r))))))));
}

function assetLink(id, name) {
  return el("a", { href: "#/asset/" + encodeURIComponent(id) }, name);
}

// ---------- API ----------

class AuthError extends Error {}

async function api(path, params = {}) {
  const url = new URL("api/v1/" + path, location.href);
  for (const [k, v] of Object.entries(params)) {
    if (v !== "" && v !== undefined && v !== null) url.searchParams.set(k, v);
  }
  const headers = { Accept: "application/json" };
  const token = sessionStorage.getItem("netdesk-token");
  if (token) headers.Authorization = "Bearer " + token;
  const resp = await fetch(url, { headers });
  if (resp.status === 401) throw new AuthError("token richiesto");
  let body;
  try {
    body = await resp.json();
  } catch {
    throw new Error("risposta non valida dal server (HTTP " + resp.status + ")");
  }
  if (!resp.ok) throw new Error(body.error || "HTTP " + resp.status);
  return body;
}

function askToken() {
  const dlg = document.getElementById("token-dialog");
  const input = document.getElementById("token-input");
  return new Promise(resolve => {
    document.getElementById("token-form").onsubmit = () => {
      sessionStorage.setItem("netdesk-token", input.value);
      input.value = "";
      resolve();
    };
    if (!dlg.open) dlg.showModal();
  });
}

function showError(err) {
  clear(main);
  main.append(el("div", { class: "notice err", role: "alert" }, "Errore: " + err.message));
}

// ---------- viste ----------

const views = {};

// afterRender: lavoro da fare quando la vista è nella pagina (es. disegnare la
// mappa, che ha bisogno delle dimensioni reali del contenitore).
let afterRender = null;

// Istanza corrente della mappa: va distrutta quando si cambia vista, altrimenti
// canvas e listener si accumulano a ogni apertura.
let currentCy = null;

// Oltre questa soglia la disposizione "cose" (quadratica) è troppo lenta.
const BIG_MAP = 300;

views.dashboard = async () => {
  const s = await api("summary");
  const sum = o => Object.values(o || {}).reduce((a, b) => a + b, 0);
  const assets = sum(s.assets_by_kind);
  const warn = (s.findings_by_severity || {}).warning || 0;
  const card = (num, lbl, cls, href) => {
    const c = el("div", { class: "card " + (cls || "") }, el("div", { class: "num" }, num), el("div", { class: "lbl" }, lbl));
    return href ? el("a", { href, class: "cardlink" }, c) : c;
  };
  const kinds = { vm: "VM", container: "Container", hypervisor: "Hypervisor", netdev: "Apparati di rete", physical: "Fisici", unknown: "Sconosciuti" };
  return [
    el("h1", {}, "Riepilogo"),
    el("div", { class: "cards" },
      card(assets, "Asset", "", "#/assets"),
      Object.entries(s.assets_by_kind || {}).map(([k, n]) => card(n, kinds[k] || k, "", "#/assets?kind=" + encodeURIComponent(k))),
      card(s.ips, "Indirizzi IP", "", "#/ips"),
      card(s.networks, "Reti"),
      card(s.vlans, "VLAN", "", "#/vlans"),
      card(s.vnis, "VNI VXLAN", "", "#/vxlan"),
      card(sum(s.findings_by_severity), "Incongruenze aperte", warn ? "warn" : "", "#/findings"),
      s.assets_with_packages ? card(sum(s.vulns_by_severity), "Pacchetti vulnerabili",
        (s.vulns_by_severity || {}).critical ? "crit" : sum(s.vulns_by_severity) ? "warn" : "", "#/vulns") : null,
    ),
    el("h2", {}, "Incongruenze per regola"),
    table([
      { title: "Regola", value: r => el("a", { href: "#/findings?rule=" + encodeURIComponent(r[0]) }, r[0]) },
      { title: "Aperte", value: r => r[1] },
    ], Object.entries(s.findings_by_rule || {}).sort((a, b) => b[1] - a[1]), "Nessuna incongruenza aperta"),
    el("h2", {}, "Ultime raccolte"),
    table([
      { title: "Sorgente", value: r => r.collector },
      { title: "Target", value: r => r.target, mono: true },
      { title: "Stato", value: r => badge(r.status, r.status === "ok" ? "active" : r.status === "failed" ? "critical" : "warning") },
      { title: "Inizio", value: r => fmtTime(r.started_at) },
    ], s.last_scans, "Nessuna raccolta: avvia netdesk scan all"),
  ];
};

// layoutOptions: archi lunghi abbastanza da lasciare spazio alle etichette delle porte.
function layoutOptions(name) {
  const base = { name, animate: false, padding: 40 };
  if (name === "concentric-kind") {
    // apparati di rete al centro, poi hypervisor, poi il resto
    const rank = { netdev: 3, hypervisor: 2 };
    return { ...base, name: "concentric", minNodeSpacing: 20, concentric: n => rank[n.data("kind")] || 1, levelWidth: () => 1 };
  }
  if (name === "cose") return { ...base, idealEdgeLength: 110, nodeRepulsion: 700000, nodeOverlap: 20, componentSpacing: 120 };
  if (name === "cose-fast") {
    // reti grandi: meno iterazioni e raffreddamento più rapido (stessa struttura, molto più veloce)
    return { ...base, name: "cose", idealEdgeLength: 80, nodeRepulsion: 400000, componentSpacing: 80, numIter: 250,
      coolingFactor: 0.9, initialTemp: 600, nodeDimensionsIncludeLabels: false };
  }
  if (name === "concentric" || name === "circle") return { ...base, minNodeSpacing: 60 };
  if (name === "breadthfirst") return { ...base, spacingFactor: 1.6 };
  return base;
}

const kindColor = { netdev: "#ffb347", hypervisor: "#4cc38a", vm: "#7fd3ff", container: "#a98bff", physical: "#e6edf7", unknown: "#9fb0c8" };

views.map = async params => {
  const vlan = params.get("vlan") || "";
  const vms = params.get("vms") !== "0";
  const g = await api("map", { vlan, vms: vms ? "1" : "0" });
  const side = el("div", { class: "side", id: "map-side" }, el("p", { class: "muted" }, "Seleziona un nodo per i dettagli."));
  const cyBox = el("div", { id: "cy", role: "img", "aria-label": "Mappa della rete" });
  const vlanInput = el("input", { type: "number", min: 1, max: 4094, value: vlan, placeholder: "tutte", id: "map-vlan" });
  const vmBox = el("input", { type: "checkbox", id: "map-vms", checked: vms });
  const big = g.nodes.length > BIG_MAP;
  const layouts = [["cose", "forze (cose)"], ["cose-fast", "forze, veloce"], ["concentric-kind", "concentrica per tipo"],
    ["breadthfirst", "ad albero"], ["circle", "cerchio"]];
  const layoutSel = el("select", { id: "map-layout" }, layouts.map(([v, t]) =>
    el("option", { value: v, selected: v === (big ? "cose-fast" : "cose") }, t)));
  const apply = () => {
    const p = new URLSearchParams();
    if (vlanInput.value) p.set("vlan", vlanInput.value);
    if (!vmBox.checked) p.set("vms", "0");
    location.hash = "#/map" + (p.toString() ? "?" + p : "");
  };
  const out = [
    el("h1", {}, vlan ? "Mappa: VLAN " + vlan : "Mappa della rete"),
    el("div", { class: "toolbar" },
      el("label", {}, "VLAN", vlanInput),
      el("label", { class: "check" }, vmBox, "VM sugli hypervisor"),
      el("button", { onclick: apply, id: "map-apply" }, "Applica"),
      el("label", {}, "Disposizione", layoutSel),
      el("button", { onclick: () => { if (cy) { cy.fit(undefined, 30); if (cy.zoom() > 1.3) { cy.zoom(1.3); cy.center(); } } } }, "Adatta"),
      el("span", { class: "muted", id: "map-count" }, g.nodes.length + " nodi, " + g.edges.length + " collegamenti")),
    g.truncated ? el("div", { class: "notice" }, "Mappa troncata: troppi nodi. Filtra per VLAN.") : null,
    el("div", { class: "map-wrap" }, cyBox, side),
    el("div", { class: "legend" }, Object.entries(kindColor).map(([k, c]) => {
      const s = el("span", {}, k);
      s.style.setProperty("--c", c);
      return s;
    }), el("span", { class: "muted" }, "bordo rosso: incongruenze warning · linea piena: LLDP/CDP · tratteggio: porta→dispositivo · puntini: hypervisor→VM")),
  ];
  let cy = null;
  afterRender = () => {
    if (g.nodes.length === 0) {
      cyBox.append(el("div", { class: "empty" }, vlan ? "Nessun dispositivo in questa VLAN." : "Nessun dato da mostrare: avvia una raccolta."));
      return;
    }
    if (typeof window.cytoscape !== "function") {
      cyBox.append(el("div", { class: "notice err" }, "Libreria della mappa non caricata."));
      return;
    }
    cy = currentCy = window.cytoscape({
      container: cyBox,
      elements: [
        ...g.nodes.map(n => ({ data: { id: n.id, label: n.label, kind: n.kind, findings: n.findings, warnings: n.warnings,
          ip: n.ip || "", status: n.status } })),
        ...g.edges.map(e => ({ data: { id: e.id, source: e.source, target: e.target, kind: e.kind, label: e.label || "" } })),
      ],
      style: [
        { selector: "node", style: {
          "background-color": n => kindColor[n.data("kind")] || "#9fb0c8",
          label: "data(label)", color: "#e6edf7", "font-size": 14, "text-valign": "bottom", "text-margin-y": 5,
          "text-outline-color": "#152238", "text-outline-width": 3, width: 34, height: 34,
          "min-zoomed-font-size": 9 } }, // etichette nascoste quando sarebbero illeggibili
        { selector: "node[kind = 'netdev']", style: { shape: "round-rectangle", width: 46, height: 32 } },
        { selector: "node[kind = 'hypervisor']", style: { shape: "hexagon", width: 42, height: 42 } },
        { selector: "node[warnings > 0]", style: { "border-width": 4, "border-color": "#ef6b6b" } },
        { selector: "node[status = 'provisional']", style: { "border-width": 3, "border-style": "dashed", "border-color": "#f2b84b" } },
        { selector: "edge", style: { width: 3, "line-color": "#4a6a96", "curve-style": "bezier", label: "", "font-size": 12, color: "#9fb0c8" } },
        { selector: "edge[kind = 'fdb']", style: { "line-style": "dashed", width: 2 } },
        { selector: "edge[kind = 'hosted']", style: { "line-style": "dotted", width: 2.5, "line-color": "#2f8a62" } },
        { selector: "node:selected", style: { "border-width": 5, "border-color": "#ffffff", "overlay-opacity": 0 } },
        { selector: "edge:selected", style: { "line-color": "#ffb347", "overlay-opacity": 0 } },
        { selector: "edge.show-label", style: { label: "data(label)", "text-rotation": "autorotate", color: "#e6edf7",
          "text-background-color": "#0e1726", "text-background-opacity": 0.85, "text-background-padding": 2 } },
      ],
      layout: layoutOptions(big ? "cose-fast" : "cose"),
      maxZoom: 4,
      minZoom: 0.05,
    });
    // Con pochi nodi l'adattamento ingrandirebbe troppo: si limita lo zoom iniziale.
    const clampZoom = () => {
      if (cy.zoom() > 1.3) {
        cy.zoom(1.3);
        cy.center();
      }
    };
    clampZoom();
    cy.on("layoutstop", clampZoom);
    window.__netdeskCy = cy; // per le prove automatiche
    layoutSel.onchange = () => cy.layout(layoutOptions(layoutSel.value)).run();
    cy.on("tap", "node", ev => {
      const d = ev.target.data();
      clear(side);
      side.append(
        el("h2", {}, d.label),
        el("dl", { class: "kv" },
          el("dt", {}, "Tipo"), el("dd", {}, d.kind),
          el("dt", {}, "Stato"), el("dd", {}, badge(d.status)),
          el("dt", {}, "IP"), el("dd", { class: "mono" }, d.ip || "—"),
          el("dt", {}, "Incongruenze"), el("dd", {}, d.warnings ? d.findings + " (" + d.warnings + " warning)" : String(d.findings))),
        el("p", {}, assetLink(d.id, "Apri la scheda")),
        el("h2", {}, "Collegamenti"),
        el("ul", {}, ev.target.connectedEdges().map(e => el("li", {}, e.data("kind") + ": " +
          (e.source().id() === d.id ? e.target().data("label") : e.source().data("label")) + (e.data("label") ? " (" + e.data("label") + ")" : "")))));
      ev.target.connectedEdges().addClass("show-label");
    });
    cy.on("tap", ev => {
      if (ev.target === cy) cy.edges().removeClass("show-label");
    });
  };
  return out;
};

views.assets = async params => {
  const kind = params.get("kind") || "";
  const status = params.get("status") || "";
  const q = params.get("q") || "";
  const rows = await api("assets", { kind, status, q });
  const qInput = el("input", { type: "search", value: q, placeholder: "nome, IP o sistema", id: "asset-q" });
  const kindSel = el("select", { id: "asset-kind" }, ["", "vm", "container", "hypervisor", "netdev", "physical", "unknown"].map(k =>
    el("option", { value: k, selected: k === kind }, k || "tutti")));
  const statusSel = el("select", { id: "asset-status" }, ["", "active", "provisional", "stale", "retired"].map(k =>
    el("option", { value: k, selected: k === status }, k || "attivi e altri")));
  const apply = ev => {
    ev && ev.preventDefault();
    const p = new URLSearchParams();
    if (qInput.value) p.set("q", qInput.value);
    if (kindSel.value) p.set("kind", kindSel.value);
    if (statusSel.value) p.set("status", statusSel.value);
    location.hash = "#/assets" + (p.toString() ? "?" + p : "");
  };
  return [
    el("h1", {}, "Inventario"),
    el("form", { class: "toolbar", onsubmit: apply },
      el("label", {}, "Cerca", qInput), el("label", {}, "Tipo", kindSel), el("label", {}, "Stato", statusSel),
      el("button", { type: "submit" }, "Filtra"), el("span", { class: "muted" }, rows.length + " asset")),
    table([
      { title: "Nome", value: r => assetLink(r.id, r.name) },
      { title: "Tipo", value: r => r.kind },
      { title: "Stato", value: r => badge(r.status) },
      { title: "Indirizzi", value: r => (r.ips || []).slice(0, 3).join(" ") + ((r.ips || []).length > 3 ? " …" : ""), mono: true },
      { title: "Sistema", value: r => r.os || "" },
      { title: "Incongruenze", value: r => r.findings ? badge(String(r.findings), r.warnings ? "warning" : "info") : "" },
      { title: "Vulnerabilità", value: r => r.vulns ? el("a", { href: "#/vulns?asset=" + encodeURIComponent(r.id) },
        badge(String(r.vulns), r.vulns_critical ? "critical" : "warning")) : "" },
      { title: "Ultimo avvistamento", value: r => fmtTime(r.last_seen) },
    ], rows, "Nessun asset corrisponde ai filtri"),
  ];
};

views.asset = async (params, id) => {
  const d = await api("assets/" + encodeURIComponent(id));
  const kv = pairs => el("dl", { class: "kv" }, pairs.filter(p => p[1] !== undefined && p[1] !== "" && p[1] !== null)
    .map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
  return [
    el("p", {}, el("a", { href: "#/assets" }, "← Inventario")),
    el("h1", {}, d.name, " ", badge(d.status)),
    el("div", { class: "grid2" },
      kv([["Tipo", d.kind], ["Sistema", d.os], ["Ospitato su", d.hosted_on_id ? assetLink(d.hosted_on_id, d.hosted_on) : ""], ["UUID VM", d.vm_uuid],
        ["Ultimo avvistamento", fmtTime(d.last_seen)], ["Sorgenti", (d.refs || []).join(", ")],
        ["VM ospitate", (d.guests || []).join(", ")],
        ["Proprietario", d.owner], ["Note", d.notes], ["Nome", d.name_locked ? "scelto a mano" : ""],
        ["MLAG", d.mlag ? `${d.mlag.domain} (peer ${d.mlag.peer || "?"}, ${d.mlag.state || ""})` : ""],
        ["Pacchetti", d.packages_seen ? `${d.packages} (${d.pkg_ecosystem || "distribuzione non supportata"}, letti ${fmtTime(d.packages_seen)})` : ""],
        ["Vulnerabilità", d.vulns ? el("a", { href: "#/vulns?asset=" + encodeURIComponent(d.id) },
          `${d.vulns} pacchetti vulnerabili` + (d.vulns_critical ? `, ${d.vulns_critical} critici` : "")) : ""]]),
      el("div", {}, el("h2", { class: "first" }, "Incongruenze"),
        table([{ title: "Regola", value: f => f.rule }, { title: "Gravità", value: f => badge(f.severity) },
          { title: "Descrizione", value: f => f.description }], d.finding_list, "Nessuna incongruenza aperta"))),
    el("h2", {}, "Interfacce"),
    table([
      { title: "Nome", value: i => i.name }, { title: "MAC", value: i => i.mac || "", mono: true },
      { title: "Tipo", value: i => i.kind || "" }, { title: "Padre", value: i => i.parent || "" },
      { title: "Indirizzi", value: i => (i.ips || []).join(" "), mono: true },
      { title: "VLAN", value: i => (i.vlans || []).join(", ") },
    ], d.interfaces),
    el("h2", {}, "Collegamenti L2"),
    table([
      { title: "Da", value: l => assetLink(l.local_id, l.local_asset) }, { title: "Porta", value: l => l.local_port },
      { title: "Verso", value: l => assetLink(l.remote_id, l.remote_asset) }, { title: "Porta remota", value: l => l.remote_port || "" },
      { title: "Metodo", value: l => l.method }, { title: "VLAN", value: l => l.vlan || "" },
    ], d.links),
    el("h2", {}, "Servizi"),
    table([{ title: "Porta", value: s => s.proto + "/" + s.port }, { title: "Stato", value: s => s.state },
      { title: "Prodotto", value: s => [s.product, s.version].filter(Boolean).join(" ") }, { title: "Indirizzo", value: s => s.address || "", mono: true }],
      d.services, "Nessun servizio rilevato"),
    (d.vlans || []).length ? [el("h2", {}, "VLAN definite"), table([{ title: "VLAN", value: v => v.id }, { title: "Nome", value: v => v.name || "" }], d.vlans)] : null,
    (d.vnis || []).length ? [el("h2", {}, "VNI VXLAN"), table([{ title: "VNI", value: v => v.vni }, { title: "VLAN", value: v => v.vlan || "" },
      { title: "VRF", value: v => v.vrf || "" }, { title: "VTEP remoti", value: v => (v.remote_vteps || []).join(" "), mono: true }], d.vnis)] : null,
    el("h2", {}, "Directory"),
    table([{ title: "Directory", value: o => o.directory }, { title: "DN", value: o => o.dn, mono: true },
      { title: "Sistema", value: o => o.os || "" }, { title: "Abilitato", value: o => o.enabled === undefined ? "" : o.enabled ? "sì" : "no" }],
      d.directory, "Non presente in nessuna directory"),
    el("h2", {}, "Storico"),
    table([{ title: "Quando", value: c => fmtTime(c.at) }, { title: "Campo", value: c => c.field },
      { title: "Prima", value: c => c.old || "" }, { title: "Dopo", value: c => c.new || "" }], d.changes, "Nessun cambiamento registrato"),
  ];
};

views.ips = async params => {
  const p = Object.fromEntries(["family", "network", "vlan", "kind", "link_local"].map(k => [k, params.get(k) || ""]));
  const rows = await api("ips", p);
  const inputs = {
    family: el("select", { id: "ip-family" }, [["", "tutte"], ["4", "IPv4"], ["6", "IPv6"]].map(([v, t]) => el("option", { value: v, selected: v === p.family }, t))),
    network: el("input", { value: p.network, placeholder: "10.10.0.0/16", id: "ip-network" }),
    vlan: el("input", { type: "number", min: 1, max: 4094, value: p.vlan, id: "ip-vlan" }),
    kind: el("input", { value: p.kind, placeholder: "vm, netdev…", id: "ip-kind" }),
  };
  const ll = el("input", { type: "checkbox", checked: p.link_local === "1", id: "ip-ll" });
  const apply = ev => {
    ev.preventDefault();
    const q = new URLSearchParams();
    for (const [k, i] of Object.entries(inputs)) if (i.value) q.set(k, i.value);
    if (ll.checked) q.set("link_local", "1");
    location.hash = "#/ips" + (q.toString() ? "?" + q : "");
  };
  return [
    el("h1", {}, "Indirizzi"),
    el("form", { class: "toolbar", onsubmit: apply },
      el("label", {}, "Famiglia", inputs.family), el("label", {}, "Rete", inputs.network), el("label", {}, "VLAN", inputs.vlan),
      el("label", {}, "Tipo asset", inputs.kind), el("label", { class: "check" }, ll, "link-local"),
      el("button", { type: "submit" }, "Filtra"), el("span", { class: "muted" }, rows.length + " indirizzi")),
    table([
      { title: "Asset", value: r => assetLink(r.asset_id, r.asset_name) }, { title: "Tipo", value: r => r.asset_kind },
      { title: "Interfaccia", value: r => r.interface }, { title: "Indirizzo", value: r => r.address + (r.prefix_len ? "/" + r.prefix_len : ""), mono: true },
      { title: "Ambito", value: r => r.scope }, { title: "Primario", value: r => r.is_primary ? "sì" : "" },
      { title: "Sorgente", value: r => r.source }, { title: "Visto", value: r => fmtTime(r.last_seen) },
    ], rows, "Nessun indirizzo corrisponde ai filtri"),
  ];
};

views.vlans = async params => {
  const vlan = params.get("vlan") || "";
  const rows = await api("vlans", { vlan });
  if (vlan) {
    const v = rows[0];
    if (!v) return [el("p", {}, el("a", { href: "#/vlans" }, "← VLAN")), el("div", { class: "empty" }, "VLAN " + vlan + " non presente.")];
    return [
      el("p", {}, el("a", { href: "#/vlans" }, "← VLAN"), " · ", el("a", { href: "#/map?vlan=" + encodeURIComponent(vlan) }, "mappa della VLAN"),
        " · ", el("a", { href: "#/ips?vlan=" + encodeURIComponent(vlan) }, "indirizzi")),
      el("h1", {}, "VLAN " + v.vlan + (v.names && v.names.length ? " · " + v.names.join(" / ") : "")),
      el("dl", { class: "kv" }, el("dt", {}, "Definita su"), el("dd", {}, (v.devices || []).join(", ") || "—"),
        el("dt", {}, "Reti"), el("dd", { class: "mono" }, (v.networks || []).join(" ") || "—"),
        el("dt", {}, "VNI"), el("dd", {}, (v.vnis || []).join(" ") || "—")),
      el("h2", {}, "Membri"),
      table([{ title: "Asset", value: m => m.asset }, { title: "Tipo", value: m => m.kind },
        { title: "Interfaccia", value: m => m.interface }, { title: "Modo", value: m => m.mode }], v.members),
    ];
  }
  return [
    el("h1", {}, "VLAN"),
    table([
      { title: "VLAN", value: v => el("a", { href: "#/vlans?vlan=" + v.vlan }, String(v.vlan)) },
      { title: "Nome", value: v => (v.names || []).join(" / ") }, { title: "Apparati", value: v => (v.devices || []).length },
      { title: "Membri", value: v => v.member_count }, { title: "Reti", value: v => (v.networks || []).join(" "), mono: true },
      { title: "VNI", value: v => (v.vnis || []).join(" ") },
    ], rows, "Nessuna VLAN registrata"),
  ];
};

views.vxlan = async () => {
  const rows = await api("vxlan");
  return [
    el("h1", {}, "VXLAN"),
    table([
      { title: "VNI", value: v => v.vni }, { title: "VLAN", value: v => v.vlan || "" }, { title: "VRF", value: v => v.vrf || "" },
      { title: "VTEP", value: v => v.device_id ? assetLink(v.device_id, v.device) : "" },
      { title: "Sorgente", value: v => v.source_ip || "", mono: true },
      { title: "VTEP remoti", value: v => (v.remote_vteps || []).join(" "), mono: true },
      { title: "Reti", value: v => (v.networks || []).join(" "), mono: true },
    ], rows, "Nessun VNI registrato"),
  ];
};

views.findings = async params => {
  const rule = params.get("rule") || "";
  const all = params.get("all") === "1";
  const rows = await api("findings", { rule, all: all ? "1" : "" });
  const subject = f => {
    if (f.subject.startsWith("vuln:")) {
      const [id, pkg] = f.subject.slice(5).split(",");
      return [assetLink(id, (f.detail && f.detail.asset) || id), " · " + pkg];
    }
    if (f.subject.startsWith("asset:")) {
      const name = f.detail && f.detail.name ? f.detail.name : f.subject.slice(6);
      return assetLink(f.subject.slice(6), name);
    }
    return f.subject;
  };
  const detail = f => {
    if (!f.detail) return "";
    if (f.detail.advisories) return vulnDetail(f.detail);
    return Object.entries(f.detail).filter(([k]) => k !== "name").map(([k, v]) => k + ": " + (Array.isArray(v) ? v.join(", ") : v)).join(" · ");
  };
  return [
    el("h1", {}, "Incongruenze" + (rule ? ": " + rule : "")),
    el("p", {}, rule ? el("a", { href: "#/findings" }, "tutte le regole") : null, rule ? " · " : null,
      el("a", { href: "#/findings?" + new URLSearchParams({ ...(rule ? { rule } : {}), ...(all ? {} : { all: "1" }) }) }, all ? "solo aperte" : "includi le chiuse")),
    table([
      { title: "Gravità", value: f => badge(f.severity) }, { title: "Regola", value: f => f.rule },
      { title: "Soggetto", value: subject }, { title: "Dettaglio", value: detail },
      { title: "Aperta", value: f => fmtTime(f.opened_at) }, { title: "Chiusa", value: f => fmtTime(f.closed_at) },
    ], rows, "Nessuna incongruenza"),
  ];
};

const sevIT = { critical: "critica", high: "alta", medium: "media", low: "bassa", unknown: "non valutata", negligible: "trascurabile" };
const sevBadge = { critical: "critical", high: "warning", medium: "info", low: "info", unknown: "info", negligible: "stale" };

function vulnDetail(d) {
  const cves = d.cves || [];
  return `${d.version}` + (d.fixed ? ` → ${d.fixed}` : "") + ` · ${d.count} vulnerabilità (${sevIT[d.severity] || d.severity})` +
    (cves.length ? " · " + cves.slice(0, 3).join(" ") + (cves.length > 3 ? ` (+${cves.length - 3})` : "") : "");
}

views.vulns = async params => {
  const show = params.get("show") || "reported";
  const asset = params.get("asset") || "";
  const q = params.get("q") || "";
  const [rows, st] = await Promise.all([
    api("vulns", { asset, q, all: show === "reported" ? "" : "1", fixable: show === "fixable" ? "1" : "", limit: 5000 }),
    api("vulns/status"),
  ]);
  const link = (label, key) => {
    const p = new URLSearchParams({ ...(asset ? { asset } : {}), ...(q ? { q } : {}), show: key });
    return key === show ? el("strong", {}, label) : el("a", { href: "#/vulns?" + p }, label);
  };
  const form = el("form", { class: "toolbar", onsubmit: e => {
    e.preventDefault();
    const p = new URLSearchParams({ ...(asset ? { asset } : {}), show, q: e.target.q.value });
    location.hash = "#/vulns?" + p;
  } }, el("input", { name: "q", value: q, placeholder: "pacchetto, CVE o asset", "aria-label": "Cerca" }), el("button", {}, "Cerca"));
  const db = (st.db || []).map(d => `${d.ecosystem} del ${fmtTime(d.updated)}` + (d.abandoned ? " (archivio fermo)" : "")).join(", ");
  const last = (st.checks || [])[0];
  return [
    el("h1", {}, "Vulnerabilità note"),
    el("p", {}, link("da segnalare", "reported"), " · ", link("con correzione", "fixable"), " · ", link("tutte", "all"),
      asset ? [" · ", el("a", { href: "#/vulns?show=" + show }, "tutti gli asset")] : null),
    form,
    el("p", { class: "muted" }, db ? "Database: " + db : "Database vuoto: eseguire netdesk vulns update", " · ",
      last ? "ultimo controllo " + fmtTime(last.checked_at) : "nessun controllo eseguito",
      (st.missing || []).length ? " · mancano " + st.missing.join(", ") : ""),
    table([
      { title: "Gravità", value: v => badge(sevIT[v.severity] || v.severity, sevBadge[v.severity]) },
      { title: "CVSS", value: v => v.score ? v.score.toFixed(1) : "" },
      { title: "Asset", value: v => assetLink(v.asset_id, v.asset_name) },
      { title: "Pacchetto", value: v => v.package },
      { title: "Versione", value: v => v.version, mono: true },
      { title: "Correzione", value: v => v.fixed || "nessuna", mono: true },
      // L'indirizzo viene dal database OSV: solo http(s), mai javascript: o data:.
      { title: "Identificativo", value: v => /^https?:\/\//i.test(v.url || "") ? el("a", { href: v.url, target: "_blank", rel: "noopener noreferrer" }, v.id) : v.id },
      { title: "CVE", value: v => (v.cves || []).join(" ") },
      { title: "Descrizione", value: v => (v.summary || "") + (v.note ? " (" + v.note + ")" : "") },
      { title: "Rilevata", value: v => fmtTime(v.first_seen) },
    ], rows, show === "reported" ? "Nessuna vulnerabilità da segnalare" : "Nessuna vulnerabilità"),
  ];
};

// ---------- router ----------

async function route() {
  const hash = location.hash.replace(/^#\/?/, "") || "dashboard";
  const [path, query] = hash.split("?");
  const [view, arg] = path.split("/");
  const params = new URLSearchParams(query || "");
  const fn = views[view] || views.dashboard;
  for (const a of document.querySelectorAll("#nav a")) {
    a.classList.toggle("active", a.dataset.view === (view === "asset" ? "assets" : view));
  }
  if (currentCy) {
    currentCy.destroy();
    currentCy = null;
    window.__netdeskCy = null;
  }
  clear(main);
  main.append(el("div", { class: "muted" }, "Caricamento…"));
  afterRender = null;
  try {
    const nodes = await fn(params, arg ? decodeURIComponent(arg) : undefined);
    clear(main);
    main.append(...[nodes].flat(3).filter(Boolean));
    if (afterRender) {
      const run = afterRender;
      afterRender = null;
      run();
    }
    document.title = "NetDesk · " + (main.querySelector("h1")?.textContent || "");
  } catch (err) {
    if (err instanceof AuthError) {
      await askToken();
      return route();
    }
    showError(err);
  }
}

window.addEventListener("hashchange", route);
route();
