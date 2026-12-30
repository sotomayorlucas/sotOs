/* sotOs · telemetria en vivo (Fase 3): el flujo de eventos, el arbol de procesos que CRECE y la cadena causal.
 *
 * REGLA (la misma de app.js, T1 en docs/management-plane.md §2): todo lo que viene del invitado es hostil.  Nombres de archivo, comm, dominios: NADA se
 * interpreta como HTML.  Todo texto entra con `textContent`; los SVG se arman con createElementNS; un test del daemon falla si este archivo usa una forma
 * de asignar HTML o de evaluar texto como codigo.
 *
 * Los eventos llegan por /api/v1/telemetry/ws YA CONFIRMADOS en la base y en el exportador: lo que se ve aca tiene el mismo `metadata.uid` y el mismo
 * `unmapped.sotos.seq` que el archivo NDJSON.  Si el navegador se queda atras el servidor avisa (`lagged`) y lo que se salto sigue en la base.
 */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
  const NS = "http://www.w3.org/2000/svg";
  const sv = (tag, attrs) => { const n = document.createElementNS(NS, tag); for (const k in attrs || {}) n.setAttribute(k, attrs[k]); return n; };

  const KINDS = {
    0: "aviso del canal", 1: "FS_READ", 2: "FS_WRITE", 3: "FS_OPEN", 4: "NET_CONNECT", 5: "NET_SEND", 6: "NET_RECV", 7: "DNS_LOOKUP", 8: "PLEDGE_VIOL",
    9: "FAULT_SYSCALL", 10: "CURVATURA_RANSOM", 11: "CURVATURA_LATERAL", 12: "CANARY_READ", 13: "SYSCALL_ENTER", 14: "SYSCALL_EXIT", 15: "TIER_ASSIGN",
    16: "INBOUND_ACCEPT", 17: "CONN_CLOSE", 18: "ISOLATED_WRITE_DROP", 19: "RESPONSE_PROFILE", 20: "CANARY_SCREENSHOT", 21: "INPUT_INJECT",
    22: "FORKBOMB", 23: "PERSISTENCE_INSTALL", 24: "PACKAGE_INSTALL", 25: "LIFECYCLE_STATE", 26: "INPUT_CADENCE", 27: "LATERAL_PIVOT",
    28: "PRIVOP_ATTEMPT", 29: "CRED_CHANGE", 30: "ENV_PROBE", 31: "PROC_SPAWN", 32: "DAVE_PROV", 33: "SSH_CLIENT", 34: "DNS_TUNNEL",
  };
  const PRED = ["", "call", "return", "open", "read", "write", "delete", "create", "map", "duplicate", "deceived"];
  // El color es la clase de cosa, no el tipo: el sondeo del entorno tiene el suyo (Fase 3, ultimo entregable).
  const CLASS_OF = (k) => (k === 30 ? "probe" : k === 12 || k === 20 ? "bait" : k === 31 ? "spawn" : k === 32 ? "prov" : k === 15 || k === 22 || k === 27 || k === 18 || k === 34 ? "finding"
    : k >= 4 && k <= 7 || k >= 16 && k <= 17 || k === 19 ? "net" : k >= 1 && k <= 3 || k === 23 || k === 24 ? "fs" : k === 0 ? "notice" : "other");

  // ── estado ──────────────────────────────────────────────────────────────────────────────────────────────────
  const MAX_EVENTS = 3000;
  const events = [];                 // los ultimos MAX_EVENTS, en orden de llegada
  const byUid = new Map();           // `${boot}:${uid}` -> evento
  let paused = false, ws = null, retry = 500, headSeq = 0, received = 0, lagged = 0;
  const filt = { os: "", kind: "", conn: "" };

  const personality = (e) => { const t = e.device && e.device.os && e.device.os.type_id; return t === 100 ? "W" : t === 200 ? "L" : t === 300 ? "M" : "·"; };
  const kindOf = (e) => (e.unmapped && e.unmapped.sot_kind) | 0;
  const pidOf = (e) => (e.actor && e.actor.process && e.actor.process.pid) | 0;
  const fmtTime = (ms) => { const d = new Date(ms); return d.toLocaleTimeString([], { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0"); };

  function summary(e) {
    const k = kindOf(e), u = e.unmapped || {};
    if (e.file) return (e.file.path || "") + (e.action ? "  (" + e.action + ")" : "");
    if (e.dst_endpoint && e.dst_endpoint.ip) return "→ " + e.dst_endpoint.ip + ":" + e.dst_endpoint.port;
    if (e.src_endpoint) return "← " + e.src_endpoint.ip + ":" + e.src_endpoint.port;
    if (e.query) return e.query.hostname;
    if (e.finding_info) return e.finding_info.title;
    if (k === 31) return "hijo " + (e.process ? e.process.pid : "?") + (u.synth ? "  (fork fantasma)" : "");
    if (k === 32) return "nt " + u.nt + " · " + (PRED[u.pred] || u.pred) + " · obj 0x" + Number(u.object).toString(16) + (u.plost ? " · perdidos " + u.plost : "");
    if (k === 25 || k === 15) return u.old + " → " + u.new;
    if (k === 26 && e.cadence) return e.cadence.bytes + " B";
    if (k === 33 && e.ssh_client) return e.ssh_client.version + (e.ssh_client.pty ? " · con terminal" : " · sin terminal");
    if (k === 0) return (e.activity_name || "") + (u.lost ? " · perdio " + u.lost : "");
    if (e.syscall) return "sys " + e.syscall.nr;
    return e.activity_name || "";
  }

  function matches(e) {
    if (filt.os && personality(e) !== filt.os) return false;
    if (filt.kind && String(kindOf(e)) !== filt.kind && CLASS_OF(kindOf(e)) !== filt.kind) return false;
    if (filt.conn !== "" && String((e.unmapped || {}).conn_id) !== filt.conn) return false;
    return true;
  }

  // ── tabla ───────────────────────────────────────────────────────────────────────────────────────────────────
  const ROWS = 250;
  function renderTable() {
    const tb = $("tel-rows");
    tb.replaceChildren();
    let n = 0;
    for (let i = events.length - 1; i >= 0 && n < ROWS; --i) {
      const e = events[i];
      if (!matches(e)) continue;
      n++;
      const tr = el("tr", "k-" + CLASS_OF(kindOf(e)));
      const sos = (e.unmapped && e.unmapped.sotos) || {};
      tr.appendChild(el("td", "mono", String(sos.seq)));
      tr.appendChild(el("td", "mono", fmtTime(e.time)));
      tr.appendChild(el("td", "pers p-" + personality(e), personality(e)));
      tr.appendChild(el("td", "", KINDS[kindOf(e)] || String(kindOf(e))));
      tr.appendChild(el("td", "mono", String(pidOf(e))));
      tr.appendChild(el("td", "mono", String((e.unmapped || {}).conn_id)));
      tr.appendChild(el("td", "mono", "#" + e.metadata.uid));
      tr.appendChild(el("td", "grow", summary(e)));
      tb.appendChild(tr);
    }
    if (!n) { const tr = el("tr"); const td = el("td", "empty", "sin eventos que coincidan"); td.colSpan = 8; tr.appendChild(td); tb.appendChild(tr); }
  }

  // ── arbol de procesos (el fork CRECE en vivo) ──────────────────────────────────────────────────────────────
  // El pid que ve la telemetria es el de la CELDA (slot + 1): se REUSA cuando un proceso muere y otro nace en la misma celda.  Por eso un nodo no es un pid
  // sino una ENCARNACION: cada nacimiento (PROC_SPAWN) abre un nodo nuevo, y los eventos siguientes de ese pid se atribuyen a la encarnacion vigente.
  // Sin esto, el segundo proceso que cae en una celda "reciclada" se confundiria con el primero y el arbol dejaria de crecer.
  const procs = new Map();           // `${boot}:${pid}:${gen}` -> {key,pid,boot,os,synth,exited,parent,children[],n,order}
  const cur = new Map();             // `${boot}:${pid}` -> encarnacion vigente
  const gens = new Map();
  const procDom = new Map();         // key -> {g, circle, text}
  const edgeDom = new Map();
  let bornCount = 0;
  function born(boot, pid, os) {
    const k = boot + ":" + pid, gen = (gens.get(k) || 0) + 1;
    gens.set(k, gen);
    const p = { key: k + ":" + gen, pid, boot, os, synth: false, exited: false, parent: null, children: [], n: 0, order: bornCount++ };
    procs.set(p.key, p);
    cur.set(k, p);
    return p;
  }
  function current(boot, pid, os) { return cur.get(boot + ":" + pid) || born(boot, pid, os); }
  function feedProcs(e) {
    if (kindOf(e) === 0) return false;
    const boot = (e.unmapped.sotos || {}).boot | 0, os = personality(e), pid = pidOf(e);
    const p = current(boot, pid, os);
    p.n++;
    if (kindOf(e) === 31 && e.process) {
      const c = born(boot, e.process.pid | 0, os);          // un nacimiento ABRE una encarnacion nueva, aunque el pid ya se haya usado
      c.synth = !!e.unmapped.synth;
      if (c !== p) { c.parent = p; p.children.push(c); }
    }
    if (kindOf(e) === 25 && [4, 15, 16].includes(e.unmapped.new)) p.exited = true;   // EXITED · REAPING · REAPED
    return true;
  }
  function layoutProcs() {
    const roots = [...procs.values()].filter((p) => !p.parent).sort((a, b) => a.order - b.order);
    let leaf = 0;
    const place = (p, depth) => {
      p.x = 40 + depth * 96;
      if (!p.children.length) { p.y = 30 + leaf++ * 34; return; }
      p.children.forEach((c) => place(c, depth + 1));
      p.y = (p.children[0].y + p.children[p.children.length - 1].y) / 2;
    };
    roots.forEach((r) => place(r, 0));
    return leaf;
  }
  function renderProcs() {
    const svg = $("tel-tree");
    const leaves = layoutProcs();
    const maxDepth = Math.max(0, ...[...procs.values()].map((p) => (p.x - 40) / 96));
    svg.setAttribute("width", String(80 + (maxDepth + 1) * 96));
    svg.setAttribute("height", String(Math.max(120, 40 + leaves * 34)));
    for (const p of procs.values()) {
      let d = procDom.get(p.key);
      if (!d) {
        const g = sv("g", { class: "node fresh p-" + p.os + (p.synth ? " synth" : "") });
        const circle = sv("circle", { r: "12" });
        const text = sv("text", { "text-anchor": "middle", dy: "4" });
        const title = sv("title");
        g.append(circle, text, title);
        svg.appendChild(g);
        d = { g, circle, text, title };
        procDom.set(p.key, d);
        setTimeout(() => g.classList.remove("fresh"), 1800);
      }
      d.g.style.transform = "translate(" + p.x + "px," + p.y + "px)";
      d.g.setAttribute("class", "node p-" + p.os + (p.synth ? " synth" : "") + (p.exited ? " gone" : "") + (d.g.classList.contains("fresh") ? " fresh" : ""));
      d.text.textContent = String(p.pid);
      d.title.textContent = "pid " + p.pid + " · " + p.n + " eventos" + (p.synth ? " · fork FANTASMA (tier 2: sin TCB)" : "") + (p.exited ? " · ya termino" : "");
      if (p.parent) {
        let ed = edgeDom.get(p.key);
        if (!ed) { ed = sv("path", { class: "edge" + (p.synth ? " synth" : "") }); svg.insertBefore(ed, svg.firstChild); edgeDom.set(p.key, ed); }
        const a = p.parent, mx = (a.x + p.x) / 2;
        ed.setAttribute("d", "M" + (a.x + 12) + "," + a.y + " C" + mx + "," + a.y + " " + mx + "," + p.y + " " + (p.x - 12) + "," + p.y);
      }
    }
    $("tel-tree-meta").textContent = procs.size + " procesos nacidos · " + [...procs.values()].filter((p) => !p.exited).length + " vivos · " + [...procs.values()].filter((p) => p.synth).length + " fantasma(s)";
  }

  // ── cadena causal: un carril por conexion, una flecha por parent_uid ────────────────────────────────────────
  function renderChain() {
    const svg = $("tel-chain");
    svg.replaceChildren();
    const last = events.filter((e) => kindOf(e) !== 0 && matches(e)).slice(-160);
    const lanes = [...new Set(last.map((e) => (e.unmapped.sotos || {}).boot + ":" + e.unmapped.conn_id))].sort();
    const pos = new Map();
    last.forEach((e, i) => {
      const lane = lanes.indexOf((e.unmapped.sotos || {}).boot + ":" + e.unmapped.conn_id);
      pos.set((e.unmapped.sotos || {}).boot + ":" + e.metadata.uid, { x: 20 + i * 12, y: 24 + lane * 34, e });
    });
    svg.setAttribute("width", String(40 + last.length * 12));
    svg.setAttribute("height", String(Math.max(80, 40 + lanes.length * 34)));
    lanes.forEach((l, i) => {
      const t = sv("text", { x: "2", y: String(14 + i * 34), class: "lane" });
      t.textContent = "conexión " + l.split(":")[1] + (l.endsWith(":0") ? " (sistema)" : "");
      svg.appendChild(t);
    });
    for (const p of pos.values()) {
      const par = p.e.unmapped.parent_uid && pos.get((p.e.unmapped.sotos || {}).boot + ":" + p.e.unmapped.parent_uid);
      if (par) svg.appendChild(sv("line", { x1: par.x, y1: par.y, x2: p.x, y2: p.y, class: "chain" }));
    }
    for (const p of pos.values()) {
      const c = sv("circle", { cx: p.x, cy: p.y, r: kindOf(p.e) === 30 ? "5" : "3.5", class: "dot k-" + CLASS_OF(kindOf(p.e)) });
      const t = sv("title");
      t.textContent = "#" + p.e.metadata.uid + " " + (KINDS[kindOf(p.e)] || "") + " · " + summary(p.e);
      c.appendChild(t);
      svg.appendChild(c);
    }
  }

  // ── contadores del pipe (R6: lo que se pierde se ve) ───────────────────────────────────────────────────────
  async function refreshStats() {
    try {
      const r = await fetch(SOT.api + "/telemetry/stats");
      if (!r.ok) return;
      const s = await r.json();
      const box = $("tel-stats");
      box.replaceChildren();
      const add = (k, v, bad) => { const sp = el("span"); sp.appendChild(el("span", "muted", k + " ")); sp.appendChild(el("b", bad ? "bad" : "", String(v))); box.appendChild(sp); };
      add("eventos", s.store.events);
      add("perdidos en el invitado", s.loss.guest_lost_events, s.loss.guest_lost_events > 0);
      add("lineas rechazadas", s.loss.rejected_lines, s.loss.rejected_lines > 0);
      add("atraso", s.ingest.lag_bytes + " B", s.ingest.lag_bytes > 65536);
      add("reloj", s.clock.fit_ready ? "ajuste del TSC (" + s.clock.anchors_in_fit + " anclas)" : "hora de recepcion");
      add("exportados", s.export.file_events);
      if (s.export.syslog_events || s.export.syslog_errors) add("syslog", s.export.syslog_events + " / " + s.export.syslog_errors + " errores", s.export.syslog_errors > 0);
      if (s.export.last_error) add("exportador", s.export.last_error, true);
    } catch (_) { /* sin telemetria */ }
  }

  // ── flujo ───────────────────────────────────────────────────────────────────────────────────────────────────
  let dirty = false;
  function accept(e) {
    if (!e || !e.metadata || !e.unmapped) return;
    const key = ((e.unmapped.sotos || {}).boot | 0) + ":" + e.metadata.uid;
    if (byUid.has(key)) return;                         // la historia y lo vivo pueden solaparse: el id decide
    byUid.set(key, e);
    events.push(e);
    received++;
    if (events.length > MAX_EVENTS) { const old = events.shift(); byUid.delete(((old.unmapped.sotos || {}).boot | 0) + ":" + old.metadata.uid); }
    feedProcs(e);
    dirty = true;
  }
  setInterval(() => {
    if (!dirty || paused) return;
    dirty = false;
    renderTable(); renderProcs(); renderChain();
    $("tel-count").textContent = received + " recibidos" + (lagged ? " · el navegador se salteo " + lagged : "");
  }, 250);

  function connect() {
    const since = Math.max(0, headSeq - 400);
    ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + SOT.api + "/telemetry/ws?since=" + since);
    ws.onopen = () => { retry = 500; $("tel-link").textContent = "conectado"; $("tel-link").className = "good"; };
    ws.onmessage = (m) => {
      let o; try { o = JSON.parse(m.data); } catch (_) { return; }
      if (o.type === "hello") headSeq = o.head_seq;
      else if (o.type === "event") { accept(o.e); const s = (o.e.unmapped.sotos || {}).seq | 0; if (s > headSeq) headSeq = s; }
      else if (o.type === "lagged") { lagged += o.missed | 0; dirty = true; }
    };
    ws.onclose = () => { $("tel-link").textContent = "reconectando…"; $("tel-link").className = "bad"; setTimeout(connect, retry); retry = Math.min(retry * 2, 8000); };
  }

  async function init() {
    const panel = $("tel-panel");
    let st;
    try { st = await fetch(SOT.api + "/telemetry/stats"); } catch (_) { return; }
    if (!st.ok) return;                                  // el perfil no habilita [telemetry]: el panel no existe
    panel.hidden = false;
    $("tel-os").addEventListener("change", (ev) => { filt.os = ev.target.value; dirty = true; });
    $("tel-kind").addEventListener("change", (ev) => { filt.kind = ev.target.value; dirty = true; });
    $("tel-conn").addEventListener("input", (ev) => { filt.conn = ev.target.value.trim(); dirty = true; });
    $("tel-pause").addEventListener("click", () => { paused = !paused; $("tel-pause").textContent = paused ? "Reanudar" : "Pausar"; dirty = true; });
    $("tel-clear").addEventListener("click", () => {
      events.length = 0; byUid.clear(); procs.clear(); cur.clear(); gens.clear(); bornCount = 0; procDom.forEach((d) => d.g.remove()); procDom.clear(); edgeDom.forEach((d) => d.remove()); edgeDom.clear();
      received = 0; lagged = 0; dirty = true;
    });
    document.querySelectorAll("#tel-tabs button").forEach((b) => b.addEventListener("click", () => {
      document.querySelectorAll("#tel-tabs button").forEach((x) => x.classList.toggle("on", x === b));
      document.querySelectorAll("#tel-panel .view").forEach((v) => { v.hidden = v.id !== "view-" + b.dataset.view; });
    }));
    const kindSel = $("tel-kind");
    for (const [v, t] of [["probe", "sondeo del entorno"], ["spawn", "procesos nacidos"], ["prov", "procedencia de daVE"], ["finding", "hallazgos de engaño"], ["bait", "cebos (canarios)"], ["net", "red"], ["fs", "archivos"]]) {
      const o = el("option", "", t); o.value = v; kindSel.appendChild(o);
    }
    headSeq = (await st.json()).store.max_seq || 0;
    connect();
    refreshStats(); setInterval(refreshStats, 2000);
  }
  init();
})();
