/* sotOs · Casos: una fila por conexion de un atacante y, al abrirla, lo que hizo, en orden y en palabras.
 *
 * La tabla de telemetria muestra eventos; esto cuenta la historia.  Sale entero de lo que el host ya guardo
 * (`/telemetry/events`): se puede recargar, y descargar, sin el invitado prendido.
 *
 * REGLA (la de app.js, T1 en docs/management-plane.md §2): todo lo que viene del invitado es hostil.  Rutas, dominios, version del cliente
 * SSH: entran con `textContent` y nada mas.
 */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
  const kindOf = (e) => (e.unmapped && e.unmapped.sot_kind) | 0;
  const pathOf = (e) => (e.file && e.file.path) || "";

  // Lo que merece un renglon.  [clase, clave para juntar repetidos, texto].  null = ruido de fondo, que solo se cuenta.
  function tell(e) {
    const u = e.unmapped || {}, dst = e.dst_endpoint || {};
    switch (kindOf(e)) {
      case 4:  return ["net", "c" + dst.ip + ":" + dst.port, "se conectó, o lo intentó, a " + dst.ip + ":" + dst.port];
      case 7:  return ["net", "d" + ((e.query || {}).hostname || ""), "preguntó por el dominio " + ((e.query || {}).hostname || "?")];
      case 12: return ["bait", "b" + pathOf(e), "leyó el señuelo " + pathOf(e)];
      case 15: return ["finding", "t" + u.new, "pasó al nivel de contención " + u.new];
      case 18: return ["fs", "w" + pathOf(e), "escribió " + pathOf(e) + " (contenido: solo lo ve él)"];
      case 20: return ["bait", "s", "capturó la pantalla señuelo"];
      case 22: return ["finding", "f", "bomba de procesos, puesta en cuarentena"];
      case 23: return ["finding", "p" + pathOf(e), "dejó persistencia en " + pathOf(e)];
      case 24: return ["fs", "k" + pathOf(e), "instaló un paquete: " + pathOf(e)];
      case 27: return ["finding", "l" + u.target, "intentó pasar a otra máquina: " + (u.target || "?") + (u.landed ? " (entró en un señuelo)" : "")];
      case 28: return ["finding", "n", "intentó tocar el núcleo (módulo, montaje o reinicio)"];
      case 29: return ["other", "u", "cambió de usuario o de grupo"];
      case 34: return ["finding", "q", "quiso sacar datos escondidos en consultas DNS, y se cortó"];
      case 30: return ["probe", "v", "preguntó si está en una máquina virtual"];
      case 10: case 11: return ["finding", "g" + kindOf(e), kindOf(e) === 10 ? "borró en cadena, como un ransomware" : "se movió entre carpetas como quien busca otra máquina"];
      default: return null;
    }
  }

  /* De los eventos de UNA conexion, en cualquier orden, al caso.  Funcion pura: la prueba es tests/host/repository/test_case_view.py. */
  function summarize(list) {
    const ev = list.slice().sort((a, b) => (a.metadata.uid - b.metadata.uid));
    const c = { ip: "", port: 0, client: "", hassh: "", pty: false, start: null, end: null, bytesIn: 0, bytesOut: 0, closed: false,
                lines: 0, procs: 0, reads: 0, baits: 0, writes: 0, persistence: 0, outbound: 0, pivots: 0, probes: 0, tier: 0, steps: [] };
    const seen = new Map(), baits = new Set(), outs = new Set(), writes = new Set();
    for (const e of ev) {
      const k = kindOf(e);
      if (typeof e.time === "number") { if (c.start === null || e.time < c.start) c.start = e.time; if (c.end === null || e.time > c.end) c.end = e.time; }
      if (k === 16 && e.src_endpoint) { c.ip = e.src_endpoint.ip; c.port = (e.dst_endpoint || {}).port | 0; }
      if (k === 17 && e.traffic) { c.bytesIn = e.traffic.bytes_in; c.bytesOut = e.traffic.bytes_out; c.closed = true; }
      if (k === 33 && e.ssh_client) { c.client = e.ssh_client.version; c.hassh = e.ssh_client.hassh; c.pty = c.pty || e.ssh_client.pty; }
      if (k === 26) c.lines++;
      if (k === 31) c.procs++;
      if (k === 1 || k === 3) c.reads++;
      if (k === 12) baits.add(pathOf(e));
      if (k === 18 || k === 24) writes.add(pathOf(e));
      if (k === 23) c.persistence++;
      if (k === 4) outs.add((e.dst_endpoint || {}).ip + ":" + (e.dst_endpoint || {}).port);
      if (k === 27) c.pivots++;
      if (k === 30) c.probes++;
      if (k === 15 && e.unmapped.new > c.tier) c.tier = e.unmapped.new;
      const t = tell(e);
      if (!t) continue;
      const old = seen.get(t[1]);
      if (old) { old.n++; old.last = e.time; continue; }
      const s = { cls: t[0], text: t[2], at: e.time, last: e.time, n: 1, uid: e.metadata.uid };
      seen.set(t[1], s); c.steps.push(s);
    }
    c.baits = baits.size; c.writes = writes.size; c.outbound = outs.size;
    return c;
  }

  const clock = (ms) => (ms === null ? "—" : new Date(ms).toLocaleTimeString([], { hour12: false }));
  const lasted = (c) => { if (c.start === null) return "—"; const s = Math.round((c.end - c.start) / 1000); return s < 60 ? s + " s" : Math.floor(s / 60) + " min " + (s % 60) + " s"; };
  const get = async (q) => { const r = await fetch(SOT.api + "/telemetry/events?" + q); if (!r.ok) throw new Error("telemetría: " + r.status); return (await r.json()).events || []; };

  /* Los de una conexion, enteros: la consulta entrega hasta 2000 por vez. */
  async function whole(boot, conn) {
    const all = [];
    for (let since = 0, i = 0; i < 25; ++i) {
      const page = await get("order=asc&limit=2000&conn=" + conn + "&boot=" + boot + "&since=" + since);
      all.push(...page);
      if (page.length < 2000) break;
      since = page[page.length - 1].unmapped.sotos.seq;
    }
    return all;
  }

  const cache = new Map();             // "boot:conn" -> {n, c}: una conexion cerrada no se vuelve a pedir
  let open = null, busy = false;

  function row(id, c) {
    const tr = el("tr", id === open ? "sel" : "");
    const cell = (t, cls) => tr.appendChild(el("td", cls || "", String(t)));
    cell(clock(c.start), "mono"); cell(c.ip || "?", "mono"); cell(c.client || (c.port === 22 ? "SSH" : "puerto " + c.port), "grow");
    cell(lasted(c)); cell(c.lines); cell(c.baits, c.baits ? "hot" : ""); cell(c.writes); cell(c.persistence, c.persistence ? "hot" : "");
    cell(c.outbound); cell(c.pivots, c.pivots ? "hot" : ""); cell(c.probes); cell(c.closed ? "terminó" : "abierta");
    const b = el("button", "", id === open ? "Cerrar" : "Ver"); b.type = "button";
    b.addEventListener("click", () => { open = open === id ? null : id; refresh(); });
    tr.appendChild(el("td")).appendChild(b);
    return tr;
  }

  function story(id, c) {
    const box = $("case-story");
    box.replaceChildren();
    if (!c) return;
    const head = el("p", "muted");
    head.textContent = c.ip + (c.client ? " · " + c.client : "") + (c.hassh ? " · huella " + c.hassh : "") + " · " + (c.pty ? "con terminal" : "sin terminal")
      + " · " + c.reads + " aperturas y lecturas, " + c.procs + " procesos" + (c.closed ? " · recibió " + c.bytesOut + " B y mandó " + c.bytesIn + " B" : "");
    box.appendChild(head);
    const ol = el("ol", "case-steps");
    for (const s of c.steps) {
      const li = el("li", "k-" + s.cls);
      li.append(el("span", "mono muted", clock(s.at)), el("span", "", s.text));
      if (s.n > 1) li.append(el("span", "muted", s.n + " veces"));
      li.title = "evento #" + s.uid;
      ol.appendChild(li);
    }
    if (!c.steps.length) ol.appendChild(el("li", "muted", "entró y no hizo nada que merezca un renglón"));
    box.appendChild(ol);
    const b = el("button", "", "Descargar los eventos (NDJSON)"); b.type = "button";
    b.addEventListener("click", async () => {
      const [boot, conn] = id.split(":");
      const text = (await whole(boot, conn)).map((e) => JSON.stringify(e)).join("\n") + "\n";
      const a = el("a"); a.href = URL.createObjectURL(new Blob([text], { type: "application/x-ndjson" })); a.download = "caso-" + boot + "-" + conn + ".ndjson";
      a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    box.appendChild(b);
  }

  async function refresh() {
    if (busy) return;
    busy = true;
    try {
      const seen = new Set(), rows = [];
      for (const e of await get("kind=16&order=desc&limit=60")) {
        const boot = e.unmapped.sotos.boot, conn = e.unmapped.conn_id, id = boot + ":" + conn;
        if (!conn || seen.has(id) || rows.length >= 20) continue;
        seen.add(id);
        let c = cache.get(id);
        if (!c || !c.closed) { c = summarize(await whole(boot, conn)); cache.set(id, c); }
        rows.push([id, c]);
      }
      const tb = $("case-rows");
      tb.replaceChildren(...rows.map(([id, c]) => row(id, c)));
      if (!rows.length) { const td = el("td", "empty", "todavía no entró nadie"); td.colSpan = 13; const tr = el("tr"); tr.appendChild(td); tb.appendChild(tr); }
      $("case-count").textContent = rows.length + (rows.length === 1 ? " conexión" : " conexiones") + " · las últimas 20";
      story(open, open && cache.get(open));
      $("case-msg").textContent = "";
    } catch (err) { $("case-msg").textContent = String(err.message || err); } finally { busy = false; }
  }

  window.SOT_CASE = { summarize };
  async function init() {
    const st = await fetch(SOT.api + "/telemetry/stats").catch(() => null);
    if (!st || !st.ok) return;                           // el perfil no habilita [telemetry]: no hay de que contar
    $("case-panel").hidden = false;
    $("case-refresh").addEventListener("click", refresh);
    refresh(); setInterval(() => { if (!document.hidden) refresh(); }, 5000);
  }
  if (typeof document !== "undefined" && $("case-panel")) init();
})();
