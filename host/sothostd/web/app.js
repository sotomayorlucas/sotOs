/* sotOs · panel del plano de gestion.
 *
 * REGLA (T1, docs/management-plane.md §2): todo lo que viene del invitado es hostil.  Nombres de archivo, la salida
 * de la consola, las etiquetas de los snapshots: NADA se interpreta como HTML.  Todo texto se pone con `textContent`
 * y nunca se arma markup con datos; un test del daemon falla si este archivo usa cualquiera de las formas de asignar HTML o de evaluar texto como codigo.
 * La consola la dibuja xterm.js con la salida ya filtrada por el servidor (una lista blanca de secuencias de escape).
 */
(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);
  // El panel se sirve por HTTPS (mTLS): los WebSockets son wss://.
  const WS = (location.protocol === "https:" ? "wss://" : "ws://") + location.host;
  // Quien sos y que podes: SOLO para no ofrecer lo que el servidor va a negar.  La negativa de verdad es del servidor (rbac), no de esta pagina.
  let who = null;
  const can = (op) => !who || who.allowed.includes(op);
  const CAT = { "start": "vm.start", "start-fresh": "vm.start{fresh}", "pause": "vm.pause", "resume": "vm.resume", "reset": "vm.reset", "poweroff": "vm.poweroff", "kill": "vm.kill" };
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };

  // ── API ──────────────────────────────────────────────────────────────────────────────────────────────────────
  async function api(method, path, body) {
    const r = await fetch(path, {
      method,
      headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = null;
    try { data = await r.json(); } catch (_) { /* sin cuerpo */ }
    if (!r.ok) {
      const e = new Error((data && data.message) || r.statusText);
      e.code = data && data.error;
      e.status = r.status;
      throw e;
    }
    return data;
  }

  // ── estado ───────────────────────────────────────────────────────────────────────────────────────────────────
  let status = null;
  let busy = false;

  const OPS = {
    "start":       { run: () => api("POST", SOT.api + "/vm/start", {}), ok: "iniciada" },
    "start-fresh": { run: () => api("POST", SOT.api + "/vm/start", { fresh: true }), ok: "iniciada desde cero",
                     confirm: ["Iniciar desde cero", "Se recrea el disco desde la imagen dorada. Se pierden el estado del disco y TODOS los snapshots."] },
    "pause":       { run: () => api("POST", SOT.api + "/vm/pause"), ok: "pausada" },
    "resume":      { run: () => api("POST", SOT.api + "/vm/resume"), ok: "reanudada" },
    "reset":       { run: () => api("POST", SOT.api + "/vm/reset"), ok: "reiniciada",
                     confirm: ["Reiniciar la VM", "Reinicio brusco del invitado: se pierde lo que no este en disco."] },
    "poweroff":    { run: () => api("POST", SOT.api + "/vm/poweroff", { wait_s: 15 }),
                     ok: (r) => (r && r.stopped ? "apagada" : "el invitado no atendio el apagado; usa Matar si hace falta"),
                     confirm: ["Apagar (ACPI)", "Se le pide al invitado que se apague. Si no responde en 15 s no se fuerza."] },
    "kill":        { run: () => api("POST", SOT.api + "/vm/kill"), ok: "matada",
                     confirm: ["Matar la VM", "SIGKILL a QEMU. Se pierde todo lo que no este en disco o en un snapshot."] },
  };

  // Que botones valen en cada estado.
  const ENABLED = {
    stopped: ["start", "start-fresh"], crashed: ["start", "start-fresh"], shutdown: ["start", "start-fresh"],
    running: ["pause", "reset", "poweroff", "kill"],
    paused: ["resume", "reset", "poweroff", "kill"],
    "guest-panicked": ["reset", "kill"], error: ["reset", "kill"], unresponsive: ["kill"], unknown: ["kill"],
  };
  const LIVE = new Set(["running", "paused", "guest-panicked", "error", "unresponsive", "unknown"]);

  function say(text, isErr) {
    const m = $("msg");
    m.textContent = text;
    m.className = isErr ? "err" : "";
  }

  function render() {
    if (!status) return;
    const s = status.state;
    $("vm-name").textContent = status.name;           // la instancia de ESTA pagina (puede no ser la por defecto: ?instance=)
    const b = $("state");
    b.textContent = s;
    b.dataset.state = s;
    const bits = [];
    if (status.pid) bits.push("pid " + status.pid);
    if (status.boot) bits.push("arranque #" + status.boot);
    if (status.adopted) bits.push("readoptada");
    if (status.uptime_s != null) bits.push("activa " + fmtDur(status.uptime_s));
    if (status.profile) bits.push(status.profile.memory_mb + " MiB · " + status.profile.cpus + " CPU · " + status.profile.accel);
    if (status.last_exit && !status.pid) {
      const x = status.last_exit;
      bits.push("salio (codigo " + (x.code === null ? "señal" : x.code) + (x.requested ? ", pedido" : ", no pedido") + ")");
    }
    $("meta").textContent = bits.join(" · ");
    const on = new Set(ENABLED[s] || []);
    document.querySelectorAll("#controls button[data-op]").forEach((btn) => {
      btn.disabled = busy || !on.has(btn.dataset.op) || !can(CAT[btn.dataset.op]);
    });
    $("snap-save").disabled = busy || !LIVE.has(s) || !can("vm.snapshot.save");
    document.querySelectorAll("#snaps button").forEach((btn) => { btn.disabled = busy || !LIVE.has(s) || !can(btn.dataset.cat); });
    $("console-flag").textContent = !status.console.input_enabled
      ? "solo lectura (console.input = false en el perfil)"
      : (who && !who.console_input ? "solo lectura (el teclado de la consola es del rol admin)" : "entrada habilitada");
  }

  function fmtDur(sec) {
    if (sec < 60) return sec + " s";
    if (sec < 3600) return Math.floor(sec / 60) + " min";
    return Math.floor(sec / 3600) + " h " + Math.floor((sec % 3600) / 60) + " min";
  }
  function fmtBytes(n) {
    if (n == null) return "";
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(0) + " KiB";
    return (n / 1048576).toFixed(1) + " MiB";
  }

  async function refresh() {
    try {
      status = await api("GET", SOT.api + "/vm");
      render();
    } catch (e) { say("estado: " + e.message, true); }
    await refreshSnaps();
  }

  async function refreshSnaps() {
    const ul = $("snaps");
    let list;
    try { list = await api("GET", SOT.api + "/snapshots"); } catch (_) { return; }
    ul.replaceChildren();
    if (!list.length) { ul.appendChild(el("li", "muted", "sin snapshots")); return; }
    for (const s of list) {
      const li = el("li");
      const info = el("span", "grow");
      info.appendChild(el("strong", "", s.tag));            // la etiqueta la puso un humano, pero igual: textContent
      info.appendChild(el("span", "muted", "  " + fmtBytes(s.vm_state_bytes) + " · " + new Date(s.created_ms).toLocaleString()));
      li.appendChild(info);
      const load = el("button", "", "Restaurar");
      load.dataset.cat = "vm.snapshot.load";
      load.addEventListener("click", () => act("Restaurar snapshot", `Se descarta el estado actual y se vuelve a ${JSON.stringify(s.tag)}.`,
        () => api("POST", SOT.api + "/snapshots/" + encodeURIComponent(s.tag) + "/load"), "snapshot restaurado"));
      const del = el("button", "danger", "Borrar");
      del.dataset.cat = "vm.snapshot.delete";
      del.addEventListener("click", () => act("Borrar snapshot", `Se borra ${JSON.stringify(s.tag)} para siempre.`,
        () => api("DELETE", SOT.api + "/snapshots/" + encodeURIComponent(s.tag)), "snapshot borrado"));
      li.appendChild(load);
      li.appendChild(del);
      ul.appendChild(li);
    }
    render();
  }

  // ── confirmacion propia (confirm() bloquea la automatizacion y no se puede estilar) ─────────────────────────
  function confirmDialog(title, text) {
    return new Promise((resolve) => {
      const d = $("confirm");
      $("c-title").textContent = title;
      $("c-text").textContent = text;
      const done = (v) => { d.close(); $("c-ok").onclick = null; $("c-cancel").onclick = null; resolve(v); };
      $("c-ok").onclick = () => done(true);
      $("c-cancel").onclick = () => done(false);
      d.addEventListener("cancel", () => resolve(false), { once: true });
      d.showModal();
    });
  }

  async function act(title, text, run, okText) {
    if (busy) return;
    if (text && !(await confirmDialog(title, text))) return;
    busy = true; render(); say("…");
    try {
      const r = await run();
      say(typeof okText === "function" ? okText(r) : okText);
    } catch (e) {
      say(e.message, true);
    } finally {
      busy = false;
      await refresh();
    }
  }

  document.querySelectorAll("#controls button[data-op]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const op = OPS[btn.dataset.op];
      act(op.confirm ? op.confirm[0] : "", op.confirm ? op.confirm[1] : "", op.run, op.ok);
    });
  });
  $("snap-save").addEventListener("click", () => {
    const tag = $("snap-tag").value.trim();
    if (!/^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$/.test(tag)) { say("etiqueta invalida: letras, digitos, _ . -", true); return; }
    act("", "", async () => { const r = await api("POST", SOT.api + "/snapshots", { tag }); $("snap-tag").value = ""; return r; }, "snapshot guardado");
  });

  // ── consola ──────────────────────────────────────────────────────────────────────────────────────────────────
  const term = new Terminal({
    cols: 100, rows: 30, scrollback: 5000, cursorBlink: false, convertEol: false,
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 13,
    disableStdin: true,                       // se habilita solo si el servidor dice que la entrada esta permitida
    allowProposedApi: false,
  });
  term.open($("term"));

  let conWs = null, conRetry = 500, inputEnabled = false;
  // UN solo manejador de teclas, registrado una vez: si se registrara en cada reconexion, cada tecla se mandaria N veces.
  // Aunque el navegador mande algo con la entrada apagada, el SERVIDOR lo descarta; esto es solo para no ofrecerlo.
  term.onData((d) => {
    if (inputEnabled && conWs && conWs.readyState === 1) conWs.send(new TextEncoder().encode(d));
  });

  function connectConsole() {
    const ws = new WebSocket(WS + SOT.api + "/console/ws");
    ws.binaryType = "arraybuffer";
    conWs = ws;
    ws.onopen = () => { conRetry = 500; };
    ws.onmessage = (m) => {
      if (typeof m.data === "string") {
        let h = null;
        try { h = JSON.parse(m.data); } catch (_) { return; }
        if (h.type === "hello") {
          inputEnabled = !!h.input_enabled;
          term.options.disableStdin = !inputEnabled;
        }
        return;
      }
      term.write(new Uint8Array(m.data));
    };
    ws.onclose = () => {
      if (conWs === ws) { setTimeout(connectConsole, conRetry); conRetry = Math.min(conRetry * 2, 8000); }
    };
  }

  // ── eventos ──────────────────────────────────────────────────────────────────────────────────────────────────
  function logEvent(text, cls) {
    const ul = $("events");
    const li = el("li");
    li.appendChild(el("span", "muted", new Date().toLocaleTimeString()));
    li.appendChild(el("span", "grow" + (cls ? " " + cls : ""), text));
    ul.insertBefore(li, ul.firstChild);
    while (ul.children.length > 60) ul.removeChild(ul.lastChild);
  }

  let evRetry = 500;
  function connectEvents() {
    const ws = new WebSocket(WS + SOT.api + "/events/ws");
    ws.onopen = () => { evRetry = 500; };
    ws.onmessage = (m) => {
      let e;
      try { e = JSON.parse(m.data); } catch (_) { return; }
      switch (e.type) {
        case "status": status = e.status; render(); break;
        case "op": logEvent(e.op + (e.ok ? " ✔" : " ✘ " + e.detail), e.ok ? "ok" : "no"); refresh(); break;
        case "qmp": logEvent("QMP " + e.event); refresh(); break;
        case "state": logEvent("estado → " + e.state); refresh(); break;
        case "console": logEvent("consola " + (e.connected ? "conectada" : "desconectada")); break;
        case "lagged": logEvent("(se perdieron " + e.missed + " eventos)"); break;
        default: break;
      }
    };
    ws.onclose = () => { setTimeout(connectEvents, evRetry); evRetry = Math.min(evRetry * 2, 8000); };
  }


  // ── guest (mgmtd) ────────────────────────────────────────────────────────────────────────────────────────────
  // Solo lectura.  Todo lo que viene de aca (comm de un proceso, persona, shell de una sesion) lo eligio un atacante o
  // lo vio un atacante: va SIEMPRE con textContent, nunca como markup.
  const guestRows = (data, key) => (data && Array.isArray(data[key]) ? data[key] : []);

  function fillTable(id, cols, rows) {
    const t = $(id);
    t.replaceChildren();
    const head = el("tr");
    for (const c of cols) head.appendChild(el("th", "", c.h));
    t.appendChild(el("thead")).appendChild(head);
    const body = el("tbody");
    if (!rows.length) {
      const tr = el("tr");
      const td = el("td", "empty", "—");
      td.colSpan = cols.length;
      tr.appendChild(td);
      body.appendChild(tr);
    }
    for (const r of rows) {
      const tr = el("tr");
      for (const c of cols) {
        const v = c.f ? c.f(r) : r[c.k];
        tr.appendChild(el("td", typeof v === "number" ? "num" : "", v == null ? "" : String(v)));
      }
      body.appendChild(tr);
    }
    t.appendChild(body);
  }

  function fillKV(id, pairs) {
    const box = $(id);
    box.replaceChildren();
    for (const [k, v] of pairs) {
      const s = el("span");
      s.appendChild(el("span", "muted", k + " "));
      s.appendChild(el("b", "", String(v)));
      box.appendChild(s);
    }
  }

  let guestBusy = false;
  async function refreshGuest() {
    const panel = $("guest-panel");
    if (!status || !status.control) { panel.hidden = true; return; }      // el perfil no habilita [control]
    panel.hidden = false;
    const link = $("guest-link");
    if (status.state !== "running") { link.textContent = "la VM no esta corriendo"; link.className = "muted"; return; }
    if (guestBusy) return;
    guestBusy = true;
    try {
      // UNA peticion, siempre 200: que el guest no este (reiniciando, mgmtd sin arrancar) es un dato del panel, no un error de red.
      const ov = await api("GET", SOT.api + "/guest/overview");
      const st = ov.link;
      if (!ov.available) {
        link.className = "bad";
        const code = ov.error && ov.error.code;
        link.textContent = code === "guest_unresponsive" ? "el guest no responde"
          : code === "control_unavailable" ? "sin canal de control (¿mgmtd arranco?)" : "canal de control: " + (ov.error && ov.error.message);
        return;
      }
      const { health, sessions, processes: procs, chain, stos, dave } = ov;
      link.className = "good";
      const a = st.authority;
      link.textContent = "conectado · " + (st.build || "?") + " · caps " + (st.caps || []).join(",") +
        (a ? " · puertos ajenos negados " + a.denied + "/" + a.probes : "") +
        " · canal: " + st.rx.bad_frames + " tramas malas, " + st.rx.junk_bytes + " bytes descartados";
      fillKV("guest-health", [
        ["RAM", fmtBytes(health.ram_total)], ["en uso", fmtBytes(health.ram_in_use)], ["comprometida", fmtBytes(health.ram_committed)],
        ["arenas libres", health.arenas_free], ["sotboxes", health.sotboxes], ["uptime", fmtDur(Math.floor((health.uptime_ms || 0) / 1000))],
        ["sesiones", health.sessions], ["eventos trace", health.trace_emitted], ["WAL seq", health.wal_seq],
        ["cadenas cortadas", health.trace_chain_breaks],
      ]);
      fillTable("t-sessions", [
        { h: "id", k: "id" }, { h: "persona", k: "persona" }, { h: "shell", k: "shell" }, { h: "tier", k: "tier" },
        { h: "pids", f: (r) => (r.pids || []).join(" ") }, { h: "overlay", f: (r) => fmtBytes(r.overlay_bytes) },
      ], guestRows(sessions, "sessions"));
      fillTable("t-processes", [
        { h: "pid", k: "pid" }, { h: "ppid", k: "ppid" }, { h: "est", k: "state" }, { h: "tier", k: "tier" },
        { h: "ses", k: "session" }, { h: "comm", k: "comm" },
      ], guestRows(procs, "processes"));
      fillTable("t-chain", [
        { h: "slot", k: "slot" }, { h: "pid", k: "display_pid" }, { h: "estado", k: "state" }, { h: "functor", k: "functor" },
        { h: "escrituras silenciadas", k: "silenced_writes" }, { h: "canarios", k: "canary_reads" }, { h: "anomalias", k: "anomalies" },
      ], guestRows(chain, "sotboxes"));
      const sum = (o) => Object.values(o || {}).reduce((a, b) => a + (Number(b) || 0), 0);
      fillTable("t-dave", [
        { h: "caja", f: (r) => (r.cumulative ? "acumulado (" + r.boxes_finished + " cajas terminadas)" : "viva #" + r.box) },
        { h: "politica", f: (r) => (r.cumulative ? "" : r.policy) },
        { h: "aplicada", f: (r) => sum(r.applied) }, { h: "mintio", f: (r) => sum(r.mutated) },
        { h: "por categoria (aplicada/mintio)", f: (r) => Object.keys(r.applied || {}).filter((k) => r.applied[k] > 0)
            .map((k) => k + " " + r.applied[k] + "/" + (r.mutated || {})[k]).join(" · ") },
      ], guestRows(dave, "boxes"));
      const ss = stos.stats || {};
      fillKV("sto-stats", [["activas", ss.active], ["confirmadas", ss.committed], ["abortadas", ss.aborted], ["abiertas en total", (ss.next_tx_id || 1) - 1],
        ["log", (ss.commit_log || 0) + "/" + (ss.commit_log_max || 0)], ["caps envueltas", (ss.wrapped_live || 0) + " vivas"]]);
      fillTable("t-stos", [
        { h: "tx", k: "id" }, { h: "dueño", f: (r) => "0x" + Number(r.owner_badge).toString(16) }, { h: "fase", k: "phase" },
        { h: "lee", k: "reads" }, { h: "escribe", k: "writes" },
      ], guestRows(stos, "transactions"));
    } catch (e) {
      link.className = "bad";
      link.textContent = e.message;
    } finally {
      guestBusy = false;
    }
  }

  api("GET", SOT.api + "/whoami").then((w) => {
    who = w;
    $("who").textContent = w.name + " · " + w.role;       // el nombre sale del roster del daemon: textContent igual, como todo
    $("who").dataset.role = w.role;
    render();
  }).catch(() => { $("who").textContent = "sin identidad"; });
  connectConsole();
  connectEvents();
  refresh();
  setInterval(refresh, 4000);
  setInterval(refreshGuest, 3000);
})();
