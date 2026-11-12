/* sotOs · panel de cambios transaccionales del engano (Fase 6).
 *
 * MISMA REGLA que app.js (T1): todo lo que viene del invitado o de la auditoria es hostil -- se pone con `textContent`, jamas se arma markup con datos.  Un test del daemon
 * falla si este archivo usa cualquiera de las formas de asignar HTML o de evaluar texto como codigo.
 *
 * Que hace: muestra la configuracion VIVA (persona, egreso, niveles), deja cambiarla con el ciclo validar -> aplicar -> verificar -> confirmar del daemon, y revertir un
 * cambio ya confirmado.  La confirmacion explicita NO es solo de la pagina: el daemon la exige (428) y el guest la vuelve a exigir; aca solo se muestra el dialogo con las
 * razones que el guest dio y se reintenta con `confirm: true`.
 */
(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
  const PERSONAS = ["Alpine", "Debian", "Fedora", "SUSE"];                 // el catalogo del guest (src/persona): el orden es el indice
  const personaName = (v) => (v === "auto" ? "round-robin" : (PERSONAS[v] || "persona " + v) + " (" + v + ")");

  // Que podes hacer: solo para no ofrecer lo que el servidor va a negar (el servidor decide).
  let who = null;
  const can = (op) => !who || who.allowed.includes(op);

  async function api(method, path, body) {
    const r = await fetch(path, { method, headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    let data = null;
    try { data = await r.json(); } catch (_) { /* sin cuerpo */ }
    if (!r.ok) { const e = new Error((data && data.message) || r.statusText); e.status = r.status; e.code = data && data.error; e.data = data; throw e; }
    return data;
  }

  function say(text, bad) {
    const m = document.getElementById("msg");
    if (!m) return;
    m.textContent = text;
    m.className = bad ? "bad" : "";
  }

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

  function table(id, cols, rows) {
    const t = $(id);
    t.textContent = "";
    const head = el("tr");
    cols.forEach((c) => head.appendChild(el("th", "", c.h)));
    const thead = el("thead"); thead.appendChild(head); t.appendChild(thead);
    const body = el("tbody");
    if (!rows.length) {
      const tr = el("tr"); const td = el("td", "muted", "—"); td.colSpan = cols.length; tr.appendChild(td); body.appendChild(tr);
    }
    rows.forEach((r) => {
      const tr = el("tr");
      cols.forEach((c) => {
        const v = c.f ? c.f(r) : r[c.k];
        if (v instanceof Node) { const td = el("td"); td.appendChild(v); tr.appendChild(td); }
        else tr.appendChild(el("td", c.cls ? c.cls(r) : "", v === undefined || v === null ? "" : String(v)));
      });
      body.appendChild(tr);
    });
    t.appendChild(body);
  }

  const shown = (x) => (typeof x === "string" ? x : String(x));
  const itemText = (it) => (it.param === "tier" ? "tier pid " + it.key : it.param) + ": " + (it.param === "persona" ? personaName(it.old) : shown(it.old)) + " → " +
    (it.param === "persona" ? personaName(it.new) : shown(it.new));
  const fmtTime = (ms) => (ms ? new Date(ms).toLocaleTimeString() : "");

  let cur = null, busy = false;

  // ── escribir ─────────────────────────────────────────────────────────────────────────────────────────────────
  async function submit(url, body, doing) {
    if (busy) return;
    busy = true; say(doing + "…");
    try {
      let confirmed = false, digest;
      for (;;) {
        try {
          // `preflight`: si hace falta confirmar, el daemon contesta 200 con `needs_confirm` (un 428 es un error HTTP que Chrome vuelca en su consola).
          // `digest`: la huella de lo que se previsualizo; el daemon la compara al confirmar (si el escenario o los cambios cambiaron mientras se miraba el dialogo, 409)
          const r = await api("POST", url, Object.assign({}, body, confirmed ? { confirm: true, digest } : { preflight: true }));
          if (r.needs_confirm) {                                  // el daemon / el guest piden confirmacion explicita, con las razones
            digest = r.digest;
            if (!(await confirmDialog("Confirmar el cambio", (r.reasons || ["este cambio necesita confirmación explícita"]).join("\n\n")))) { say("cancelado", false); break; }
            confirmed = true;
            continue;
          }
          say(doing + ": hecho" + (r.txn ? " (transacción #" + r.txn.id + ")" : ""));
          break;
        } catch (e) {
          say(e.message, true);
          break;
        }
      }
    } finally {
      busy = false;
      await refresh();
    }
  }

  async function revert(id) {
    if (busy) return;
    if (!(await confirmDialog("Revertir la transacción #" + id, "Se deshace el cambio (UNDO en el servidor STO) y se restaura lo vivo. Si hay un cambio más nuevo sobre el mismo parámetro, no se toca nada."))) return;
    busy = true; say("revirtiendo…");
    try { await api("POST", SOT.api + "/config/revert", { id }); say("revertido (transacción #" + id + ")"); }
    catch (e) { say(e.message, true); }
    finally { busy = false; await refresh(); }
  }

  // ── leer y dibujar ───────────────────────────────────────────────────────────────────────────────────────────
  async function refresh() {
    const panel = $("dec-panel");
    let st = null;
    try { st = await api("GET", SOT.api + "/vm"); } catch (_) { panel.hidden = true; return; }
    if (!st || st.state !== "running" || !st.control || !st.control.connected) { panel.hidden = true; return; }
    let c;
    if (!who) { try { who = await api("GET", SOT.api + "/whoami"); } catch (_) { /* sin identidad: el servidor negara */ } }
    try { c = await api("GET", SOT.api + "/config"); } catch (_) { panel.hidden = true; return; }
    cur = c;
    panel.hidden = false;
    const link = $("dec-link");
    link.className = c.write_available ? "good" : "muted";
    link.textContent = c.write_available ? "escritura habilitada" : "SOLO LECTURA: el despliegue no habilitó la escritura (perfil: [control] write = true)";
    const kv = $("dec-state");
    kv.textContent = "";
    [["persona", personaName(c.persona)], ["egreso", c.egress], ["sesiones de atacante vivas", c.sessions], ["transacción pendiente", c.pending || "ninguna"],
     ["en el ledger", c.ledger], ["registros en el WAL (este arranque)", c.journaled], ["egreso del WAL difiere del arranque", c.boot_drift ? "SÍ (no se aplicó)" : "no"]]
      .forEach(([k, v]) => { const s = el("span"); s.appendChild(document.createTextNode(k + " ")); s.appendChild(el("b", "", String(v))); kv.appendChild(s); });
    const sel = $("dec-persona");
    if (sel.options.length !== c.persona_count + 1) {
      sel.textContent = "";
      for (let i = 0; i < c.persona_count; i++) { const o = el("option", "", personaName(i)); o.value = String(i); sel.appendChild(o); }
      const a = el("option", "", "round-robin (auto)"); a.value = "auto"; sel.appendChild(a);
    }
    if (document.activeElement !== sel) sel.value = String(c.persona);
    [["dec-persona-apply", "cfg.persona"], ["dec-egress-apply", "cfg.egress"], ["dec-scn-save", "cfg.scenario.save"]].forEach(([id, op]) => {
      $(id).disabled = !c.write_available || busy || !can(op);
      $(id).title = can(op) ? "" : "exige un rol mayor";
    });
    if (document.activeElement !== $("dec-egress") && (c.egress === "off" || c.egress === "guarded")) $("dec-egress").value = c.egress;

    // niveles de los procesos del atacante
    let boxes = [];
    try { boxes = (await api("GET", SOT.api + "/guest/chain")).data.sotboxes || []; } catch (_) { /* el panel de guest ya muestra el error */ }
    table("dec-tiers", [
      { h: "pid", k: "display_pid" }, { h: "functor", k: "functor" },
      { h: "nivel", f: (r) => { const s = el("select"); [0, 1, 2].forEach((n) => { const o = el("option", "", String(n)); o.value = String(n); s.appendChild(o); }); s.value = String(Math.min(r.tier, 2)); s.dataset.pid = String(r.display_pid); s.disabled = !c.write_available; return s; } },
      { h: "", f: (r) => { const b = el("button", "small", "Aplicar"); b.disabled = !c.write_available || !can("cfg.tier");
          b.onclick = (ev) => { const v = Number(ev.target.parentNode.parentNode.querySelector("select").value); submit(SOT.api + "/config/apply", { changes: [{ param: "tier", key: r.display_pid, value: v }] }, "nivel del pid " + r.display_pid); }; return b; } },
    ], boxes);

    // escenarios
    try {
      const sc = (await api("GET", SOT.api + "/scenarios")).scenarios || [];
      table("dec-scn", [
        { h: "nombre", k: "name" },
        { h: "cambios", f: (r) => (r.changes || []).map((x) => x.param + "=" + shown(x.value)).join(" · ") },
        { h: "snapshot", f: (r) => (r.snapshot ? r.snapshot.tag : "") },
        { h: "", f: (r) => { const w = el("span");
            const a = el("button", "small", "Aplicar"); a.disabled = !c.write_available || !can("cfg.persona"); a.onclick = () => submit(SOT.api + "/scenarios/" + r.name + "/apply", {}, "escenario " + r.name);
            const s = el("button", "small", "Snapshot"); s.disabled = !c.write_available || !can("vm.snapshot.save"); s.onclick = () => submit(SOT.api + "/scenarios/" + r.name + "/snapshot", {}, "snapshot del escenario " + r.name);
            const d = el("button", "small", "Borrar"); d.disabled = !can("cfg.scenario.delete"); d.onclick = async () => { if (await confirmDialog("Borrar el escenario " + r.name, "Se borra la definición (no los snapshots de la VM).")) { try { await api("DELETE", SOT.api + "/scenarios/" + r.name); } catch (e) { say(e.message, true); } await refresh(); } };
            w.appendChild(a); w.appendChild(document.createTextNode(" ")); w.appendChild(s); w.appendChild(document.createTextNode(" ")); w.appendChild(d); return w; } },
      ], sc);
    } catch (e) { say(e.message, true); }

    // historial = auditoria de cfg.*, con el estado que el guest tiene de cada transaccion de ESTE arranque
    let hist = [], audit = null;
    try { hist = (await api("GET", SOT.api + "/config/history")).rows || []; } catch (_) { /* sin ledger */ }
    if (can("audit.read")) { try { audit = await api("GET", SOT.api + "/audit?limit=40"); } catch (_) { /* sin auditoria */ } }
    const state = {}; hist.forEach((h) => { state[h.id] = h; });
    const entries = audit ? audit.entries : [];
    const boot = c.boot_id;
    // Quien no puede leer la auditoria (solo el admin) ve el historial del LEDGER del guest: sin el detalle de cada cambio, pero con el boton de revertir si tiene el rol.
    const commits = audit ? entries.filter((e) => e.op === "cfg.commit" && e.ok)
      : hist.filter((h) => h.state === "committed" && h.kind === "change").map((h) => ({ ts_ms: h.t_ms, args: { txn: h.id, boot_id: boot, items: [], scenario: null } }));
    table("dec-hist", [
      { h: "hora", f: (e) => fmtTime(e.ts_ms) }, { h: "txn", f: (e) => "#" + e.args.txn },
      { h: "cambio", f: (e) => (e.args.items || []).map(itemText).join(" · ") + (e.args.scenario ? "  [escenario " + e.args.scenario + "]" : "") },
      { h: "estado", f: (e) => (e.args.boot_id !== boot ? "otro arranque" : (state[e.args.txn] ? state[e.args.txn].state : "fuera del ledger")) },
      { h: "", f: (e) => { const s = e.args.boot_id === boot && state[e.args.txn] && state[e.args.txn].state === "committed";
          if (!s || !c.write_available || !can("cfg.persona")) return document.createTextNode("");
          const b = el("button", "small", "Revertir"); b.onclick = () => revert(e.args.txn); return b; } },
    ], commits);
    const flag = $("dec-audit-flag");
    flag.className = audit && audit.chain_intact ? "good" : "bad";
    flag.textContent = audit ? (audit.chain_intact ? "· cadena de hashes ÍNTEGRA · cabeza #" + audit.head.seq : "· ¡CADENA ROTA!") : (can("audit.read") ? "" : "· la auditoría es del rol admin");
    table("dec-audit", [
      { h: "#", k: "seq" }, { h: "hora", f: (e) => fmtTime(e.ts_ms) }, { h: "op", k: "op" },
      { h: "ok", f: (e) => (e.ok ? "sí" : "NO"), cls: (e) => (e.ok ? "good" : "bad") }, { h: "detalle", f: (e) => String(e.detail || "").slice(0, 110) },
    ], entries.filter((e) => /^(cfg|scenario)\./.test(e.op)).slice(0, 12));
  }

  $("dec-persona-apply").addEventListener("click", () => {
    const v = $("dec-persona").value;
    submit(SOT.api + "/config/apply", { changes: [{ param: "persona", value: v === "auto" ? "auto" : Number(v) }] }, "persona");
  });
  $("dec-egress-apply").addEventListener("click", () => submit(SOT.api + "/config/apply", { changes: [{ param: "egress", value: $("dec-egress").value }] }, "egreso"));
  $("dec-scn-save").addEventListener("click", async () => {
    const name = $("dec-scn-name").value.trim();
    if (!/^[a-z][a-z0-9_-]{0,31}$/.test(name)) { say("nombre de escenario inválido: minúsculas, dígitos, - y _", true); return; }
    try { await api("POST", SOT.api + "/scenarios", { name, description: "", from_current: true }); $("dec-scn-name").value = ""; say("escenario guardado"); } catch (e) { say(e.message, true); }
    await refresh();
  });

  refresh();
  setInterval(refresh, 3000);
})();
