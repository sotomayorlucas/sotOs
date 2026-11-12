/* sotOs · el panel de la FLOTA (Fase 8): las instancias del host, su salud, y crear / lanzar / clonar / destruir.
 *
 * MISMA REGLA que los demas (T1): todo lo que viene del invitado, de la auditoria o de un nombre elegido por alguien entra con `textContent`; jamas se arma markup con datos.
 * Las acciones que este panel ofrece se limitan a lo que `whoami` dice que el rol permite, pero la negativa de verdad es del servidor (rbac): esto solo evita ofrecer lo que va a negar.
 */
(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
  let who = null;
  const can = (op) => !who || who.allowed.includes(op);
  let busy = false;

  async function api(method, path, body) {
    const r = await fetch(path, { method, headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    let data = null;
    try { data = await r.json(); } catch (_) { /* sin cuerpo */ }
    if (!r.ok) { const e = new Error((data && data.message) || r.statusText); e.status = r.status; e.data = data; throw e; }
    return data;
  }

  function say(text, bad) {
    const m = $("fleet-msg");
    m.textContent = text;
    m.className = bad ? "bad" : "";
  }

  function confirmTyped(title, text, expected) {
    return new Promise((resolve) => {
      const d = $("fleet-confirm");
      $("fc-title").textContent = title;
      $("fc-text").textContent = text;
      const inp = $("fc-input");
      inp.value = "";
      inp.placeholder = expected;
      const ok = $("fc-ok");
      ok.disabled = true;
      inp.oninput = () => { ok.disabled = inp.value !== expected; };
      const done = (v) => { d.close(); ok.onclick = null; $("fc-cancel").onclick = null; resolve(v); };
      ok.onclick = () => done(true);
      $("fc-cancel").onclick = () => done(false);
      d.addEventListener("cancel", () => resolve(false), { once: true });
      d.showModal();
    });
  }

  const fmtDur = (s) => (s == null ? "" : s < 60 ? s + " s" : s < 3600 ? Math.floor(s / 60) + " min" : Math.floor(s / 3600) + " h " + Math.floor((s % 3600) / 60) + " min");
  const PERSONAS = ["Alpine", "Debian", "Fedora", "SUSE"];
  const RUNNING = new Set(["running", "paused", "unresponsive"]);

  async function act(label, fn) {
    if (busy) return;
    busy = true; say(label + "…");
    try { const r = await fn(); say(label + ": hecho"); return r; } catch (e) { say(label + ": " + e.message, true); } finally { busy = false; refresh(); }
  }

  function row(i) {
    const tr = el("tr");
    if (i.name === (SOT.instance || $("fleet-table").dataset.default)) tr.className = "sel";
    const name = el("td");
    const a = el("a", "", i.name);
    a.href = i.default ? "/" : "/?instance=" + encodeURIComponent(i.name);         // el nombre ya lo valido el servidor; igual va codificado
    name.appendChild(a);
    if (i.default) name.appendChild(el("span", "muted", "  (por defecto)"));
    tr.appendChild(name);
    tr.appendChild(el("td", "mono", i.template || (i.origin === "cli" ? "—" : "?")));
    const st = el("td"); const b = el("span", "badge", i.state); b.dataset.state = i.state; st.appendChild(b); tr.appendChild(st);
    tr.appendChild(el("td", "mono", fmtDur(i.uptime_s)));
    tr.appendChild(el("td", "mono", String(i.memory_mb) + " MiB"));
    tr.appendChild(el("td", "mono", i.forwards.map((f) => "127.0.0.1:" + f.host + "→" + f.guest).join("  ")));
    const g = i.guest;
    // la persona DISEÑADA y lo que el invitado dijo de ella (verificado en su consola, no supuesto)
    const dz = i.design ? "«" + i.design.name + "» " + (i.design.verified ? (i.design.verified.ok ? "puesta" : "NO: " + i.design.verified.guest_says) : "esperando al invitado") + " · " : "";
    tr.appendChild(el("td", "mono", dz + (g ? (PERSONAS[g.persona] || String(g.persona)) + " · egreso " + g.egress + " · " + g.sessions + " ses." : (RUNNING.has(i.state) ? "sin respuesta" : ""))));
    tr.appendChild(el("td", "mono", i.events == null ? "" : String(i.events)));
    const acts = el("td");
    const btn = (txt, cls, ok, fn) => { const x = el("button", "small " + cls, txt); x.disabled = busy || !ok; x.onclick = fn; acts.appendChild(x); acts.appendChild(document.createTextNode(" ")); };
    const base = "/api/v1/instances/" + encodeURIComponent(i.name);
    if (!RUNNING.has(i.state)) btn("Iniciar", "", can("vm.start"), () => act("iniciar " + i.name, () => api("POST", base + "/vm/start", {})));
    else btn("Matar", "danger", can("vm.kill"), async () => {
      if (await confirmTyped("Matar " + i.name, "SIGKILL a QEMU de esa instancia. Se pierde lo que no este en disco o en un snapshot.", i.name)) act("matar " + i.name, () => api("POST", base + "/vm/kill"));
    });
    btn("Clonar", "", can("fleet.clone") && !RUNNING.has(i.state), () => { $("clone-src").value = i.name; $("clone-src").dispatchEvent(new Event("change")); $("clone-name").focus(); });
    if (!i.default) btn("Destruir", "danger", can("fleet.destroy") && !RUNNING.has(i.state), async () => {
      if (await confirmTyped("Destruir " + i.name, "Se borra el overlay, los snapshots y la telemetria de esa instancia. No se puede deshacer.", i.name)) act("destruir " + i.name, () => api("DELETE", "/api/v1/instances/" + encodeURIComponent(i.name), { confirm: i.name }));
    });
    tr.appendChild(acts);
    return tr;
  }

  async function refresh() {
    let inv;
    try { inv = await api("GET", "/api/v1/fleet"); } catch (_) { $("fleet-panel").hidden = true; return; }
    $("fleet-panel").hidden = false;
    const t = $("fleet-table");
    t.dataset.default = inv.default;
    t.textContent = "";
    const head = el("tr");
    ["instancia", "plantilla", "estado", "activa", "RAM", "puertos (loopback)", "señuelo", "eventos", ""].forEach((h) => head.appendChild(el("th", "", h)));
    const th = el("thead"); th.appendChild(head); t.appendChild(th);
    const body = el("tbody");
    inv.instances.forEach((i) => body.appendChild(row(i)));
    t.appendChild(body);
    const x = inv.totals;
    $("fleet-totals").textContent = x.running + " corriendo de " + x.instances + " (tope " + x.max_instances + ") · RAM reservada " + x.memory_reserved_mb + " MiB · disponible en el host " + (x.host_available_mb == null ? "?" : x.host_available_mb + " MiB") + " (margen " + x.min_free_mb + " MiB) · las VM ya arrancadas aun pueden tomar " + (x.memory_pending_mb == null ? "?" : x.memory_pending_mb) + " MiB";
    // los formularios: plantillas y origenes
    if (can("fleet.create") || can("fleet.clone")) {
      const tpl = await api("GET", "/api/v1/fleet/templates").catch(() => null);
      const sel = $("launch-tpl");
      if (tpl && sel.options.length !== tpl.templates.filter((q) => !q.error).length) {
        sel.textContent = "";
        tpl.templates.filter((q) => !q.error).forEach((q) => { const o = el("option", "", q.name + (q.description ? " · " + q.description : "")); o.value = q.name; sel.appendChild(o); });
      }
      const src = $("clone-src");
      const names = inv.instances.map((q) => q.name);
      if (src.options.length !== names.length) { src.textContent = ""; names.forEach((n) => { const o = el("option", "", n); o.value = n; src.appendChild(o); }); }
    }
    ["launch-go"].forEach((id) => { $(id).disabled = busy || !can("fleet.create"); });
    $("clone-go").disabled = busy || !can("fleet.clone");
  }

  $("launch-go").addEventListener("click", () => {
    const count = Number($("launch-count").value);
    const prefix = $("launch-prefix").value.trim();
    if (!Number.isInteger(count) || count < 1) { say("cantidad invalida", true); return; }
    if (prefix && !/^[a-z][a-z0-9-]{0,28}$/.test(prefix)) { say("prefijo invalido: minusculas, digitos y guiones", true); return; }
    act("lanzar " + count + " desde " + $("launch-tpl").value, async () => {
      const r = await api("POST", "/api/v1/fleet/launch", Object.assign({ template: $("launch-tpl").value, count, start: $("launch-start").checked }, prefix ? { prefix } : {}));
      const bad = r.instances.filter((x) => x.started && !x.started.ok);
      if (bad.length) throw new Error(bad.length + " no arrancaron: " + bad.map((x) => x.name + " (" + x.started.error + ")").join("; "));
      return r;
    });
  });

  $("clone-src").addEventListener("change", async () => {
    const s = $("clone-snap");
    s.textContent = "";
    const none = el("option", "", "(sin snapshot: solo el disco)"); none.value = ""; s.appendChild(none);
    try {
      const l = await api("GET", "/api/v1/instances/" + encodeURIComponent($("clone-src").value) + "/snapshots");
      (l || []).forEach((q) => { const o = el("option", "", q.tag); o.value = q.tag; s.appendChild(o); });
    } catch (_) { /* sin lista: queda solo la opcion vacia */ }
  });
  $("clone-go").addEventListener("click", () => {
    const name = $("clone-name").value.trim();
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(name)) { say("nombre invalido: minusculas, digitos y guiones", true); return; }
    const snapshot = $("clone-snap").value;
    act("clonar " + $("clone-src").value + " → " + name, () => api("POST", "/api/v1/instances/" + encodeURIComponent($("clone-src").value) + "/clone", Object.assign({ name, start: $("clone-start").checked }, snapshot ? { snapshot } : {})));
  });

  (async () => {
    try { who = await api("GET", "/api/v1/whoami"); } catch (_) { /* sin identidad: el servidor negara */ }
    await refresh();
    setInterval(refresh, 4000);
  })();
})();
