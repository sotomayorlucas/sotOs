/* sotOs · el diseñador de personas: la persona del señuelo se arma ANTES de generar la instancia que la viste.
 *
 * MISMA REGLA que app.js (T1): nada se arma como markup; todo texto entra con `textContent` (un test del daemon lo exige).  Los nombres de las personas, sus
 * señuelos y lo que el servidor contesta pueden venir de otro operador: se tratan como datos.
 *
 * Que hace: lista las personas guardadas, edita una en un formulario (identidad, maquina, red, procesos, señuelos con su contenido, engaño de las cajas
 * Windows), la valida EN VIVO contra las mismas reglas que el invitado (el servidor completa y valida; la pagina solo muestra), la guarda, y lanza N
 * instancias de una plantilla vestidas con ella.  El invitado la vuelve a validar al arrancar y el inventario de la flota dice si quedo puesta.
 */
(() => {
  "use strict";

  if (window.SOT && SOT.instance) return;                       // el diseñador es de la flota, no de una instancia
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
  let who = null, cat = null, model = null, busy = false, timer = null, lastIssues = [];
  const can = (op) => !who || who.allowed.includes(op);

  async function api(method, path, body) {
    const r = await fetch(path, { method, headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    let data = null;
    try { data = await r.json(); } catch (_) { /* sin cuerpo */ }
    if (!r.ok) { const e = new Error((data && data.message) || r.statusText); e.status = r.status; e.data = data; throw e; }
    return data;
  }
  const say = (t, bad) => { const m = $("dz-msg"); m.textContent = t; m.className = bad ? "bad" : ""; };

  // ── campos simples: cada input lleva data-path ("hostname", "interfaces.0.ip") y se lee/escribe contra el modelo ──
  function getPath(o, p) { return p.split(".").reduce((a, k) => (a == null ? a : a[k]), o); }
  function setPath(o, p, v) { const ks = p.split("."); const last = ks.pop(); const t = ks.reduce((a, k) => a[k], o); t[last] = v; }
  function field(label, path, opts) {
    opts = opts || {};
    const wrap = el("label", "dz-f");
    wrap.appendChild(el("span", "", label));
    let inp;
    if (opts.options) {
      inp = el("select");
      opts.options.forEach((o) => { const x = el("option", "", o.label); x.value = o.value; inp.appendChild(x); });
    } else if (opts.area) {
      inp = el("textarea"); inp.rows = opts.rows || 5; inp.spellcheck = false;
    } else {
      inp = el("input"); inp.type = opts.type || "text"; inp.autocomplete = "off"; inp.spellcheck = false;
      if (opts.size) inp.size = opts.size;
      if (opts.step) inp.step = opts.step;
    }
    inp.dataset.path = path;
    const v = getPath(model, path);
    inp.value = v == null ? "" : String(v);
    if (opts.readOnly) inp.readOnly = true;
    inp.addEventListener("input", () => {
      let x = inp.value;
      if (opts.type === "number") x = x === "" ? 0 : Number(x);
      setPath(model, path, x);
      if (opts.onchange) opts.onchange(x);
      if (opts.rerender) render(); else schedule();
    });
    wrap.appendChild(inp);
    return wrap;
  }
  function section(title, hint) {
    const s = el("fieldset", "dz-sec");
    s.appendChild(el("legend", "", title));
    if (hint) s.appendChild(el("p", "muted", hint));
    return s;
  }
  function addBtn(txt, ok, fn, cls) { const b = el("button", "small " + (cls || ""), txt); b.type = "button"; b.disabled = !ok; b.onclick = fn; return b; }

  // ── el formulario ──
  function render() {
    const f = $("dz-form");
    f.textContent = "";
    if (!model) return;
    const win = model.os === "windows";
    const id = section("Identidad", "Quien es la maquina. El nombre de la persona es el del archivo; el de maquina es el que ve el atacante (uname, el prompt, /etc/hostname).");
    id.appendChild(field("Persona", "name", { size: 16 }));
    id.appendChild(field("Descripcion", "description", { size: 30 }));
    id.appendChild(field("Sistema", "os", { options: [{ value: "linux", label: "Linux (lucAs)" }, { value: "windows", label: "Windows (daVE)" }], rerender: true, onchange: (v) => {
      // Windows: el usuario es el del perfil medido y no hay señuelos; Linux: vuelve a una distro y a un usuario de Unix
      if (v === "windows") { model.user = ""; model.distro = ""; model.decoys = []; model.files = []; model.home = ""; model.shell = ""; model.hostname = model.hostname.toUpperCase().slice(0, 15); }
      else { model.timezone = ""; model.distro = model.distro || "debian"; model.user = (model.user || "carla").toLowerCase(); model.home = ""; model.shell = ""; model.gid = model.uid; model.hostname = model.hostname.toLowerCase(); }
    } }));
    if (!win) id.appendChild(field("Distro", "distro", { options: cat.distros.map((d) => ({ value: d.id, label: d.label })) }));
    if (win) id.appendChild(field("Zona horaria", "timezone", { options: [{ value: "", label: "UTC (la verdad de la caja)" }].concat(cat.timezones.filter((z) => z !== "UTC").map((z) => ({ value: z, label: z }))) }));
    id.appendChild(field("Maquina", "hostname", { size: 18 }));
    id.appendChild(field("Usuario", "user", { size: 12, readOnly: win }));
    id.appendChild(field(win ? "RID" : "uid", "uid", { type: "number", size: 6 }));
    if (!win) id.appendChild(field("gid", "gid", { type: "number", size: 6 }));
    if (!win) id.appendChild(field("Shell", "shell", { options: cat.shells.map((s) => ({ value: s, label: s })) }));
    if (win) id.appendChild(el("p", "muted", "El arbol de Windows es una medida con el perfil C:\\Users\\" + cat.windowsUser + ": el usuario es ese. Los señuelos de Windows todavia no se sirven."));
    f.appendChild(id);

    const mq = section("Maquina", "Lo que dicen /proc, nproc, free y las cajas Windows. El arranque se calcula al lanzar: «encendida hace» es una duracion.");
    mq.appendChild(field("CPU", "ncpu", { type: "number", size: 3 }));
    mq.appendChild(field("RAM (GiB)", "ram_gib", { type: "number", size: 4 }));
    const up = el("label", "dz-f"); up.appendChild(el("span", "", "Encendida hace (dias)"));
    const ui = el("input"); ui.type = "number"; ui.step = "0.25"; ui.size = 5; ui.value = String(Math.round(model.uptime_s / 21600) / 4);
    ui.addEventListener("input", () => { model.uptime_s = Math.max(60, Math.round(Number(ui.value || 0) * 86400)); schedule(); });
    up.appendChild(ui); mq.appendChild(up);
    f.appendChild(mq);

    const red = section("Red", "Hasta " + cat.limits.interfaces + " interfaces. La salida y el resolutor tienen que estar en la propia red (el invitado lo exige).");
    model.interfaces.forEach((_, i) => {
      const r = el("div", "row dz-row");
      r.appendChild(field("nombre", "interfaces." + i + ".name", { size: 6 }));
      r.appendChild(field("IP", "interfaces." + i + ".ip", { size: 13 }));
      r.appendChild(field("mascara", "interfaces." + i + ".netmask", { size: 13 }));
      r.appendChild(field("salida", "interfaces." + i + ".gw", { size: 13 }));
      r.appendChild(field("DNS", "interfaces." + i + ".dns", { size: 13 }));
      r.appendChild(addBtn("quitar", true, () => { model.interfaces.splice(i, 1); render(); }));
      red.appendChild(r);
    });
    red.appendChild(addBtn("+ interfaz", model.interfaces.length < cat.limits.interfaces, () => { model.interfaces.push({ name: "eth" + model.interfaces.length, ip: "", netmask: "255.255.255.0", gw: "", dns: "" }); render(); }));
    f.appendChild(red);

    const pr = section("Procesos", "Lo que corre (ps). Hasta " + cat.limits.processes + "; ninguno puede haber arrancado antes que la maquina.");
    model.processes.forEach((_, i) => {
      const r = el("div", "row dz-row");
      r.appendChild(field("pid", "processes." + i + ".pid", { type: "number", size: 6 }));
      r.appendChild(field("ppid", "processes." + i + ".ppid", { type: "number", size: 6 }));
      r.appendChild(field("hace (s)", "processes." + i + ".age_s", { type: "number", size: 8 }));
      r.appendChild(field("comando", "processes." + i + ".cmd", { size: 30 }));
      r.appendChild(field("dueño", "processes." + i + ".owner", { size: 8 }));
      r.appendChild(addBtn("quitar", true, () => { model.processes.splice(i, 1); render(); }));
      pr.appendChild(r);
    });
    pr.appendChild(addBtn("+ proceso", model.processes.length < cat.limits.processes, () => { model.processes.push({ pid: 2000 + model.processes.length, ppid: 1, age_s: Math.min(3600, model.uptime_s), cmd: "", owner: "root" }); render(); }));
    f.appendChild(pr);

    if (!win) {
      const dc = section("Señuelos", "Archivos para ser encontrados: leerlos dispara el canario. El contenido se genera con valores sinteticos (trampas que no sirven en ningun lado) o se escribe a mano; vacio = se genera al validar.");
      model.decoys.forEach((d, i) => {
        const box = el("div", "dz-decoy");
        const r = el("div", "row dz-row");
        r.appendChild(field("ruta", "decoys." + i + ".path", { size: 34 }));
        r.appendChild(field("tipo", "decoys." + i + ".kind", { options: cat.kinds.map((k) => ({ value: k.id, label: k.label })) }));
        r.appendChild(field("permisos", "decoys." + i + ".mode", { size: 4 }));
        r.appendChild(field("dueño", "decoys." + i + ".owner", { size: 8 }));
        r.appendChild(field("hace (dias)", "decoys." + i + ".age_days", { type: "number", size: 5, step: "0.5" }));
        r.appendChild(addBtn("regenerar", d.kind !== "text", () => { d.content = ""; schedule(true); }));
        r.appendChild(addBtn("quitar", true, () => { model.decoys.splice(i, 1); render(); }));
        box.appendChild(r);
        box.appendChild(field("contenido (" + (d.content || "").length + " bytes)", "decoys." + i + ".content", { area: true, rows: 4 }));
        dc.appendChild(box);
      });
      dc.appendChild(addBtn("+ señuelo", model.decoys.length < cat.limits.decoys, () => {
        model.decoys.push({ path: (model.home || "/home/" + model.user) + "/.aws/credentials", owner: model.user, age_days: 30, kind: "aws", mode: "", content: "" });
        schedule(true);
      }));
      f.appendChild(dc);
    }

    const en = section("Engaño de las cajas Windows", "La mascara con la que corre todo .exe del atacante en esta instancia. Sin marcar «propia», manda la de la consola de operador.");
    const own = el("label", "dz-f"); const ownc = el("input"); ownc.type = "checkbox"; ownc.checked = model.deception.dave_policy != null;
    ownc.addEventListener("change", () => { model.deception.dave_policy = ownc.checked ? 0 : null; render(); });
    own.appendChild(ownc); own.appendChild(el("span", "", " propia")); en.appendChild(own);
    if (model.deception.dave_policy != null) {
      cat.features.forEach((ft) => {
        const l = el("label", "dz-f dz-feat"); const c = el("input"); c.type = "checkbox";
        c.checked = (model.deception.dave_policy & (1 << ft.bit)) !== 0;
        c.addEventListener("change", () => {
          let m = model.deception.dave_policy;
          if (c.checked) { if (ft.group !== 255) cat.features.filter((o) => o.group === ft.group).forEach((o) => { m &= ~(1 << o.bit); }); m |= 1 << ft.bit; } else m &= ~(1 << ft.bit);
          model.deception.dave_policy = m; render();
        });
        l.appendChild(c); l.appendChild(el("span", "", " " + ft.name + " — " + ft.what)); en.appendChild(l);
      });
      en.appendChild(el("p", "mono", "mascara 0x" + model.deception.dave_policy.toString(16).padStart(2, "0")));
    }
    f.appendChild(en);
    markIssues();
    schedule();
  }

  // ── validacion en vivo: el servidor completa (genera el contenido que falta) y valida; la pagina marca donde ──
  function schedule(now) { clearTimeout(timer); timer = setTimeout(validate, now ? 0 : 350); }
  async function validate() {
    if (!model) return;
    try {
      const r = await api("POST", "/api/v1/designer/validate", model);
      const regen = JSON.stringify(r.model.decoys) !== JSON.stringify(model.decoys) || r.model.home !== model.home || r.model.shell !== model.shell;
      model = r.model;
      lastIssues = r.issues;
      showResult(r);
      if (regen) render(); else markIssues();
    } catch (e) { say("validar: " + e.message, true); }
  }
  function markIssues() {
    document.querySelectorAll("#dz-form [data-path]").forEach((n) => {
      const p = n.dataset.path.replace(/\.(\d+)\./g, "[$1].").replace(/\.(\d+)$/, "[$1]");
      const hit = lastIssues.find((i) => i.field === p || i.field.startsWith(p + "."));
      n.classList.toggle("bad", !!hit);
      n.title = hit ? hit.message : "";
    });
  }
  function showResult(r) {
    const ul = $("dz-issues"); ul.textContent = "";
    r.issues.forEach((i) => ul.appendChild(el("li", "bad", i.field + ": " + i.message)));
    $("dz-state").textContent = r.valid ? "valida · " + r.decoys_bytes + " bytes de señuelos" : r.issues.length + " problema(s)";
    $("dz-state").className = r.valid ? "badge ok" : "badge bad";
    $("dz-toml").textContent = r.toml || "(el TOML aparece cuando la persona es valida)";
    $("dz-save").disabled = busy || !r.valid || !can("design.write");
    $("dz-launch").disabled = busy || !r.valid || !can("fleet.create");
  }

  // ── la lista, guardar, borrar, lanzar ──
  async function refresh(select) {
    const d = await api("GET", "/api/v1/designer");
    cat = { distros: d.catalog.distros, timezones: d.catalog.timezones || [], shells: d.catalog.shells, kinds: d.catalog.decoy_kinds, features: d.catalog.dave_features, limits: d.catalog.limits, windowsUser: d.windows_profile_user, example: d.example };
    const sel = $("dz-list"); sel.textContent = "";
    sel.appendChild(Object.assign(el("option", "", "(nueva, desde el ejemplo)"), { value: "" }));
    d.personas.forEach((p) => {
      const o = el("option", "", p.name + " · " + (p.os === "windows" ? "Windows" : p.distro) + " · " + p.user + "@" + p.hostname + (p.valid ? "" : " · INVALIDA") + (p.error ? " · ilegible" : ""));
      o.value = p.name; sel.appendChild(o);
    });
    if (select !== undefined) sel.value = select;
    await load(sel.value);
  }
  async function load(name) {
    if (!name) model = JSON.parse(JSON.stringify(cat.example));
    else model = (await api("GET", "/api/v1/designer/personas/" + encodeURIComponent(name))).model;
    $("dz-del").disabled = !name || !can("design.delete");
    render();
  }
  async function act(label, fn) {
    if (busy) return;
    busy = true; say(label + "…");
    try { await fn(); say(label + ": hecho"); } catch (e) {
      if (e.data && e.data.issues) { lastIssues = e.data.issues; markIssues(); }
      say(label + ": " + e.message, true);
    } finally { busy = false; }
  }

  async function templates() {
    try {
      const t = await api("GET", "/api/v1/fleet/templates");
      const sel = $("dz-tpl"); sel.textContent = "";
      t.templates.filter((x) => !x.error).forEach((x) => { const o = el("option", "", x.name + (x.description ? " · " + x.description : "")); o.value = x.name; sel.appendChild(o); });
    } catch (_) { /* sin plantillas: el lanzamiento queda deshabilitado */ }
  }

  async function init() {
    try { who = await api("GET", "/api/v1/whoami"); } catch (_) { who = null; }
    if (!can("design.read")) return;
    try { await refresh(""); } catch (_) { return; }
    $("designer-panel").hidden = false;
    await templates();
    $("dz-list").addEventListener("change", () => load($("dz-list").value));
    $("dz-save").addEventListener("click", () => act("guardar " + model.name, async () => {
      const r = await api("PUT", "/api/v1/designer/personas/" + encodeURIComponent(model.name), model);
      model = r.model; await refresh(model.name);
    }));
    // borrar en dos clics (sin dialogos modales del navegador): el primero arma, el segundo —dentro de 5 s— borra
    let armed = null;
    $("dz-del").addEventListener("click", () => {
      const n = $("dz-list").value;
      if (!n) return;
      if (armed !== n) { armed = n; $("dz-del").textContent = "¿Borrar " + n + "? (otra vez)"; setTimeout(() => { armed = null; $("dz-del").textContent = "Borrar"; }, 5000); return; }
      armed = null; $("dz-del").textContent = "Borrar";
      act("borrar " + n, async () => { await api("DELETE", "/api/v1/designer/personas/" + encodeURIComponent(n)); await refresh(""); });
    });
    $("dz-launch").addEventListener("click", () => act("lanzar con " + model.name, async () => {
      // se guarda primero: se lanza lo que esta en el almacen (lo que valida el servidor), no lo que dice la pagina
      await api("PUT", "/api/v1/designer/personas/" + encodeURIComponent(model.name), model);
      const count = Number($("dz-count").value) || 1;
      const prefix = $("dz-prefix").value.trim() || model.name;
      const r = await api("POST", "/api/v1/fleet/launch", { template: $("dz-tpl").value, count, prefix, start: true, design: model.name });
      const bad = r.instances.filter((x) => x.started && !x.started.ok);
      if (bad.length) throw new Error(bad.length + " no arrancaron: " + bad.map((x) => x.name + " (" + x.started.error + ")").join(", "));
      await refresh(model.name);
    }));
  }
  init();
})();
