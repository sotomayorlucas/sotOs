// sotWeb: la página del panel. Sin bibliotecas: lo que hay acá es todo lo que corre en el navegador.
//
// Cómo leerlo:
//  - El token vive en una variable y en sessionStorage (se va al cerrar la pestaña). Viaja en una
//    cabecera propia, X-Sot-Token: así otra página abierta en este navegador no puede pedirle
//    nada al panel en nombre del operador.
//  - Cada segundo y medio se pide /api/state?since=<último registro visto> y se redibuja.
//  - Un botón manda UN pedido de una lista cerrada. El panel contesta "pedido n"; cuando el estado
//    dice que la consola del operador ya lo atendió, se avisa.
//  - Nada de lo que viene del sistema se mete en la página como HTML: siempre textContent. Los
//    primeros bytes de un mensaje (que los escribió un desconocido) se muestran en hexadecimal y
//    como texto plano.
'use strict';

const $ = (id) => document.getElementById(id);
const POLL_MS = 1500, KEEP = 600;
let token = sessionStorage.getItem('sot-token') || '';
let records = [], last = 0, caps = null, timer = null, waiting = new Map(), wantBundle = false, state = null;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function toast(text, bad) {
  const t = $('toast');
  t.textContent = text;
  t.className = 'toast' + (bad ? ' bad' : '');
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 5000);
}

async function api(path, options) {
  const r = await fetch(path, Object.assign({ headers: { 'X-Sot-Token': token }, cache: 'no-store' }, options));
  if (r.status === 401) throw new Error('token');
  return r;
}

// ---- entrar ----

function locked(text, bad) {
  clearInterval(timer);
  timer = null;
  $('panel').hidden = true;
  $('notice').hidden = false;
  $('notice').className = 'notice' + (bad ? ' bad' : '');
  if (text) $('notice').textContent = text;
  $('link').className = 'dot off';
}

async function enter() {
  try {
    const r = await api('/api/caps');
    if (r.status === 503) return locked('El sistema todavía no tiene token (no hay disco, o sotfs no montó). Sin token el panel no atiende.', true);
    caps = await r.json();
  } catch (e) {
    return locked(e.message === 'token' ? 'Ese token no es el de este arranque. Miralo con `web token` en sotsh.' : 'No se pudo hablar con el panel.', true);
  }
  sessionStorage.setItem('sot-token', token);
  $('notice').hidden = true;
  $('panel').hidden = false;
  drawCapsList();
  records = [];
  last = 0;
  await poll();
  timer = setInterval(poll, POLL_MS);
}

$('login').addEventListener('submit', (ev) => {
  ev.preventDefault();
  token = $('token').value.trim();
  $('token').value = '';
  enter();
});

// ---- estado ----

async function poll() {
  let s;
  try {
    const r = await api('/api/state?since=' + last);
    if (r.status === 503 && (await r.json()).error.includes('token')) throw new Error('cerrado');
    if (!r.ok) throw new Error('estado ' + r.status);
    s = await r.json();
  } catch (e) {
    if (e.message === 'token') return locked('El token dejó de valer: el sistema se reinició. Pedí el nuevo con `web token`.', true);
    if (e.message === 'cerrado') return locked('El operador cerró el panel (`web off`). Se abre de nuevo con `web token`.', true);
    $('link').className = 'dot off';
    return;
  }
  state = s;
  $('link').className = 'dot on';
  $('link').title = 'conectado';
  $('board').textContent = s.sistema.placa + ' · v' + s.sistema.version;
  if (s.traza.ultimo < last) { records = []; }               // el sistema arrancó de nuevo
  for (const r of s.traza.registros) if (r.seq > last || s.traza.ultimo < last) records.push(r);
  last = s.traza.ultimo;
  if (records.length > KEEP) records = records.slice(records.length - KEEP);
  drawSlots(s);
  drawGate(s);
  drawFeed(s);
  settle(s);
}

function counters(box, pairs) {
  box.replaceChildren(...pairs.map(([name, value]) => {
    const d = el('div');
    d.append(el('dt', name), el('dd', String(value)));
    return d;
  }));
}

function drawSlots(s) {
  const slotFilter = $('f-slot');
  if (slotFilter.options.length !== s.slots.length + 1) {
    slotFilter.replaceChildren(new Option('todos', ''), ...s.slots.map((x) => new Option('slot ' + x.n, String(x.n))));
  }
  $('slots').replaceChildren(...s.slots.map((x) => {
    const card = el('div', undefined, 'card' + (x.senuelo ? ' decoy' : ''));
    const h = el('h3', 'slot ' + x.n + ' · ' + x.motor);
    h.append(el('span', x.senuelo ? 'señuelo' : 'producción', 'tag' + (x.senuelo ? ' decoy' : '')));
    const dl = el('dl');
    const add = (k, v, cls) => dl.append(el('dt', k), el('dd', v, cls));
    add('protocolo', x.protocolo);
    add('red', x.ip + ':' + x.puerto);
    add('huella', x.huella);
    add('estado', x.estado, 'st-' + x.estado);
    add('señuelos', String(x.senuelos));
    const seg = el('span', undefined, 'seg');
    for (const mode of ['rw', 'ro', 'none']) {
      const b = el('button', mode, x.atenuacion === mode ? 'on' : '');
      b.title = { rw: 'lee y escribe', ro: 'solo lectura: las escrituras no pasan', none: 'no pasa nada' }[mode];
      b.addEventListener('click', () => act('atenuar slot ' + x.n + ' ' + mode, { accion: 'atenuar', slot: x.n, arg: mode }));
      seg.append(b);
    }
    const reset = el('button', 'reset');
    reset.title = 'reinicia lo que corre en el slot';
    reset.addEventListener('click', () => act('reset del slot ' + x.n, { accion: 'reset', slot: x.n }));
    const row = el('div', undefined, 'row');
    row.append(seg, el('span', undefined, 'grow'), reset);
    card.append(h, dl, row);
    return card;
  }));
}

function drawGate(s) {
  const f = s.frontera;
  for (const b of $('profile').children) b.className = f.perfil === b.dataset.arg ? 'on' : '';
  counters($('counters'), [['aceptados', f.aceptados], ['rechazados', f.rechazados], ['atenuados', f.atenuados],
    ['señuelos', f.senuelos], ['alertas de Shadow Twin', f.alertas_shadow], ['conexiones', f.conexiones]]);
  counters($('zserver'), [['escritorio', s.zserver.presente ? 'presente' : 'no hay'], ['reinicios de z-wm', s.zserver.reinicios_wm]]);
  $('zwm').disabled = !s.zserver.presente;
  counters($('self'), [['pedidos hechos', s.panel.pedidos], ['atendidos', s.panel.atendido], ['sin token válido', s.panel.sin_token],
    ['paquete forense', s.panel.paquete]]);
}

function ascii(hex) {
  let out = '';
  for (let i = 0; i + 1 < hex.length; i += 2) {
    const c = parseInt(hex.substr(i, 2), 16);
    out += c >= 32 && c < 127 ? String.fromCharCode(c) : '·';
  }
  return out;
}

const BAD = /RECHAZ|ALERTA|FALLA|FAULT|HANG|INTRUS|PERDIDOS|SIN-TOKEN|DENEG/, WARN = /SENUELO|ATENUA|CARGA|PERFIL/, OP = /^WEB-|SLOT-|WM-|PEGADO/;

function drawFeed(s) {
  const slot = $('f-slot').value, source = $('f-source').value, text = $('f-text').value.trim().toLowerCase();
  const rows = [];
  for (let i = records.length - 1; i >= 0 && rows.length < 300; i--) {
    const r = records[i], plain = ascii(r.cabeza);
    if (slot !== '' && String(r.slot) !== slot) continue;
    if (source && r.fuente !== source) continue;
    if (text && !(r.tipo.toLowerCase().includes(text) || r.cabeza.includes(text) || plain.toLowerCase().includes(text))) continue;
    const tr = el('tr', undefined, BAD.test(r.tipo) ? 'k-bad' : WARN.test(r.tipo) ? 'k-warn' : OP.test(r.tipo) ? 'k-op' : '');
    const bytes = el('td', r.cabeza, 'bytes');
    if (r.cabeza) bytes.append(el('i', plain));
    tr.append(el('td', String(r.seq)), el('td', r.fuente), el('td', r.tipo), el('td', r.slot === null ? '—' : String(r.slot)),
      el('td', String(r.conn)), el('td', String(r.estado)), el('td', String(r.largo)), bytes, el('td', r.cadena + '…'));
    rows.push(tr);
  }
  $('feed').tBodies[0].replaceChildren(...rows);
  const lost = s.traza.perdidos.reduce((a, b) => a + b, 0);
  $('lost').textContent = 'último #' + s.traza.ultimo + (lost ? ' · perdidos ' + lost : ' · sin pérdidas');
}

for (const id of ['f-slot', 'f-source', 'f-text']) $(id).addEventListener('input', () => state && drawFeed(state));

// ---- acciones ----

async function act(what, fields) {
  const body = Object.entries(fields).map(([k, v]) => k + '=' + v).join('&');
  try {
    const r = await api('/api/action', { method: 'POST', body, headers: { 'X-Sot-Token': token, 'Content-Type': 'application/x-www-form-urlencoded' } });
    const j = await r.json();
    if (!r.ok) return toast(what + ': ' + (j.error || r.status), true), false;
    waiting.set(j.pedido, what);
    toast(what + ': pedido ' + j.pedido + ' enviado a la consola del operador');
    return true;
  } catch (e) {
    toast(what + ': no se pudo pedir', true);
    return false;
  }
}

// Mira si la consola ya atendió lo que se pidió, y si el paquete forense ya está para bajar.
function settle(s) {
  for (const [seq, what] of waiting) {
    if (s.panel.atendido < seq) continue;
    waiting.delete(seq);
    if (s.panel.atendido === seq) toast(what + ': ' + (s.panel.resultado === 'ok' ? 'hecho' : 'rechazado por la consola'), s.panel.resultado !== 'ok');
  }
  if (wantBundle && s.panel.paquete === 'listo') {
    wantBundle = false;
    download(s.panel.paquete_bytes);
  } else if (wantBundle && s.panel.paquete === 'no') {
    wantBundle = false;
    $('bundle').disabled = false;
    toast('paquete forense: no se pudo armar', true);
  }
}

$('profile').addEventListener('click', (ev) => {
  const arg = ev.target.dataset.arg;
  if (arg) act('perfil ' + arg, { accion: 'perfil', arg });
});
$('zwm').addEventListener('click', () => act('reinicio de z-wm', { accion: 'zwm' }));
$('bundle').addEventListener('click', async () => {
  $('bundle').disabled = true;
  wantBundle = await act('paquete forense', { accion: 'paquete' });
  if (!wantBundle) $('bundle').disabled = false;
});

async function download(bytes) {
  try {
    if (!bytes) throw new Error('vacío');
    const r = await api('/api/bundle');
    if (!r.ok) throw new Error(String(r.status));
    const a = el('a');
    a.href = URL.createObjectURL(await r.blob());
    a.download = 'sotos-paquete-forense.txt';
    document.body.append(a);
    a.click();
    a.remove();
    toast('paquete forense descargado (' + bytes + ' bytes). Se comprueba con tools/verify_forensic_bundle.py');
  } catch (e) {
    toast('paquete forense: no hay nada para bajar (' + e.message + ')', true);
  }
  $('bundle').disabled = false;
}

// ---- capacidades ----

function drawCapsList() {
  const untrusted = /^(lucas_slot|dave_slot|sotbox|sothyper|twin|linux)/;
  $('pd').replaceChildren(...caps.pds.map((p) => new Option(p.n + (untrusted.test(p.n) ? '  (no confiable)' : ''), p.n)));
  $('pd').value = caps.pds.some((p) => p.n === 'sot_web') ? 'sot_web' : caps.pds[0].n;
  drawCaps();
}

function size(n) {
  return n >= 1048576 ? (n / 1048576).toFixed(1) + ' MiB' : n >= 1024 ? Math.round(n / 1024) + ' KiB' : n + ' B';
}

function drawCaps() {
  const pd = caps.pds.find((p) => p.n === $('pd').value);
  $('pd-info').textContent = 'prioridad ' + pd.p + (pd.vm ? ' · máquina virtual' : '') + (pd.de ? ' · hijo de ' + pd.de : '') +
    ' · ' + pd.irq + ' interrupciones · ' + caps.sdf;
  $('maps').tBodies[0].replaceChildren(...pd.m.map(([mr, perms]) => {
    const tr = el('tr');
    const others = el('td');
    for (const other of caps.pds) {
      if (other.n === pd.n) continue;
      const shared = other.m.find((m) => m[0] === mr);
      if (shared) others.append(el('span', other.n + ' ' + shared[1] + '  ', shared[1].includes('w') ? 'w' : ''));
    }
    if (!others.childNodes.length) others.textContent = 'nadie: es solo suya';
    tr.append(el('td', mr), el('td', perms, perms.includes('w') ? 'w' : ''), el('td', size(caps.mr[mr] || 0)), others);
    return tr;
  }));
  $('chans').tBodies[0].replaceChildren(...pd.c.map(([id, peer]) => {
    const tr = el('tr');
    tr.append(el('td', String(id)), el('td', peer));
    return tr;
  }));
}

$('pd').addEventListener('change', drawCaps);

if (token) enter();
