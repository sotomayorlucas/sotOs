//! El cliente del canal de control (Fase 2): habla con `mgmtd`, dentro del guest, por la UART COM4 que QEMU expone como un socket.
//!
//! Reglas que este modulo hace cumplir (docs/management-plane.md §4):
//!   * **Solo el host inicia.** El guest nunca manda nada sin que se lo pidan; una respuesta que no corresponde a una pregunta
//!     (otro `id`) se descarta y se cuenta.
//!   * **Una peticion en vuelo** (lockstep): el cliente toma un candado y lo mantiene hasta la respuesta o el plazo.
//!   * **Plazo de 2 s; tres plazos vencidos seguidos marcan al guest como *no responde*** y se deja de preguntar -- salvo un
//!     `PING` de recuperacion cada 10 s, para volver cuando el guest vuelva.
//!   * **El guest es hostil.** Todo lo que llega pasa por el decodificador canonico (`ctl_proto`) y se vuelve JSON con nombres
//!     de campo FIJOS; un campo que falta o tiene otro tipo es `null`, nunca un panico.  Los textos ya vienen saneados por el
//!     guest, pero la UI los muestra como texto, no como HTML.
//!   * **Solo lectura.** Este cliente no tiene metodos de escritura: hay `call(op)` para las operaciones de lectura del catalogo
//!     y nada mas.  El guest anuncia `ro` en el saludo; si no lo anuncia, no se lo usa.

use crate::ctl_proto::{self as p, FrameRx, Msg, MsgType, RxStats, Value};
use serde_json::{json, Value as J};
use std::path::PathBuf;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

pub const OP_PING: u64 = 0;
pub const OP_HEALTH: u64 = 1;
pub const OP_SESSIONS: u64 = 2;
pub const OP_PROCESSES: u64 = 3;
pub const OP_STOS: u64 = 32;
pub const OP_CHAIN: u64 = 33;
pub const OP_CHAIN_DAVE: u64 = 34;
// Fase 6 · configuracion transaccional.  Las tres primeras LEEN; las otras ESCRIBEN y solo salen por `call_cfg`, que exige que el guest haya anunciado la capacidad "rw".
pub const OP_CFG_GET: u64 = 40;
pub const OP_CFG_HISTORY: u64 = 41;
pub const OP_CFG_TXN: u64 = 42;
pub const OP_CFG_PREPARE: u64 = 48;
pub const OP_CFG_COMMIT: u64 = 49;
pub const OP_CFG_ROLLBACK: u64 = 50;
pub const OP_CFG_REVERT: u64 = 51;

const DEADLINE: Duration = Duration::from_secs(2);
const RECOVERY_EVERY: Duration = Duration::from_secs(10);
const STRIKES_TO_UNRESPONSIVE: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CtlError {
    #[error("el canal de control no esta disponible (¿la VM esta apagada o sin [control]?)")]
    Unreachable,
    #[error("el guest no responde")]
    Unresponsive,
    #[error("el guest rechazo la operacion: {0}")]
    Status(&'static str, u64),
    #[error("protocolo: {0}")]
    Protocol(String),
    #[error("el guest no anuncia lectura (caps={0:?}): no se usa")]
    NotReadOnly(Vec<String>),
    #[error("el guest no anuncia la capacidad de escritura (caps={0:?}): el despliegue no la habilito")]
    NotWritable(Vec<String>),
    #[error("operacion no soportada por este cliente: {0}")]
    BadOp(u64),
}

pub fn status_name(s: u64) -> &'static str {
    ["OK", "BADVER", "BADOP", "DENIED", "BADARGS", "BUSY", "INTERNAL", "TOO_LARGE", "NOHELLO", "BADMSG", "CONFLICT", "REFUSED", "NOTFOUND", "STATE"].get(s as usize).copied().unwrap_or("UNKNOWN")
}

/// Lo que la UI muestra del enlace.
#[derive(Debug, Clone, Default)]
pub struct CtlState {
    pub connected: bool,
    pub unresponsive: bool,
    pub strikes: u32,
    pub boot_id: Option<u64>,
    pub boots_seen: u32,
    pub build: Option<String>,
    pub caps: Vec<String>,
    pub authority: Option<(u64, u64)>,
    pub requests: u64,
    pub timeouts: u64,
    pub stale: u64,
    pub last_ok_ms: Option<u64>,
    pub last_error: Option<String>,
    pub rx: RxStats,
}

struct Conn {
    stream: UnixStream,
    rx: FrameRx,
    next_id: u64,
    ver: u64,
}

pub struct Ctl {
    path: PathBuf,
    deadline: Duration,
    conn: Mutex<Option<Conn>>,
    state: StdMutex<CtlState>,
    last_probe: StdMutex<Option<Instant>>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Ctl {
    pub fn new(path: PathBuf) -> Ctl {
        Ctl::with_deadline(path, DEADLINE)
    }

    pub fn with_deadline(path: PathBuf, deadline: Duration) -> Ctl {
        Ctl { path, deadline, conn: Mutex::new(None), state: StdMutex::new(CtlState::default()), last_probe: StdMutex::new(None) }
    }

    pub fn state(&self) -> CtlState {
        self.state.lock().unwrap().clone()
    }

    /// Para la UI y para `vm.status`.
    pub fn status_json(&self) -> J {
        let s = self.state();
        json!({
            "connected": s.connected, "unresponsive": s.unresponsive, "strikes": s.strikes,
            "boot_id": s.boot_id, "boots_seen": s.boots_seen, "build": s.build, "caps": s.caps, "write": s.caps.iter().any(|c| c == "rw"),
            "authority": s.authority.map(|(probes, denied)| json!({"probes": probes, "denied": denied})),
            "requests": s.requests, "timeouts": s.timeouts, "stale_responses": s.stale,
            "last_ok_ms": s.last_ok_ms, "last_error": s.last_error,
            "rx": {"frames": s.rx.frames, "bad_frames": s.rx.bad_frames, "resyncs": s.rx.resyncs, "junk_bytes": s.rx.junk_bytes},
        })
    }

    /// La VM arranco, paro o cambio de estado: el enlace viejo ya no vale.  Se descarta la conexion; la proxima llamada reconecta y
    /// vuelve a saludar.  Conserva `boot_id`/`boots_seen` para poder notar que el guest es otro.
    pub async fn reset(&self) {
        *self.conn.lock().await = None;
        let mut s = self.state.lock().unwrap();
        s.connected = false;
        s.unresponsive = false;
        s.strikes = 0;
        s.last_error = None;
        *self.last_probe.lock().unwrap() = None;
    }

    fn fail(&self, e: &CtlError) {
        let mut s = self.state.lock().unwrap();
        s.last_error = Some(e.to_string());
    }

    async fn connect(&self) -> Result<Conn, CtlError> {
        let stream = match timeout(self.deadline, UnixStream::connect(&self.path)).await {
            Ok(Ok(s)) => s,
            _ => return Err(CtlError::Unreachable),
        };
        let mut c = Conn { stream, rx: FrameRx::new(), next_id: 1, ver: 0 };
        // saludo: HELLO{ver_min, ver_max, client} -> HELLO_ACK{ver, build, features, caps, boot_id, authority}
        let hello = Msg {
            ver: p::PROTO_VER,
            typ: MsgType::Hello,
            id: 0,
            op: None,
            status: None,
            body: Some(Value::Map(vec![
                (0, Value::Uint(1)),
                (1, Value::Uint(1)),
                (2, Value::Text(format!("sothostd/{}", env!("CARGO_PKG_VERSION")))),
                (3, Value::Array(vec![])),
            ])),
        };
        let reply = self.exchange(&mut c, &hello, 0).await?;
        if reply.typ == MsgType::Err {
            return Err(CtlError::Status(status_name(reply.status.unwrap_or(0)), reply.status.unwrap_or(0)));
        }
        if reply.typ != MsgType::HelloAck {
            return Err(CtlError::Protocol(format!("esperaba HELLO_ACK y llego {}", reply)));
        }
        let body = reply.body.clone().unwrap_or(Value::Null);
        let ver = body.get(0).and_then(Value::as_u64).ok_or_else(|| CtlError::Protocol("el HELLO_ACK no trae version".into()))?;
        if ver != p::PROTO_VER {
            return Err(CtlError::Protocol(format!("el guest eligio la version {ver}, que no ofrecimos")));
        }
        let caps: Vec<String> = body.get(3).and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default();
        if !caps.iter().any(|c| c == "ro") {
            return Err(CtlError::NotReadOnly(caps));
        }
        c.ver = ver;
        let boot_id = body.get(4).and_then(Value::as_u64);
        let authority = body.get(5).and_then(|a| Some((a.get(0)?.as_u64()?, a.get(1)?.as_u64()?)));
        let mut s = self.state.lock().unwrap();
        if s.boot_id.is_some() && s.boot_id != boot_id {
            s.boots_seen += 1;
        } else if s.boot_id.is_none() {
            s.boots_seen = 1;
        }
        s.boot_id = boot_id;
        s.build = body.get(1).and_then(Value::as_str).map(str::to_owned);
        s.caps = caps;
        s.authority = authority;
        s.connected = true;
        Ok(c)
    }

    /// Manda `msg` y espera la respuesta cuyo `id` coincide.  Lo que llegue con otro `id` es una respuesta vieja (de una pregunta
    /// que ya vencio): se descarta y se cuenta.  `ERR` con `id` 0 es el guest diciendo que no pudo ni leer la trama.
    async fn exchange(&self, c: &mut Conn, msg: &Msg, want_id: u64) -> Result<Msg, CtlError> {
        let bytes = msg.encode().map_err(|e| CtlError::Protocol(e.to_string()))?;
        let fr = p::frame(&bytes).ok_or_else(|| CtlError::Protocol("trama demasiado grande".into()))?;
        c.stream.write_all(&fr).await.map_err(|e| CtlError::Protocol(format!("escritura: {e}")))?;
        let end = Instant::now() + self.deadline;
        let mut buf = [0u8; 1024];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(CtlError::Unresponsive);
            }
            let n = match timeout(left, c.stream.read(&mut buf)).await {
                Err(_) => return Err(CtlError::Unresponsive),
                Ok(Ok(0)) => return Err(CtlError::Unreachable),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(CtlError::Protocol(format!("lectura: {e}"))),
            };
            for &b in &buf[..n] {
                let Some(payload) = c.rx.push(b) else { continue };
                self.state.lock().unwrap().rx = c.rx.stats;
                match Msg::decode(&payload) {
                    Ok(m) if m.id == want_id || (m.typ == MsgType::Err && m.id == 0) => return Ok(m),
                    Ok(_) => self.state.lock().unwrap().stale += 1,
                    Err(_) => self.state.lock().unwrap().stale += 1,
                }
            }
            self.state.lock().unwrap().rx = c.rx.stats;
        }
    }

    /// Una operacion de lectura.  Devuelve el `body` de la respuesta (un mapa CBOR).
    pub async fn call(&self, op: u64, cursor: Option<u64>) -> Result<Value, CtlError> {
        let body = cursor.filter(|&n| n != 0).map(|n| Value::Map(vec![(0, Value::Uint(n))]));
        self.call_read(op, body).await
    }

    /// Una lectura con cuerpo propio (p. ej. `CFG_TXN {0: id}`).  La lista de operaciones es CERRADA: una escritura no sale por aca.
    pub async fn call_read(&self, op: u64, body: Option<Value>) -> Result<Value, CtlError> {
        if !matches!(op, OP_PING | OP_HEALTH | OP_SESSIONS | OP_PROCESSES | OP_STOS | OP_CHAIN | OP_CHAIN_DAVE | OP_CFG_GET | OP_CFG_HISTORY | OP_CFG_TXN) {
            return Err(CtlError::BadOp(op));
        }
        // Con el guest marcado como «no responde» solo se prueba de a ratos, y la prueba es un PING.
        if self.state.lock().unwrap().unresponsive {
            {
                let mut lp = self.last_probe.lock().unwrap();
                if lp.is_some_and(|t| t.elapsed() < RECOVERY_EVERY) {
                    return Err(CtlError::Unresponsive);
                }
                *lp = Some(Instant::now());
            }
            self.do_call(OP_PING, None).await?;          // si responde, el estado vuelve a normal y la pregunta sigue su camino
        }
        self.do_call(op, body).await
    }

    /// Una operacion de ESCRITURA transaccional (Fase 6).  Tres diferencias con una lectura, todas a proposito:
    ///   * exige que el guest haya anunciado la capacidad `"rw"` en el saludo: si el despliegue no la habilito, ni siquiera se intenta;
    ///   * NO se reintenta ni se «prueba» al guest antes (una escritura no es idempotente: reenviar un PREPARE que si llego abriria otra transaccion);
    ///   * devuelve `(estado, cuerpo)` tambien cuando el guest contesta con un estado distinto de OK (CONFLICT, REFUSED, BUSY...), porque la vista de la transaccion
    ///     que viene en el cuerpo (advertencias, lo que quedo sin restaurar) es justo lo que el operador necesita para entender por que.
    /// Un error de TRANSPORTE (`Unresponsive`, `Unreachable`) deja el resultado DESCONOCIDO: quien llama tiene que tratarlo asi.
    pub async fn call_cfg(&self, op: u64, body: Option<Value>) -> Result<(u64, Value), CtlError> {
        if !matches!(op, OP_CFG_PREPARE | OP_CFG_COMMIT | OP_CFG_ROLLBACK | OP_CFG_REVERT) {
            return Err(CtlError::BadOp(op));
        }
        if !self.state.lock().unwrap().connected {
            self.do_call(OP_PING, None).await?;          // un PING conecta y trae las capacidades ANTES de mandar una escritura
        }
        {
            let s = self.state.lock().unwrap();
            if !s.caps.iter().any(|c| c == "rw") {
                return Err(CtlError::NotWritable(s.caps.clone()));
            }
            if s.unresponsive {
                return Err(CtlError::Unresponsive);
            }
        }
        self.do_call_raw(op, body).await
    }

    async fn do_call(&self, op: u64, body: Option<Value>) -> Result<Value, CtlError> {
        let (st, b) = self.do_call_raw(op, body).await?;
        if st == 0 {
            return Ok(b);
        }
        let e = CtlError::Status(status_name(st), st);
        self.fail(&e);
        Err(e)
    }

    /// El intercambio completo.  `Ok((estado, cuerpo))` para CUALQUIER respuesta del guest (estado 0 o no); `Err` solo si no hubo respuesta utilizable.
    async fn do_call_raw(&self, op: u64, body: Option<Value>) -> Result<(u64, Value), CtlError> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            match self.connect().await {
                Ok(c) => *guard = Some(c),
                Err(e) => {
                    self.fail(&e);
                    if e == CtlError::Unresponsive {
                        self.strike();
                    }
                    return Err(e);
                }
            }
        }
        let c = guard.as_mut().unwrap();
        let id = c.next_id;
        c.next_id += 1;
        let req = Msg { ver: c.ver, typ: MsgType::Req, id, op: Some(op), status: None, body };
        self.state.lock().unwrap().requests += 1;
        let r = {
            let mut taken = guard.take().unwrap();
            let r = self.exchange(&mut taken, &req, id).await;
            match &r {
                Err(CtlError::Unreachable) | Err(CtlError::Protocol(_)) => {}      // la conexion no sirve mas: no se vuelve a guardar
                _ => *guard = Some(taken),
            }
            r
        };
        match r {
            Ok(m) => {
                {
                    let mut s = self.state.lock().unwrap();
                    s.strikes = 0;
                    s.unresponsive = false;
                    s.last_ok_ms = Some(now_ms());
                }
                match (m.typ, m.status) {
                    (MsgType::Rsp, Some(st)) | (MsgType::Err, Some(st)) => Ok((st, m.body.unwrap_or(Value::Null))),
                    _ => Err(CtlError::Protocol(format!("respuesta inesperada: {m}"))),
                }
            }
            Err(e) => {
                self.fail(&e);
                if e == CtlError::Unresponsive {
                    self.strike();
                } else {
                    self.state.lock().unwrap().connected = false;
                }
                Err(e)
            }
        }
    }

    fn strike(&self) {
        let mut s = self.state.lock().unwrap();
        s.timeouts += 1;
        s.strikes += 1;
        if s.strikes >= STRIKES_TO_UNRESPONSIVE {
            s.unresponsive = true;
            *self.last_probe.lock().unwrap() = Some(Instant::now());
        }
    }
}

// ───────────────────────────── de CBOR a JSON con nombres ─────────────────────────────

fn u(v: &Value, k: u64) -> J {
    v.get(k).and_then(Value::as_u64).map(J::from).unwrap_or(J::Null)
}

fn s(v: &Value, k: u64) -> J {
    v.get(k).and_then(Value::as_str).map(J::from).unwrap_or(J::Null)
}

fn named(v: &Value, names: &[&str]) -> J {
    let mut m = serde_json::Map::new();
    for (i, n) in names.iter().enumerate() {
        m.insert((*n).to_owned(), u(v, i as u64));
    }
    J::Object(m)
}

fn rows(v: &Value, k: u64, f: impl Fn(&Value) -> J) -> J {
    J::Array(v.get(k).and_then(Value::as_array).map(|a| a.iter().map(&f).collect()).unwrap_or_default())
}

const HEALTH: [&str; 11] = [
    "ram_total", "ram_in_use", "ram_committed", "arenas_free", "sotboxes", "uptime_ms", "trace_emitted", "trace_retained",
    "trace_chain_breaks", "wal_seq", "sessions",
];
const PING: [&str; 9] = ["boot_id", "served", "bad_frames", "resyncs", "junk_bytes", "uart_overruns", "uart_line_errors", "uart_tx_drops", "ro_denied"];
const STO_STATS: [&str; 10] = [
    "active", "committed", "aborted", "slots", "next_tx_id", "commit_log", "commit_log_max", "wrapped_live", "wrapped_revoked", "wrapped_max",
];

/// Nombre del estado de un sotbox (espejo de `orch_sotbox_state_name`, include/orch/proto.h).
pub fn sotbox_state_name(n: u64) -> &'static str {
    const N: [&str; 19] = [
        "RUNNING", "WAIT_CHILD", "WAIT_PIPE_READ", "WAIT_PIPE_WRITE", "EXITED", "WAIT_FUTEX", "WAIT_EPOLL", "WAIT_SIGNAL", "WAIT_RECV",
        "WAIT_ACCEPT", "WAIT_CONSOLE", "WAIT_VFORK", "WAIT_UNIX", "WAIT_POLL", "WAIT_SELECT", "REAPING", "REAPED", "FAILED", "WAIT_TIMER",
    ];
    N.get(n as usize).copied().unwrap_or("UNKNOWN")
}

/// El functor de lucAs por tier: 0 F_0 · 1 F_1 · 2 F_2 · 3 F_0e (egreso real).  OJO: el tier 3 de procd significa «revocado»; este es el de lucAs.
pub fn functor_name(tier: u64) -> &'static str {
    ["F_0", "F_1", "F_2", "F_0e"].get(tier as usize).copied().unwrap_or("?")
}

/// Las categorias de hook de daVE, en el orden de `dave_hook_cat_t` (dave/nt_table.h).
const DAVE_CATS: [&str; 7] = ["none", "timing", "sysinfo", "procinfo", "handles", "registry", "filesys"];

pub fn dave_policy_name(n: u64) -> &'static str {
    ["ninguna", "limpia", "honey"].get(n as usize).copied().unwrap_or("?")
}

fn per_cat(v: &Value, k: u64) -> J {
    let mut m = serde_json::Map::new();
    if let Some(a) = v.get(k).and_then(Value::as_array) {
        for (i, name) in DAVE_CATS.iter().enumerate() {
            m.insert((*name).to_owned(), a.get(i).and_then(Value::as_u64).map(J::from).unwrap_or(J::Null));
        }
    }
    J::Object(m)
}

pub fn tx_phase_name(n: u64) -> &'static str {
    ["FREE", "ACTIVE", "COMMITTED", "ABORTED"].get(n as usize).copied().unwrap_or("?")
}

/// El cuerpo de una respuesta, con nombres.  Total: nunca falla ni entra en panico, aunque el guest mande cualquier cosa.
pub fn to_json(op: u64, b: &Value) -> J {
    match op {
        OP_PING => named(b, &PING),
        OP_HEALTH => named(b, &HEALTH),
        OP_SESSIONS => json!({
            "total": u(b, 0), "cursor": u(b, 1),
            "sessions": rows(b, 2, |r| json!({"id": u(r, 0), "tier": u(r, 1), "overlay_bytes": u(r, 2), "persona": s(r, 3), "shell": s(r, 4),
                "pids": r.get(5).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_u64).collect::<Vec<_>>()).unwrap_or_default()})),
        }),
        OP_PROCESSES => json!({
            "total": u(b, 0), "cursor": u(b, 1),
            "processes": rows(b, 2, |r| json!({"pid": u(r, 0), "ppid": u(r, 1), "state": s(r, 2), "tier": u(r, 3), "session": u(r, 4), "comm": s(r, 5)})),
        }),
        OP_CHAIN => json!({
            "total": u(b, 0), "cursor": u(b, 1),
            "sotboxes": rows(b, 2, |r| {
                let tier = r.get(4).and_then(Value::as_u64).unwrap_or(u64::MAX);
                json!({"slot": u(r, 0), "pid": u(r, 1), "display_pid": u(r, 2),
                       "state": r.get(3).and_then(Value::as_u64).map(sotbox_state_name),
                       "tier": u(r, 4), "functor": functor_name(tier), "silenced_writes": u(r, 5), "canary_reads": u(r, 6),
                       "anomalies": u(r, 7), "pledge_violations": u(r, 8), "curvature_alerts": u(r, 9)})
            }),
        }),
        OP_CHAIN_DAVE => json!({
            "total": u(b, 0), "cursor": u(b, 1),
            "boxes": rows(b, 2, |r| {
                let id = r.get(0).and_then(Value::as_u64);
                let total = id == Some(0xFFFF);
                json!({"box": if total { J::Null } else { id.map(J::from).unwrap_or(J::Null) }, "cumulative": total,
                       // en la fila acumulada, `policy` es CUANTAS cajas terminaron, no un tipo de politica
                       "policy": if total { J::Null } else { r.get(1).and_then(Value::as_u64).map(dave_policy_name).map(J::from).unwrap_or(J::Null) },
                       "boxes_finished": if total { u(r, 1) } else { J::Null },
                       "functors": u(r, 2), "overflow": u(r, 3), "applied": per_cat(r, 4), "mutated": per_cat(r, 5)})
            }),
        }),
        OP_STOS => json!({
            "stats": b.get(0).map(|x| named(x, &STO_STATS)).unwrap_or(J::Null),
            "total": u(b, 1), "cursor": u(b, 2),
            "transactions": rows(b, 3, |r| json!({"id": u(r, 0), "owner_badge": u(r, 1),
                "phase": r.get(2).and_then(Value::as_u64).map(tx_phase_name), "reads": u(r, 3), "writes": u(r, 4), "wrapped": u(r, 5)})),
        }),
        _ => J::Null,
    }
}

// ───────────────────────────── pruebas ─────────────────────────────

#[cfg(test)]
pub(crate) mod fake {
    //! Un «guest» de mentira que habla el protocolo real por un socket unix, para probar el cliente sin QEMU.
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::net::UnixListener;

    /// Un manejador de pruebas con estado: si contesta `Some((estado, cuerpo))` esa es la respuesta; si `None`, sigue la tabla fija de abajo.
    pub type Handler = Box<dyn Fn(u64, Option<&Value>) -> Option<(u64, Option<Value>)> + Send + Sync>;

    pub struct Fake {
        pub handler: StdMutex<Option<Handler>>,
        pub requests: StdMutex<Vec<u64>>,           // el `op` de cada peticion que llego (menos los PING del cliente)
        pub boot_id: AtomicU64,
        pub silent: AtomicBool,
        pub caps: StdMutex<Vec<&'static str>>,
        pub stale_first: AtomicBool,
        pub hellos: AtomicU64,
    }

    impl Fake {
        pub fn new() -> Arc<Fake> {
            Arc::new(Fake {
                handler: StdMutex::new(None),
                requests: StdMutex::new(Vec::new()),
                boot_id: AtomicU64::new(777),
                silent: AtomicBool::new(false),
                caps: StdMutex::new(vec!["ro"]),
                stale_first: AtomicBool::new(false),
                hellos: AtomicU64::new(0),
            })
        }
    }

    fn rsp(id: u64, op: u64, status: u64, body: Option<Value>) -> Vec<u8> {
        let m = Msg { ver: 1, typ: MsgType::Rsp, id, op: Some(op), status: Some(status), body };
        p::frame(&m.encode().unwrap()).unwrap()
    }

    fn page(rows: Vec<Value>) -> Value {
        Value::Map(vec![(0, Value::Uint(rows.len() as u64)), (1, Value::Uint(0)), (2, Value::Array(rows))])
    }

    pub fn serve(path: PathBuf, f: Arc<Fake>) -> tokio::task::JoinHandle<()> {
        let l = UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let f = f.clone();
                tokio::spawn(async move {
                    let mut rx = FrameRx::new();
                    let mut buf = [0u8; 512];
                    loop {
                        let n = match s.read(&mut buf).await { Ok(0) | Err(_) => return, Ok(n) => n };
                        for &b in &buf[..n] {
                            let Some(pl) = rx.push(b) else { continue };
                            if f.silent.load(Ordering::SeqCst) { continue; }
                            let Ok(m) = Msg::decode(&pl) else { continue };
                            let out: Vec<u8> = match m.typ {
                                MsgType::Hello => {
                                    f.hellos.fetch_add(1, Ordering::SeqCst);
                                    let caps: Vec<Value> = f.caps.lock().unwrap().iter().map(|c| Value::Text((*c).into())).collect();
                                    let body = Value::Map(vec![
                                        (0, Value::Uint(1)), (1, Value::Text("fake/1".into())), (2, Value::Array(vec![])), (3, Value::Array(caps)),
                                        (4, Value::Uint(f.boot_id.load(Ordering::SeqCst))),
                                        (5, Value::Map(vec![(0, Value::Uint(12)), (1, Value::Uint(12))])),
                                    ]);
                                    let a = Msg { ver: 1, typ: MsgType::HelloAck, id: m.id, op: None, status: None, body: Some(body) };
                                    p::frame(&a.encode().unwrap()).unwrap()
                                }
                                MsgType::Req => {
                                    let op = m.op.unwrap();
                                    if op != 0 { f.requests.lock().unwrap().push(op); }
                                    let custom = f.handler.lock().unwrap().as_ref().and_then(|h| h(op, m.body.as_ref()));
                                    if let Some((cs, cb)) = custom {
                                        if s.write_all(&rsp(m.id, op, cs, cb)).await.is_err() { return; }
                                        continue;
                                    }
                                    let body = match op {
                                        0 => Some(Value::Map((0..9).map(|k| (k, Value::Uint(k + 100))).collect())),
                                        1 => Some(Value::Map((0..11).map(|k| (k, Value::Uint(k * 10))).collect())),
                                        2 => Some(page(vec![Value::Map(vec![
                                            (0, Value::Uint(1)), (1, Value::Uint(2)), (2, Value::Uint(4096)), (3, Value::Text("alpine-edge".into())),
                                            (4, Value::Text("busybox".into())), (5, Value::Array(vec![Value::Uint(14784), Value::Uint(14785)])),
                                        ])])),
                                        3 => Some(page(vec![Value::Map(vec![
                                            (0, Value::Uint(7)), (1, Value::Uint(1)), (2, Value::Text("S".into())), (3, Value::Uint(0)), (4, Value::Uint(1)),
                                            (5, Value::Text("evil\u{fffd}<script>".into())),
                                        ])])),
                                        33 => Some(page(vec![Value::Map((0..10).map(|k| (k, Value::Uint(if k == 4 { 2 } else { k }))).collect())])),
                                        34 => Some(page(vec![
                                            Value::Map(vec![(0, Value::Uint(0)), (1, Value::Uint(1)), (2, Value::Uint(3)), (3, Value::Uint(0)),
                                                (4, Value::Array((0..7).map(Value::Uint).collect())), (5, Value::Array((0..7).map(|k| Value::Uint(k / 2)).collect()))]),
                                            Value::Map(vec![(0, Value::Uint(0xFFFF)), (1, Value::Uint(9)), (2, Value::Uint(0)), (3, Value::Uint(0)),
                                                (4, Value::Array((0..7).map(|k| Value::Uint(k * 100)).collect())), (5, Value::Array((0..7).map(|_| Value::Uint(1)).collect()))]),
                                        ])),
                                        32 => Some(Value::Map(vec![
                                            (0, Value::Map((0..10).map(|k| (k, Value::Uint(k))).collect())), (1, Value::Uint(1)), (2, Value::Uint(0)),
                                            (3, Value::Array(vec![Value::Map((0..6).map(|k| (k, Value::Uint(if k == 2 { 1 } else { k }))).collect())])),
                                        ])),
                                        _ => None,
                                    };
                                    let (status, body) = match (op, body) {
                                        (9..=16, _) => (3, None),
                                        (_, None) => (2, None),
                                        (_, b) => (0, b),
                                    };
                                    let mut o = Vec::new();
                                    if f.stale_first.swap(false, Ordering::SeqCst) {
                                        o.extend(rsp(m.id + 1000, op, 0, None));           // una respuesta a una pregunta que no se hizo
                                    }
                                    o.extend(rsp(m.id, op, status, body));
                                    o
                                }
                                _ => continue,
                            };
                            if s.write_all(&out).await.is_err() { return; }
                        }
                    }
                });
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;
    use std::sync::atomic::Ordering;

    fn sock() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.sock");
        (d, p)
    }

    fn ctl(p: &PathBuf) -> Ctl {
        Ctl::with_deadline(p.clone(), Duration::from_millis(250))
    }

    #[tokio::test]
    async fn saluda_negocia_y_responde_con_nombres() {
        let (_d, p) = sock();
        let _g = serve(p.clone(), Fake::new());
        let c = ctl(&p);
        let h = c.call(OP_HEALTH, None).await.unwrap();
        let j = to_json(OP_HEALTH, &h);
        assert_eq!(j["ram_total"], 0);
        assert_eq!(j["uptime_ms"], 50);
        assert_eq!(j["sessions"], 100);
        let st = c.state();
        assert!(st.connected && st.caps == vec!["ro"] && st.boot_id == Some(777) && st.authority == Some((12, 12)));
        let j = to_json(OP_SESSIONS, &c.call(OP_SESSIONS, None).await.unwrap());
        assert_eq!(j["sessions"][0]["persona"], "alpine-edge");
        assert_eq!(j["sessions"][0]["pids"], json!([14784, 14785]));
        let j = to_json(OP_CHAIN, &c.call(OP_CHAIN, None).await.unwrap());
        assert_eq!(j["sotboxes"][0]["functor"], "F_2", "el tier 2 es F_2");
        let j = to_json(OP_CHAIN_DAVE, &c.call(OP_CHAIN_DAVE, None).await.unwrap());
        assert_eq!(j["boxes"][0]["policy"], "limpia");
        assert_eq!(j["boxes"][0]["applied"]["timing"], 1);
        assert_eq!(j["boxes"][1]["cumulative"], true, "la ultima fila es el acumulado desde el arranque");
        assert_eq!(j["boxes"][1]["boxes_finished"], 9);
        assert_eq!(j["boxes"][1]["policy"], J::Null, "en la acumulada no hay «tipo de politica»");
        assert_eq!(j["boxes"][1]["applied"]["filesys"], 600);
        let j = to_json(OP_STOS, &c.call(OP_STOS, None).await.unwrap());
        assert_eq!(j["stats"]["slots"], 3);
        assert_eq!(j["transactions"][0]["phase"], "ACTIVE");
    }

    #[tokio::test]
    async fn el_texto_hostil_llega_como_dato_y_la_ui_lo_muestra_como_texto() {
        let (_d, p) = sock();
        let _g = serve(p.clone(), Fake::new());
        let c = ctl(&p);
        let j = to_json(OP_PROCESSES, &c.call(OP_PROCESSES, None).await.unwrap());
        // el cliente no «interpreta» nada: el comm es una cadena JSON, con su escape correcto
        assert_eq!(j["processes"][0]["comm"], "evil\u{fffd}<script>");
        let wire = serde_json::to_string(&j).unwrap();
        assert!(wire.contains("<script>"), "no se reescribe: el que lo muestra es el que debe tratarlo como texto");
        assert!(serde_json::from_str::<J>(&wire).is_ok());
    }

    #[tokio::test]
    async fn las_operaciones_de_escritura_no_existen_en_el_cliente() {
        let (_d, p) = sock();
        let _g = serve(p.clone(), Fake::new());
        let c = ctl(&p);
        for op in [4u64, 5, 9, 10, 11, 12, 13, 14, 15, 16, 17, 99, 65535] {
            assert_eq!(c.call(op, None).await.unwrap_err(), CtlError::BadOp(op), "op {op}");
        }
        assert_eq!(c.state().requests, 0, "ni siquiera se mando");
    }

    #[tokio::test]
    async fn sin_socket_no_hay_canal() {
        let (_d, p) = sock();
        let c = ctl(&p);
        assert_eq!(c.call(OP_PING, None).await.unwrap_err(), CtlError::Unreachable);
        assert!(!c.state().connected);
    }

    #[tokio::test]
    async fn un_guest_que_no_anuncia_ro_no_se_usa() {
        let (_d, p) = sock();
        let f = Fake::new();
        *f.caps.lock().unwrap() = vec!["ro", "rw"];
        *f.caps.lock().unwrap() = vec!["rw"];
        let _g = serve(p.clone(), f);
        let c = ctl(&p);
        match c.call(OP_HEALTH, None).await.unwrap_err() {
            CtlError::NotReadOnly(caps) => assert_eq!(caps, vec!["rw"]),
            e => panic!("{e:?}"),
        }
        assert!(!c.state().connected);
    }

    #[tokio::test]
    async fn tres_plazos_seguidos_marcan_no_responde_y_se_deja_de_preguntar() {
        let (_d, p) = sock();
        let f = Fake::new();
        let _g = serve(p.clone(), f.clone());
        let c = ctl(&p);
        c.call(OP_PING, None).await.unwrap();
        f.silent.store(true, Ordering::SeqCst);
        for i in 1..=3 {
            assert_eq!(c.call(OP_HEALTH, None).await.unwrap_err(), CtlError::Unresponsive, "plazo {i}");
        }
        assert!(c.state().unresponsive && c.state().strikes == 3);
        let t0 = Instant::now();
        assert_eq!(c.call(OP_HEALTH, None).await.unwrap_err(), CtlError::Unresponsive);
        assert!(t0.elapsed() < Duration::from_millis(100), "ya no espera el plazo: no se vuelve a preguntar");
        // el guest vuelve: la recuperacion es por un PING y solo pasado el intervalo
        f.silent.store(false, Ordering::SeqCst);
        *c.last_probe.lock().unwrap() = Some(Instant::now() - RECOVERY_EVERY - Duration::from_secs(1));
        c.call(OP_HEALTH, None).await.unwrap();
        let st = c.state();
        assert!(!st.unresponsive && st.strikes == 0, "{st:?}");
    }

    #[tokio::test]
    async fn una_respuesta_vieja_se_descarta_y_se_cuenta() {
        let (_d, p) = sock();
        let f = Fake::new();
        let _g = serve(p.clone(), f.clone());
        let c = ctl(&p);
        c.call(OP_PING, None).await.unwrap();
        f.stale_first.store(true, Ordering::SeqCst);
        let h = c.call(OP_HEALTH, None).await.unwrap();
        assert_eq!(to_json(OP_HEALTH, &h)["sessions"], 100, "la respuesta correcta, no la vieja");
        assert_eq!(c.state().stale, 1);
    }

    #[tokio::test]
    async fn un_cambio_de_boot_id_se_nota_y_reset_obliga_a_saludar_de_nuevo() {
        let (_d, p) = sock();
        let f = Fake::new();
        let _g = serve(p.clone(), f.clone());
        let c = ctl(&p);
        c.call(OP_PING, None).await.unwrap();
        assert_eq!((c.state().boots_seen, f.hellos.load(Ordering::SeqCst)), (1, 1));
        c.call(OP_PING, None).await.unwrap();
        assert_eq!(f.hellos.load(Ordering::SeqCst), 1, "una conexion, un saludo");
        f.boot_id.store(888, Ordering::SeqCst);
        c.reset().await;
        c.call(OP_PING, None).await.unwrap();
        assert_eq!((c.state().boots_seen, c.state().boot_id, f.hellos.load(Ordering::SeqCst)), (2, Some(888), 2));
    }

    #[tokio::test]
    async fn los_estados_tienen_nombre() {
        // el cliente real no manda 9..16, asi que se prueba el mapeo de estado con la tabla
        assert_eq!(status_name(3), "DENIED");
        assert_eq!(status_name(2), "BADOP");
        assert_eq!(status_name(99), "UNKNOWN");
    }

    #[tokio::test]
    async fn un_guest_hostil_no_tira_al_cliente() {
        // escribe basura, tramas con CRC malo, un LEN enorme y un CBOR no canonico, y despues una respuesta buena
        let (_d, p) = sock();
        let l = tokio::net::UnixListener::bind(&p).unwrap();
        let g = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut rx = FrameRx::new();
            let mut buf = [0u8; 256];
            loop {
                let n = match s.read(&mut buf).await { Ok(0) | Err(_) => return, Ok(n) => n };
                for &b in &buf[..n] {
                    let Some(pl) = rx.push(b) else { continue };
                    let m = Msg::decode(&pl).unwrap();
                    let mut junk = vec![0x5E; 40];
                    junk.extend_from_slice(&[0x5E, 0xA7, 0xFF, 0xFF, 1, 2, 3]);
                    junk.extend(p::frame(&[0x18, 0x07]).unwrap());              // CBOR no canonico, con CRC valido
                    let mut bad = p::frame(&Msg::req(1, 0, None).encode().unwrap()).unwrap();
                    *bad.last_mut().unwrap() ^= 0xFF;
                    junk.extend(bad);
                    s.write_all(&junk).await.unwrap();
                    let out = match m.typ {
                        MsgType::Hello => {
                            let body = Value::Map(vec![(0, Value::Uint(1)), (1, Value::Text("evil".into())), (2, Value::Array(vec![])),
                                (3, Value::Array(vec![Value::Text("ro".into())])), (4, Value::Uint(1))]);
                            Msg { ver: 1, typ: MsgType::HelloAck, id: m.id, op: None, status: None, body: Some(body) }
                        }
                        _ => Msg { ver: 1, typ: MsgType::Rsp, id: m.id, op: m.op, status: Some(0), body: Some(Value::Map(vec![(0, Value::Uint(5))])) },
                    };
                    s.write_all(&p::frame(&out.encode().unwrap()).unwrap()).await.unwrap();
                }
            }
        });
        let c = ctl(&p);
        let r = c.call(OP_PING, None).await.unwrap();
        assert_eq!(r.get(0).and_then(Value::as_u64), Some(5));
        let st = c.state();
        assert!(st.rx.junk_bytes > 0 && st.rx.bad_frames > 0, "{st:?}");
        // y un cuerpo que no es del tipo esperado se vuelve null, no panico
        assert_eq!(to_json(OP_HEALTH, &Value::Text("x".into()))["ram_total"], J::Null);
        assert_eq!(to_json(OP_SESSIONS, &Value::Null)["sessions"], json!([]));
        g.abort();
    }
}
