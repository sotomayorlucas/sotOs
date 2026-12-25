//! Supervisor de la VM: ciclo de vida, snapshots y estado.
//!
//! Decisiones que vienen del modelo de amenaza (docs/management-plane.md §2):
//!
//!   * **R7 · una falla del plano de gestion no puede cambiar lo que ve el atacante.**  QEMU corre en su PROPIO grupo de
//!     procesos y sobrevive al daemon; al arrancar, el daemon READOPTA una VM que ya corre (pidfile + QMP) en vez de
//!     lanzar otra.  Un honeypot que se apaga porque se reinicio el panel de control es un tell.
//!   * **El disco es un overlay qcow2 por instancia** sobre la imagen dorada.  Habilita los snapshots (QEMU solo los
//!     hace sobre qcow2) y evita escribir en `build/images/sotfs.img`.  Si la imagen dorada CAMBIO desde que se creo
//!     el overlay, **se niega a arrancar**: un overlay sobre una base distinta es un disco inconsistente que no avisa.
//!   * **El freno de emergencia no espera a nadie**: `kill` no toma el candado de operaciones.  Si no, un snapshot
//!     colgado o un apagado esperando al invitado impedirian matar la VM.
//!   * Toda operacion, aceptada o rechazada, deja una entrada en el log de auditoria.

use crate::audit::Audit;
use crate::config::{InstancePaths, Profile};
use crate::console::Console;
use crate::ctl::Ctl;
use crate::telemetry::{export::SyslogTarget, Telemetry, TelemetryCfg};
use crate::qmp::{Qmp, QmpError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, watch, Mutex};

pub const QMP_TIMEOUT: Duration = Duration::from_secs(10);
const STATUS_TIMEOUT: Duration = Duration::from_millis(1500);
const JOB_LIMIT: Duration = Duration::from_secs(180);
/// Eventos de QMP que valen la pena en la UI.  El resto es ruido.  `JOB_STATUS_CHANGE` NO esta, a proposito: un snapshot
/// emite varios por operacion (medido en la UI: el panel se llenaba), y el resultado ya llega en el evento `op`.
const QMP_EVENTS: &[&str] = &["STOP", "RESUME", "RESET", "SHUTDOWN", "POWERDOWN", "SUSPEND", "WAKEUP", "GUEST_PANICKED", "BLOCK_IO_ERROR"];

#[derive(Debug, thiserror::Error)]
pub enum VmError {
    #[error("hay otra operacion de ciclo de vida en curso")]
    Busy,
    #[error("la VM ya esta corriendo")]
    AlreadyRunning,
    #[error("la VM no esta corriendo")]
    NotRunning,
    #[error("{0}")]
    Invalid(String),
    #[error("el snapshot {0:?} ya existe")]
    SnapshotExists(String),
    #[error("el snapshot {0:?} no existe")]
    SnapshotMissing(String),
    #[error("QMP: {0}")]
    Qmp(String),
    #[error("{0}")]
    Failed(String),
}

impl From<QmpError> for VmError {
    fn from(e: QmpError) -> Self {
        VmError::Qmp(e.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Meta {
    golden_len: u64,
    golden_mtime_ns: u128,
    boots: u64,
    /// Fase 8 · un CLON nace con el overlay de otra instancia (con sus snapshots adentro): si esto trae un tag, el PRIMER arranque restaura ese snapshot y lo borra.
    #[serde(default)]
    pending_restore: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExitInfo {
    pub code: Option<i32>,
    /// ¿Lo pidio el operador (apagado/kill) o paso solo?
    pub requested: bool,
    pub at_ms: u64,
}

pub struct Run {
    pub pid: u32,
    pub qmp: Arc<Qmp>,
    pub started_ms: u64,
    pub boot: u64,
    pub adopted: bool,
}

struct Inner {
    run: Option<Arc<Run>>,
    last_exit: Option<ExitInfo>,
    meta: Meta,
    console_task: Option<tokio::task::JoinHandle<()>>,
}

pub struct Vm {
    pub profile: Profile,
    pub paths: InstancePaths,
    pub console: Arc<Console>,
    pub audit: Arc<Audit>,
    /// El canal de control hacia mgmtd (Fase 2), si el perfil lo habilita.  Solo lectura: no hay metodos de escritura.
    pub ctl: Option<Arc<Ctl>>,
    /// La telemetria en vivo (Fase 3), si el perfil la habilita.
    pub telemetry: Option<Arc<Telemetry>>,
    events: broadcast::Sender<Value>,
    op: Mutex<()>,
    inner: Mutex<Inner>,
    stop_requested: AtomicBool,
    jobs: AtomicU64,
    exit_tx: watch::Sender<u64>,
    started: Instant,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Un tag de snapshot es un argumento de QEMU y un nombre en el archivo qcow2: se acota a lo seguro.
/// ¿Cabe una VM de `memory_mb` en el host, dejando `min_free_mb` libres?  `available_mb` es el MemAvailable del host; `pending_mb`, lo que las VM YA arrancadas todavia pueden tomar (ver `pending_for`).
/// Sin `pending_mb` la guarda mira la RAM libre de AHORA, y una VM recien lanzada todavia no la toco: lanzar tres de una vez pasaba las tres comprobaciones y entre las tres se comian el host (medido: quedaron 1,6 GiB
/// y el swap lleno con 8,2 GiB libres al principio).  Pura, para poder probar el limite sin llenar la maquina.
pub fn fits_in_host(memory_mb: u64, reserve_pct: u32, min_free_mb: u64, pending_mb: u64, available_mb: u64) -> bool {
    available_mb >= (memory_mb.saturating_mul(u64::from(reserve_pct)) / 100).saturating_add(min_free_mb).saturating_add(pending_mb)
}

/// La memoria que el daemon YA le reservo a cada VM que arranco (la misma cuenta que la guarda: `memory_mb * reserve_pct / 100`).  Lo que una VM ya ocupa esta en el MemAvailable; lo que le falta por ocupar, no.
/// Es de TODO el proceso pero se separa por carpeta de estado: las instancias de un mismo daemon se ven entre si, y las de otro estado (otro daemon, otra prueba) no.
struct Commit {
    dir: PathBuf,
    name: String,
    pid: u32,
    reserve_mb: u64,
}

static LEDGER: std::sync::Mutex<Vec<Commit>> = std::sync::Mutex::new(Vec::new());
/// Un arranque a la vez: la comprobacion de memoria y el lanzamiento de QEMU son una sola decision (si no, dos arranques simultaneos miran la misma RAM libre y pasan los dos).
static START_GATE: Mutex<()> = Mutex::const_new(());

fn ledger_register(dir: &Path, name: &str, pid: u32, reserve_mb: u64) {
    let mut l = LEDGER.lock().unwrap_or_else(|e| e.into_inner());
    l.retain(|c| c.dir != dir);
    l.push(Commit { dir: dir.to_path_buf(), name: name.to_string(), pid, reserve_mb });
}

/// VmRSS de /proc/<pid>/status en MiB.
pub fn rss_from_status(status: &str) -> Option<u64> {
    status.lines().find_map(|l| l.strip_prefix("VmRSS:")).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse::<u64>().ok()).map(|kib| kib / 1024)
}

/// Suma de lo que falta por ocupar: para cada VM, `reserva - ocupado` (sin pasar de cero).  Pura.
pub fn pending_mb(vms: &[(u64, u64)]) -> u64 {
    vms.iter().fold(0u64, |acc, (reserve, used)| acc.saturating_add(reserve.saturating_sub(*used)))
}

/// Lo que TODAS las VM vivas de este estado todavia pueden tomar (para el inventario de la flota).
pub fn pending_in_state(state: &Path) -> u64 {
    pending_for(&state.join(".inventario"))
}

/// Lo que las OTRAS VM vivas del mismo daemon todavia pueden tomar.  Las que ya no existen (o cuyo pid lo reuso otro proceso) se sacan del libro.
fn pending_for(dir: &Path) -> u64 {
    let mut l = LEDGER.lock().unwrap_or_else(|e| e.into_inner());
    l.retain(|c| process_is_ours(c.pid, &c.name));
    let vms: Vec<(u64, u64)> = l
        .iter()
        .filter(|c| c.dir != dir && c.dir.parent() == dir.parent())
        .map(|c| (c.reserve_mb, std::fs::read_to_string(format!("/proc/{}/status", c.pid)).ok().and_then(|t| rss_from_status(&t)).unwrap_or(0)))
        .collect();
    pending_mb(&vms)
}

/// MemAvailable en MiB, leido del archivo que dice `fleet.meminfo` (por omision /proc/meminfo; `None` si no se puede leer: ahi no se bloquea nada, se avisa en el registro).
pub fn host_available_mb(meminfo: &Path) -> Option<u64> {
    let t = std::fs::read_to_string(meminfo).ok()?;
    mem_available_from(&t)
}

pub fn mem_available_from(meminfo: &str) -> Option<u64> {
    meminfo.lines().find_map(|l| l.strip_prefix("MemAvailable:")).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse::<u64>().ok()).map(|kib| kib / 1024)
}

/// Snapshots como maximo (cada uno guarda el estado de la RAM de la VM).
pub const MAX_SNAPSHOTS: usize = 16;

pub fn valid_tag(t: &str) -> bool {
    !t.is_empty() && t.len() <= 64 && !t.starts_with('-') && t.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// Traduce el `status` de QMP al estado que muestra la UI.
pub fn map_state(qmp_status: &str) -> &'static str {
    match qmp_status {
        "running" => "running",
        "paused" | "prelaunch" | "save-vm" | "restore-vm" | "debug" | "suspended" | "finish-migrate" | "inmigrate" | "postmigrate" => "paused",
        "guest-panicked" => "guest-panicked",
        "internal-error" | "io-error" | "watchdog" => "error",
        "shutdown" => "shutdown",
        _ => "unknown",
    }
}

fn sys_err<E: std::fmt::Display>(ctx: &str) -> impl FnOnce(E) -> VmError + '_ {
    move |e| VmError::Failed(format!("{ctx}: {e}"))
}

impl Vm {
    pub fn new(profile: Profile, state_dir: &Path, audit: Arc<Audit>) -> Result<Arc<Vm>, VmError> {
        let paths = InstancePaths::new(state_dir, &profile.vm.name);
        profile.check_socket_paths(&paths).map_err(|e| VmError::Invalid(e.to_string()))?;
        mkdir_private(state_dir)?;
        mkdir_private(&paths.dir)?;
        let meta = std::fs::read_to_string(&paths.meta).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let (events, _) = broadcast::channel(256);
        let (exit_tx, _) = watch::channel(0u64);
        let console = Console::new(profile.console.scrollback_kib as usize, profile.console.input);
        let ctl = profile.control.enabled.then(|| Arc::new(Ctl::new(paths.control_sock.clone())));
        let telemetry = if profile.telemetry.enabled {
            let t = &profile.telemetry;
            let cfg = TelemetryCfg {
                db: paths.dir.join(&t.db),
                export_dir: paths.dir.join(&t.export_dir),
                rotate_mib: t.rotate_mib,
                export_keep: t.export_keep,
                syslog: t.syslog.as_deref().map(|s| SyslogTarget::parse(s).expect("validado en el perfil")),
                retain_events: t.retain_events,
            };
            let image = crate::telemetry::read_image_id(&profile.resolve(&profile.boot.initrd));
            Some(Telemetry::open(&profile.vm.name, &image, cfg).map_err(VmError::Failed)?)
        } else {
            None
        };
        Ok(Arc::new(Vm {
            profile,
            paths,
            console,
            audit,
            ctl,
            telemetry,
            events,
            op: Mutex::new(()),
            inner: Mutex::new(Inner { run: None, last_exit: None, meta, console_task: None }),
            stop_requested: AtomicBool::new(false),
            jobs: AtomicU64::new(1),
            exit_tx,
            started: Instant::now(),
        }))
    }

    /// El guest cambio de estado (arranco, paro, se reinicio, volvio a un snapshot): el enlace de control viejo ya no vale.
    async fn ctl_reset(&self) {
        if let Some(c) = &self.ctl {
            c.reset().await;
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.events.subscribe()
    }

    fn emit(&self, v: Value) {
        let _ = self.events.send(v);
    }

    /// Registra la operacion en la auditoria y en el stream de eventos.  Devuelve el mismo resultado que recibio.
    fn record(&self, op: &str, args: Value, r: &Result<Value, VmError>) {
        let (ok, detail) = match r {
            Ok(_) => (true, String::new()),
            Err(e) => (false, e.to_string()),
        };
        // Con una flota hay varias instancias en la misma auditoria: cada operacion dice a CUAL se refiere.
        let mut args = args;
        if let Some(o) = args.as_object_mut() {
            o.entry("instance").or_insert_with(|| json!(self.profile.vm.name));
        }
        if let Err(e) = self.audit.append(&crate::auth::current_actor(), op, args.clone(), ok, &detail) {
            tracing::error!("no se pudo auditar {op}: {e}");
        }
        self.emit(json!({"type": "op", "op": op, "ok": ok, "detail": detail, "args": args, "ts_ms": now_ms()}));
    }

    async fn running(&self) -> Result<Arc<Run>, VmError> {
        self.inner.lock().await.run.clone().ok_or(VmError::NotRunning)
    }

    // ───────────────────────────── arranque ─────────────────────────────

    pub async fn start(self: &Arc<Self>, fresh: bool) -> Result<Value, VmError> {
        let _g = self.op.try_lock().map_err(|_| VmError::Busy)?;
        let r = self.start_inner(fresh).await;
        self.record("vm.start", json!({ "fresh": fresh }), &r);
        r
    }

    async fn start_inner(self: &Arc<Self>, fresh: bool) -> Result<Value, VmError> {
        if self.inner.lock().await.run.is_some() {
            return Err(VmError::AlreadyRunning);
        }
        let p = &self.profile;
        let kernel = p.resolve(&p.boot.kernel);
        let initrd = p.resolve(&p.boot.initrd);
        let golden = p.resolve(&p.disk.image);
        for (what, f) in [("boot.kernel", &kernel), ("boot.initrd", &initrd), ("disk.image", &golden)] {
            if !f.is_file() {
                return Err(VmError::Invalid(format!("{what}: {} no existe (¿corriste `just build`?)", f.display())));
            }
        }
        // Un invitado de `memory_mb` ocupa ~la mitad en el host una vez arrancado (medido: ~2,2 GiB de 4 GiB) pero PUEDE tocar todo: se exige que quepa entero mas el margen del perfil.
        // Y se descuenta lo que las VM YA arrancadas todavia no ocuparon (una recien lanzada no toco su RAM y el MemAvailable no lo sabe).
        let gate = START_GATE.lock().await;
        let reserve_mb = u64::from(p.vm.memory_mb) * u64::from(p.fleet.reserve_pct) / 100;
        match host_available_mb(Path::new(&p.fleet.meminfo)) {
            Some(av) => {
                let pending = pending_for(&self.paths.dir);
                if !fits_in_host(u64::from(p.vm.memory_mb), p.fleet.reserve_pct, p.fleet.min_free_mb, pending, av) {
                    return Err(VmError::Invalid(format!(
                        "no hay memoria para otra VM: el invitado pide {} MiB (se reserva el {} %), el host tiene {av} MiB disponibles, las VM ya arrancadas todavia pueden tomar {pending} MiB y el margen es {} MiB (fleet.min_free_mb).  Apaga otra instancia o ajusta fleet.reserve_pct / fleet.min_free_mb.",
                        p.vm.memory_mb, p.fleet.reserve_pct, p.fleet.min_free_mb
                    )));
                }
            }
            None => tracing::warn!("no pude leer {}: no se comprueba la memoria del host", p.fleet.meminfo),
        }
        self.prepare_overlay(&golden, fresh).await?;
        for s in [&self.paths.qmp_sock, &self.paths.console_sock, &self.paths.control_sock, &self.paths.pidfile] {
            let _ = std::fs::remove_file(s); // sobras de una corrida anterior; no hay VM viva (se comprobo arriba)
        }

        let next_boot = self.inner.lock().await.meta.boots + 1;
        let args = p.qemu_args(&self.paths, next_boot).map_err(|e| VmError::Invalid(e.to_string()))?;
        let log = std::fs::OpenOptions::new().create(true).append(true).mode_0600().open(&self.paths.qemu_log).map_err(sys_err("qemu.log"))?;
        let mut cmd = tokio::process::Command::new(p.qemu_bin());
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(sys_err("qemu.log"))?)
            .stderr(log)
            // Grupo de procesos propio: un Ctrl-C al daemon no llega a QEMU, y la VM sobrevive al daemon.
            .process_group(0)
            .kill_on_drop(false);
        let mut exit_rx = self.exit_tx.subscribe();
        exit_rx.borrow_and_update();
        let child = cmd.spawn().map_err(|e| VmError::Failed(format!("no se pudo lanzar {}: {e}", p.qemu_bin())))?;
        let pid = child.id().ok_or_else(|| VmError::Failed("QEMU salio al instante".into()))?;
        ledger_register(&self.paths.dir, &p.vm.name, pid, reserve_mb);
        drop(gate);
        self.spawn_child_watcher(child, pid);

        self.stop_requested.store(false, Ordering::Relaxed);
        // Conectar QMP, o enterarse de que QEMU murio antes de abrirlo (argumentos malos, imagen bloqueada...).
        let qmp = tokio::select! {
            r = Qmp::connect(&self.paths.qmp_sock, Duration::from_secs(20)) => r,
            _ = exit_rx.changed() => {
                return Err(VmError::Failed(format!("QEMU salio antes de abrir QMP: {}", self.qemu_log_tail())));
            }
        };
        let qmp = match qmp {
            Ok(q) => q,
            Err(e) => {
                kill_pid(pid);
                return Err(VmError::Failed(format!("QMP: {e}. {}", self.qemu_log_tail())));
            }
        };

        let boot = {
            let mut i = self.inner.lock().await;
            i.meta.boots += 1;
            self.save_meta(&i.meta);
            i.meta.boots
        };
        self.console.new_boot();
        let task = tokio::spawn(self.console.clone().attach(self.paths.console_sock.clone(), Duration::from_secs(20)));
        {
            let mut i = self.inner.lock().await;
            i.run = Some(Arc::new(Run { pid, qmp: qmp.clone(), started_ms: now_ms(), boot, adopted: false }));
            i.console_task = Some(task);
            i.last_exit = None;
        }
        self.spawn_event_forwarder(&qmp);
        self.ctl_reset().await;
        if let Some(t) = &self.telemetry {
            t.attach(boot, self.paths.audit_file(boot));
        }
        self.emit(json!({"type": "state", "state": "running", "boot": boot, "ts_ms": now_ms()}));
        // Un CLON restaura el snapshot del que nacio, una sola vez.
        let pending = self.inner.lock().await.meta.pending_restore.clone();
        if let Some(tag) = pending {
            let r = self.snapshot_load_inner(&tag).await;
            self.record("snapshot.restore_on_clone", json!({"tag": tag}), &r);
            let mut i = self.inner.lock().await;
            i.meta.pending_restore = None;
            self.save_meta(&i.meta);
            r?;
        }
        Ok(self.status().await)
    }

    async fn prepare_overlay(&self, golden: &Path, fresh: bool) -> Result<(), VmError> {
        let ov = &self.paths.overlay;
        if fresh {
            let _ = std::fs::remove_file(ov);
        }
        let fp = fingerprint(golden)?;
        if ov.exists() {
            let m = self.inner.lock().await.meta.clone();
            if (m.golden_len, m.golden_mtime_ns) != fp {
                return Err(VmError::Invalid(format!(
                    "la imagen dorada {} CAMBIO desde que se creo el overlay (¿un build o un gate la reescribio?).  \
                     Un overlay sobre una base distinta es un disco inconsistente; arranca con fresh=true para recrearlo \
                     (se pierden los snapshots y el estado del disco).",
                    golden.display()
                )));
            }
            return Ok(());
        }
        let abs = golden.canonicalize().map_err(sys_err("imagen dorada"))?;
        let out = tokio::process::Command::new("qemu-img")
            .args(["create", "-q", "-f", "qcow2", "-b"])
            .arg(&abs)
            .args(["-F", "raw"])
            .arg(ov)
            .output()
            .await
            .map_err(|e| VmError::Failed(format!("no se pudo ejecutar qemu-img: {e}")))?;
        if !out.status.success() {
            return Err(VmError::Failed(format!("qemu-img create: {}", String::from_utf8_lossy(&out.stderr).trim())));
        }
        let mut i = self.inner.lock().await;
        i.meta.golden_len = fp.0;
        i.meta.golden_mtime_ns = fp.1;
        self.save_meta(&i.meta);
        Ok(())
    }

    fn save_meta(&self, m: &Meta) {
        if let Ok(t) = serde_json::to_string_pretty(m) {
            let _ = std::fs::write(&self.paths.meta, t);
        }
    }

    fn qemu_log_tail(&self) -> String {
        let t = std::fs::read_to_string(&self.paths.qemu_log).unwrap_or_default();
        let l: Vec<&str> = t.lines().rev().take(6).collect();
        l.into_iter().rev().collect::<Vec<_>>().join(" | ")
    }

    // ───────────────────── vigilancia del proceso y de QMP ─────────────────────

    fn spawn_child_watcher(self: &Arc<Self>, mut child: tokio::process::Child, pid: u32) {
        let vm = self.clone();
        tokio::spawn(async move {
            let code = child.wait().await.ok().and_then(|s| s.code());
            vm.on_exit(pid, code).await;
        });
    }

    /// Para una VM readoptada no hay `Child` que esperar: se mira /proc.
    fn spawn_pid_watcher(self: &Arc<Self>, pid: u32) {
        let vm = self.clone();
        let name = self.profile.vm.name.clone();
        tokio::spawn(async move {
            while process_is_ours(pid, &name) {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            vm.on_exit(pid, None).await;
        });
    }

    async fn on_exit(self: &Arc<Self>, pid: u32, code: Option<i32>) {
        let requested = self.stop_requested.load(Ordering::Relaxed);
        {
            let mut i = self.inner.lock().await;
            if i.run.as_ref().map(|r| r.pid) == Some(pid) {
                i.run = None;
            }
            i.last_exit = Some(ExitInfo { code, requested, at_ms: now_ms() });
            if let Some(t) = i.console_task.take() {
                t.abort();
            }
        }
        let _ = std::fs::remove_file(&self.paths.pidfile);
        self.ctl_reset().await;
        if let Some(t) = &self.telemetry {
            t.detach();                       // termina de leer lo que QEMU alcanzo a escribir y se va
        }
        let detail = format!("pid {pid}, codigo {code:?}, {}", if requested { "pedido por el operador" } else { "no lo pidio el operador" });
        let _ = self.audit.append("local", "vm.exited", json!({"pid": pid, "code": code, "requested": requested}), true, &detail);
        self.emit(json!({"type": "state", "state": "stopped", "code": code, "requested": requested, "ts_ms": now_ms()}));
        self.exit_tx.send_modify(|v| *v += 1);
    }

    fn spawn_event_forwarder(self: &Arc<Self>, qmp: &Arc<Qmp>) {
        let mut rx = qmp.subscribe();
        let vm = self.clone();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let name = ev.get("event").and_then(Value::as_str).unwrap_or("");
                        if QMP_EVENTS.contains(&name) {
                            vm.emit(json!({"type": "qmp", "event": name, "data": ev.get("data").cloned().unwrap_or(Value::Null), "ts_ms": now_ms()}));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    /// Si hay una VM de esta instancia que sobrevivio a un reinicio del daemon, la readopta.  Devuelve si adopto.
    pub async fn adopt(self: &Arc<Self>) -> bool {
        let pid = match std::fs::read_to_string(&self.paths.pidfile).ok().and_then(|t| t.trim().parse::<u32>().ok()) {
            Some(p) => p,
            None => return false,
        };
        if !process_is_ours(pid, &self.profile.vm.name) {
            return false;
        }
        let qmp = match Qmp::connect(&self.paths.qmp_sock, Duration::from_secs(3)).await {
            Ok(q) => q,
            Err(e) => {
                tracing::warn!("hay un QEMU vivo (pid {pid}) pero QMP no contesta: {e}");
                return false;
            }
        };
        ledger_register(&self.paths.dir, &self.profile.vm.name, pid, u64::from(self.profile.vm.memory_mb) * u64::from(self.profile.fleet.reserve_pct) / 100);
        let started_ms = std::fs::metadata(&self.paths.pidfile).and_then(|m| m.modified()).ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64).unwrap_or_else(now_ms);
        let task = tokio::spawn(self.console.clone().attach(self.paths.console_sock.clone(), Duration::from_secs(5)));
        let boot = {
            let mut i = self.inner.lock().await;
            i.run = Some(Arc::new(Run { pid, qmp: qmp.clone(), started_ms, boot: i.meta.boots, adopted: true }));
            i.console_task = Some(task);
            i.meta.boots
        };
        self.spawn_pid_watcher(pid);
        self.spawn_event_forwarder(&qmp);
        self.ctl_reset().await;
        if let Some(t) = &self.telemetry {
            t.attach(boot, self.paths.audit_file(boot));      // retoma desde el desplazamiento confirmado: nada se pierde ni se repite
        }
        let _ = self.audit.append("local", "vm.adopt", json!({"pid": pid, "boot": boot}), true, "VM que sobrevivio al daemon");
        self.emit(json!({"type": "state", "state": "running", "adopted": true, "boot": boot, "ts_ms": now_ms()}));
        true
    }

    // ───────────────────────────── estado ─────────────────────────────

    pub async fn status(&self) -> Value {
        let (run, last_exit) = {
            let i = self.inner.lock().await;
            (i.run.clone(), i.last_exit.clone())
        };
        let (state, qmp_status): (String, Option<String>) = match &run {
            None => {
                let crashed = last_exit.as_ref().map(|e| !e.requested && e.code != Some(0)).unwrap_or(false);
                ((if crashed { "crashed" } else { "stopped" }).into(), None)
            }
            Some(r) => match r.qmp.execute("query-status", None, STATUS_TIMEOUT).await {
                Ok(v) => {
                    let s = v.get("status").and_then(Value::as_str).unwrap_or("").to_string();
                    (map_state(&s).into(), Some(s))
                }
                Err(_) => ("unresponsive".into(), None),
            },
        };
        let (aseq, ahead) = self.audit.head();
        json!({
            "name": self.profile.vm.name,
            "state": state,
            "qmp_status": qmp_status,
            "pid": run.as_ref().map(|r| r.pid),
            "boot": run.as_ref().map(|r| r.boot),
            "adopted": run.as_ref().map(|r| r.adopted).unwrap_or(false),
            "uptime_s": run.as_ref().map(|r| now_ms().saturating_sub(r.started_ms) / 1000),
            "last_exit": last_exit,
            "console": {
                "connected": self.console.connected(),
                "input_enabled": self.console.input_enabled(),
                "bytes": self.console.total_bytes(),
            },
            "profile": {
                "memory_mb": self.profile.vm.memory_mb,
                "cpus": self.profile.vm.cpus,
                "accel": self.profile.vm.accel,
                "cpu": self.profile.vm.cpu,
                "audit_serial": format!("{:?}", self.profile.serial.audit).to_lowercase(),
                "forwards": self.profile.net.forward.iter()
                    .map(|f| format!("{}:{}->{}", f.host_addr, f.host_port, f.guest_port)).collect::<Vec<_>>(),
            },
            "control": self.ctl.as_ref().map(|c| c.status_json()),
            "telemetry": self.telemetry.is_some(),
            "audit": { "seq": aseq, "head": ahead },
            "daemon_uptime_s": self.started.elapsed().as_secs(),
        })
    }

    // ───────────────────────────── operaciones ─────────────────────────────

    async fn simple(&self, op: &str, qmp_cmd: &str) -> Result<Value, VmError> {
        let _g = self.op.try_lock().map_err(|_| VmError::Busy)?;
        let r = async {
            let run = self.running().await?;
            run.qmp.execute(qmp_cmd, None, QMP_TIMEOUT).await?;
            Ok(self.status().await)
        }
        .await;
        self.record(op, json!({}), &r);
        r
    }

    pub async fn pause(&self) -> Result<Value, VmError> {
        self.simple("vm.pause", "stop").await
    }
    pub async fn resume(&self) -> Result<Value, VmError> {
        self.simple("vm.resume", "cont").await
    }
    pub async fn reset(&self) -> Result<Value, VmError> {
        let r = self.simple("vm.reset", "system_reset").await;
        if r.is_ok() {
            self.ctl_reset().await;
        }
        r
    }

    /// Apagado ACPI.  Si el invitado no lo atiende en `wait`, NO se fuerza: se informa y el operador decide `kill`.
    pub async fn poweroff(self: &Arc<Self>, wait: Duration) -> Result<Value, VmError> {
        let _g = self.op.try_lock().map_err(|_| VmError::Busy)?;
        let r = async {
            let run = self.running().await?;
            self.stop_requested.store(true, Ordering::Relaxed);
            if let Err(e) = run.qmp.execute("system_powerdown", None, QMP_TIMEOUT).await {
                self.stop_requested.store(false, Ordering::Relaxed);
                return Err(e.into());
            }
            let end = Instant::now() + wait;
            while Instant::now() < end {
                if self.inner.lock().await.run.is_none() {
                    return Ok(json!({"stopped": true}));
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            self.stop_requested.store(false, Ordering::Relaxed); // el invitado siguio vivo: no fue un apagado
            Ok(json!({"stopped": false, "note": "el invitado no atendio el apagado ACPI; usa kill si hace falta"}))
        }
        .await;
        self.record("vm.poweroff", json!({"wait_s": wait.as_secs()}), &r);
        r
    }

    /// SIGKILL a QEMU.  No toma el candado de operaciones: es el freno de emergencia.
    pub async fn kill(&self) -> Result<Value, VmError> {
        let r = async {
            let run = self.running().await?;
            self.stop_requested.store(true, Ordering::Relaxed);
            kill_pid(run.pid);
            for _ in 0..50 {
                if self.inner.lock().await.run.is_none() {
                    return Ok(json!({"stopped": true}));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(VmError::Failed("QEMU no salio tras SIGKILL en 5 s".into()))
        }
        .await;
        self.record("vm.kill", json!({}), &r);
        r
    }

    // ───────────────────────────── snapshots ─────────────────────────────

    pub async fn snapshots(&self) -> Result<Value, VmError> {
        let list = match self.inner.lock().await.run.clone() {
            Some(run) => {
                let nodes = run.qmp.execute("query-named-block-nodes", None, QMP_TIMEOUT).await?;
                nodes.as_array().and_then(|a| a.iter().find(|n| n["node-name"] == "disk0"))
                    .and_then(|n| n["image"]["snapshots"].as_array().cloned()).unwrap_or_default()
            }
            None => {
                if !self.paths.overlay.exists() {
                    return Ok(json!([]));
                }
                let out = tokio::process::Command::new("qemu-img")
                    .args(["info", "--output=json", "--force-share"])
                    .arg(&self.paths.overlay)
                    .output()
                    .await
                    .map_err(sys_err("qemu-img info"))?;
                let v: Value = serde_json::from_slice(&out.stdout).map_err(sys_err("qemu-img info"))?;
                v["snapshots"].as_array().cloned().unwrap_or_default()
            }
        };
        Ok(Value::Array(
            list.iter()
                .map(|s| {
                    json!({
                        "tag": s["name"], "id": s["id"],
                        "vm_state_bytes": s["vm-state-size"],
                        "created_ms": s["date-sec"].as_u64().unwrap_or(0) * 1000 + s["date-nsec"].as_u64().unwrap_or(0) / 1_000_000,
                    })
                })
                .collect(),
        ))
    }

    pub async fn snapshot_save(&self, tag: &str) -> Result<Value, VmError> {
        let _g = self.op.try_lock().map_err(|_| VmError::Busy)?;
        let r = async {
            if !valid_tag(tag) {
                return Err(VmError::Invalid("tag invalido: letras, digitos, '_', '.', '-' (hasta 64, sin '-' inicial)".into()));
            }
            let run = self.running().await?;
            let existing = self.snapshots().await?;
            if existing.as_array().map(|a| a.iter().any(|s| s["tag"] == tag)).unwrap_or(false) {
                return Err(VmError::SnapshotExists(tag.into()));
            }
            // cada snapshot guarda la RAM de la VM (GiB): sin tope, un operador llena el disco del host (revision independiente)
            if existing.as_array().map(|a| a.len()).unwrap_or(0) >= MAX_SNAPSHOTS {
                return Err(VmError::Invalid(format!("hay {MAX_SNAPSHOTS} snapshots (el tope): borra alguno antes de guardar otro")));
            }
            self.job(&run.qmp, "snapshot-save", json!({"tag": tag, "vmstate": "disk0", "devices": ["disk0"]})).await?;
            Ok(json!({"tag": tag}))
        }
        .await;
        self.record("snapshot.save", json!({"tag": tag}), &r);
        r
    }

    pub async fn snapshot_load(&self, tag: &str) -> Result<Value, VmError> {
        let _g = self.op.try_lock().map_err(|_| VmError::Busy)?;
        let r = self.snapshot_load_inner(tag).await;
        self.record("snapshot.load", json!({"tag": tag}), &r);
        r
    }

    /// Sin el candado de operaciones ni el registro: lo usa `start` (que ya tiene el candado) para restaurar el snapshot de un clon.
    async fn snapshot_load_inner(&self, tag: &str) -> Result<Value, VmError> {
        if !valid_tag(tag) {
            return Err(VmError::Invalid("tag invalido".into()));
        }
        let run = self.running().await?;
        if !self.snapshots().await?.as_array().map(|a| a.iter().any(|s| s["tag"] == tag)).unwrap_or(false) {
            return Err(VmError::SnapshotMissing(tag.into()));
        }
        self.job(&run.qmp, "snapshot-load", json!({"tag": tag, "vmstate": "disk0", "devices": ["disk0"]})).await?;
        // El invitado volvio a un instante anterior: lo que muestra el scrollback ya no es su pantalla.
        self.console.note(&format!("--- snapshot {tag:?} restaurado: la pantalla se redibuja con la proxima tecla ---"));
        self.ctl_reset().await;          // mgmtd volvio a su estado de ese instante: hay que saludarlo de nuevo
        Ok(self.status().await)
    }

    pub async fn snapshot_delete(&self, tag: &str) -> Result<Value, VmError> {
        let _g = self.op.try_lock().map_err(|_| VmError::Busy)?;
        let r = async {
            if !valid_tag(tag) {
                return Err(VmError::Invalid("tag invalido".into()));
            }
            let run = self.running().await?;
            if !self.snapshots().await?.as_array().map(|a| a.iter().any(|s| s["tag"] == tag)).unwrap_or(false) {
                return Err(VmError::SnapshotMissing(tag.into()));
            }
            self.job(&run.qmp, "snapshot-delete", json!({"tag": tag, "devices": ["disk0"]})).await?;
            Ok(json!({"tag": tag}))
        }
        .await;
        self.record("snapshot.delete", json!({"tag": tag}), &r);
        r
    }

    /// Los snapshots de QMP son TRABAJOS: se lanza, se sondea y se descarta.
    async fn job(&self, qmp: &Qmp, cmd: &str, mut args: Value) -> Result<(), VmError> {
        let id = format!("sot-{}", self.jobs.fetch_add(1, Ordering::Relaxed));
        args["job-id"] = json!(id);
        qmp.execute(cmd, Some(args), QMP_TIMEOUT).await?;
        let end = Instant::now() + JOB_LIMIT;
        loop {
            let jobs = qmp.execute("query-jobs", None, QMP_TIMEOUT).await?;
            match jobs.as_array().and_then(|a| a.iter().find(|j| j["id"] == id.as_str())) {
                None => return Ok(()),
                Some(j) if matches!(j["status"].as_str(), Some("concluded") | Some("null")) => {
                    let err = j.get("error").and_then(Value::as_str).map(str::to_owned);
                    let _ = qmp.execute("job-dismiss", Some(json!({"id": id})), QMP_TIMEOUT).await;
                    return match err {
                        Some(e) => Err(VmError::Qmp(e)),
                        None => Ok(()),
                    };
                }
                Some(_) => {}
            }
            if Instant::now() > end {
                return Err(VmError::Failed(format!("{cmd}: el trabajo {id} no termino en {JOB_LIMIT:?}")));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

// ───────────────────────────── utilidades ─────────────────────────────

trait Mode0600 {
    fn mode_0600(&mut self) -> &mut Self;
}
impl Mode0600 for std::fs::OpenOptions {
    fn mode_0600(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(0o600)
    }
}

fn mkdir_private(p: &Path) -> Result<(), VmError> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p).map_err(sys_err(&p.display().to_string()))?;
    // si ya existia con otros permisos, se aprieta: el socket de QMP vive aca adentro
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).map_err(sys_err(&p.display().to_string()))
}

fn fingerprint(p: &Path) -> Result<(u64, u128), VmError> {
    let m = std::fs::metadata(p).map_err(sys_err("imagen dorada"))?;
    let t = m.modified().map_err(sys_err("imagen dorada"))?.duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    Ok((m.len(), t))
}

fn kill_pid(pid: u32) {
    // SAFETY: kill(2) con un pid y una señal; no toca memoria.
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }
}

/// ¿El proceso `pid` es el QEMU de ESTA instancia?  Se comprueba la linea de comandos, no solo que el pid exista:
/// un pid puede reciclarse, y no queremos matar ni adoptar un proceso ajeno.
pub fn process_is_ours(pid: u32, name: &str) -> bool {
    std::fs::read(PathBuf::from(format!("/proc/{pid}/cmdline")))
        .map(|b| String::from_utf8_lossy(&b).contains(&format!("process=sothostd-{name}")))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_validos_e_invalidos() {
        for ok in ["a", "t1", "pre-demo", "v1.2_rc", &"a".repeat(64)] {
            assert!(valid_tag(ok), "{ok}");
        }
        for mal in ["", "-x", "a b", "a/b", "a,b", "a\nb", "ñ", &"a".repeat(65), "a=b"] {
            assert!(!valid_tag(mal), "{mal:?} deberia rechazarse");
        }
    }

    #[test]
    fn el_estado_de_qmp_se_traduce() {
        assert_eq!(map_state("running"), "running");
        assert_eq!(map_state("paused"), "paused");
        assert_eq!(map_state("prelaunch"), "paused");
        assert_eq!(map_state("guest-panicked"), "guest-panicked");
        assert_eq!(map_state("io-error"), "error");
        assert_eq!(map_state("algo-nuevo"), "unknown", "un estado que no conocemos no se disfraza de otro");
    }

    #[test]
    fn un_pid_ajeno_o_inexistente_no_es_nuestro() {
        assert!(!process_is_ours(1, "lab-01"));
        assert!(!process_is_ours(4_000_000, "lab-01"));
        assert!(!process_is_ours(std::process::id(), "lab-01"), "este mismo proceso no es el QEMU");
    }
}

#[cfg(test)]
mod mem_tests {
    use super::*;

    #[test]
    fn cabe_si_lo_reservado_mas_el_margen_entra_en_lo_disponible() {
        assert!(fits_in_host(4096, 100, 1024, 0, 5120), "justo");
        assert!(!fits_in_host(4096, 100, 1024, 0, 5119), "un MiB menos");
        assert!(fits_in_host(4096, 55, 1024, 0, 2252 + 1024), "con el 55 % medido de una maquina de 15 GiB");
        assert!(!fits_in_host(4096, 55, 1024, 0, 2252 + 1023));
        assert!(!fits_in_host(u64::MAX, 100, u64::MAX, 0, 1), "sin desbordar ni dar la vuelta");
        assert!(!fits_in_host(1, 100, 0, u64::MAX, 1) && !fits_in_host(u64::MAX, 100, u64::MAX, u64::MAX, u64::MAX - 1), "la memoria pendiente tampoco desborda");
    }

    #[test]
    fn lo_que_las_vm_ya_arrancadas_todavia_pueden_tomar_se_descuenta() {
        // el caso medido: 8194 MiB libres, VM de 4096 con el margen de 1024.  Una sola cabe; tres lanzadas de una vez NO deben caber, aunque la RAM libre de AHORA no haya cambiado.
        assert!(fits_in_host(4096, 100, 1024, 0, 8194), "la primera");
        assert!(!fits_in_host(4096, 100, 1024, pending_mb(&[(4096, 0)]), 8194), "la segunda, con la primera recien lanzada (no toco su RAM)");
        // con la medicion real del 60 %: dos entran, la tercera no
        let r = 4096 * 60 / 100;
        assert!(fits_in_host(4096, 60, 1024, pending_mb(&[(r, 0)]), 8194), "la segunda");
        assert!(!fits_in_host(4096, 60, 1024, pending_mb(&[(r, 0), (r, 0)]), 8194), "la tercera");
        // cuando la primera ya ocupo lo que se esperaba, deja de contar como pendiente (su RAM ya esta restada del MemAvailable)
        assert_eq!(pending_mb(&[(r, r), (r, r + 500)]), 0);
        assert_eq!(pending_mb(&[(r, r - 300), (r, 0)]), 300 + r);
        assert_eq!(pending_mb(&[]), 0);
    }

    #[test]
    fn vmrss_se_lee_en_mib() {
        assert_eq!(rss_from_status("Name:\tqemu\nVmPeak:\t 9999 kB\nVmRSS:\t 2214400 kB\nThreads:\t5\n"), Some(2214400 / 1024));
        assert_eq!(rss_from_status("Name:\tqemu\n"), None);
        assert_eq!(rss_from_status("VmRSS: nada kB\n"), None);
    }

    #[test]
    fn meminfo_se_lee_en_mib() {
        let t = "MemTotal:       15414064 kB\nMemFree:         4221532 kB\nMemAvailable:    9795584 kB\nBuffers: 1 kB\n";
        assert_eq!(mem_available_from(t), Some(9795584 / 1024));
        assert_eq!(mem_available_from("MemTotal: 1 kB\n"), None);
        assert_eq!(mem_available_from(""), None);
    }
}
