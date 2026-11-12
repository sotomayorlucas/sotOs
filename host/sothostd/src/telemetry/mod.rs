//! Telemetria en vivo (Fase 3): del NDJSON que sottrace escribe por COM2 a un registro del host sellado, persistido, exportado y servido en vivo.
//!
//! ```text
//!  guest sottrace ──COM2──> QEMU ──> audit-<boot>.ndjson ──(tail, desplazamiento en la base)──> ingest ──> SQLite (WAL) ──┬─> exportador: NDJSON rotado (+ syslog)
//!                                                                                                                        ├─> API de consulta
//!                                                                                                                        └─> WebSocket en vivo (despues del commit)
//! ```
//!
//! Reglas que este modulo hace cumplir:
//!   * **El reloj del host es la verdad** (R5): cada evento lleva `received_ms` (cuando el host lo vio) y `time` (cuando paso, estimado con las anclas del TSC);
//!     el `unmapped.tsc` del invitado se conserva aparte, como dato, no como verdad.
//!   * **Nada se pierde ni se repite**: el desplazamiento del archivo se confirma en la MISMA transaccion que los eventos que produjo.
//!   * **Nada se arregla en silencio** (R6): una linea que no cumple el contrato se descarta con su razon, y todo descarte (del invitado, del canal, del host) es
//!     una metrica.
//!   * **Se publica DESPUES de confirmar**: lo que ve la UI ya esta en la base y en el archivo de exportacion, con el mismo `seq` y el mismo `metadata.uid`.

pub mod export;
pub mod ingest;
pub mod store;
pub mod tail;

use export::{ExportCfg, ExportStats, SyslogTarget};
use ingest::{parse_line, stamp, ClockFit, Sotos};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store::{Batch, Filter, Row, Store};
use tail::{Follower, Item};
use tokio::sync::{broadcast, watch, Notify};

#[derive(Debug, Clone)]
pub struct TelemetryCfg {
    pub db: PathBuf,
    pub export_dir: PathBuf,
    pub rotate_mib: u64,
    pub export_keep: usize,
    pub syslog: Option<SyslogTarget>,
    /// 0 = sin limite.  Si no, la base conserva los `retain_events` mas nuevos.
    pub retain_events: u64,
}

/// Lo que se publica en vivo: el registro sellado y lo minimo para filtrar sin parsearlo de nuevo.
#[derive(Debug, Clone)]
pub struct LiveEvent {
    pub seq: u64,
    pub boot: u64,
    pub uid: u64,
    pub sot_kind: u32,
    pub os: u32,
    pub conn_id: u32,
    pub raw: String,
}

#[derive(Default)]
pub struct IngestStats {
    pub lines: AtomicU64,
    pub accepted: AtomicU64,
    pub rejected: AtomicU64,
    pub last_event_ms: AtomicU64,
    pub lag_bytes: AtomicU64,
    pub boot: AtomicU64,
    pub offset: AtomicU64,
    pub fit_points: AtomicU64,
    pub fit_ready: AtomicBool,
    pub live_chunks: AtomicU64,
    pub catchup_chunks: AtomicU64,
    pub db_errors: AtomicU64,
}

struct TailHandle {
    stop: Arc<AtomicBool>,
}

pub struct Telemetry {
    pub instance: String,
    hostname: String,
    image: String,
    store: Arc<Store>,
    db_path: PathBuf,
    live: broadcast::Sender<Arc<LiveEvent>>,
    kick: Arc<Notify>,
    pub ingest: Arc<IngestStats>,
    pub export: Arc<ExportStats>,
    export_stop: watch::Sender<bool>,
    tail: Mutex<Option<TailHandle>>,
    retain: u64,
    export_dir: PathBuf,
    /// El exportador se lanza una sola vez (`ensure_exporter`): la config espera aca hasta entonces.
    export_pending: Mutex<Option<(ExportCfg, watch::Receiver<bool>)>>,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// `short=<commit>` de `build/images/PROVENANCE`, o "unknown".
pub fn read_image_id(initrd: &Path) -> String {
    initrd
        .parent()
        .and_then(|d| std::fs::read_to_string(d.join("PROVENANCE")).ok())
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("short=").map(|s| s.trim().to_owned())))
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)))
        .unwrap_or_else(|| "unknown".into())
}

impl Telemetry {
    /// Abre la base (sincrono: no hace falta un runtime).  El exportador lo lanza `ensure_exporter` y la lectura de cada arranque, `attach`.
    pub fn open(instance: &str, image: &str, cfg: TelemetryCfg) -> Result<Arc<Telemetry>, String> {
        let store = Arc::new(Store::open(&cfg.db).map_err(|e| format!("no se pudo abrir {}: {e}", cfg.db.display()))?);
        let (live, _) = broadcast::channel(4096);
        let kick = Arc::new(Notify::new());
        let (export_stop, stop_rx) = watch::channel(false);
        let export = Arc::new(ExportStats::default());
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_owned()).unwrap_or_else(|_| "localhost".into());
        let t = Arc::new(Telemetry {
            instance: instance.to_owned(),
            hostname: hostname.clone(),
            image: image.to_owned(),
            store,
            db_path: cfg.db.clone(),
            live,
            kick,
            ingest: Arc::new(IngestStats::default()),
            export,
            export_stop,
            tail: Mutex::new(None),
            retain: cfg.retain_events,
            export_dir: cfg.export_dir.clone(),
            export_pending: Mutex::new(Some((
                ExportCfg { dir: cfg.export_dir, rotate_bytes: cfg.rotate_mib.max(1) * 1024 * 1024, keep: cfg.export_keep, syslog: cfg.syslog, hostname },
                stop_rx,
            ))),
        });
        Ok(t)
    }

    /// Lanza el exportador si todavia no corre (idempotente).  Necesita un runtime de tokio.
    pub fn ensure_exporter(self: &Arc<Self>) {
        if let Some((ecfg, stop_rx)) = self.export_pending.lock().unwrap().take() {
            tokio::spawn(export::run(self.store.clone(), self.instance.clone(), ecfg, self.kick.clone(), self.export.clone(), stop_rx));
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<LiveEvent>> {
        self.live.subscribe()
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn export_dir(&self) -> &Path {
        &self.export_dir
    }

    /// Empieza a seguir el archivo de auditoria de un arranque.  El arranque anterior termina de leer lo que le quede y se va.
    pub fn attach(self: &Arc<Self>, boot: u64, path: PathBuf) {
        self.ensure_exporter();
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(old) = self.tail.lock().unwrap().replace(TailHandle { stop: stop.clone() }) {
            old.stop.store(true, Ordering::SeqCst);
        }
        let me = self.clone();
        tokio::spawn(async move { me.ingest_loop(boot, path, stop).await });
    }

    /// Deja de seguir (la VM paro): termina de leer lo que haya y se va.
    pub fn detach(&self) {
        if let Some(old) = self.tail.lock().unwrap().take() {
            old.stop.store(true, Ordering::SeqCst);
        }
    }

    pub fn shutdown(&self) {
        self.detach();
        let _ = self.export_stop.send(true);
    }

    async fn blocking<T: Send + 'static>(&self, f: impl FnOnce(Arc<Store>) -> T + Send + 'static) -> T {
        let s = self.store.clone();
        tokio::task::spawn_blocking(move || f(s)).await.expect("hilo de base")
    }

    async fn ingest_loop(self: Arc<Self>, boot: u64, path: PathBuf, stop: Arc<AtomicBool>) {
        let inst = self.instance.clone();
        let path_s = path.to_string_lossy().into_owned();
        let st = &self.ingest;
        st.boot.store(boot, Ordering::Relaxed);
        // retomar: el desplazamiento CONFIRMADO de este arranque (si el archivo es el mismo), las anclas ya vistas y la numeracion
        let (off0, anchors, max_seq) = {
            let i = inst.clone();
            let ps = path_s.clone();
            self.blocking(move |s| {
                let off = match s.ingest_offset(&i, boot) { Ok(Some((p, o))) if p == ps => o, _ => 0 };
                (off, s.anchors(&i, boot, 64).unwrap_or_default(), s.max_seq(&i).unwrap_or(0))
            })
            .await
        };
        let mut fit = ClockFit::new();
        for (tsc, ms) in anchors {
            fit.add(tsc, ms);
        }
        let mut next_seq = max_seq + 1;
        let mut committed_off = off0;
        let mut fol = Follower::new(&path, off0);
        let mut batches = 0u64;
        loop {
            let poll = match fol.poll(Duration::from_secs(3)).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!("telemetria: no se pudo leer {}: {e}", path.display());
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            };
            let received = now_ms();
            let live = poll.eof && poll.fresh;
            st.lag_bytes.store(poll.len.saturating_sub(poll.consumed_to), Ordering::Relaxed);
            let mut b = Batch::default();
            let mut seq = next_seq;
            let mut f2 = fit.clone();
            let mut lost_guest = 0u64;
            let mut rej_counts: std::collections::BTreeMap<&'static str, u64> = Default::default();
            let mut lives: Vec<LiveEvent> = Vec::new();
            for item in &poll.items {
                let bytes = match item {
                    Item::TooLong => {
                        b.rejects.push(store::Reject { boot, received_ms: received, reason: "too_long".into(), sample: vec![] });
                        *rej_counts.entry("rejected_too_long").or_default() += 1;
                        continue;
                    }
                    Item::Line(l) => l,
                };
                match parse_line(bytes) {
                    Err(r) => {
                        b.rejects.push(store::Reject { boot, received_ms: received, reason: r.detail(), sample: bytes.iter().take(256).copied().collect() });
                        *rej_counts.entry(match r.code() { "not_json" => "rejected_not_json", "not_utf8" => "rejected_not_utf8", "too_long" => "rejected_too_long", "host_field" => "rejected_host_field", "bad_shape" => "rejected_bad_shape", _ => "rejected_bad_field" }).or_default() += 1;
                    }
                    Ok(p) => {
                        let text = std::str::from_utf8(bytes).expect("parse_line ya valido el UTF-8");
                        // la hora: el ajuste del TSC si existe (vale tambien para lo que se lee en una recuperacion), si no, la de recepcion
                        let (time, src) = match f2.estimate(p.tsc) {
                            Some(t) => (t, "tsc-fit"),
                            None => (received, "receive"),
                        };
                        if p.is_anchor && live {
                            // un ancla leida EN VIVO es un par (tsc, hora del host) con latencia de ms; la de una recuperacion tiene minutos de atraso y no sirve
                            f2.add(p.tsc, received);
                            b.anchors.push((boot, p.tsc, received));
                        }
                        let raw = stamp(text, time, &Sotos { instance: &inst, boot, seq, received_ms: received, time_source: src, image: &self.image });
                        if let Some((n, _)) = p.lost {
                            lost_guest += n;
                        }
                        lives.push(LiveEvent { seq, boot, uid: p.uid, sot_kind: p.sot_kind, os: p.os, conn_id: p.conn_id, raw: raw.clone() });
                        b.rows.push(Row {
                            seq, boot, uid: p.uid, parent_uid: p.parent_uid, sot_kind: p.sot_kind, class_uid: p.class_uid, activity_id: p.activity_id,
                            severity: p.severity, os: p.os, conn_id: p.conn_id, pid: p.pid, tsc: p.tsc, received_ms: received, time_ms: time,
                            time_source: src.into(), live, raw,
                        });
                        seq += 1;
                    }
                }
            }
            let n_items = poll.items.len() as u64;
            b.counters.push(("lines", n_items));
            b.counters.push(("accepted", b.rows.len() as u64));
            b.counters.push(("guest_lost_events", lost_guest));
            for (k, v) in &rej_counts {
                b.counters.push((k, *v));
            }
            if poll.truncated {
                b.counters.push(("file_truncations", 1));
            }
            let changed = n_items > 0 || poll.truncated || poll.consumed_to != committed_off;
            if changed {
                b.offset = Some((boot, path_s.clone(), poll.consumed_to));
                let nrows = b.rows.len();
                let nrej = b.rejects.len();
                let inst2 = inst.clone();
                let r = self.blocking(move |s| s.commit(&inst2, &b)).await;
                match r {
                    Ok(_) => {
                        next_seq = seq;
                        fit = f2;
                        committed_off = poll.consumed_to;
                        st.lines.fetch_add(n_items, Ordering::Relaxed);
                        st.accepted.fetch_add(nrows as u64, Ordering::Relaxed);
                        st.rejected.fetch_add(nrej as u64, Ordering::Relaxed);
                        st.offset.store(committed_off, Ordering::Relaxed);
                        st.fit_points.store(fit.len() as u64, Ordering::Relaxed);
                        st.fit_ready.store(fit.is_ready(), Ordering::Relaxed);
                        (if live { &st.live_chunks } else { &st.catchup_chunks }).fetch_add(1, Ordering::Relaxed);
                        if nrows > 0 {
                            st.last_event_ms.store(received, Ordering::Relaxed);
                            for e in lives {
                                let _ = self.live.send(Arc::new(e));            // sin suscriptores no es un error
                            }
                            self.kick.notify_one();
                        }
                        batches += 1;
                        if self.retain > 0 && batches % 200 == 0 {
                            let (i, keep) = (inst.clone(), self.retain);
                            let _ = self.blocking(move |s| s.prune(&i, keep)).await;
                        }
                    }
                    Err(e) => {
                        // NO se avanza nada: ni la numeracion, ni el ajuste, ni el desplazamiento.  Se relee del ultimo confirmado.
                        st.db_errors.fetch_add(1, Ordering::Relaxed);
                        tracing::error!("telemetria: no se pudo confirmar el lote: {e}");
                        fol = Follower::new(&path, committed_off);
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                }
            }
            if stop.load(Ordering::SeqCst) && poll.eof && poll.items.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(if n_items > 0 { 15 } else { 80 })).await;
        }
    }

    // ───────────────────────────── consultas ─────────────────────────────

    pub async fn query(&self, f: Filter) -> Result<Vec<(u64, String)>, String> {
        let inst = self.instance.clone();
        self.blocking(move |s| s.query(&inst, &f)).await.map_err(|e| e.to_string())
    }

    pub async fn max_seq(&self) -> u64 {
        let inst = self.instance.clone();
        self.blocking(move |s| s.max_seq(&inst).unwrap_or(0)).await
    }

    /// Todo lo medible del pipe, en un solo objeto (R6: nada se pierde sin que se pueda ver).
    pub async fn stats_json(&self) -> Value {
        let (inst, db) = (self.instance.clone(), self.db_path.clone());
        let db_stats = self.blocking(move |s| s.stats(&inst, &db)).await;
        let inst = self.instance.clone();
        let rejects = self.blocking(move |s| s.recent_rejects(&inst, 5).unwrap_or_default()).await;
        let c = |name: &str| -> u64 {
            db_stats.as_ref().ok().and_then(|s| s.counters.iter().find(|(n, _)| n == name).map(|(_, v)| *v)).unwrap_or(0)
        };
        let i = &self.ingest;
        let e = &self.export;
        let rejected_total: u64 = db_stats.as_ref().map(|s| s.counters.iter().filter(|(n, _)| n.starts_with("rejected_")).map(|(_, v)| v).sum()).unwrap_or(0);
        json!({
            "instance": self.instance,
            "image": self.image,
            "boot": i.boot.load(Ordering::Relaxed),
            "store": db_stats.as_ref().ok().map(|s| json!({
                "events": s.events, "max_seq": s.max_seq, "db_bytes": s.db_bytes,
                "by_kind": s.by_kind.iter().map(|(k, n)| json!({"sot_kind": k, "n": n})).collect::<Vec<_>>(),
                "by_personality": s.by_os.iter().map(|(o, n)| json!({"os_type_id": o, "n": n})).collect::<Vec<_>>(),
            })),
            "loss": {
                "guest_lost_events": c("guest_lost_events"),
                "rejected_lines": rejected_total,
                "rejected_by_reason": db_stats.as_ref().map(|s| s.counters.iter().filter(|(n, _)| n.starts_with("rejected_")).map(|(n, v)| (n.clone(), json!(v))).collect::<serde_json::Map<_, _>>()).unwrap_or_default(),
                "duplicates": c("duplicates"),
                "file_truncations": c("file_truncations"),
                "db_errors": i.db_errors.load(Ordering::Relaxed),
                "note": "guest_lost_events = lo que el anillo de sottrace del invitado descarto (avisos «Events Lost» del canal); rejected_lines = lineas que llegaron y no cumplen el contrato",
            },
            "ingest": {
                "lines": c("lines"), "accepted": c("accepted"),
                "offset": i.offset.load(Ordering::Relaxed), "lag_bytes": i.lag_bytes.load(Ordering::Relaxed),
                "last_event_ms": i.last_event_ms.load(Ordering::Relaxed),
                "live_chunks": i.live_chunks.load(Ordering::Relaxed), "catchup_chunks": i.catchup_chunks.load(Ordering::Relaxed),
            },
            "clock": { "fit_ready": i.fit_ready.load(Ordering::Relaxed), "anchors_in_fit": i.fit_points.load(Ordering::Relaxed) },
            "export": {
                "file_events": e.file_events.load(Ordering::Relaxed), "file_bytes": e.file_bytes.load(Ordering::Relaxed),
                "syslog_events": e.syslog_events.load(Ordering::Relaxed), "syslog_errors": e.syslog_errors.load(Ordering::Relaxed),
                "last_error": e.last_error.lock().unwrap().clone(), "dir": self.export_dir.display().to_string(),
            },
            "recent_rejects": rejects.iter().map(|(t, r, s)| json!({"received_ms": t, "reason": r, "sample": s})).collect::<Vec<_>>(),
            "host": self.hostname,
        })
    }

    /// El mismo contenido que `stats_json` en el formato de texto de Prometheus, para quien ya tenga un scraper.
    pub async fn metrics_text(&self) -> String {
        let v = self.stats_json().await;
        let n = |p: &str| -> u64 {
            let mut cur = &v;
            for k in p.split('.') {
                cur = &cur[k];
            }
            cur.as_u64().unwrap_or(0)
        };
        let inst = &self.instance;
        let mut out = String::new();
        let mut g = |name: &str, help: &str, val: u64| {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n{name}{{instance=\"{inst}\"}} {val}\n"));
        };
        g("sotos_events_total", "Eventos persistidos.", n("store.events"));
        g("sotos_guest_lost_events", "Eventos que el anillo de sottrace del invitado descarto.", n("loss.guest_lost_events"));
        g("sotos_rejected_lines", "Lineas que llegaron y no cumplen el contrato.", n("loss.rejected_lines"));
        g("sotos_duplicate_events", "Eventos repetidos (mismo arranque y uid) descartados.", n("loss.duplicates"));
        g("sotos_ingest_lag_bytes", "Bytes del archivo de auditoria todavia sin leer.", n("ingest.lag_bytes"));
        g("sotos_export_file_events", "Eventos escritos al archivo NDJSON.", n("export.file_events"));
        g("sotos_export_syslog_errors", "Errores al enviar a syslog.", n("export.syslog_errors"));
        g("sotos_clock_fit_ready", "1 si el reloj del invitado tiene ajuste (time_source tsc-fit).", u64::from(v["clock"]["fit_ready"].as_bool().unwrap_or(false)));
        out
    }
}

// ───────────────────────────── pruebas de punta a punta (archivo -> base -> exportador -> vivo) ─────────────────────────────

/// Generadores de lineas del invitado para las pruebas de este modulo y de la API.
#[cfg(test)]
pub(crate) mod tests_support {
    pub use super::tests::{anchor_line, open_line};
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    pub fn open_line(uid: u64, parent: u64, os: u32, conn: u32, tsc: u64) -> String {
        format!(
            r#"{{"class_uid":1001,"class_name":"File System Activity","activity_id":14,"activity_name":"Open","category_uid":1,"type_uid":100114,"severity_id":1,"metadata":{{"uid":{uid},"version":"1.3.0","product":{{"name":"sotOS","vendor_name":"BASE4","feature":{{"name":"sottrace"}}}}}},"actor":{{"process":{{"pid":2}}}},"device":{{"os":{{"type_id":{os}}}}},"file":{{"type_id":1,"path":"/etc/passwd"}},"count":0,"action_id":1,"action":"Allowed","unmapped":{{"tsc":{tsc},"sot_kind":3,"conn_id":{conn},"parent_uid":{parent}}}}}"#
        )
    }

    pub fn anchor_line(uid: u64, tsc: u64) -> String {
        format!(
            r#"{{"class_uid":0,"class_name":"Base Event","activity_id":3,"activity_name":"Clock Anchor","category_uid":0,"type_uid":3,"severity_id":1,"metadata":{{"uid":{uid},"version":"1.3.0","product":{{"name":"sotOS","vendor_name":"BASE4","feature":{{"name":"sottrace"}}}}}},"actor":{{"process":{{"pid":0}}}},"unmapped":{{"tsc":{tsc},"sot_kind":0,"conn_id":0,"parent_uid":0}}}}"#
        )
    }

    fn cfg(dir: &Path) -> TelemetryCfg {
        TelemetryCfg { db: dir.join("t.sqlite"), export_dir: dir.join("export"), rotate_mib: 1, export_keep: 4, syslog: None, retain_events: 0 }
    }

    async fn wait_for<F: Fn() -> bool>(f: F) -> bool {
        for _ in 0..200 {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    }

    fn append(p: &Path, lines: &[String]) {
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
        for l in lines {
            f.write_all(l.as_bytes()).unwrap();
            f.write_all(b"\r\n").unwrap();             // la UART agrega CR
        }
    }

    fn exported(dir: &Path) -> Vec<String> {
        let mut fs: Vec<_> = std::fs::read_dir(dir.join("export")).map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect()).unwrap_or_default();
        fs.sort();
        fs.iter().flat_map(|f| std::fs::read_to_string(f).unwrap().lines().map(str::to_owned).collect::<Vec<_>>()).collect()
    }

    #[tokio::test]
    async fn del_archivo_a_la_base_al_archivo_exportado_con_el_mismo_id_y_en_vivo() {
        let d = tempfile::tempdir().unwrap();
        let audit = d.path().join("audit-0001.ndjson");
        let t = Telemetry::open("lab-01", "0d09c119", cfg(d.path())).unwrap();
        let mut rx = t.subscribe();
        t.attach(1, audit.clone());
        append(&audit, &[anchor_line(1, 1_000_000), open_line(2, 0, 200, 5, 2_000_000), open_line(3, 2, 100, 5, 3_000_000), "esto no es json".into()]);
        assert!(wait_for(|| t.ingest.accepted.load(Ordering::Relaxed) >= 3).await, "no se ingirieron");
        // en vivo, con el mismo id que se guardo
        let mut got = vec![];
        while let Ok(e) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
            got.push(e.unwrap());
            if got.len() == 3 { break; }
        }
        assert_eq!(got.iter().map(|e| (e.seq, e.uid, e.os)).collect::<Vec<_>>(), vec![(1, 1, 0), (2, 2, 200), (3, 3, 100)]);
        // la base
        let rows = t.query(Filter { limit: 10, ..Default::default() }).await.unwrap();
        assert_eq!(rows.len(), 3);
        let v: Value = serde_json::from_str(&rows[2].1).unwrap();
        assert_eq!(v["unmapped"]["sotos"]["seq"], 3);
        assert_eq!(v["unmapped"]["sotos"]["boot"], 1);
        assert_eq!(v["unmapped"]["sotos"]["instance"], "lab-01");
        assert_eq!(v["unmapped"]["sotos"]["image"], "0d09c119");
        assert_eq!(v["unmapped"]["sotos"]["time_source"], "receive", "con una sola ancla todavia no hay ajuste");
        assert_eq!(v["metadata"]["uid"], 3);
        assert!(v["time"].as_u64().unwrap() > 1_700_000_000_000);
        // el exportador: el MISMO texto, en el mismo orden (es el criterio de salida)
        assert!(wait_for(|| exported(d.path()).len() == 3).await, "el exportador no escribio las 3: {:?}", exported(d.path()).len());
        let ex = exported(d.path());
        assert_eq!(ex, rows.iter().map(|r| r.1.clone()).collect::<Vec<_>>());
        // la linea basura se descarto con razon, y se cuenta
        let st = t.stats_json().await;
        assert_eq!(st["loss"]["rejected_lines"], 1);
        assert_eq!(st["loss"]["rejected_by_reason"]["rejected_not_json"], 1);
        assert_eq!(st["store"]["events"], 3);
        let met = t.metrics_text().await;
        assert!(met.contains("sotos_events_total{instance=\"lab-01\"} 3") && met.contains("sotos_rejected_lines{instance=\"lab-01\"} 1"), "{met}");
        t.shutdown();
    }

    #[tokio::test]
    async fn un_reinicio_del_daemon_retoma_sin_perder_ni_repetir() {
        let d = tempfile::tempdir().unwrap();
        let audit = d.path().join("audit-0001.ndjson");
        {
            let t = Telemetry::open("i", "x", cfg(d.path())).unwrap();
            t.attach(1, audit.clone());
            append(&audit, &[open_line(1, 0, 200, 1, 10), open_line(2, 1, 200, 1, 20), open_line(3, 2, 200, 1, 30)]);
            assert!(wait_for(|| t.ingest.accepted.load(Ordering::Relaxed) == 3).await);
            assert!(wait_for(|| exported(d.path()).len() == 3).await);
            t.shutdown();
        }
        // mientras el daemon esta caido, la VM (QEMU) sigue escribiendo
        append(&audit, &[open_line(4, 3, 200, 1, 40), open_line(5, 4, 200, 1, 50)]);
        let t = Telemetry::open("i", "x", cfg(d.path())).unwrap();
        t.attach(1, audit.clone());
        assert!(wait_for(|| t.ingest.accepted.load(Ordering::Relaxed) == 2).await, "retoma exactamente lo que falta: {}", t.ingest.accepted.load(Ordering::Relaxed));
        let rows = t.query(Filter { limit: 100, ..Default::default() }).await.unwrap();
        let seqs: Vec<u64> = rows.iter().map(|r| r.0).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4, 5], "la numeracion sigue, sin huecos ni repetidos");
        assert!(wait_for(|| exported(d.path()).len() == 5).await, "el exportador retoma desde su cursor: {}", exported(d.path()).len());
        let uids: Vec<u64> = exported(d.path()).iter().map(|l| serde_json::from_str::<Value>(l).unwrap()["metadata"]["uid"].as_u64().unwrap()).collect();
        assert_eq!(uids, vec![1, 2, 3, 4, 5], "ningun evento exportado dos veces");
        // las lineas recuperadas se marcan como recuperacion (no «en vivo»)
        let st = t.stats_json().await;
        assert!(st["ingest"]["catchup_chunks"].as_u64().unwrap() + st["ingest"]["live_chunks"].as_u64().unwrap() >= 1);
        t.shutdown();
    }

    #[tokio::test]
    async fn con_anclas_en_vivo_el_tiempo_sale_del_ajuste_del_tsc() {
        let d = tempfile::tempdir().unwrap();
        let audit = d.path().join("audit-0001.ndjson");
        let t = Telemetry::open("i", "x", cfg(d.path())).unwrap();
        t.attach(1, audit.clone());
        // TSC a 1 GHz: 1e6 ticks = 1 ms.  Anclas separadas por >1 s de pared, escritas EN VIVO
        append(&audit, &[anchor_line(1, 1_000_000_000)]);
        assert!(wait_for(|| t.ingest.accepted.load(Ordering::Relaxed) == 1).await);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        append(&audit, &[anchor_line(2, 2_100_000_000)]);
        assert!(wait_for(|| t.ingest.fit_ready.load(Ordering::Relaxed)).await, "dos anclas separadas por mas de un segundo dan un ajuste");
        // un evento con un TSC entre las dos anclas se ubica entre las dos horas de recepcion
        append(&audit, &[open_line(3, 0, 200, 0, 1_500_000_000)]);
        assert!(wait_for(|| t.ingest.accepted.load(Ordering::Relaxed) == 3).await);
        let rows = t.query(Filter { limit: 10, ..Default::default() }).await.unwrap();
        let ev: Value = serde_json::from_str(&rows[2].1).unwrap();
        let (a1, a2): (Value, Value) = (serde_json::from_str(&rows[0].1).unwrap(), serde_json::from_str(&rows[1].1).unwrap());
        assert_eq!(ev["unmapped"]["sotos"]["time_source"], "tsc-fit");
        let (t1, t2, te) = (a1["unmapped"]["sotos"]["received_ms"].as_u64().unwrap(), a2["unmapped"]["sotos"]["received_ms"].as_u64().unwrap(), ev["time"].as_u64().unwrap());
        assert!(t1 < te && te < t2, "{t1} < {te} < {t2}: el evento paso entre las dos anclas");
        // y el TSC del invitado se conserva APARTE, como dato
        assert_eq!(ev["unmapped"]["tsc"], 1_500_000_000u64);
        t.shutdown();
    }

    #[tokio::test]
    async fn los_arranques_se_mantienen_separados_y_el_uid_se_puede_repetir_entre_ellos() {
        let d = tempfile::tempdir().unwrap();
        let t = Telemetry::open("i", "x", cfg(d.path())).unwrap();
        let (a1, a2) = (d.path().join("audit-0001.ndjson"), d.path().join("audit-0002.ndjson"));
        t.attach(1, a1.clone());
        append(&a1, &[open_line(1, 0, 200, 1, 10), open_line(2, 1, 200, 1, 20)]);
        assert!(wait_for(|| t.ingest.accepted.load(Ordering::Relaxed) == 2).await);
        // la VM reinicio: el uid vuelve a 1
        t.attach(2, a2.clone());
        append(&a2, &[open_line(1, 0, 100, 1, 5), open_line(2, 1, 100, 1, 6)]);
        assert!(wait_for(|| t.ingest.accepted.load(Ordering::Relaxed) == 4).await);
        let rows = t.query(Filter { limit: 10, ..Default::default() }).await.unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows.iter().map(|r| r.0).collect::<Vec<_>>(), vec![1, 2, 3, 4], "seq sigue entre arranques: (instance, seq) es unico para siempre");
        let b2 = t.query(Filter { limit: 10, boot: Some(2), ..Default::default() }).await.unwrap();
        assert_eq!(b2.len(), 2);
        let st = t.stats_json().await;
        assert_eq!(st["loss"]["duplicates"], 0, "el mismo uid en OTRO arranque no es un duplicado");
        t.shutdown();
    }

    #[tokio::test]
    async fn un_aviso_de_perdida_del_invitado_se_suma_a_la_metrica() {
        let d = tempfile::tempdir().unwrap();
        let audit = d.path().join("audit-0001.ndjson");
        let t = Telemetry::open("i", "x", cfg(d.path())).unwrap();
        t.attach(1, audit.clone());
        let lost = r#"{"class_uid":0,"class_name":"Base Event","activity_id":2,"activity_name":"Events Lost","category_uid":0,"type_uid":2,"severity_id":3,"metadata":{"uid":9,"version":"1.3.0","product":{"name":"sotOS","vendor_name":"BASE4","feature":{"name":"sottrace"}}},"actor":{"process":{"pid":0}},"unmapped":{"tsc":5,"sot_kind":0,"conn_id":0,"parent_uid":0,"lost":41,"ring":3}}"#;
        append(&audit, &[lost.into(), lost.replace("\"uid\":9", "\"uid\":10").replace("\"lost\":41", "\"lost\":9")]);
        assert!(wait_for(|| t.ingest.accepted.load(Ordering::Relaxed) == 2).await);
        let st = t.stats_json().await;
        assert_eq!(st["loss"]["guest_lost_events"], 50);
        t.shutdown();
    }
}
