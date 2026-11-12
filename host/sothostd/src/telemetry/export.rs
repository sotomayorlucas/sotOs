//! El exportador: los eventos sellados, como NDJSON a un archivo rotado y, si se pide, a syslog.
//!
//! **Se alimenta de la base, no de la ingesta.**  Cada destino tiene su cursor (`export_state`): lee `seq > cursor` en orden, escribe, y recien despues
//! mueve el cursor.  Asi un reinicio del daemon (o un disco lleno que se libera) retoma sin huecos.  La garantia es **al menos una vez**: si el daemon
//! muere entre escribir y mover el cursor, esa tanda sale dos veces, con el mismo `(instance, seq)`.  Quien consuma debe deduplicar por esa clave (un
//! shipper como Fluent Bit o Data Prepper lo hace; los archivos llevan `unmapped.sotos.seq` justamente para eso).
//!
//! La linea que sale es **byte a byte** la que se guardo y la que ve la UI: el mismo `metadata.uid`, el mismo `seq`.  Es el criterio de salida de la Fase 3.

use super::store::Store;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Notify;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyslogTarget {
    Udp(String),
    Tcp(String),
    Unix(PathBuf),
}

impl SyslogTarget {
    /// `udp://host:puerto` · `tcp://host:puerto` · `unix:///ruta/al/socket`
    pub fn parse(s: &str) -> Result<SyslogTarget, String> {
        if let Some(r) = s.strip_prefix("udp://") {
            return hostport(r).map(|h| SyslogTarget::Udp(h.to_owned()));
        }
        if let Some(r) = s.strip_prefix("tcp://") {
            return hostport(r).map(|h| SyslogTarget::Tcp(h.to_owned()));
        }
        if let Some(r) = s.strip_prefix("unix://") {
            return if r.starts_with('/') && r.len() > 1 { Ok(SyslogTarget::Unix(PathBuf::from(r))) } else { Err(format!("unix:// pide una ruta absoluta: {s:?}")) };
        }
        Err(format!("syslog: {s:?} no es udp://host:puerto, tcp://host:puerto ni unix:///ruta"))
    }
}

fn hostport(r: &str) -> Result<&str, String> {
    let (h, p) = r.rsplit_once(':').ok_or_else(|| format!("falta el puerto en {r:?}"))?;
    if h.is_empty() || p.parse::<u16>().is_err() {
        return Err(format!("host:puerto invalido: {r:?}"));
    }
    Ok(r)
}

// ───────────────────────────── fechas, sin dependencias ─────────────────────────────

/// (año, mes, dia, hora, minuto, segundo) en UTC para un instante en segundos desde la epoca (algoritmo de Howard Hinnant).
pub fn civil(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + i64::from(m <= 2), m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32)
}

pub fn iso8601(ms: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(ms / 1000);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{:03}Z", ms % 1000)
}

/// RFC 5424: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - MSG`.  PRI = facility 16 (local0) * 8 + severity 6 (informational).
/// El cuerpo es el JSON del evento: un consumidor de syslog que lo entienda lo parsea; el que no, lo guarda como texto.
pub fn rfc5424(host: &str, ms: u64, json: &str) -> String {
    let h: String = host.chars().filter(|c| c.is_ascii_graphic()).take(255).collect();
    format!("<134>1 {} {} sothostd - sotos-event - {json}", iso8601(ms), if h.is_empty() { "-" } else { &h })
}

// ───────────────────────────── archivo rotado ─────────────────────────────

pub struct Rotating {
    dir: PathBuf,
    prefix: String,
    max_bytes: u64,
    keep: usize,
    cur: Option<(std::fs::File, PathBuf, u64)>,
}

impl Rotating {
    pub fn new(dir: &Path, prefix: &str, max_bytes: u64, keep: usize) -> std::io::Result<Rotating> {
        std::fs::create_dir_all(dir)?;
        Ok(Rotating { dir: dir.to_owned(), prefix: prefix.to_owned(), max_bytes: max_bytes.max(1024), keep: keep.max(1), cur: None })
    }

    fn files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .map(|r| {
                r.filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&self.prefix) && n.ends_with(".ndjson")))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    fn open_new(&mut self, now_ms: u64) -> std::io::Result<()> {
        let (y, mo, d, h, mi, s) = civil(now_ms / 1000);
        // `<prefijo>-<fecha UTC>-<n>.ndjson`: el orden alfabetico ES el cronologico (la fecha tiene largo fijo y `n` va con ceros, para dos archivos del mismo segundo)
        let mut n = 0;
        let mut path;
        loop {
            path = self.dir.join(format!("{}-{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}-{n:04}.ndjson", self.prefix));
            if !path.exists() {
                break;
            }
            n += 1;
        }
        let f = std::fs::OpenOptions::new().create_new(true).append(true).open(&path)?;
        self.cur = Some((f, path, 0));
        let files = self.files();
        if files.len() > self.keep {
            for old in &files[..files.len() - self.keep] {
                let _ = std::fs::remove_file(old);
            }
        }
        Ok(())
    }

    /// Escribe las lineas (cada una con su `\n`) y las deja en disco.  Rota ANTES de escribir una linea que pasaria el tope, asi un archivo nunca parte
    /// una linea en dos.
    pub fn write_lines<'a>(&mut self, now_ms: u64, lines: impl Iterator<Item = &'a str>) -> std::io::Result<u64> {
        let mut written = 0;
        for l in lines {
            let need = l.len() as u64 + 1;
            let rotate = match &self.cur {
                None => true,
                Some((_, _, size)) => *size > 0 && size + need > self.max_bytes,
            };
            if rotate {
                if let Some((f, _, _)) = &self.cur {
                    f.sync_data()?;
                }
                self.open_new(now_ms)?;
            }
            let (f, _, size) = self.cur.as_mut().unwrap();
            f.write_all(l.as_bytes())?;
            f.write_all(b"\n")?;
            *size += need;
            written += need;
        }
        if let Some((f, _, _)) = &self.cur {
            f.sync_data()?;
        }
        Ok(written)
    }

    pub fn current(&self) -> Option<&Path> {
        self.cur.as_ref().map(|(_, p, _)| p.as_path())
    }

    pub fn list(&self) -> Vec<PathBuf> {
        self.files()
    }
}

// ───────────────────────────── el bucle ─────────────────────────────

#[derive(Default)]
pub struct ExportStats {
    pub file_events: AtomicU64,
    pub file_bytes: AtomicU64,
    pub syslog_events: AtomicU64,
    pub syslog_errors: AtomicU64,
    pub last_error: Mutex<Option<String>>,
}

pub struct ExportCfg {
    pub dir: PathBuf,
    pub rotate_bytes: u64,
    pub keep: usize,
    pub syslog: Option<SyslogTarget>,
    pub hostname: String,
}

const BATCH: usize = 500;

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

enum Sink {
    Udp(UdpSocket, String),
    Tcp(String, Option<TcpStream>),
    Unix(PathBuf, Option<tokio::net::UnixDatagram>),
}

impl Sink {
    async fn open(t: &SyslogTarget) -> Sink {
        match t {
            SyslogTarget::Udp(a) => {
                // `panic = "abort"`: un `expect` aca tumbaba TODO el panel (la VM sobrevive, pero queda sin gestion).  Sin socket, el destino no recibe y se reintenta en la proxima apertura.
                match UdpSocket::bind("0.0.0.0:0").await {
                    Ok(s) => Sink::Udp(s, a.clone()),
                    Err(e) => {
                        tracing::error!("syslog udp: no se pudo abrir el socket: {e}");
                        Sink::Tcp(String::new(), None)
                    }
                }
            }
            SyslogTarget::Tcp(a) => Sink::Tcp(a.clone(), None),
            SyslogTarget::Unix(p) => Sink::Unix(p.clone(), None),
        }
    }

    async fn send(&mut self, msg: &str) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        match self {
            Sink::Udp(s, a) => s.send_to(msg.as_bytes(), a.as_str()).await.map(|_| ()),
            Sink::Tcp(a, conn) => {
                if conn.is_none() {
                    *conn = Some(TcpStream::connect(a.as_str()).await?);
                }
                // RFC 6587 «octet counting»: el largo adelante evita que un salto de linea dentro del mensaje parta el marco
                let framed = format!("{} {msg}", msg.len());
                let r = conn.as_mut().unwrap().write_all(framed.as_bytes()).await;
                if r.is_err() {
                    *conn = None;
                }
                r
            }
            Sink::Unix(p, sock) => {
                if sock.is_none() {
                    let s = tokio::net::UnixDatagram::unbound()?;
                    s.connect(p.as_path())?;
                    *sock = Some(s);
                }
                let r = sock.as_ref().unwrap().send(msg.as_bytes()).await.map(|_| ());
                if r.is_err() {
                    *sock = None;
                }
                r
            }
        }
    }
}

/// Corre hasta que el `stop` se dispare.  `kick` lo despierta la ingesta cada vez que commitea.
pub async fn run(store: Arc<Store>, instance: String, cfg: ExportCfg, kick: Arc<Notify>, stats: Arc<ExportStats>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut rot = match Rotating::new(&cfg.dir, &format!("events-{instance}"), cfg.rotate_bytes, cfg.keep) {
        Ok(r) => r,
        Err(e) => {
            *stats.last_error.lock().unwrap() = Some(format!("no se pudo crear {}: {e}", cfg.dir.display()));
            tracing::error!("exportador: no se pudo crear {}: {e}", cfg.dir.display());
            return;
        }
    };
    let mut sink = match &cfg.syslog {
        Some(t) => Some(Sink::open(t).await),
        None => None,
    };
    loop {
        let mut progressed = false;
        // ── archivo ──
        let cur = { let (s, i) = (store.clone(), instance.clone()); tokio::task::spawn_blocking(move || s.export_cursor(&i, "ndjson")).await };
        if let Ok(Ok(cursor)) = cur {
            let evs = { let (s, i) = (store.clone(), instance.clone()); tokio::task::spawn_blocking(move || s.events_after(&i, cursor, BATCH)).await };
            if let Ok(Ok(evs)) = evs {
                if let Some(&(last, _)) = evs.last() {
                    match rot.write_lines(now_ms(), evs.iter().map(|(_, r)| r.as_str())) {
                        Ok(bytes) => {
                            let (s, i) = (store.clone(), instance.clone());
                            let _ = tokio::task::spawn_blocking(move || s.set_export_cursor(&i, "ndjson", last)).await;
                            stats.file_events.fetch_add(evs.len() as u64, Ordering::Relaxed);
                            stats.file_bytes.fetch_add(bytes, Ordering::Relaxed);
                            progressed = true;
                        }
                        Err(e) => {
                            // disco lleno o sin permiso: NO se mueve el cursor; se reintenta, y queda dicho
                            *stats.last_error.lock().unwrap() = Some(format!("escritura: {e}"));
                            tracing::error!("exportador: escritura fallida: {e}");
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        }
                    }
                }
            }
        }
        // ── syslog ──
        if let Some(sk) = sink.as_mut() {
            let cur = { let (s, i) = (store.clone(), instance.clone()); tokio::task::spawn_blocking(move || s.export_cursor(&i, "syslog")).await };
            if let Ok(Ok(cursor)) = cur {
                let evs = { let (s, i) = (store.clone(), instance.clone()); tokio::task::spawn_blocking(move || s.events_after(&i, cursor, BATCH)).await };
                if let Ok(Ok(evs)) = evs {
                    let mut last_ok = None;
                    for (seq, raw) in &evs {
                        match sk.send(&rfc5424(&cfg.hostname, now_ms(), raw)).await {
                            Ok(()) => { last_ok = Some(*seq); stats.syslog_events.fetch_add(1, Ordering::Relaxed); }
                            Err(e) => {
                                stats.syslog_errors.fetch_add(1, Ordering::Relaxed);
                                *stats.last_error.lock().unwrap() = Some(format!("syslog: {e}"));
                                break;                                 // en orden: lo que falla se reintenta, no se saltea
                            }
                        }
                    }
                    if let Some(seq) = last_ok {
                        let (s, i) = (store.clone(), instance.clone());
                        let _ = tokio::task::spawn_blocking(move || s.set_export_cursor(&i, "syslog", seq)).await;
                        progressed = true;
                    } else if !evs.is_empty() {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;      // el destino esta caido: no se martilla
                    }
                }
            }
        }
        if *stop.borrow() {
            return;
        }
        if !progressed {
            tokio::select! {
                _ = kick.notified() => {}
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                _ = stop.changed() => { if *stop.borrow() { return; } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinos_de_syslog() {
        assert_eq!(SyslogTarget::parse("udp://127.0.0.1:514").unwrap(), SyslogTarget::Udp("127.0.0.1:514".into()));
        assert_eq!(SyslogTarget::parse("tcp://siem.local:6514").unwrap(), SyslogTarget::Tcp("siem.local:6514".into()));
        assert_eq!(SyslogTarget::parse("unix:///dev/log").unwrap(), SyslogTarget::Unix("/dev/log".into()));
        for mal in ["", "udp://", "udp://host", "udp://host:99999", "udp://:514", "http://x:1", "unix://relativo", "unix:///", "tcp://h:p"] {
            assert!(SyslogTarget::parse(mal).is_err(), "{mal:?}");
        }
    }

    #[test]
    fn fechas_utc_sin_dependencias() {
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil(951_782_400), (2000, 2, 29, 0, 0, 0), "29 de febrero de un año bisiesto de siglo");
        assert_eq!(civil(1_760_000_000), (2025, 10, 9, 8, 53, 20));
        assert_eq!(civil(4_102_444_799), (2099, 12, 31, 23, 59, 59));
        assert_eq!(iso8601(1_760_000_000_123), "2025-10-09T08:53:20.123Z");
    }

    #[test]
    fn el_mensaje_syslog_lleva_el_json_intacto() {
        let json = r#"{"a":"b c"}"#;
        let m = rfc5424("lab 01\n", 1_760_000_000_123, json);
        assert_eq!(m, "<134>1 2025-10-09T08:53:20.123Z lab01 sothostd - sotos-event - {\"a\":\"b c\"}");
        assert!(rfc5424("", 0, "{}").contains(" - sothostd "));
    }

    #[test]
    fn la_rotacion_no_parte_una_linea_y_conserva_solo_las_ultimas() {
        let d = tempfile::tempdir().unwrap();
        let mut r = Rotating::new(d.path(), "ev", 1024, 3).unwrap();
        let linea = "x".repeat(299);                                    // 300 B con el salto
        for k in 0..20 {
            r.write_lines(1_760_000_000_000 + k * 1000, std::iter::once(linea.as_str())).unwrap();
        }
        let fs = r.list();
        assert_eq!(fs.len(), 3, "se conservan 3: {fs:?}");
        for f in &fs {
            let t = std::fs::read_to_string(f).unwrap();
            assert!(t.len() <= 1024, "{} mide {}", f.display(), t.len());
            assert!(t.lines().all(|l| l == linea), "ninguna linea partida");
            assert!(t.ends_with('\n'));
        }
    }

    #[test]
    fn una_linea_mas_grande_que_el_tope_va_sola_en_su_archivo() {
        let d = tempfile::tempdir().unwrap();
        let mut r = Rotating::new(d.path(), "ev", 1024, 5).unwrap();
        let grande = "y".repeat(3000);
        r.write_lines(1_760_000_000_000, [grande.as_str(), "a", "b"].into_iter()).unwrap();
        let primero = std::fs::read_to_string(&r.list()[0]).unwrap();
        assert_eq!(primero, format!("{grande}\n"));
    }

    fn seed(store: &Store, n: u64) {
        use super::super::store::{Batch, Row};
        let rows = (1..=n).map(|k| Row {
            seq: k, boot: 1, uid: k, parent_uid: 0, sot_kind: 3, class_uid: 1001, activity_id: 14, severity: 1, os: 200, conn_id: 0, pid: 1, tsc: k, received_ms: 1, time_ms: 1,
            time_source: "receive".into(), live: true, raw: format!("{{\"n\":{k}}}"),
        }).collect();
        store.commit("i", &Batch { rows, ..Default::default() }).unwrap();
    }

    fn cfg(dir: &Path, sl: Option<SyslogTarget>) -> ExportCfg {
        ExportCfg { dir: dir.join("export"), rotate_bytes: 1 << 20, keep: 4, syslog: sl, hostname: "h".into() }
    }

    #[tokio::test]
    async fn syslog_por_udp_entrega_cada_evento_en_orden_con_el_json_intacto() {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&d.path().join("t.sqlite")).unwrap());
        seed(&store, 5);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap().to_string();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let stats = Arc::new(ExportStats::default());
        let h = tokio::spawn(run(store.clone(), "i".into(), cfg(d.path(), Some(SyslogTarget::Udp(addr))), Arc::new(Notify::new()), stats.clone(), stop_rx));
        let mut got = vec![];
        let mut buf = [0u8; 2048];
        for _ in 0..5 {
            let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut buf)).await.expect("llego").unwrap();
            got.push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
        for (k, m) in got.iter().enumerate() {
            assert!(m.starts_with("<134>1 ") && m.contains(" h sothostd - sotos-event - "), "{m}");
            assert!(m.ends_with(&format!("{{\"n\":{}}}", k + 1)), "en orden y con el JSON intacto: {m}");
        }
        for _ in 0..50 {
            if store.export_cursor("i", "syslog").unwrap() == 5 && store.export_cursor("i", "ndjson").unwrap() == 5 { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(store.export_cursor("i", "syslog").unwrap(), 5);
        assert_eq!(store.export_cursor("i", "ndjson").unwrap(), 5, "cada destino tiene su cursor");
        let _ = stop_tx.send(true);
        h.await.unwrap();
    }

    #[tokio::test]
    async fn un_destino_syslog_caido_no_frena_el_archivo_ni_pierde_su_lugar() {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&d.path().join("t.sqlite")).unwrap());
        seed(&store, 3);
        // un puerto TCP donde no escucha nadie
        let closed = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().to_string() };
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let stats = Arc::new(ExportStats::default());
        let h = tokio::spawn(run(store.clone(), "i".into(), cfg(d.path(), Some(SyslogTarget::Tcp(closed))), Arc::new(Notify::new()), stats.clone(), stop_rx));
        for _ in 0..100 {
            if store.export_cursor("i", "ndjson").unwrap() == 3 { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(store.export_cursor("i", "ndjson").unwrap(), 3, "el archivo sale aunque syslog este caido");
        assert_eq!(store.export_cursor("i", "syslog").unwrap(), 0, "y el cursor de syslog NO avanza: cuando vuelva, retoma desde el primero");
        assert!(stats.syslog_errors.load(Ordering::Relaxed) >= 1);
        assert!(stats.last_error.lock().unwrap().as_deref().unwrap_or("").contains("syslog"));
        let _ = stop_tx.send(true);
        h.await.unwrap();
    }

    #[tokio::test]
    async fn syslog_por_tcp_usa_marcos_con_largo_y_por_unix_datagrama() {
        use tokio::io::AsyncReadExt;
        let d = tempfile::tempdir().unwrap();
        // TCP
        let store = Arc::new(Store::open(&d.path().join("t.sqlite")).unwrap());
        seed(&store, 2);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let h = tokio::spawn(run(store.clone(), "i".into(), cfg(d.path(), Some(SyslogTarget::Tcp(addr))), Arc::new(Notify::new()), Arc::new(ExportStats::default()), stop_rx));
        let (mut c, _) = tokio::time::timeout(std::time::Duration::from_secs(5), l.accept()).await.unwrap().unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while !String::from_utf8_lossy(&got).contains("{\"n\":2}") {
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), c.read(&mut buf)).await.unwrap().unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        // RFC 6587 «octet counting»: `<largo> <mensaje>` repetido; se parsea de verdad, sin suponer nada del contenido
        let mut rest: &[u8] = &got;
        let mut frames = vec![];
        while !rest.is_empty() {
            let sp = rest.iter().position(|&b| b == b' ').expect("falta el espacio tras el largo");
            let len: usize = std::str::from_utf8(&rest[..sp]).unwrap().parse().expect("el largo es un numero");
            let body = &rest[sp + 1..sp + 1 + len];
            frames.push(String::from_utf8(body.to_vec()).unwrap());
            rest = &rest[sp + 1 + len..];
        }
        assert_eq!(frames.len(), 2);
        assert!(frames[0].ends_with("{\"n\":1}") && frames[1].ends_with("{\"n\":2}"), "{frames:?}");
        assert!(frames.iter().all(|f| f.starts_with("<134>1 ")));
        let _ = stop_tx.send(true);
        h.await.unwrap();
        // UNIX datagrama
        let store2 = Arc::new(Store::open(&d.path().join("t2.sqlite")).unwrap());
        seed(&store2, 1);
        let sockp = d.path().join("log.sock");
        let srv = tokio::net::UnixDatagram::bind(&sockp).unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let h = tokio::spawn(run(store2, "i".into(), cfg(&d.path().join("b"), Some(SyslogTarget::Unix(sockp))), Arc::new(Notify::new()), Arc::new(ExportStats::default()), stop_rx));
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), srv.recv(&mut buf)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).ends_with("{\"n\":1}"));
        let _ = stop_tx.send(true);
        h.await.unwrap();
    }

}
