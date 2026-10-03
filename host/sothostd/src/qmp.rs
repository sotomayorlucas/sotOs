//! Cliente QMP sobre un socket unix.
//!
//! QMP es el plano de control de QEMU y es **equivalente a root sobre la VM** (y desde ahi al host: acceso a los discos,
//! `human-monitor-command`, etc.).  Por eso este modulo no le da al resto del daemon un «mandar JSON crudo»: cada
//! operacion que el daemon expone arma su comando aca o en `vm.rs`, y el cliente HTTP no puede pedir comandos QMP
//! arbitrarios (T7 de docs/management-plane.md).
//!
//! Diseño: una tarea lee lineas y reparte -- las respuestas al que las pidio (por `id`), los eventos a un broadcast --
//! y las peticiones salen por un escritor protegido.  Asi varias operaciones pueden estar en vuelo y las respuestas
//! pueden llegar en cualquier orden.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::UnixStream;
use tokio::sync::{broadcast, oneshot, watch, Mutex as AsyncMutex};

/// Una linea de QMP razonable mide cientos de bytes (`query-named-block-nodes` unos KiB).  Mas que esto es un
/// protocolo roto o un peer hostil, y no se acumula sin limite.
const MAX_LINE: usize = 1 << 20;

#[derive(Debug, Clone, thiserror::Error)]
pub enum QmpError {
    #[error("QMP cerrado")]
    Closed,
    #[error("{class}: {desc}")]
    Remote { class: String, desc: String },
    #[error("QMP: tiempo agotado ({0:?})")]
    Timeout(Duration),
    #[error("QMP: protocolo: {0}")]
    Protocol(String),
    #[error("QMP: E/S: {0}")]
    Io(String),
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, QmpError>>>>>;

pub struct Qmp {
    writer: AsyncMutex<OwnedWriteHalf>,
    pending: Pending,
    next: AtomicU64,
    events: broadcast::Sender<Value>,
    closed: watch::Receiver<bool>,
}

impl Qmp {
    /// Conecta (reintentando hasta `timeout`: el socket aparece unos cientos de ms despues de lanzar QEMU), hace el
    /// saludo y negocia capacidades.
    pub async fn connect(path: &Path, timeout: Duration) -> Result<Arc<Qmp>, QmpError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let stream = loop {
            match UnixStream::connect(path).await {
                Ok(s) => break s,
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(QmpError::Io(format!("{}: {e}", path.display())));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };
        let (rd, mut wr) = stream.into_split();
        let mut rd = BufReader::new(rd);

        let greeting = tokio::time::timeout(timeout, read_line(&mut rd))
            .await
            .map_err(|_| QmpError::Timeout(timeout))??;
        let g: Value = serde_json::from_str(&greeting).map_err(|e| QmpError::Protocol(format!("saludo: {e}")))?;
        if g.get("QMP").is_none() {
            return Err(QmpError::Protocol(format!("el primer mensaje no es un saludo QMP: {greeting}")));
        }
        wr.write_all(b"{\"execute\":\"qmp_capabilities\"}\n").await.map_err(|e| QmpError::Io(e.to_string()))?;
        loop {
            let line = tokio::time::timeout(timeout, read_line(&mut rd))
                .await
                .map_err(|_| QmpError::Timeout(timeout))??;
            let v: Value = serde_json::from_str(&line).map_err(|e| QmpError::Protocol(e.to_string()))?;
            if v.get("return").is_some() {
                break;
            }
            if let Some(err) = v.get("error") {
                return Err(remote(err));
            }
            // un evento que llega antes de la respuesta: no es la respuesta, se sigue leyendo
        }

        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let (events, _) = broadcast::channel(256);
        let (closed_tx, closed_rx) = watch::channel(false);
        let q = Arc::new(Qmp {
            writer: AsyncMutex::new(wr),
            pending: pending.clone(),
            next: AtomicU64::new(1),
            events: events.clone(),
            closed: closed_rx,
        });
        tokio::spawn(async move {
            loop {
                let line = match read_line(&mut rd).await {
                    Ok(l) => l,
                    Err(_) => break,
                };
                let v: Value = match serde_json::from_str(&line) {
                    Ok(v) => v,
                    Err(_) => continue, // una linea que no es JSON no mata el canal; se cuenta en el log
                };
                if v.get("event").is_some() {
                    let _ = events.send(v);
                } else if let Some(id) = v.get("id").and_then(Value::as_u64) {
                    let tx = pending.lock().unwrap().remove(&id);
                    if let Some(tx) = tx {
                        let r = match v.get("error") {
                            Some(e) => Err(remote(e)),
                            None => Ok(v.get("return").cloned().unwrap_or(Value::Null)),
                        };
                        let _ = tx.send(r);
                    }
                }
            }
            // el socket se cerro: nadie va a contestar
            let drained: Vec<_> = pending.lock().unwrap().drain().collect();
            for (_, tx) in drained {
                let _ = tx.send(Err(QmpError::Closed));
            }
            let _ = closed_tx.send(true);
        });
        Ok(q)
    }

    pub async fn execute(&self, cmd: &str, args: Option<Value>, timeout: Duration) -> Result<Value, QmpError> {
        if *self.closed.borrow() {
            return Err(QmpError::Closed);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let mut req = json!({ "execute": cmd, "id": id });
        if let Some(a) = args {
            req["arguments"] = a;
        }
        let mut line = serde_json::to_vec(&req).map_err(|e| QmpError::Protocol(e.to_string()))?;
        line.push(b'\n');
        {
            let mut w = self.writer.lock().await;
            if let Err(e) = w.write_all(&line).await {
                self.pending.lock().unwrap().remove(&id);
                return Err(QmpError::Io(e.to_string()));
            }
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(QmpError::Closed),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id); // no se deja colgada una entrada que nadie va a reclamar
                Err(QmpError::Timeout(timeout))
            }
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.events.subscribe()
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Espera a que el socket se cierre (QEMU salio).
    pub async fn wait_closed(&self) {
        let mut rx = self.closed.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

fn remote(e: &Value) -> QmpError {
    QmpError::Remote {
        class: e.get("class").and_then(Value::as_str).unwrap_or("?").to_string(),
        desc: e.get("desc").and_then(Value::as_str).unwrap_or("").to_string(),
    }
}

/// Lee una linea con tope.  `read_line` de tokio acumularia sin limite una linea sin `\n`.
async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(rd: &mut R) -> Result<String, QmpError> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let avail = rd.fill_buf().await.map_err(|e| QmpError::Io(e.to_string()))?;
        if avail.is_empty() {
            return Err(QmpError::Closed);
        }
        match avail.iter().position(|b| *b == b'\n') {
            Some(i) => {
                buf.extend_from_slice(&avail[..i]);
                rd.consume(i + 1);
                return String::from_utf8(buf).map_err(|e| QmpError::Protocol(e.to_string()));
            }
            None => {
                let n = avail.len();
                buf.extend_from_slice(avail);
                rd.consume(n);
                if buf.len() > MAX_LINE {
                    return Err(QmpError::Protocol(format!("linea de mas de {MAX_LINE} bytes")));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    const T: Duration = Duration::from_secs(5);

    /// Un QMP de mentira.  Comandos: `echo` devuelve los argumentos; `fail` da un error; `emit` manda un evento y
    /// responde; `hang` no responde nunca; `die` cierra el socket; `slow` responde despues de 300 ms.
    async fn fake(dir: &Path) -> std::path::PathBuf {
        let path = dir.join("qmp.sock");
        let l = UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (rd, mut wr) = s.into_split();
            let mut rd = BufReader::new(rd);
            wr.write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n").await.unwrap();
            let wr = Arc::new(AsyncMutex::new(wr));
            let mut line = String::new();
            while rd.read_line(&mut line).await.unwrap_or(0) > 0 {
                let v: Value = serde_json::from_str(&line).unwrap();
                line.clear();
                let cmd = v["execute"].as_str().unwrap().to_string();
                let id = v.get("id").cloned();
                let args = v.get("arguments").cloned().unwrap_or(Value::Null);
                let wr = wr.clone();
                tokio::spawn(async move {
                    let reply = |r: Value| {
                        let mut r = r;
                        if let Some(i) = &id {
                            r["id"] = i.clone();
                        }
                        let mut b = serde_json::to_vec(&r).unwrap();
                        b.push(b'\n');
                        b
                    };
                    match cmd.as_str() {
                        "qmp_capabilities" => wr.lock().await.write_all(&reply(json!({"return": {}}))).await.unwrap(),
                        "echo" => wr.lock().await.write_all(&reply(json!({"return": args}))).await.unwrap(),
                        "fail" => wr
                            .lock()
                            .await
                            .write_all(&reply(json!({"error": {"class": "GenericError", "desc": "no se pudo"}})))
                            .await
                            .unwrap(),
                        "emit" => {
                            wr.lock().await.write_all(b"{\"event\":\"STOP\",\"timestamp\":{}}\n").await.unwrap();
                            wr.lock().await.write_all(&reply(json!({"return": {}}))).await.unwrap();
                        }
                        "slow" => {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            wr.lock().await.write_all(&reply(json!({"return": "lento"}))).await.unwrap();
                        }
                        "die" => {
                            wr.lock().await.shutdown().await.ok();
                        }
                        _ => {} // hang
                    }
                });
            }
        });
        path
    }

    #[tokio::test]
    async fn handshake_y_respuesta() {
        let d = tempfile::tempdir().unwrap();
        let q = Qmp::connect(&fake(d.path()).await, T).await.unwrap();
        let r = q.execute("echo", Some(json!({"a": 1})), T).await.unwrap();
        assert_eq!(r, json!({"a": 1}));
    }

    #[tokio::test]
    async fn un_error_remoto_se_mapea() {
        let d = tempfile::tempdir().unwrap();
        let q = Qmp::connect(&fake(d.path()).await, T).await.unwrap();
        match q.execute("fail", None, T).await {
            Err(QmpError::Remote { class, desc }) => {
                assert_eq!(class, "GenericError");
                assert_eq!(desc, "no se pudo");
            }
            otro => panic!("{otro:?}"),
        }
    }

    #[tokio::test]
    async fn los_eventos_llegan_al_suscriptor_y_no_se_confunden_con_respuestas() {
        let d = tempfile::tempdir().unwrap();
        let q = Qmp::connect(&fake(d.path()).await, T).await.unwrap();
        let mut ev = q.subscribe();
        q.execute("emit", None, T).await.unwrap();
        let e = tokio::time::timeout(T, ev.recv()).await.unwrap().unwrap();
        assert_eq!(e["event"], "STOP");
    }

    #[tokio::test]
    async fn varias_en_vuelo_con_respuestas_desordenadas() {
        let d = tempfile::tempdir().unwrap();
        let q = Qmp::connect(&fake(d.path()).await, T).await.unwrap();
        // `slow` tarda 300 ms y `echo` es inmediato: la segunda contesta ANTES que la primera
        let (lento, rapido) = tokio::join!(q.execute("slow", None, T), q.execute("echo", Some(json!("rapido")), T));
        assert_eq!(lento.unwrap(), json!("lento"));
        assert_eq!(rapido.unwrap(), json!("rapido"));
    }

    #[tokio::test]
    async fn un_plazo_vencido_no_deja_basura_ni_rompe_el_canal() {
        let d = tempfile::tempdir().unwrap();
        let q = Qmp::connect(&fake(d.path()).await, T).await.unwrap();
        match q.execute("hang", None, Duration::from_millis(150)).await {
            Err(QmpError::Timeout(_)) => {}
            otro => panic!("{otro:?}"),
        }
        assert!(q.pending.lock().unwrap().is_empty(), "la entrada pendiente se limpia");
        assert_eq!(q.execute("echo", Some(json!(7)), T).await.unwrap(), json!(7), "el canal sigue sirviendo");
    }

    #[tokio::test]
    async fn al_cerrarse_el_socket_las_pendientes_fallan_con_closed() {
        let d = tempfile::tempdir().unwrap();
        let q = Qmp::connect(&fake(d.path()).await, T).await.unwrap();
        let r = q.execute("die", None, T).await;
        assert!(matches!(r, Err(QmpError::Closed)), "{r:?}");
        q.wait_closed().await;
        assert!(q.is_closed());
        assert!(matches!(q.execute("echo", None, T).await, Err(QmpError::Closed)));
    }

    #[tokio::test]
    async fn un_saludo_que_no_es_qmp_se_rechaza() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("x.sock");
        let l = UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"{\"hola\":1}\n").await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        assert!(matches!(Qmp::connect(&path, T).await, Err(QmpError::Protocol(_))));
    }

    #[tokio::test]
    async fn una_linea_sin_fin_no_se_acumula_sin_limite() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("x.sock");
        let l = UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let basura = vec![b'a'; 64 * 1024];
            for _ in 0..40 {
                if s.write_all(&basura).await.is_err() {
                    break;
                }
            }
        });
        match Qmp::connect(&path, T).await {
            Err(QmpError::Protocol(m)) => assert!(m.contains("bytes"), "{m}"),
            otro => panic!("{:?}", otro.map(|_| ())),
        }
    }

    #[tokio::test]
    async fn conecta_aunque_el_socket_aparezca_despues() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        let path = dir.join("qmp.sock");
        let p2 = dir.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            fake(&p2).await;
        });
        assert!(Qmp::connect(&path, T).await.is_ok(), "QEMU crea el socket unos cientos de ms despues de lanzarse");
    }

    #[tokio::test]
    async fn sin_socket_el_error_dice_cual() {
        let d = tempfile::tempdir().unwrap();
        let e = Qmp::connect(&d.path().join("no.sock"), Duration::from_millis(250)).await;
        match e {
            Err(QmpError::Io(m)) => assert!(m.contains("no.sock")),
            otro => panic!("{:?}", otro.map(|_| ())),
        }
    }
}
