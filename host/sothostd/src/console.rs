//! Puente de la consola serie (COM1 del invitado) hacia los navegadores.
//!
//! QEMU expone COM1 como un socket unix servidor; este modulo se conecta como cliente (un solo cliente a la vez: es un
//! limite de QEMU), filtra lo que llega (`sanitize`), lo guarda en un scrollback acotado y lo reparte a quien este mirando.
//!
//! Dos decisiones del contrato (docs/management-plane.md):
//!   * Lo que sale hacia los navegadores esta SIEMPRE filtrado (T1): la salida del guest la controla el atacante.
//!   * La entrada (`console.input`) es de `admin` y nace APAGADA: la consola de operador no tiene roles internos, quien
//!     teclea ahi puede todo.  Apagada significa que el daemon la descarta, no que el navegador la oculte.

use crate::sanitize::Sanitizer;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::UnixStream;
use tokio::sync::{broadcast, Mutex as AsyncMutex};

/// Una trama de entrada razonable es una tecla o un pegado corto.
pub const MAX_INPUT: usize = 4096;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConsoleError {
    #[error("la entrada de consola esta deshabilitada (console.input = false)")]
    InputDisabled,
    #[error("la consola no esta conectada")]
    NotConnected,
    #[error("entrada de {0} bytes: el maximo es {MAX_INPUT}")]
    TooLarge(usize),
    #[error("error de E/S: {0}")]
    Io(String),
}

pub struct Console {
    ring: Mutex<VecDeque<u8>>,
    cap: usize,
    tx: broadcast::Sender<Arc<Vec<u8>>>,
    changes: broadcast::Sender<bool>,
    writer: AsyncMutex<Option<OwnedWriteHalf>>,
    connected: AtomicBool,
    input_enabled: bool,
    total: AtomicU64,
    /// La linea `[persona-designed] …` del invitado (src/orch/main.c): se CAPTURA al pasar, porque el arranque imprime mucho mas que el
    /// scrollback y para cuando alguien la buscara ya no estaria.  Solo al principio de una linea y solo la PRIMERA de cada arranque: la
    /// consola mezcla texto del atacante (un `[execve] … echo [persona-designed] …` no empieza la linea, y llega mucho despues).
    designed: Mutex<(Vec<u8>, Option<String>)>,
}

impl Console {
    pub fn new(scrollback_kib: usize, input_enabled: bool) -> Arc<Console> {
        let (tx, _) = broadcast::channel(512);
        let (changes, _) = broadcast::channel(16);
        Arc::new(Console {
            ring: Mutex::new(VecDeque::new()),
            cap: scrollback_kib.max(1) * 1024,
            tx,
            changes,
            writer: AsyncMutex::new(None),
            connected: AtomicBool::new(false),
            input_enabled,
            total: AtomicU64::new(0),
            designed: Mutex::new((Vec::new(), None)),
        })
    }

    pub fn input_enabled(&self) -> bool {
        self.input_enabled
    }
    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }
    pub fn total_bytes(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
    /// Avisos de conexion/desconexion, para el stream de eventos.
    pub fn changes(&self) -> broadcast::Receiver<bool> {
        self.changes.subscribe()
    }

    /// El scrollback actual Y una suscripcion, tomados bajo el MISMO candado que usa `push`: lo que llega despues del
    /// snapshot llega por el receptor, y nada se repite ni se pierde en el medio.
    pub fn snapshot_and_subscribe(&self) -> (Vec<u8>, broadcast::Receiver<Arc<Vec<u8>>>) {
        let ring = self.ring.lock().unwrap();
        let snap: Vec<u8> = ring.iter().copied().collect();
        let rx = self.tx.subscribe();
        (snap, rx)
    }

    /// La consola como TEXTO: las ultimas `lines` lineas y cuantas habia en total.  Ver `textview` (y su advertencia: es dato no confiable).
    pub fn text_tail(&self, lines: usize) -> (Vec<String>, usize) {
        let snap: Vec<u8> = self.ring.lock().unwrap().iter().copied().collect();
        crate::textview::tail(&snap, lines)
    }

    /// Lo que el invitado dijo de la persona diseñada en ESTE arranque (`None` = todavia nada).
    pub fn designed(&self) -> Option<String> {
        self.designed.lock().unwrap().1.clone()
    }
    /// Antes de cada arranque: lo del arranque anterior ya no dice nada.
    pub fn clear_designed(&self) {
        *self.designed.lock().unwrap() = (Vec::new(), None);
    }

    fn scan_designed(&self, out: &[u8]) {
        const MARK: &[u8] = b"[persona-designed] ";
        let mut g = self.designed.lock().unwrap();
        if g.1.is_some() {
            return;
        }
        for &b in out {
            if b == b'\n' {
                let line = std::mem::take(&mut g.0);
                let l: &[u8] = { let mut i = 0; while i < line.len() && (line[i] == b'\r' || line[i] == b' ') { i += 1; } &line[i..] };
                if l.starts_with(MARK) {
                    let txt = String::from_utf8_lossy(&l[MARK.len()..]).trim_end_matches('\r').trim().to_string();
                    g.1 = Some(txt.chars().filter(|c| !c.is_control()).take(300).collect());
                    return;
                }
            } else if g.0.len() < 4096 {
                g.0.push(b);
            }
        }
    }

    fn push(&self, out: Vec<u8>) {
        if out.is_empty() {
            return;
        }
        self.scan_designed(&out);
        let mut ring = self.ring.lock().unwrap();
        ring.extend(out.iter().copied());
        while ring.len() > self.cap {
            ring.pop_front();
        }
        self.total.fetch_add(out.len() as u64, Ordering::Relaxed);
        let _ = self.tx.send(Arc::new(out)); // sin suscriptores no es un error
    }

    /// Una nota PROPIA del daemon en la consola (p. ej. «snapshot restaurado»).  Pasa por el mismo filtro que lo que
    /// viene del invitado: es defensa en profundidad, no se confia en que quien la arma haya escapado bien.
    pub fn note(&self, text: &str) {
        let line = format!("\x1b[0m\r\n\x1b[2m{text}\x1b[0m\r\n");
        self.push(Sanitizer::new().feed(line.as_bytes()));
    }

    /// Un arranque nuevo: se limpia el scrollback para que el navegador no muestre la corrida anterior como si fuera esta.
    pub fn new_boot(&self) {
        self.ring.lock().unwrap().clear();
        self.push(b"\x1b[0m\r\n\x1b[2m--- consola reiniciada ---\x1b[0m\r\n".to_vec());
    }

    /// Conecta al socket de COM1 y bombea hasta que se cierre.  Reintenta hasta `wait` (QEMU crea el socket unos cientos
    /// de ms despues de lanzarse).  Devuelve cuando la conexion termina o no se pudo establecer.
    pub async fn attach(self: Arc<Self>, path: PathBuf, wait: Duration) {
        let deadline = tokio::time::Instant::now() + wait;
        let stream = loop {
            match UnixStream::connect(&path).await {
                Ok(s) => break s,
                Err(_) if tokio::time::Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(e) => {
                    tracing::warn!("consola: no se pudo conectar a {}: {e}", path.display());
                    return;
                }
            }
        };
        let (mut rd, wr) = stream.into_split();
        *self.writer.lock().await = Some(wr);
        self.connected.store(true, Ordering::Relaxed);
        let _ = self.changes.send(true);
        let mut san = Sanitizer::new(); // un filtro por conexion: no arrastra el estado de una secuencia cortada
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => self.push(san.feed(&buf[..n])),
            }
        }
        *self.writer.lock().await = None;
        self.connected.store(false, Ordering::Relaxed);
        let _ = self.changes.send(false);
    }

    pub async fn send_input(&self, data: &[u8]) -> Result<(), ConsoleError> {
        if !self.input_enabled {
            return Err(ConsoleError::InputDisabled);
        }
        if data.len() > MAX_INPUT {
            return Err(ConsoleError::TooLarge(data.len()));
        }
        let mut w = self.writer.lock().await;
        match w.as_mut() {
            None => Err(ConsoleError::NotConnected),
            Some(w) => w.write_all(data).await.map_err(|e| ConsoleError::Io(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixListener;

    async fn server(dir: &std::path::Path) -> (PathBuf, UnixListener) {
        let p = dir.join("console.sock");
        let l = UnixListener::bind(&p).unwrap();
        (p, l)
    }

    async fn until(mut f: impl FnMut() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("la condicion no se cumplio a tiempo");
    }

    #[tokio::test]
    async fn lo_que_llega_se_filtra_antes_de_guardarse_y_repartirse() {
        let d = tempfile::tempdir().unwrap();
        let (p, l) = server(d.path()).await;
        let c = Console::new(64, false);
        tokio::spawn(c.clone().attach(p, Duration::from_secs(2)));
        let (mut s, _) = l.accept().await.unwrap();
        s.write_all(b"hola \x1b]52;c;QUJD\x07mundo \x1b[6n\x1b[31mrojo\x1b[0m\r\n").await.unwrap();
        until(|| c.total_bytes() > 10).await;
        let (snap, _rx) = c.snapshot_and_subscribe();
        assert_eq!(String::from_utf8_lossy(&snap), "hola mundo \x1b[31mrojo\x1b[0m\r\n");
    }

    #[tokio::test]
    async fn el_scrollback_esta_acotado() {
        let d = tempfile::tempdir().unwrap();
        let (p, l) = server(d.path()).await;
        let c = Console::new(1, false); // 1 KiB
        tokio::spawn(c.clone().attach(p, Duration::from_secs(2)));
        let (mut s, _) = l.accept().await.unwrap();
        s.write_all(&vec![b'x'; 5000]).await.unwrap();
        s.write_all(b"FIN").await.unwrap();
        until(|| c.total_bytes() >= 5003).await;
        let (snap, _) = c.snapshot_and_subscribe();
        assert_eq!(snap.len(), 1024);
        assert!(snap.ends_with(b"FIN"), "se conserva lo MAS RECIENTE");
    }

    #[tokio::test]
    async fn un_visor_tardio_recibe_lo_anterior_y_lo_nuevo_sin_repetir_ni_perder() {
        let d = tempfile::tempdir().unwrap();
        let (p, l) = server(d.path()).await;
        let c = Console::new(64, false);
        tokio::spawn(c.clone().attach(p, Duration::from_secs(2)));
        let (mut s, _) = l.accept().await.unwrap();
        s.write_all(b"AAA").await.unwrap();
        until(|| c.total_bytes() >= 3).await;
        let (snap, mut rx) = c.snapshot_and_subscribe();
        s.write_all(b"BBB").await.unwrap();
        let nuevo = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!(snap, b"AAA");
        assert_eq!(&**nuevo, b"BBB");
    }

    #[tokio::test]
    async fn la_entrada_nace_deshabilitada_y_se_descarta() {
        let d = tempfile::tempdir().unwrap();
        let (p, l) = server(d.path()).await;
        let c = Console::new(64, false);
        tokio::spawn(c.clone().attach(p, Duration::from_secs(2)));
        let (mut s, _) = l.accept().await.unwrap();
        until(|| c.connected()).await;
        assert_eq!(c.send_input(b"rm -rf /\n").await, Err(ConsoleError::InputDisabled));
        // y nada llego al socket
        let mut b = [0u8; 16];
        let r = tokio::time::timeout(Duration::from_millis(200), s.read(&mut b)).await;
        assert!(r.is_err(), "no debio llegar ningun byte");
    }

    #[tokio::test]
    async fn con_la_entrada_habilitada_llega_al_invitado() {
        let d = tempfile::tempdir().unwrap();
        let (p, l) = server(d.path()).await;
        let c = Console::new(64, true);
        tokio::spawn(c.clone().attach(p, Duration::from_secs(2)));
        let (mut s, _) = l.accept().await.unwrap();
        until(|| c.connected()).await;
        c.send_input(b"abc").await.unwrap();
        let mut b = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut b)).await.unwrap().unwrap();
        assert_eq!(&b, b"abc");
        assert_eq!(c.send_input(&vec![0u8; MAX_INPUT + 1]).await, Err(ConsoleError::TooLarge(MAX_INPUT + 1)));
    }

    #[tokio::test]
    async fn cerrarse_el_socket_marca_la_consola_desconectada() {
        let d = tempfile::tempdir().unwrap();
        let (p, l) = server(d.path()).await;
        let c = Console::new(64, true);
        let mut ch = c.changes();
        tokio::spawn(c.clone().attach(p, Duration::from_secs(2)));
        let (s, _) = l.accept().await.unwrap();
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), ch.recv()).await.unwrap().unwrap(), true);
        drop(s);
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), ch.recv()).await.unwrap().unwrap(), false);
        assert!(!c.connected());
        assert_eq!(c.send_input(b"x").await, Err(ConsoleError::NotConnected));
    }

    #[tokio::test]
    async fn sin_servidor_attach_se_rinde_sin_colgarse() {
        let d = tempfile::tempdir().unwrap();
        let c = Console::new(64, false);
        let t = tokio::time::timeout(Duration::from_secs(3), c.clone().attach(d.path().join("no.sock"), Duration::from_millis(300)));
        assert!(t.await.is_ok());
        assert!(!c.connected());
    }

    #[tokio::test]
    async fn new_boot_limpia_la_corrida_anterior() {
        let c = Console::new(64, false);
        c.push(b"corrida vieja".to_vec());
        c.new_boot();
        let (snap, _) = c.snapshot_and_subscribe();
        let t = String::from_utf8_lossy(&snap);
        assert!(!t.contains("vieja") && t.contains("consola reiniciada"), "{t:?}");
    }
}
