//! Seguir un archivo que otro proceso (QEMU) esta escribiendo, linea por linea, desde un desplazamiento.
//!
//! Por que un archivo y no un socket: el archivo es DURABLE y REPRODUCIBLE.  Si el daemon se reinicia (la VM sigue viva, R7), retoma desde el desplazamiento
//! que dejo confirmado en la base y no pierde ni repite nada; con un socket, lo que QEMU emite mientras nadie escucha se tira.  El precio es la latencia
//! de sondeo (decenas de ms), que para "en vivo" en un navegador sobra.
//!
//! Una linea es lo que termina en `\n` (se le quita un `\r` final: la UART lo agrega).  Lo que viene sin salto todavia no es una linea: se espera.  Una
//! "linea" que crece mas que `MAX_PENDING` sin cerrarse no es una linea: se descarta hasta el proximo salto y se avisa como `TooLong`.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

pub const MAX_PENDING: usize = 8192;
const CHUNK: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Item {
    Line(Vec<u8>),
    /// Una linea que no cerro en `MAX_PENDING` bytes: no hay nada que parsear, pero hay que contarla.
    TooLong,
}

#[derive(Debug)]
pub struct Poll {
    pub items: Vec<Item>,
    /// Hasta donde se consumio: el desplazamiento del primer byte de la proxima linea sin leer.
    pub consumed_to: u64,
    /// ¿Se llego al final del archivo?
    pub eof: bool,
    /// Largo del archivo al leer: `len - consumed_to` es el atraso de la ingesta, en bytes.
    pub len: u64,
    /// ¿El archivo se escribio hace poco (<= `fresh`)?  Junto con `eof`, dice que lo leido es "en vivo" y no recuperacion.
    pub fresh: bool,
    /// El archivo era mas chico que el desplazamiento: alguien lo recreo.  Se relee desde 0.
    pub truncated: bool,
}

pub struct Follower {
    path: PathBuf,
    /// desplazamiento del primer byte NO consumido en una linea completa
    off: u64,
    pending: Vec<u8>,
    skipping: bool,
}

impl Follower {
    pub fn new(path: &Path, off: u64) -> Follower {
        Follower { path: path.to_owned(), off, pending: Vec::new(), skipping: false }
    }

    pub fn offset(&self) -> u64 {
        self.off
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Lee lo que haya ahora.  Un archivo que todavia no existe es "nada que leer", no un error: QEMU lo crea al arrancar.
    pub async fn poll(&mut self, fresh: Duration) -> io::Result<Poll> {
        let mut f = match tokio::fs::File::open(&self.path).await {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Poll { items: vec![], consumed_to: self.off, eof: true, len: 0, fresh: false, truncated: false })
            }
            Err(e) => return Err(e),
        };
        let md = f.metadata().await?;
        let len = md.len();
        let mut truncated = false;
        if len < self.off + self.pending.len() as u64 {
            truncated = true;
            self.off = 0;
            self.pending.clear();
            self.skipping = false;
        }
        let from = self.off + self.pending.len() as u64;
        f.seek(io::SeekFrom::Start(from)).await?;
        let want = ((len - from.min(len)) as usize).min(CHUNK);
        let mut buf = vec![0u8; want];
        let mut got = 0;
        while got < want {
            let n = f.read(&mut buf[got..]).await?;
            if n == 0 {
                break;
            }
            got += n;
        }
        buf.truncate(got);
        let mut items = Vec::new();
        for &b in &buf {
            if b == b'\n' {
                if self.skipping {
                    self.skipping = false;
                    self.off += self.pending.len() as u64 + 1;
                    self.pending.clear();
                    continue;
                }
                let mut line = std::mem::take(&mut self.pending);
                self.off += line.len() as u64 + 1;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if !line.is_empty() {
                    items.push(Item::Line(line));
                }
            } else if self.skipping {
                self.pending.push(b);
                if self.pending.len() > MAX_PENDING {
                    self.off += self.pending.len() as u64;       // seguimos descartando: lo consumido ya no se relee
                    self.pending.clear();
                }
            } else {
                self.pending.push(b);
                if self.pending.len() > MAX_PENDING {
                    items.push(Item::TooLong);
                    self.skipping = true;
                    self.off += self.pending.len() as u64;
                    self.pending.clear();
                }
            }
        }
        let eof = from + got as u64 >= len;
        let fresh_ok = md.modified().ok().and_then(|m| SystemTime::now().duration_since(m).ok()).is_some_and(|d| d <= fresh);
        Ok(Poll { items, consumed_to: self.off, eof, len, fresh: fresh_ok, truncated })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn lines(p: &Poll) -> Vec<String> {
        p.items.iter().filter_map(|i| if let Item::Line(l) = i { Some(String::from_utf8_lossy(l).into_owned()) } else { None }).collect()
    }

    #[tokio::test]
    async fn sigue_un_archivo_que_crece_y_no_entrega_lineas_a_medias() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.ndjson");
        let mut f = Follower::new(&p, 0);
        assert!(f.poll(Duration::from_secs(1)).await.unwrap().items.is_empty(), "un archivo que todavia no existe no es un error");
        let mut w = std::fs::OpenOptions::new().create(true).append(true).open(&p).unwrap();
        w.write_all(b"uno\r\ndos\ntre").unwrap();
        let r = f.poll(Duration::from_secs(5)).await.unwrap();
        assert_eq!(lines(&r), vec!["uno", "dos"], "la tercera no cerro: todavia no es una linea");
        assert_eq!(r.consumed_to, 9);
        assert!(r.eof && r.fresh);
        w.write_all(b"s\n\n\ncuatro\n").unwrap();
        let r = f.poll(Duration::from_secs(5)).await.unwrap();
        assert_eq!(lines(&r), vec!["tres", "cuatro"], "las lineas vacias no cuentan");
        assert_eq!(r.consumed_to, std::fs::metadata(&p).unwrap().len());
    }

    #[tokio::test]
    async fn retoma_desde_un_desplazamiento_sin_repetir_ni_saltear() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.ndjson");
        std::fs::write(&p, b"uno\ndos\ntres\n").unwrap();
        let mut f = Follower::new(&p, 4);
        assert_eq!(lines(&f.poll(Duration::from_secs(5)).await.unwrap()), vec!["dos", "tres"]);
        let mut g = Follower::new(&p, 0);
        let all = lines(&g.poll(Duration::from_secs(5)).await.unwrap());
        assert_eq!(all, vec!["uno", "dos", "tres"]);
    }

    #[tokio::test]
    async fn una_linea_gigante_se_descarta_y_se_cuenta_y_lo_siguiente_se_lee() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.ndjson");
        let mut data = vec![b'x'; MAX_PENDING * 3];
        data.extend_from_slice(b"\nbuena\n");
        std::fs::write(&p, &data).unwrap();
        let mut f = Follower::new(&p, 0);
        let r = f.poll(Duration::from_secs(5)).await.unwrap();
        assert_eq!(r.items.iter().filter(|i| **i == Item::TooLong).count(), 1);
        assert_eq!(lines(&r), vec!["buena"]);
        assert_eq!(r.consumed_to, data.len() as u64);
    }

    #[tokio::test]
    async fn un_archivo_recreado_se_relee_desde_el_principio_y_lo_dice() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.ndjson");
        std::fs::write(&p, b"uno\ndos\n").unwrap();
        let mut f = Follower::new(&p, 0);
        f.poll(Duration::from_secs(5)).await.unwrap();
        std::fs::write(&p, b"nuevo\n").unwrap();
        let r = f.poll(Duration::from_secs(5)).await.unwrap();
        assert!(r.truncated);
        assert_eq!(lines(&r), vec!["nuevo"]);
    }

    #[tokio::test]
    async fn lo_viejo_no_es_en_vivo() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.ndjson");
        std::fs::write(&p, b"x\n").unwrap();
        let old = SystemTime::now() - Duration::from_secs(60);
        std::fs::File::options().write(true).open(&p).unwrap().set_modified(old).unwrap();
        let mut f = Follower::new(&p, 0);
        let r = f.poll(Duration::from_secs(3)).await.unwrap();
        assert!(r.eof && !r.fresh, "se leyo todo, pero escrito hace un minuto: recuperacion, no vivo");
    }

    #[tokio::test]
    async fn un_archivo_grande_se_lee_por_tandas_y_eof_solo_al_final() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.ndjson");
        let mut data = Vec::new();
        for n in 0..40_000 {
            data.extend_from_slice(format!("linea numero {n}\n").as_bytes());
        }
        std::fs::write(&p, &data).unwrap();
        let mut f = Follower::new(&p, 0);
        let (mut total, mut polls, mut eof_early) = (0, 0, false);
        loop {
            let r = f.poll(Duration::from_secs(5)).await.unwrap();
            total += r.items.len();
            polls += 1;
            if r.eof {
                break;
            }
            eof_early |= r.consumed_to == data.len() as u64;
        }
        assert_eq!(total, 40_000);
        assert!(polls >= 2 && !eof_early, "{polls} lecturas");
    }
}
