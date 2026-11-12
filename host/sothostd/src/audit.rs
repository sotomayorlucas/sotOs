//! Log de auditoria append-only con hash encadenado.
//!
//! Cada operacion que el plano de gestion ejecuta (y cada intento rechazado) deja una linea.  El hash de cada linea
//! cubre la linea anterior, asi que editar, borrar o reordenar una entrada del medio rompe la cadena en ese punto y se
//! detecta (`verify`).  La roadmap lo pone en la Fase 6; se hace ahora porque es chico y porque es mas barato que cada
//! operacion nazca registrada que agregar el registro despues.
//!
//! LO QUE NO DETECTA, dicho: **truncar la cola**.  Una cadena de hashes prueba que lo que esta no fue alterado, no que
//! no falte lo ultimo.  Por eso `head()` expone `(seq, hash)` de la ultima entrada: quien necesite esa garantia lo ancla
//! afuera (lo copia, lo firma, lo manda al SIEM).  Y no es un log a prueba de alguien con root en el host: el que puede
//! reescribir el archivo entero puede rehacer la cadena.  Protege contra el error y la edicion torpe, no contra eso.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub seq: u64,
    pub ts_ms: u64,
    pub actor: String,
    pub op: String,
    pub args: Value,
    pub ok: bool,
    pub detail: String,
    pub prev: String,
    pub hash: String,
}

/// Lo que se hashea: la entrada SIN su propio hash, en el orden fijo de los campos.
#[derive(Serialize)]
struct Body<'a> {
    seq: u64,
    ts_ms: u64,
    actor: &'a str,
    op: &'a str,
    args: &'a Value,
    ok: bool,
    detail: &'a str,
    prev: &'a str,
}

fn digest(e: &Entry) -> String {
    let body = Body { seq: e.seq, ts_ms: e.ts_ms, actor: &e.actor, op: &e.op, args: &e.args, ok: e.ok, detail: &e.detail, prev: &e.prev };
    hex::encode(Sha256::digest(serde_json::to_vec(&body).expect("Body siempre serializa")))
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit log {path}: {msg}")]
    Io { path: String, msg: String },
    #[error("audit log ROTO en la linea {line}: {reason}")]
    Broken { line: usize, reason: String },
}

struct State {
    file: File,
    seq: u64,
    prev: String,
}

pub struct Audit {
    path: PathBuf,
    st: Mutex<State>,
}

impl Audit {
    /// Abre (o crea, con permisos 0600) y VERIFICA la cadena existente.  Si esta rota **no se abre**: seguir
    /// agregando entradas sobre una cadena rota las blanquea.  Falla cerrado.
    pub fn open(path: &Path) -> Result<Audit, AuditError> {
        let io = |m: String| AuditError::Io { path: path.display().to_string(), msg: m };
        let (seq, prev) = if path.exists() {
            let (n, last) = verify(path)?;
            (n, last)
        } else {
            (0, GENESIS.to_string())
        };
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| io(e.to_string()))?;
        Ok(Audit { path: path.to_path_buf(), st: Mutex::new(State { file, seq, prev }) })
    }

    pub fn append(&self, actor: &str, op: &str, args: Value, ok: bool, detail: &str) -> Result<Entry, AuditError> {
        let mut st = self.st.lock().unwrap();
        let mut e = Entry {
            seq: st.seq + 1,
            ts_ms: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0),
            actor: actor.to_string(),
            op: op.to_string(),
            args,
            ok,
            detail: detail.to_string(),
            prev: st.prev.clone(),
            hash: String::new(),
        };
        e.hash = digest(&e);
        let mut line = serde_json::to_vec(&e).map_err(|x| AuditError::Io { path: self.path.display().to_string(), msg: x.to_string() })?;
        line.push(b'\n');
        let io = |x: std::io::Error| AuditError::Io { path: self.path.display().to_string(), msg: x.to_string() };
        st.file.write_all(&line).map_err(io)?;
        st.file.sync_data().map_err(io)?;
        st.seq = e.seq;
        st.prev = e.hash.clone();
        Ok(e)
    }

    /// Las ultimas `limit` entradas (la mas nueva primero), solo las que cumplen `prefix` en el nombre de la operacion si se da.  Es una LECTURA del archivo: no toma el
    /// candado de escritura mas que para saber hasta donde leer, y devuelve ademas si la cadena COMPLETA verifica (una lectura de una cadena rota se avisa, no se oculta).
    pub fn read(&self, limit: usize, prefix: Option<&str>) -> Result<(Vec<Entry>, bool), AuditError> {
        let _guard = self.st.lock().unwrap();       // que no haya una escritura a medias (se suelta al terminar la lectura)
        let intact = verify(&self.path).is_ok();
        let f = File::open(&self.path).map_err(|e| AuditError::Io { path: self.path.display().to_string(), msg: e.to_string() })?;
        let mut all: Vec<Entry> = BufReader::new(f).lines().map_while(Result::ok).filter_map(|l| serde_json::from_str::<Entry>(&l).ok()).collect();
        if let Some(p) = prefix {
            all.retain(|e| e.op.starts_with(p));
        }
        all.reverse();
        all.truncate(limit);
        Ok((all, intact))
    }

    /// `(seq, hash)` de la ultima entrada: el ancla que se puede copiar afuera para detectar una cola truncada.
    pub fn head(&self) -> (u64, String) {
        let st = self.st.lock().unwrap();
        (st.seq, st.prev.clone())
    }
}

/// Recorre el archivo comprobando secuencia, enlace y hash.  Devuelve `(cantidad, hash de la ultima)`.
pub fn verify(path: &Path) -> Result<(u64, String), AuditError> {
    let f = File::open(path).map_err(|e| AuditError::Io { path: path.display().to_string(), msg: e.to_string() })?;
    let mut prev = GENESIS.to_string();
    let mut seq = 0u64;
    for (i, line) in BufReader::new(f).lines().enumerate() {
        let n = i + 1;
        let line = line.map_err(|e| AuditError::Broken { line: n, reason: e.to_string() })?;
        let e: Entry = serde_json::from_str(&line).map_err(|x| AuditError::Broken { line: n, reason: format!("no es una entrada: {x}") })?;
        if e.seq != seq + 1 {
            return Err(AuditError::Broken { line: n, reason: format!("secuencia {} donde se esperaba {} (¿entradas borradas o reordenadas?)", e.seq, seq + 1) });
        }
        if e.prev != prev {
            return Err(AuditError::Broken { line: n, reason: "`prev` no es el hash de la entrada anterior".into() });
        }
        if digest(&e) != e.hash {
            return Err(AuditError::Broken { line: n, reason: "el hash no corresponde al contenido (la entrada fue editada)".into() });
        }
        prev = e.hash;
        seq = e.seq;
    }
    Ok((seq, prev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    fn log(d: &Path) -> PathBuf {
        d.join("audit.log")
    }

    #[test]
    fn la_cadena_se_arma_y_se_verifica() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::open(&log(d.path())).unwrap();
        a.append("local", "vm.start", json!({"fresh": false}), true, "ok").unwrap();
        a.append("local", "vm.reset", json!({}), true, "").unwrap();
        a.append("local", "vm.poweroff", json!({}), false, "el invitado no apago").unwrap();
        let (n, h) = verify(&log(d.path())).unwrap();
        assert_eq!(n, 3);
        assert_eq!((n, h), a.head());
    }

    #[test]
    fn editar_una_entrada_del_medio_rompe_la_cadena_en_ESE_punto() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::open(&log(d.path())).unwrap();
        for i in 0..5 {
            a.append("local", "op", json!({ "i": i }), true, "").unwrap();
        }
        let t = std::fs::read_to_string(log(d.path())).unwrap();
        std::fs::write(log(d.path()), t.replacen("\"i\":2", "\"i\":9", 1)).unwrap();
        match verify(&log(d.path())) {
            Err(AuditError::Broken { line, reason }) => {
                assert_eq!(line, 3);
                assert!(reason.contains("editada"), "{reason}");
            }
            otro => panic!("{otro:?}"),
        }
    }

    #[test]
    fn borrar_o_reordenar_se_detecta() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::open(&log(d.path())).unwrap();
        for i in 0..4 {
            a.append("local", "op", json!({ "i": i }), true, "").unwrap();
        }
        let t = std::fs::read_to_string(log(d.path())).unwrap();
        let l: Vec<&str> = t.lines().collect();
        std::fs::write(log(d.path()), format!("{}\n{}\n{}\n", l[0], l[2], l[3])).unwrap(); // borra la 2
        assert!(matches!(verify(&log(d.path())), Err(AuditError::Broken { line: 2, .. })));
        std::fs::write(log(d.path()), format!("{}\n{}\n{}\n{}\n", l[0], l[2], l[1], l[3])).unwrap(); // reordena
        assert!(matches!(verify(&log(d.path())), Err(AuditError::Broken { line: 2, .. })));
    }

    #[test]
    fn recalcular_solo_el_hash_de_una_entrada_editada_tampoco_alcanza() {
        // el que edita y recalcula SU hash deja el `prev` de la siguiente apuntando al viejo
        let d = tempfile::tempdir().unwrap();
        let a = Audit::open(&log(d.path())).unwrap();
        for i in 0..3 {
            a.append("local", "op", json!({ "i": i }), true, "").unwrap();
        }
        let t = std::fs::read_to_string(log(d.path())).unwrap();
        let mut lines: Vec<String> = t.lines().map(String::from).collect();
        let mut e: Entry = serde_json::from_str(&lines[1]).unwrap();
        e.args = json!({"i": 99});
        e.hash = digest(&e);
        lines[1] = serde_json::to_string(&e).unwrap();
        std::fs::write(log(d.path()), lines.join("\n") + "\n").unwrap();
        assert!(matches!(verify(&log(d.path())), Err(AuditError::Broken { line: 3, .. })));
    }

    #[test]
    fn reabrir_continua_la_cadena() {
        let d = tempfile::tempdir().unwrap();
        {
            let a = Audit::open(&log(d.path())).unwrap();
            a.append("local", "uno", json!({}), true, "").unwrap();
        }
        let a = Audit::open(&log(d.path())).unwrap();
        let e = a.append("local", "dos", json!({}), true, "").unwrap();
        assert_eq!(e.seq, 2);
        assert_eq!(verify(&log(d.path())).unwrap().0, 2);
    }

    #[test]
    fn una_cadena_rota_no_se_abre_ni_se_blanquea() {
        let d = tempfile::tempdir().unwrap();
        {
            let a = Audit::open(&log(d.path())).unwrap();
            a.append("local", "uno", json!({}), true, "").unwrap();
            a.append("local", "dos", json!({}), true, "").unwrap();
        }
        let t = std::fs::read_to_string(log(d.path())).unwrap();
        std::fs::write(log(d.path()), t.replacen("uno", "UNO", 1)).unwrap();
        assert!(Audit::open(&log(d.path())).is_err(), "seguir agregando sobre una cadena rota la blanquea");
    }

    #[test]
    fn el_archivo_nace_0600() {
        let d = tempfile::tempdir().unwrap();
        Audit::open(&log(d.path())).unwrap();
        let m = std::fs::metadata(log(d.path())).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600);
    }

    #[test]
    fn la_cola_truncada_NO_se_detecta_y_head_es_el_ancla() {
        // lo dicho en la documentacion del modulo, probado: la cadena no ve que falte lo ultimo
        let d = tempfile::tempdir().unwrap();
        let a = Audit::open(&log(d.path())).unwrap();
        for i in 0..3 {
            a.append("local", "op", json!({ "i": i }), true, "").unwrap();
        }
        let ancla = a.head();
        let t = std::fs::read_to_string(log(d.path())).unwrap();
        let l: Vec<&str> = t.lines().collect();
        std::fs::write(log(d.path()), format!("{}\n{}\n", l[0], l[1])).unwrap();
        let (n, h) = verify(&log(d.path())).expect("una cola truncada no rompe la cadena");
        assert_ne!((n, h), ancla, "pero el ancla copiada afuera SI delata que falta la ultima");
    }

    #[test]
    fn muchas_escrituras_concurrentes_dejan_una_cadena_valida() {
        let d = tempfile::tempdir().unwrap();
        let a = Arc::new(Audit::open(&log(d.path())).unwrap());
        let hs: Vec<_> = (0..8)
            .map(|t| {
                let a = a.clone();
                std::thread::spawn(move || {
                    for i in 0..50 {
                        a.append("local", "op", json!({ "t": t, "i": i }), true, "").unwrap();
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(verify(&log(d.path())).unwrap().0, 400);
    }
}
