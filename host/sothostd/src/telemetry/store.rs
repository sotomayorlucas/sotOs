//! Persistencia en SQLite (modo WAL): los eventos sellados, el avance de la lectura, las anclas del reloj, los rechazos y los contadores.
//!
//! **Una transaccion por lote.**  Los eventos, el desplazamiento del archivo que se leyo para producirlos, las anclas y los contadores entran juntos o
//! no entran: si el daemon muere en el medio, al volver retoma desde el desplazamiento que quedo confirmado y no hay ni evento perdido ni duplicado.  Eso
//! es lo que convierte "leer un archivo" en "exactamente una vez".
//!
//! `(instance, seq)` es la clave: `seq` crece por instancia a traves de los arranques, asi que un hueco es perdida del lado host (§1.5).  `(instance,
//! boot, uid)` es unico: el `uid` del invitado se reinicia en cada arranque, y un `uid` repetido dentro del mismo arranque es un duplicado, no un evento.
//!
//! `tsc` es u64 y SQLite solo guarda enteros con signo: se guarda el patron de bits (`as i64`) y se lee con `as u64`.

use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;

pub struct Store {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone)]
pub struct Row {
    pub seq: u64,
    pub boot: u64,
    pub uid: u64,
    pub parent_uid: u64,
    pub sot_kind: u32,
    pub class_uid: u32,
    pub activity_id: u32,
    pub severity: u32,
    pub os: u32,
    pub conn_id: u32,
    pub pid: u32,
    pub tsc: u64,
    pub received_ms: u64,
    pub time_ms: u64,
    pub time_source: String,
    pub live: bool,
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct Reject {
    pub boot: u64,
    pub received_ms: u64,
    pub reason: String,
    pub sample: Vec<u8>,
}

/// Todo lo que un lote deja en la base, en UNA transaccion.
#[derive(Default)]
pub struct Batch {
    pub rows: Vec<Row>,
    pub rejects: Vec<Reject>,
    /// anclas recibidas EN VIVO: (boot, tsc, host_ms)
    pub anchors: Vec<(u64, u64, u64)>,
    /// (nombre, incremento)
    pub counters: Vec<(&'static str, u64)>,
    /// (boot, ruta, desplazamiento ya consumido)
    pub offset: Option<(u64, String, u64)>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Filter {
    pub since: u64,
    pub limit: usize,
    pub kinds: Vec<u32>,
    pub os: Option<u32>,
    pub conn: Option<u32>,
    pub boot: Option<u64>,
    pub descending: bool,
    pub uid: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct Stats {
    pub events: u64,
    pub max_seq: u64,
    pub db_bytes: u64,
    pub by_kind: Vec<(u32, u64)>,
    pub by_os: Vec<(u32, u64)>,
    pub counters: Vec<(String, u64)>,
}

fn i(n: u64) -> i64 {
    n as i64
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Store> {
        let conn = Connection::open(path)?;
        // WAL: el lector (la API) no bloquea al escritor (la ingesta) y viceversa.  NORMAL en WAL pierde, a lo sumo, las ultimas transacciones ante un corte
        // de energia del HOST (nunca corrompe); el desplazamiento se confirma en la misma transaccion, asi que lo que se pierde se vuelve a leer del archivo.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS events(
                instance TEXT NOT NULL, seq INTEGER NOT NULL, boot INTEGER NOT NULL, uid INTEGER NOT NULL, parent_uid INTEGER NOT NULL,
                sot_kind INTEGER NOT NULL, class_uid INTEGER NOT NULL, activity_id INTEGER NOT NULL, severity INTEGER NOT NULL,
                os INTEGER NOT NULL, conn_id INTEGER NOT NULL, pid INTEGER NOT NULL, tsc INTEGER NOT NULL,
                received_ms INTEGER NOT NULL, time_ms INTEGER NOT NULL, time_source TEXT NOT NULL, live INTEGER NOT NULL, raw TEXT NOT NULL,
                PRIMARY KEY(instance, seq)) WITHOUT ROWID;
             CREATE UNIQUE INDEX IF NOT EXISTS ev_uid ON events(instance, boot, uid);
             CREATE INDEX IF NOT EXISTS ev_kind ON events(instance, sot_kind, seq);
             CREATE INDEX IF NOT EXISTS ev_conn ON events(instance, conn_id, seq);
             CREATE INDEX IF NOT EXISTS ev_os ON events(instance, os, seq);
             CREATE TABLE IF NOT EXISTS ingest(instance TEXT NOT NULL, boot INTEGER NOT NULL, path TEXT NOT NULL, off INTEGER NOT NULL,
                PRIMARY KEY(instance, boot));
             CREATE TABLE IF NOT EXISTS anchors(instance TEXT NOT NULL, boot INTEGER NOT NULL, tsc INTEGER NOT NULL, host_ms INTEGER NOT NULL,
                PRIMARY KEY(instance, boot, tsc));
             CREATE TABLE IF NOT EXISTS rejects(id INTEGER PRIMARY KEY AUTOINCREMENT, instance TEXT NOT NULL, boot INTEGER NOT NULL,
                received_ms INTEGER NOT NULL, reason TEXT NOT NULL, sample BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS counters(instance TEXT NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL, PRIMARY KEY(instance, name));
             CREATE TABLE IF NOT EXISTS export_state(instance TEXT NOT NULL, name TEXT NOT NULL, last_seq INTEGER NOT NULL, PRIMARY KEY(instance, name));
             INSERT OR IGNORE INTO meta(key, value) VALUES('schema', '1');",
        )?;
        Ok(Store { conn: Mutex::new(conn) })
    }

    /// Escribe un lote entero o nada.  Devuelve cuantos eventos quedaron (los duplicados por `(boot, uid)` se cuentan aparte y no entran).
    pub fn commit(&self, instance: &str, b: &Batch) -> rusqlite::Result<usize> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction()?;
        let mut inserted = 0usize;
        let mut dups = 0u64;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO events(instance, seq, boot, uid, parent_uid, sot_kind, class_uid, activity_id, severity, os, conn_id, pid, tsc,
                    received_ms, time_ms, time_source, live, raw) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
                 ON CONFLICT(instance, boot, uid) DO NOTHING",
            )?;
            for r in &b.rows {
                let n = ins.execute(params![
                    instance, i(r.seq), i(r.boot), i(r.uid), i(r.parent_uid), r.sot_kind, r.class_uid, r.activity_id, r.severity, r.os, r.conn_id,
                    r.pid, i(r.tsc), i(r.received_ms), i(r.time_ms), r.time_source, r.live as i64, r.raw
                ])?;
                if n == 1 { inserted += 1 } else { dups += 1 }
            }
            let mut insr = tx.prepare_cached("INSERT INTO rejects(instance, boot, received_ms, reason, sample) VALUES(?1,?2,?3,?4,?5)")?;
            for r in &b.rejects {
                insr.execute(params![instance, i(r.boot), i(r.received_ms), r.reason, r.sample])?;
            }
            let mut insa = tx.prepare_cached("INSERT OR IGNORE INTO anchors(instance, boot, tsc, host_ms) VALUES(?1,?2,?3,?4)")?;
            for &(boot, tsc, ms) in &b.anchors {
                insa.execute(params![instance, i(boot), i(tsc), i(ms)])?;
            }
            let mut cnt = tx.prepare_cached(
                "INSERT INTO counters(instance, name, value) VALUES(?1,?2,?3) ON CONFLICT(instance, name) DO UPDATE SET value = value + excluded.value",
            )?;
            for &(name, by) in &b.counters {
                if by > 0 { cnt.execute(params![instance, name, i(by)])?; }
            }
            if dups > 0 {
                cnt.execute(params![instance, "duplicates", i(dups)])?;
            }
            if let Some((boot, path, off)) = &b.offset {
                tx.execute(
                    "INSERT INTO ingest(instance, boot, path, off) VALUES(?1,?2,?3,?4) ON CONFLICT(instance, boot) DO UPDATE SET path = excluded.path, off = excluded.off",
                    params![instance, i(*boot), path, i(*off)],
                )?;
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    pub fn ingest_offset(&self, instance: &str, boot: u64) -> rusqlite::Result<Option<(String, u64)>> {
        let c = self.conn.lock().unwrap();
        c.query_row("SELECT path, off FROM ingest WHERE instance=?1 AND boot=?2", params![instance, i(boot)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })
        .optional()
    }

    pub fn max_seq(&self, instance: &str) -> rusqlite::Result<u64> {
        let c = self.conn.lock().unwrap();
        c.query_row("SELECT COALESCE(MAX(seq), 0) FROM events WHERE instance=?1", params![instance], |r| r.get::<_, i64>(0)).map(|n| n as u64)
    }

    /// Las ultimas anclas de un arranque (las mas viejas primero), para reconstruir el ajuste del reloj al reiniciar el daemon.
    pub fn anchors(&self, instance: &str, boot: u64, limit: usize) -> rusqlite::Result<Vec<(u64, u64)>> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare("SELECT tsc, host_ms FROM anchors WHERE instance=?1 AND boot=?2 ORDER BY tsc DESC LIMIT ?3")?;
        let mut v: Vec<(u64, u64)> = st
            .query_map(params![instance, i(boot), limit as i64], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))?
            .collect::<Result<_, _>>()?;
        v.reverse();
        Ok(v)
    }

    pub fn export_cursor(&self, instance: &str, name: &str) -> rusqlite::Result<u64> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT last_seq FROM export_state WHERE instance=?1 AND name=?2", params![instance, name], |r| r.get::<_, i64>(0))
            .optional()?
            .unwrap_or(0) as u64)
    }

    pub fn set_export_cursor(&self, instance: &str, name: &str, seq: u64) -> rusqlite::Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO export_state(instance, name, last_seq) VALUES(?1,?2,?3) ON CONFLICT(instance, name) DO UPDATE SET last_seq = excluded.last_seq",
            params![instance, name, i(seq)],
        )?;
        Ok(())
    }

    /// `(seq, raw)` de los eventos con `seq > after`, en orden: es lo que lee el exportador.
    pub fn events_after(&self, instance: &str, after: u64, limit: usize) -> rusqlite::Result<Vec<(u64, String)>> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare_cached("SELECT seq, raw FROM events WHERE instance=?1 AND seq>?2 ORDER BY seq LIMIT ?3")?;
        let v = st.query_map(params![instance, i(after), limit as i64], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?)))?.collect();
        v
    }

    pub fn query(&self, instance: &str, f: &Filter) -> rusqlite::Result<Vec<(u64, String)>> {
        let c = self.conn.lock().unwrap();
        let mut sql = String::from("SELECT seq, raw FROM events WHERE instance=?1");
        let mut args: Vec<rusqlite::types::Value> = vec![instance.to_owned().into()];
        let mut push = |cond: &str, v: rusqlite::types::Value, sql: &mut String| {
            args.push(v);
            sql.push_str(&format!(" AND {cond}?{}", args.len()));
        };
        if f.descending {
            if f.since > 0 { push("seq<", i(f.since).into(), &mut sql); }
        } else {
            push("seq>", i(f.since).into(), &mut sql);
        }
        if !f.kinds.is_empty() {
            let ks: Vec<String> = f.kinds.iter().map(|k| k.to_string()).collect();      // enteros ya validados: no hay texto del usuario en el SQL
            sql.push_str(&format!(" AND sot_kind IN ({})", ks.join(",")));
        }
        if let Some(os) = f.os { push("os=", i64::from(os).into(), &mut sql); }
        if let Some(cn) = f.conn { push("conn_id=", i64::from(cn).into(), &mut sql); }
        if let Some(b) = f.boot { push("boot=", i(b).into(), &mut sql); }
        if let Some(u) = f.uid { push("uid=", i(u).into(), &mut sql); }
        sql.push_str(if f.descending { " ORDER BY seq DESC" } else { " ORDER BY seq" });
        sql.push_str(&format!(" LIMIT {}", f.limit.clamp(1, 5000)));
        let mut st = c.prepare(&sql)?;
        let v = st
            .query_map(rusqlite::params_from_iter(args.iter()), |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?)))?
            .collect();
        v
    }

    pub fn stats(&self, instance: &str, db_path: &Path) -> rusqlite::Result<Stats> {
        let c = self.conn.lock().unwrap();
        let (events, max_seq): (i64, i64) =
            c.query_row("SELECT COUNT(*), COALESCE(MAX(seq),0) FROM events WHERE instance=?1", params![instance], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut by_kind = Vec::new();
        for r in c.prepare("SELECT sot_kind, COUNT(*) FROM events WHERE instance=?1 GROUP BY sot_kind ORDER BY sot_kind")?
            .query_map(params![instance], |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, i64>(1)? as u64)))? {
            by_kind.push(r?);
        }
        let mut by_os = Vec::new();
        for r in c.prepare("SELECT os, COUNT(*) FROM events WHERE instance=?1 GROUP BY os ORDER BY os")?
            .query_map(params![instance], |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, i64>(1)? as u64)))? {
            by_os.push(r?);
        }
        let mut counters = Vec::new();
        for r in c.prepare("SELECT name, value FROM counters WHERE instance=?1 ORDER BY name")?
            .query_map(params![instance], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))? {
            counters.push(r?);
        }
        let db_bytes = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
        Ok(Stats { events: events as u64, max_seq: max_seq as u64, db_bytes, by_kind, by_os, counters })
    }

    /// Los ultimos rechazos (razon + muestra), para que el operador vea POR QUE una linea no entro.
    pub fn recent_rejects(&self, instance: &str, limit: usize) -> rusqlite::Result<Vec<(u64, String, String)>> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare("SELECT received_ms, reason, sample FROM rejects WHERE instance=?1 ORDER BY id DESC LIMIT ?2")?;
        let v = st
            .query_map(params![instance, limit as i64], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?, String::from_utf8_lossy(&r.get::<_, Vec<u8>>(2)?).into_owned()))
            })?
            .collect();
        v
    }

    /// Poda: deja los `keep` eventos mas nuevos.  Devuelve cuantos borro.
    pub fn prune(&self, instance: &str, keep: u64) -> rusqlite::Result<u64> {
        let c = self.conn.lock().unwrap();
        let max: i64 = c.query_row("SELECT COALESCE(MAX(seq),0) FROM events WHERE instance=?1", params![instance], |r| r.get(0))?;
        let cut = max - keep as i64;
        if cut <= 0 { return Ok(0); }
        Ok(c.execute("DELETE FROM events WHERE instance=?1 AND seq<=?2", params![instance, cut])? as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(seq: u64, uid: u64, kind: u32, os: u32, conn: u32) -> Row {
        Row {
            seq, boot: 1, uid, parent_uid: 0, sot_kind: kind, class_uid: 1001, activity_id: 14, severity: 1, os, conn_id: conn, pid: 1,
            tsc: u64::MAX - uid, received_ms: 1000 + seq, time_ms: 1000 + seq, time_source: "receive".into(), live: true,
            raw: format!("{{\"n\":{seq}}}"),
        }
    }

    fn tmp() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("t.sqlite");
        (d, p)
    }

    #[test]
    fn el_lote_es_atomico_y_el_desplazamiento_viaja_con_los_eventos() {
        let (_d, p) = tmp();
        let s = Store::open(&p).unwrap();
        let b = Batch { rows: vec![row(1, 10, 3, 200, 5), row(2, 11, 3, 200, 5)], offset: Some((1, "a.ndjson".into(), 321)), ..Default::default() };
        assert_eq!(s.commit("i", &b).unwrap(), 2);
        assert_eq!(s.ingest_offset("i", 1).unwrap(), Some(("a.ndjson".into(), 321)));
        assert_eq!(s.max_seq("i").unwrap(), 2);
        // un lote que falla a la mitad NO deja nada: seq 3 y luego una fila con una clave nula en una columna NOT NULL no se puede armar con tipos,
        // asi que se fuerza el fallo con un segundo lote que rompe la transaccion por PRIMARY KEY (misma seq, distinto uid)
        let mala = Batch { rows: vec![row(3, 12, 3, 200, 5), row(2, 99, 3, 200, 5)], offset: Some((1, "a.ndjson".into(), 999)), ..Default::default() };
        assert!(s.commit("i", &mala).is_err(), "misma (instance, seq) con otro uid: viola la clave");
        assert_eq!(s.max_seq("i").unwrap(), 2, "ni el evento bueno de ese lote quedo");
        assert_eq!(s.ingest_offset("i", 1).unwrap().unwrap().1, 321, "ni el desplazamiento avanzo");
    }

    #[test]
    fn un_uid_repetido_en_el_mismo_arranque_es_un_duplicado_y_se_cuenta() {
        let (_d, p) = tmp();
        let s = Store::open(&p).unwrap();
        s.commit("i", &Batch { rows: vec![row(1, 10, 3, 200, 5)], ..Default::default() }).unwrap();
        let n = s.commit("i", &Batch { rows: vec![row(2, 10, 3, 200, 5), row(3, 11, 3, 200, 5)], ..Default::default() }).unwrap();
        assert_eq!(n, 1);
        let st = s.stats("i", &p).unwrap();
        assert_eq!(st.events, 2);
        assert!(st.counters.contains(&("duplicates".to_string(), 1)));
        // pero el MISMO uid en OTRO arranque es otro evento
        let mut r = row(4, 10, 3, 200, 5);
        r.boot = 2;
        assert_eq!(s.commit("i", &Batch { rows: vec![r], ..Default::default() }).unwrap(), 1);
    }

    #[test]
    fn un_tsc_grande_sobrevive_al_viaje() {
        let (_d, p) = tmp();
        let s = Store::open(&p).unwrap();
        let mut r = row(1, 1, 3, 200, 0);
        r.tsc = u64::MAX;
        s.commit("i", &Batch { rows: vec![r], anchors: vec![(1, 1u64 << 62, 5), (1, 7, 6)], ..Default::default() }).unwrap();
        let a = s.anchors("i", 1, 10).unwrap();
        assert_eq!(a, vec![(7, 6), (1u64 << 62, 5)], "mas viejas primero, y un TSC de 62 bits entero (un TSC real es < 2^63: el orden con signo coincide)");
        let st = s.query("i", &Filter { limit: 1, ..Default::default() }).unwrap();
        assert_eq!(st.len(), 1);
    }

    #[test]
    fn las_consultas_filtran_y_pagina_por_seq() {
        let (_d, p) = tmp();
        let s = Store::open(&p).unwrap();
        let rows: Vec<Row> = (1..=20).map(|n| row(n, 100 + n, if n % 2 == 0 { 30 } else { 3 }, if n % 5 == 0 { 100 } else { 200 }, (n % 3) as u32)).collect();
        s.commit("i", &Batch { rows, ..Default::default() }).unwrap();
        let all = s.query("i", &Filter { limit: 100, ..Default::default() }).unwrap();
        assert_eq!(all.len(), 20);
        assert!(all.windows(2).all(|w| w[0].0 < w[1].0));
        let k30 = s.query("i", &Filter { limit: 100, kinds: vec![30], ..Default::default() }).unwrap();
        assert_eq!(k30.len(), 10);
        let win = s.query("i", &Filter { limit: 100, os: Some(100), ..Default::default() }).unwrap();
        assert_eq!(win.iter().map(|x| x.0).collect::<Vec<_>>(), vec![5, 10, 15, 20]);
        let conn1 = s.query("i", &Filter { limit: 100, conn: Some(1), ..Default::default() }).unwrap();
        assert!(conn1.iter().all(|x| x.0 % 3 == 1));
        let page = s.query("i", &Filter { since: 10, limit: 3, ..Default::default() }).unwrap();
        assert_eq!(page.iter().map(|x| x.0).collect::<Vec<_>>(), vec![11, 12, 13]);
        let last = s.query("i", &Filter { limit: 3, descending: true, ..Default::default() }).unwrap();
        assert_eq!(last.iter().map(|x| x.0).collect::<Vec<_>>(), vec![20, 19, 18]);
        let before = s.query("i", &Filter { since: 18, limit: 2, descending: true, ..Default::default() }).unwrap();
        assert_eq!(before.iter().map(|x| x.0).collect::<Vec<_>>(), vec![17, 16]);
        let by_uid = s.query("i", &Filter { limit: 5, uid: Some(105), ..Default::default() }).unwrap();
        assert_eq!(by_uid.len(), 1);
        // otra instancia no ve nada
        assert!(s.query("otra", &Filter { limit: 100, ..Default::default() }).unwrap().is_empty());
    }

    #[test]
    fn el_texto_del_usuario_nunca_llega_al_sql() {
        // los filtros son enteros tipados; aun asi, una instancia con comillas es un parametro, no SQL
        let (_d, p) = tmp();
        let s = Store::open(&p).unwrap();
        s.commit("a'; DROP TABLE events; --", &Batch { rows: vec![row(1, 1, 3, 200, 0)], ..Default::default() }).unwrap();
        assert_eq!(s.max_seq("a'; DROP TABLE events; --").unwrap(), 1);
        assert_eq!(s.max_seq("x").unwrap(), 0);
    }

    #[test]
    fn los_contadores_acumulan_y_los_rechazos_se_guardan_acotados() {
        let (_d, p) = tmp();
        let s = Store::open(&p).unwrap();
        for _ in 0..3 {
            s.commit("i", &Batch {
                counters: vec![("lines", 10), ("rejected_not_json", 1)],
                rejects: vec![Reject { boot: 1, received_ms: 5, reason: "not_json".into(), sample: b"basura".to_vec() }],
                ..Default::default()
            }).unwrap();
        }
        let st = s.stats("i", &p).unwrap();
        assert!(st.counters.contains(&("lines".to_string(), 30)));
        assert!(st.counters.contains(&("rejected_not_json".to_string(), 3)));
        assert_eq!(s.recent_rejects("i", 2).unwrap().len(), 2);
    }

    #[test]
    fn el_cursor_del_exportador_y_la_poda() {
        let (_d, p) = tmp();
        let s = Store::open(&p).unwrap();
        s.commit("i", &Batch { rows: (1..=10).map(|n| row(n, n, 3, 200, 0)).collect(), ..Default::default() }).unwrap();
        assert_eq!(s.export_cursor("i", "ndjson").unwrap(), 0);
        let ev = s.events_after("i", 0, 4).unwrap();
        assert_eq!(ev.len(), 4);
        s.set_export_cursor("i", "ndjson", ev.last().unwrap().0).unwrap();
        assert_eq!(s.export_cursor("i", "ndjson").unwrap(), 4);
        assert_eq!(s.events_after("i", 4, 100).unwrap().len(), 6);
        assert_eq!(s.prune("i", 3).unwrap(), 7);
        assert_eq!(s.events_after("i", 0, 100).unwrap().iter().map(|x| x.0).collect::<Vec<_>>(), vec![8, 9, 10]);
        assert_eq!(s.max_seq("i").unwrap(), 10, "podar no reinicia la numeracion");
    }

    #[test]
    fn reabrir_la_base_conserva_todo() {
        let (_d, p) = tmp();
        {
            let s = Store::open(&p).unwrap();
            s.commit("i", &Batch { rows: vec![row(1, 1, 3, 200, 0)], offset: Some((2, "b".into(), 77)), ..Default::default() }).unwrap();
        }
        let s = Store::open(&p).unwrap();
        assert_eq!(s.max_seq("i").unwrap(), 1);
        assert_eq!(s.ingest_offset("i", 2).unwrap(), Some(("b".into(), 77)));
    }
}
