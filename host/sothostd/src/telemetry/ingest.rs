//! De una linea del invitado a un registro del host: validacion, estampado y reloj.
//!
//! El invitado escribe NDJSON por COM2 (contrato: docs/management-plane.md §1, esquema `docs/schemas/sottrace-event-v1.schema.json`).  Este modulo hace
//! las tres cosas que el contrato le asigna al host:
//!
//!   1. **Validar sin arreglar** (regla 6 del §1.2): una linea que no parsea o no cumple el contrato se DESCARTA Y SE CUENTA, con su razon; nunca se
//!      "repara".  La validacion es estructural (los campos que el host necesita para indexar y para no mentir); la validacion completa contra el esquema
//!      JSON la hace `tools/sottrace_schema.py` en los gates, sobre lo que este modulo produce.
//!   2. **Estampar** (`time` y `unmapped.sotos`, §1.5).  Por empalme de texto sobre la linea original, no re-serializando: el invitado decidio el orden de
//!      sus campos y sus bytes, y el registro del host es SU linea mas lo que el host agrega.
//!   3. **El reloj** (§1.4): `time` = ajuste lineal de las anclas (`tsc`, hora del host), o la hora de recepcion si todavia no hay ajuste.

use serde_json::Value;
use std::collections::VecDeque;

/// Tope de una linea.  El contrato dice 1024 B y el peor caso medido son 946; el doble deja margen sin dejar pasar basura.
pub const MAX_LINE: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    TooLong,
    NotUtf8,
    NotJson,
    NotObject,
    /// Falta un campo del contrato, o tiene otro tipo / fuera de rango.
    Field(&'static str),
    /// El invitado escribio algo que es del host (`time`, `unmapped.sotos`): el contrato lo prohibe.
    HostField(&'static str),
    /// El JSON es valido pero no tiene la forma que el empalme necesita (no termina en `}}`).
    Shape,
}

impl Reject {
    pub fn code(&self) -> &'static str {
        match self {
            Reject::TooLong => "too_long",
            Reject::NotUtf8 => "not_utf8",
            Reject::NotJson => "not_json",
            Reject::NotObject => "not_object",
            Reject::Field(_) => "bad_field",
            Reject::HostField(_) => "host_field",
            Reject::Shape => "bad_shape",
        }
    }
    pub fn detail(&self) -> String {
        match self {
            Reject::Field(f) | Reject::HostField(f) => format!("{}: {f}", self.code()),
            _ => self.code().to_owned(),
        }
    }
}

/// Lo que el host extrae de una linea valida para indexarla.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub uid: u64,
    pub parent_uid: u64,
    pub sot_kind: u32,
    pub class_uid: u32,
    pub activity_id: u32,
    pub severity: u32,
    /// `device.os.type_id` (100 Windows · 200 Linux · 300 macOS); 0 en los avisos del canal, que no los origina ninguna celda.
    pub os: u32,
    pub conn_id: u32,
    pub pid: u32,
    pub tsc: u64,
    /// Aviso *Events Lost* (kind 0, actividad 2): cuantos eventos perdio el invitado y en que anillo.
    pub lost: Option<(u64, u32)>,
    /// Aviso *Clock Anchor* (kind 0, actividad 3).
    pub is_anchor: bool,
}

fn u(v: &Value, what: &'static str) -> Result<u64, Reject> {
    v.as_u64().ok_or(Reject::Field(what))
}

fn small(v: &Value, what: &'static str, max: u64) -> Result<u32, Reject> {
    let n = u(v, what)?;
    if n > max {
        return Err(Reject::Field(what));
    }
    Ok(n as u32)
}

/// Valida una linea (sin el salto de linea final) y extrae lo que hace falta para indexarla.
pub fn parse_line(line: &[u8]) -> Result<Parsed, Reject> {
    if line.len() > MAX_LINE {
        return Err(Reject::TooLong);
    }
    let text = std::str::from_utf8(line).map_err(|_| Reject::NotUtf8)?;
    if !text.ends_with("}}") {
        // el empalme de `stamp` necesita que el objeto raiz termine en el cierre de `unmapped` + el suyo
        return if serde_json::from_str::<Value>(text).is_ok() { Err(Reject::Shape) } else { Err(Reject::NotJson) };
    }
    let v: Value = serde_json::from_str(text).map_err(|_| Reject::NotJson)?;
    let o = v.as_object().ok_or(Reject::NotObject)?;
    if o.contains_key("time") {
        return Err(Reject::HostField("time"));
    }
    let class_uid = small(o.get("class_uid").ok_or(Reject::Field("class_uid"))?, "class_uid", 100_000)?;
    let activity_id = small(o.get("activity_id").ok_or(Reject::Field("activity_id"))?, "activity_id", 1000)?;
    let type_uid = u(o.get("type_uid").ok_or(Reject::Field("type_uid"))?, "type_uid")?;
    if type_uid != u64::from(class_uid) * 100 + u64::from(activity_id) {
        return Err(Reject::Field("type_uid"));
    }
    let severity = small(o.get("severity_id").ok_or(Reject::Field("severity_id"))?, "severity_id", 6)?;
    let meta = o.get("metadata").and_then(Value::as_object).ok_or(Reject::Field("metadata"))?;
    let uid = u(meta.get("uid").ok_or(Reject::Field("metadata.uid"))?, "metadata.uid")?;
    if uid == 0 {
        return Err(Reject::Field("metadata.uid"));
    }
    if meta.get("version").and_then(Value::as_str) != Some("1.3.0") {
        return Err(Reject::Field("metadata.version"));
    }
    let pid = small(
        o.get("actor").and_then(|a| a.get("process")).and_then(|p| p.get("pid")).ok_or(Reject::Field("actor.process.pid"))?,
        "actor.process.pid",
        u64::from(u32::MAX),
    )?;
    let um = o.get("unmapped").and_then(Value::as_object).ok_or(Reject::Field("unmapped"))?;
    if um.contains_key("sotos") {
        return Err(Reject::HostField("unmapped.sotos"));
    }
    let tsc = u(um.get("tsc").ok_or(Reject::Field("unmapped.tsc"))?, "unmapped.tsc")?;
    let sot_kind = small(um.get("sot_kind").ok_or(Reject::Field("unmapped.sot_kind"))?, "unmapped.sot_kind", 255)?;
    let conn_id = small(um.get("conn_id").ok_or(Reject::Field("unmapped.conn_id"))?, "unmapped.conn_id", 65535)?;
    let parent_uid = u(um.get("parent_uid").ok_or(Reject::Field("unmapped.parent_uid"))?, "unmapped.parent_uid")?;
    if parent_uid >= uid && parent_uid != 0 {
        return Err(Reject::Field("unmapped.parent_uid"));          // un padre posterior (o el mismo) es un grafo que miente
    }
    let os = if sot_kind == 0 {
        if o.contains_key("device") {
            return Err(Reject::Field("device"));                   // los avisos del canal no los origina ninguna celda
        }
        0
    } else {
        let t = o.get("device").and_then(|d| d.get("os")).and_then(|x| x.get("type_id")).ok_or(Reject::Field("device.os.type_id"))?;
        let t = u(t, "device.os.type_id")?;
        if !matches!(t, 100 | 200 | 300) {
            return Err(Reject::Field("device.os.type_id"));
        }
        t as u32
    };
    // `stamp` EMPALMA texto (corta los dos ultimos `}}` e inserta `unmapped.sotos`): solo es correcto si lo ultimo del objeto raiz ES `unmapped`.  Se comprueba haciendo el empalme de verdad y
    // viendo que el resultado es EXACTAMENTE la linea mas `time` y `unmapped.sotos` (si no, el registro saldria con `sotos` dentro de otro objeto o con JSON roto: hallazgo de la revision
    // independiente).  No detecta claves REPETIDAS en el texto: serde se queda con la ultima, igual que cualquier consumidor «ultima gana».
    if !splice_is_exact(text, o) {
        return Err(Reject::Shape);
    }
    let lost = (sot_kind == 0 && activity_id == 2)
        .then(|| Some((um.get("lost")?.as_u64()?, um.get("ring")?.as_u64()? as u32)))
        .flatten();
    Ok(Parsed {
        uid, parent_uid, sot_kind, class_uid, activity_id, severity, os, conn_id, pid, tsc, lost,
        is_anchor: sot_kind == 0 && activity_id == 3,
    })
}

fn splice_is_exact(text: &str, original: &serde_json::Map<String, Value>) -> bool {
    let probe = Sotos { instance: "probe", boot: 0, seq: 0, received_ms: 0, time_source: "receive", image: "probe" };
    let Ok(Value::Object(got)) = serde_json::from_str::<Value>(&stamp(text, 0, &probe)) else { return false };
    let mut want = original.clone();
    want.insert("time".into(), Value::from(0u64));
    let Some(Value::Object(um)) = want.get_mut("unmapped") else { return false };
    um.insert("sotos".into(), serde_json::json!({"schema": 1, "instance": "probe", "boot": 0, "seq": 0, "received_ms": 0, "time_source": "receive", "image": "probe"}));
    got == want
}

/// Lo que el host agrega a cada evento (`unmapped.sotos`, §1.5).
pub struct Sotos<'a> {
    pub instance: &'a str,
    pub boot: u64,
    pub seq: u64,
    pub received_ms: u64,
    pub time_source: &'a str,
    pub image: &'a str,
}

/// El registro del host: la linea del invitado, con `time` adelante y `unmapped.sotos` al final.  `line` YA paso por `parse_line`.
pub fn stamp(line: &str, time_ms: u64, s: &Sotos<'_>) -> String {
    debug_assert!(line.starts_with('{') && line.ends_with("}}"));
    let sotos = serde_json::json!({
        "schema": 1, "instance": s.instance, "boot": s.boot, "seq": s.seq,
        "received_ms": s.received_ms, "time_source": s.time_source, "image": s.image,
    });
    let body = &line[1..line.len() - 2];          // sin la `{` inicial ni el `}}` final
    format!("{{\"time\":{time_ms},{body},\"sotos\":{sotos}}}}}")
}

// ───────────────────────────── el reloj ─────────────────────────────

/// Ajuste lineal (`tsc` -> hora del host) a partir de las anclas.
///
/// El TSC del invitado es lineal e invariante, y cada ancla es un par (`tsc`, hora del host al recibirla).  La hora de recepcion es la VERDADERA mas una
/// latencia que nunca es negativa (la linea no puede llegar antes de que se emita).  Por eso la recta correcta no pasa por el medio de la nube de puntos
/// -- un ancla que llego tarde la arrastraria--: es la recta mas ajustada que deja TODOS los puntos por encima (la cota inferior del reloj; el metodo del
/// casco convexo de Moon, Skelly y Towsley).  Un ancla tardia queda arriba de la recta y no la mueve; solo importan los que llegaron con menos atraso.
#[derive(Default, Clone)]
pub struct ClockFit {
    pts: VecDeque<(u64, u64)>,
    /// (tsc0, ms0, pendiente en ms por tick, ordenada en ms) · `None` hasta que hay dos puntos separados por >= 1 s
    fit: Option<(u64, u64, f64, f64)>,
}

const FIT_POINTS: usize = 64;
const FIT_MIN_SPAN_MS: u64 = 1000;

impl ClockFit {
    pub fn new() -> ClockFit {
        ClockFit::default()
    }

    pub fn len(&self) -> usize {
        self.pts.len()
    }

    pub fn is_ready(&self) -> bool {
        self.fit.is_some()
    }

    /// Una ancla RECIBIDA EN VIVO.  Las que llegan en una recuperacion (el daemon estuvo caido) no se agregan: su latencia es de minutos, no de ms.
    pub fn add(&mut self, tsc: u64, host_ms: u64) {
        if let Some(&(t, _)) = self.pts.back() {
            if tsc <= t {
                return;                                              // el TSC no retrocede dentro de un arranque: un ancla vieja o repetida se ignora
            }
        }
        self.pts.push_back((tsc, host_ms));
        while self.pts.len() > FIT_POINTS {
            self.pts.pop_front();
        }
        self.refit();
    }

    fn refit(&mut self) {
        self.fit = None;
        let (&(t0, m0), &(tn, mn)) = match (self.pts.front(), self.pts.back()) {
            (Some(a), Some(b)) => (a, b),
            _ => return,
        };
        if self.pts.len() < 2 || mn.saturating_sub(m0) < FIT_MIN_SPAN_MS || tn <= t0 {
            return;
        }
        let p: Vec<(f64, f64)> = self.pts.iter().map(|&(t, m)| ((t - t0) as f64, (m as i64 - m0 as i64) as f64)).collect();
        // casco convexo INFERIOR (los puntos ya vienen ordenados por x)
        let mut hull: Vec<(f64, f64)> = Vec::new();
        for &q in &p {
            while hull.len() >= 2 {
                let (a, b) = (hull[hull.len() - 2], hull[hull.len() - 1]);
                if (b.0 - a.0) * (q.1 - a.1) - (b.1 - a.1) * (q.0 - a.0) <= 0.0 {
                    hull.pop();                                      // b queda por encima del segmento a-q: no es del casco inferior
                } else {
                    break;
                }
            }
            hull.push(q);
        }
        // de las rectas que apoyan el casco, la que deja MENOS area por debajo de la nube (suma de atrasos minima) es la optima del problema lineal
        let mut best: Option<(f64, f64, f64)> = None;                // (suma de residuos, pendiente, ordenada)
        for w in hull.windows(2) {
            let (a, b) = (w[0], w[1]);
            let slope = (b.1 - a.1) / (b.0 - a.0);
            if !(slope.is_finite() && slope > 0.0) {
                continue;                                            // un TSC que no avanza con el reloj no es un reloj
            }
            let icpt = a.1 - slope * a.0;
            let resid: f64 = p.iter().map(|&(x, y)| y - icpt - slope * x).sum();
            if best.map_or(true, |(r, _, _)| resid < r) {
                best = Some((resid, slope, icpt));
            }
        }
        if let Some((_, slope, icpt)) = best {
            self.fit = Some((t0, m0, slope, icpt));
        }
    }

    /// La hora del host (ms desde la epoca) a la que pasó el evento con ese `tsc`, o `None` si todavia no hay ajuste.
    pub fn estimate(&self, tsc: u64) -> Option<u64> {
        let (t0, m0, slope, icpt) = self.fit?;
        let dx = if tsc >= t0 { (tsc - t0) as f64 } else { -((t0 - tsc) as f64) };
        let ms = m0 as f64 + icpt + slope * dx;
        (ms.is_finite() && ms > 0.0).then(|| ms.round() as u64)
    }
}

// ───────────────────────────── pruebas ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    const GOOD: &str = r#"{"class_uid":1001,"class_name":"File System Activity","activity_id":14,"activity_name":"Open","category_uid":1,"type_uid":100114,"severity_id":1,"metadata":{"uid":7,"version":"1.3.0","product":{"name":"sotOS","vendor_name":"BASE4","feature":{"name":"sottrace"}}},"actor":{"process":{"pid":2}},"device":{"os":{"type_id":200}},"file":{"type_id":1,"path":"/etc/passwd"},"count":0,"action_id":1,"action":"Allowed","unmapped":{"tsc":123456,"sot_kind":3,"conn_id":5,"parent_uid":6}}"#;
    const ANCHOR: &str = r#"{"class_uid":0,"class_name":"Base Event","activity_id":3,"activity_name":"Clock Anchor","category_uid":0,"type_uid":3,"severity_id":1,"metadata":{"uid":9,"version":"1.3.0","product":{"name":"sotOS","vendor_name":"BASE4","feature":{"name":"sottrace"}}},"actor":{"process":{"pid":0}},"unmapped":{"tsc":999,"sot_kind":0,"conn_id":0,"parent_uid":0}}"#;
    const LOST: &str = r#"{"class_uid":0,"class_name":"Base Event","activity_id":2,"activity_name":"Events Lost","category_uid":0,"type_uid":2,"severity_id":3,"metadata":{"uid":10,"version":"1.3.0","product":{"name":"sotOS","vendor_name":"BASE4","feature":{"name":"sottrace"}}},"actor":{"process":{"pid":0}},"unmapped":{"tsc":1000,"sot_kind":0,"conn_id":0,"parent_uid":0,"lost":41,"ring":3}}"#;

    #[test]
    fn una_linea_buena_se_indexa() {
        let p = parse_line(GOOD.as_bytes()).unwrap();
        assert_eq!((p.uid, p.parent_uid, p.sot_kind, p.os, p.conn_id, p.pid, p.tsc), (7, 6, 3, 200, 5, 2, 123456));
        assert!(!p.is_anchor && p.lost.is_none());
    }

    #[test]
    fn los_avisos_del_canal_se_reconocen_y_no_tienen_personalidad() {
        let a = parse_line(ANCHOR.as_bytes()).unwrap();
        assert!(a.is_anchor && a.os == 0 && a.sot_kind == 0);
        let l = parse_line(LOST.as_bytes()).unwrap();
        assert_eq!(l.lost, Some((41, 3)));
        // un aviso con `device` es invalido: no lo origino ninguna celda
        let con_device = ANCHOR.replace(r#""actor""#, r#""device":{"os":{"type_id":200}},"actor""#);
        assert_eq!(parse_line(con_device.as_bytes()).unwrap_err(), Reject::Field("device"));
    }

    #[test]
    fn lo_que_no_cumple_el_contrato_se_rechaza_con_su_razon_y_no_se_arregla() {
        let casos: Vec<(String, Reject)> = vec![
            (GOOD.replace("100114", "100115"), Reject::Field("type_uid")),
            (GOOD.replace(r#""uid":7"#, r#""uid":0"#), Reject::Field("metadata.uid")),
            (GOOD.replace("\"1.3.0\"", "\"1.1.0\""), Reject::Field("metadata.version")),
            (GOOD.replace(r#""type_id":200"#, r#""type_id":7"#), Reject::Field("device.os.type_id")),
            (GOOD.replace(r#""device":{"os":{"type_id":200}},"#, ""), Reject::Field("device.os.type_id")),
            (GOOD.replace(r#""parent_uid":6"#, r#""parent_uid":7"#), Reject::Field("unmapped.parent_uid")),
            (GOOD.replace(r#""parent_uid":6"#, r#""parent_uid":99"#), Reject::Field("unmapped.parent_uid")),
            (GOOD.replace(r#""conn_id":5"#, r#""conn_id":70000"#), Reject::Field("unmapped.conn_id")),
            (GOOD.replace(r#"{"class_uid""#, r#"{"time":1,"class_uid""#), Reject::HostField("time")),
            (GOOD.replace(r#""sot_kind":3"#, r#""sot_kind":3,"sotos":{}"#), Reject::HostField("unmapped.sotos")),
            (format!("{}x", GOOD), Reject::NotJson),
            (GOOD[..GOOD.len() - 5].to_string(), Reject::NotJson),
            ("[1,2,3]}}".to_string(), Reject::NotJson),
        ];
        for (l, want) in casos {
            assert_eq!(parse_line(l.as_bytes()).unwrap_err(), want, "{:.80}", l);
        }
        assert_eq!(parse_line(&[b'x'; MAX_LINE + 1]).unwrap_err(), Reject::TooLong);
        assert_eq!(parse_line(&[0xFF, 0xFE, b'}', b'}']).unwrap_err(), Reject::NotUtf8);
        assert_eq!(parse_line(b"{\"a\":1}}").unwrap_err(), Reject::NotJson);
    }

    #[test]
    fn dos_eventos_fundidos_por_una_linea_cortada_no_pasan() {
        // el sumidero de COM2 puede cortar una linea a mitad (COM2_STALL_GIVEUP): lo que queda es la cola de una pegada a la cabeza de otra
        let fundida = format!("{}{}", &GOOD[..200], GOOD);
        assert!(parse_line(fundida.as_bytes()).is_err());
    }

    #[test]
    fn el_sello_agrega_time_y_sotos_sin_tocar_la_linea_del_invitado() {
        let p = parse_line(GOOD.as_bytes()).unwrap();
        assert_eq!(p.uid, 7);
        let s = Sotos { instance: "lab-01", boot: 3, seq: 42, received_ms: 1_760_000_000_123, time_source: "tsc-fit", image: "0d09c119" };
        let out = stamp(GOOD, 1_760_000_000_100, &s);
        let v: Value = serde_json::from_str(&out).expect("el registro del host es JSON valido");
        assert_eq!(v["time"], 1_760_000_000_100u64);
        assert_eq!(v["unmapped"]["sotos"]["seq"], 42);
        assert_eq!(v["unmapped"]["sotos"]["boot"], 3);
        assert_eq!(v["unmapped"]["sotos"]["instance"], "lab-01");
        assert_eq!(v["metadata"]["uid"], 7, "el id del invitado viaja intacto");
        // quitando lo que el host agrego, vuelve EXACTAMENTE la linea del invitado
        let mut w = v.clone();
        w.as_object_mut().unwrap().remove("time");
        w["unmapped"].as_object_mut().unwrap().remove("sotos");
        assert_eq!(w, serde_json::from_str::<Value>(GOOD).unwrap());
        assert!(out.starts_with("{\"time\":1760000000100,\"class_uid\":1001"), "{out:.80}");
        // y el host NO acepta su propio registro como si fuera una linea del invitado
        assert!(parse_line(out.as_bytes()).is_err());
    }

    #[test]
    fn el_sello_escapa_lo_que_podria_romper_el_json() {
        let s = Sotos { instance: "a\"b\\c\n", boot: 1, seq: 1, received_ms: 1, time_source: "receive", image: "x\"y" };
        let v: Value = serde_json::from_str(&stamp(GOOD, 5, &s)).unwrap();
        assert_eq!(v["unmapped"]["sotos"]["instance"], "a\"b\\c\n");
    }

    #[test]
    fn el_reloj_no_tiene_ajuste_con_menos_de_dos_puntos_o_menos_de_un_segundo() {
        let mut f = ClockFit::new();
        assert!(f.estimate(100).is_none());
        f.add(1_000_000, 1_000_000_000);
        assert!(f.estimate(1_000_000).is_none());
        f.add(1_000_000 + 3_000_000, 1_000_000_000 + 500);      // medio segundo: poca base
        assert!(!f.is_ready());
        f.add(1_000_000 + 3_000_000_000, 1_000_000_000 + 1_000);
        assert!(f.is_ready());
    }

    #[test]
    fn el_ajuste_recupera_la_hora_con_latencias_irregulares() {
        // TSC a 3 GHz = 3e6 ticks/ms.  Verdad: ms = 1.76e12 + tsc/3e6.  Cada ancla llega con una latencia de 0..40 ms
        let mut rng = StdRng::seed_from_u64(7);
        let truth = |tsc: u64| 1_760_000_000_000u64 + tsc / 3_000_000;
        let mut f = ClockFit::new();
        for k in 0..30u64 {
            let tsc = 5_000_000_000u64 + k * 33_000_000_000;               // una cada ~11 s
            f.add(tsc, truth(tsc) + rng.gen_range(0..=40));
        }
        assert!(f.is_ready());
        for probe in [10_000_000_000u64, 400_000_000_000, 900_000_000_000] {
            let err = f.estimate(probe).unwrap() as i64 - truth(probe) as i64;
            assert!((-5..=45).contains(&err), "error {err} ms en {probe}: dentro de la latencia maxima de las anclas (40 ms) y sin irse por debajo de la verdad");
        }
        // extrapolar hacia atras (un evento anterior a la primera ancla) tambien funciona
        let err = f.estimate(1_000_000_000).unwrap() as i64 - truth(1_000_000_000) as i64;
        assert!(err.abs() < 60, "{err}");
    }

    #[test]
    fn un_ancla_que_llega_tarde_no_arrastra_el_ajuste() {
        let truth = |tsc: u64| 1_760_000_000_000u64 + tsc / 3_000_000;
        let mut f = ClockFit::new();
        for k in 0..20u64 {
            let tsc = k * 33_000_000_000;
            let late = if k == 7 { 5_000 } else { 3 };                        // UN ancla con 5 s de retraso
            f.add(tsc, truth(tsc) + late);
        }
        let err = f.estimate(10 * 33_000_000_000).unwrap() as i64 - truth(10 * 33_000_000_000) as i64;
        assert!((0..=10).contains(&err), "el ancla tardia desvio el ajuste {err} ms (las demas llegaron con 3 ms)");
    }

    #[test]
    fn un_tsc_que_retrocede_o_se_repite_se_ignora() {
        let mut f = ClockFit::new();
        f.add(1000, 1_000);
        f.add(900, 2_000);
        f.add(1000, 3_000);
        assert_eq!(f.len(), 1);
    }

    /// Propiedad: con CUALQUIER entrada, `parse_line` no entra en panico, y lo que acepta se puede sellar y vuelve a ser JSON valido.
    #[test]
    fn propiedad_el_parser_es_total_y_lo_aceptado_se_sella() {
        let mut rng = StdRng::seed_from_u64(0xFEED);
        let base = GOOD.as_bytes().to_vec();
        let mut aceptadas = 0;
        for _ in 0..20_000 {
            let mut b = base.clone();
            for _ in 0..rng.gen_range(0..4) {
                match rng.gen_range(0..3) {
                    0 => { let i = rng.gen_range(0..b.len()); b[i] = rng.gen(); }
                    1 => { let i = rng.gen_range(0..b.len()); b.remove(i); }
                    _ => { let i = rng.gen_range(0..=b.len()); b.insert(i, rng.gen()); }
                }
            }
            if let Ok(p) = parse_line(&b) {
                aceptadas += 1;
                let t = std::str::from_utf8(&b).unwrap();
                let s = Sotos { instance: "i", boot: 1, seq: 1, received_ms: 1, time_source: "receive", image: "x" };
                let out = stamp(t, 1, &s);
                let v: Value = serde_json::from_str(&out).expect("lo aceptado se sella a JSON valido");
                assert_eq!(v["metadata"]["uid"].as_u64(), Some(p.uid));
            }
        }
        assert!(aceptadas > 100, "la mutacion tiene que dejar pasar algunas ({aceptadas}) para que la propiedad ejerza la rama de aceptacion");
    }

    #[test]
    fn el_empalme_exige_que_unmapped_sea_lo_ultimo_del_objeto_raiz() {
        // el hallazgo de la revision independiente: si lo ultimo de la raiz no es `unmapped`, `stamp` metia `sotos` dentro de OTRO objeto
        let bien = GOOD;
        assert!(parse_line(bien.as_bytes()).is_ok());
        let v: Value = serde_json::from_str(bien).unwrap();
        let mut o = v.as_object().unwrap().clone();
        let um = o.remove("unmapped").unwrap();
        // `unmapped` primero y `actor` ultimo: el texto sigue terminando en `}}` pero el cierre es el de `actor`
        let mut text = String::from("{\"unmapped\":");
        text.push_str(&um.to_string());
        for (k, val) in &o {
            if k != "actor" {
                text.push_str(&format!(",{}:{}", serde_json::to_string(k).unwrap(), val));
            }
        }
        text.push_str(&format!(",\"actor\":{}}}", o["actor"]));
        assert!(text.ends_with("}}"));
        assert!(serde_json::from_str::<Value>(&text).is_ok());
        assert_eq!(parse_line(text.as_bytes()).err().map(|e| e.code()), Some("bad_shape"), "se rechaza, no se empalma mal");
    }
}
