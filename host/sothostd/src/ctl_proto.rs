//! El protocolo del canal de control, lado host: trama, CBOR canonico y mensajes.
//!
//! Es la SEGUNDA implementacion del protocolo (la primera es src/mgmtd/mgmt_core.c, en C, dentro del guest), y se escribio
//! aparte a proposito: lo que el guest manda por el UART lo produce un proceso del guest, asi que este decodificador lee
//! bytes de una frontera de confianza y rechaza todo lo que no sea EXACTAMENTE la codificacion canonica.  Lo prueban los
//! mismos vectores que genera `tools/mgmt_vectors.py` (una tercera implementacion, en Python) y el fuzzer del lado C.
//!
//! Ver docs/management-plane.md §4 para el protocolo y include/mgmt/mgmt.h para las constantes.

use std::fmt;

pub const SYNC0: u8 = 0x5E;
pub const SYNC1: u8 = 0xA7;
pub const PAYLOAD_MAX: usize = 8192;
pub const FRAME_MAX: usize = PAYLOAD_MAX + 8;
pub const PROTO_VER: u64 = 1;

const DEPTH_MAX: usize = 8;
const STR_MAX: u64 = 4096;
const COUNT_MAX: u64 = 256;
const ITEMS_MAX: usize = 2048;

// ───────────────────────────── CRC32C ─────────────────────────────

pub fn crc32c(data: &[u8]) -> u32 {
    let mut c: u32 = 0xFFFF_FFFF;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = (c >> 1) ^ (0x82F6_3B78 & 0u32.wrapping_sub(c & 1));
        }
    }
    !c
}

// ───────────────────────────── CBOR canonico ─────────────────────────────

/// Un valor del subconjunto.  `Nint(n)` es el entero `-1 - n`.  Los mapas tienen claves ENTERAS y van en orden creciente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(u64, Value)>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CborError {
    #[error("truncado")]
    Truncated,
    #[error("no es la codificacion canonica minima")]
    NonMinimal,
    #[error("longitud indefinida o reservada")]
    Indefinite,
    #[error("tag, float, undefined o simple: fuera del subconjunto")]
    Unsupported,
    #[error("texto que no es UTF-8 valido")]
    Utf8,
    #[error("clave de mapa que no es un entero sin signo")]
    KeyType,
    #[error("claves de mapa desordenadas o repetidas")]
    KeyOrder,
    #[error("supera un limite (profundidad, largo, cuenta o items)")]
    Limit,
    #[error("bytes sobrantes")]
    Trailing,
    #[error("no se puede codificar: {0}")]
    Encode(&'static str),
}

struct Rd<'a> {
    b: &'a [u8],
    i: usize,
    items: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        if self.b.len() - self.i < n {
            return Err(CborError::Truncated);
        }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(s)
    }

    fn head(&mut self) -> Result<(u8, u64), CborError> {
        let ib = self.take(1)?[0];
        let (major, ai) = (ib >> 5, ib & 31);
        match major {
            6 => return Err(CborError::Unsupported),
            7 => return if (20..=22).contains(&ai) { Ok((7, ai as u64)) } else { Err(CborError::Unsupported) },
            _ => {}
        }
        if ai < 24 {
            return Ok((major, ai as u64));
        }
        if ai > 27 {
            return Err(CborError::Indefinite);
        }
        let nb = 1usize << (ai - 24);
        let v = self.take(nb)?.iter().fold(0u64, |a, &x| (a << 8) | x as u64);
        let min = [24u64, 0x100, 0x1_0000, 0x1_0000_0000][(ai - 24) as usize];
        if v < min {
            return Err(CborError::NonMinimal);
        }
        Ok((major, v))
    }

    fn value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > DEPTH_MAX {
            return Err(CborError::Limit);
        }
        self.items += 1;
        if self.items > ITEMS_MAX {
            return Err(CborError::Limit);
        }
        let (major, arg) = self.head()?;
        match major {
            0 => Ok(Value::Uint(arg)),
            1 => Ok(Value::Nint(arg)),
            7 => Ok(match arg {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                _ => Value::Null,
            }),
            2 | 3 => {
                if arg > STR_MAX {
                    return Err(CborError::Limit);
                }
                let raw = self.take(arg as usize)?;
                if major == 2 {
                    Ok(Value::Bytes(raw.to_vec()))
                } else {
                    // `from_utf8` es estricto: rechaza sustitutos, largos no minimos y > U+10FFFF (RFC 3629)
                    std::str::from_utf8(raw).map(|s| Value::Text(s.to_owned())).map_err(|_| CborError::Utf8)
                }
            }
            4 => {
                if arg > COUNT_MAX {
                    return Err(CborError::Limit);
                }
                (0..arg).map(|_| self.value(depth + 1)).collect::<Result<Vec<_>, _>>().map(Value::Array)
            }
            5 => {
                if arg > COUNT_MAX {
                    return Err(CborError::Limit);
                }
                let mut out: Vec<(u64, Value)> = Vec::with_capacity(arg as usize);
                for _ in 0..arg {
                    self.items += 1;
                    if self.items > ITEMS_MAX {
                        return Err(CborError::Limit);
                    }
                    let (km, k) = self.head()?;
                    if km != 0 {
                        return Err(CborError::KeyType);
                    }
                    if let Some((last, _)) = out.last() {
                        if k <= *last {
                            return Err(CborError::KeyOrder);
                        }
                    }
                    out.push((k, self.value(depth + 1)?));
                }
                Ok(Value::Map(out))
            }
            _ => Err(CborError::Unsupported),
        }
    }
}

/// Decodifica EXACTAMENTE un valor canonico que ocupe todo `b`.
pub fn decode(b: &[u8]) -> Result<Value, CborError> {
    let mut r = Rd { b, i: 0, items: 0 };
    let v = r.value(0)?;
    if r.i != b.len() {
        return Err(CborError::Trailing);
    }
    Ok(v)
}

fn put_head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    if v < 24 {
        out.push(m | v as u8);
        return;
    }
    let (ai, nb) = if v < 0x100 { (24, 1) } else if v < 0x1_0000 { (25, 2) } else if v < 0x1_0000_0000 { (26, 4) } else { (27, 8) };
    out.push(m | ai);
    out.extend_from_slice(&v.to_be_bytes()[8 - nb..]);
}

/// Codifica en la unica forma canonica.  Falla (en lugar de producir algo que el lector rechazaria) si el valor excede
/// un limite o un mapa no tiene claves estrictamente crecientes.
pub fn encode(v: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    enc(v, &mut out, 0)?;
    Ok(out)
}

fn enc(v: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), CborError> {
    if depth > DEPTH_MAX {
        return Err(CborError::Encode("profundidad"));
    }
    match v {
        Value::Uint(n) => put_head(out, 0, *n),
        Value::Nint(n) => put_head(out, 1, *n),
        Value::Bool(b) => out.push(if *b { 0xF5 } else { 0xF4 }),
        Value::Null => out.push(0xF6),
        Value::Bytes(b) => {
            if b.len() as u64 > STR_MAX {
                return Err(CborError::Encode("bytes largos"));
            }
            put_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            if s.len() as u64 > STR_MAX {
                return Err(CborError::Encode("texto largo"));
            }
            put_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(a) => {
            if a.len() as u64 > COUNT_MAX {
                return Err(CborError::Encode("arreglo largo"));
            }
            put_head(out, 4, a.len() as u64);
            for x in a {
                enc(x, out, depth + 1)?;
            }
        }
        Value::Map(m) => {
            if m.len() as u64 > COUNT_MAX {
                return Err(CborError::Encode("mapa largo"));
            }
            if m.windows(2).any(|w| w[0].0 >= w[1].0) {
                return Err(CborError::Encode("claves desordenadas o repetidas"));
            }
            put_head(out, 5, m.len() as u64);
            for (k, x) in m {
                put_head(out, 0, *k);
                enc(x, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

impl Value {
    pub fn get(&self, key: u64) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
}

// ───────────────────────────── trama ─────────────────────────────

pub fn frame(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() > PAYLOAD_MAX {
        return None;
    }
    let n = (payload.len() as u16).to_be_bytes();
    let mut body = Vec::with_capacity(payload.len() + 2);
    body.extend_from_slice(&n);
    body.extend_from_slice(payload);
    let mut out = vec![SYNC0, SYNC1];
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32c(&body).to_be_bytes());
    Some(out)
}

/// Contadores de lo que el canal tuvo que descartar: una perdida en silencio es lo que hace que una vista mienta.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RxStats {
    pub bad_frames: u64,
    pub resyncs: u64,
    pub junk_bytes: u64,
    pub frames: u64,
}

/// Receptor de tramas byte a byte con resincronizacion: ante un candidato invalido tira SU primer byte y salta al proximo
/// SYNC dentro de lo ya recibido, por si una trama de verdad empezaba adentro de la corrupta.
#[derive(Default)]
pub struct FrameRx {
    buf: Vec<u8>,
    pub stats: RxStats,
}

enum Eval {
    Need,
    Junk,
    Bad,
    Frame(usize),
}

impl FrameRx {
    pub fn new() -> Self {
        FrameRx { buf: Vec::with_capacity(FRAME_MAX), stats: RxStats::default() }
    }

    fn eval(&self) -> Eval {
        let b = &self.buf;
        if b.is_empty() {
            return Eval::Need;
        }
        if b[0] != SYNC0 {
            return Eval::Junk;
        }
        if b.len() < 2 {
            return Eval::Need;
        }
        if b[1] != SYNC1 {
            return Eval::Junk;
        }
        if b.len() < 4 {
            return Eval::Need;
        }
        let l = u16::from_be_bytes([b[2], b[3]]) as usize;
        if l > PAYLOAD_MAX {
            return Eval::Bad;
        }
        let total = 4 + l + 4;
        if b.len() < total {
            return Eval::Need;
        }
        let want = u32::from_be_bytes([b[4 + l], b[5 + l], b[6 + l], b[7 + l]]);
        if want != crc32c(&b[2..4 + l]) {
            return Eval::Bad;
        }
        Eval::Frame(l)
    }

    /// Alimenta un byte; devuelve el payload cuando se completa una trama valida.
    pub fn push(&mut self, byte: u8) -> Option<Vec<u8>> {
        self.buf.push(byte);
        loop {
            match self.eval() {
                Eval::Need => return None,
                Eval::Frame(l) => {
                    let p = self.buf[4..4 + l].to_vec();
                    self.buf.clear();
                    self.stats.frames += 1;
                    return Some(p);
                }
                r @ (Eval::Junk | Eval::Bad) => {
                    let bad = matches!(r, Eval::Bad);
                    let drop = 1 + self.buf[1..].iter().position(|&x| x == SYNC0).unwrap_or(self.buf.len() - 1);
                    if bad {
                        self.stats.bad_frames += 1;
                        self.stats.resyncs += 1;
                    } else {
                        self.stats.junk_bytes += drop as u64;
                    }
                    self.buf.drain(..drop);
                    if self.buf.is_empty() {
                        return None;
                    }
                }
            }
        }
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

// ───────────────────────────── mensaje ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum MsgType {
    Hello = 0,
    HelloAck = 1,
    Req = 2,
    Rsp = 3,
    Err = 4,
}

impl MsgType {
    fn from_u64(n: u64) -> Option<MsgType> {
        Some(match n {
            0 => MsgType::Hello,
            1 => MsgType::HelloAck,
            2 => MsgType::Req,
            3 => MsgType::Rsp,
            4 => MsgType::Err,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Msg {
    pub ver: u64,
    pub typ: MsgType,
    pub id: u64,
    pub op: Option<u64>,
    pub status: Option<u64>,
    pub body: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MsgError {
    #[error("CBOR: {0}")]
    Cbor(#[from] CborError),
    #[error("no es un mapa")]
    NotMap,
    #[error("clave desconocida {0}")]
    UnknownKey(u64),
    #[error("campo {0} con el tipo equivocado")]
    FieldType(&'static str),
    #[error("falta o sobra un campo para ese tipo de mensaje")]
    Shape,
    #[error("valor fuera de rango")]
    Range,
}

impl Msg {
    pub fn req(id: u64, op: u64, body: Option<Value>) -> Msg {
        Msg { ver: PROTO_VER, typ: MsgType::Req, id, op: Some(op), status: None, body }
    }

    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        let mut m: Vec<(u64, Value)> = vec![(0, Value::Uint(self.ver)), (1, Value::Uint(self.typ as u64)), (2, Value::Uint(self.id))];
        if let Some(op) = self.op {
            m.push((3, Value::Uint(op)));
        }
        if let Some(s) = self.status {
            m.push((4, Value::Uint(s)));
        }
        if let Some(b) = &self.body {
            m.push((5, b.clone()));
        }
        encode(&Value::Map(m))
    }

    pub fn decode(payload: &[u8]) -> Result<Msg, MsgError> {
        let Value::Map(m) = decode(payload)? else { return Err(MsgError::NotMap) };
        let (mut ver, mut typ, mut id, mut op, mut status, mut body) = (None, None, None, None, None, None);
        for (k, v) in m {
            let uint = |name: &'static str, v: &Value| v.as_u64().ok_or(MsgError::FieldType(name));
            match k {
                0 => ver = Some(uint("ver", &v)?),
                1 => typ = Some(uint("type", &v)?),
                2 => id = Some(uint("id", &v)?),
                3 => op = Some(uint("op", &v)?),
                4 => status = Some(uint("status", &v)?),
                5 => body = Some(v),
                k => return Err(MsgError::UnknownKey(k)),
            }
        }
        let (ver, typ, id) = (ver.ok_or(MsgError::Shape)?, typ.ok_or(MsgError::Shape)?, id.ok_or(MsgError::Shape)?);
        if !(1..=0xFFFF).contains(&ver) || op.is_some_and(|o| o > 0xFFFF) || status.is_some_and(|s| s > 0xFFFF) {
            return Err(MsgError::Range);
        }
        let typ = MsgType::from_u64(typ).ok_or(MsgError::Shape)?;
        let shape_ok = match typ {
            MsgType::Hello | MsgType::HelloAck => body.is_some() && op.is_none() && status.is_none(),
            MsgType::Req => op.is_some() && status.is_none(),
            MsgType::Rsp => op.is_some() && status.is_some(),
            MsgType::Err => op.is_none() && status.is_some(),
        };
        if !shape_ok {
            return Err(MsgError::Shape);
        }
        Ok(Msg { ver, typ, id, op, status, body })
    }
}

impl fmt::Display for Msg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}#{} op={:?} status={:?}", self.typ, self.id, self.op, self.status)
    }
}

// ───────────────────────────── pruebas ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::path::PathBuf;

    fn vectors(name: &str) -> Vec<Vec<String>> {
        let p = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into())).join("../../tests/vectors").join(name);
        std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("{}: {e} (los genera tools/mgmt_vectors.py)", p.display()))
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.split('\t').map(String::from).collect())
            .collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return vec![];
        }
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn crc32c_de_referencia() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA, "RFC 3720 B.4");
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43, "RFC 3720 B.4");
    }

    #[test]
    fn los_vectores_cbor_de_python_se_aceptan_o_se_rechazan_igual_y_los_buenos_son_biyectivos() {
        let (mut ok, mut bad) = (0, 0);
        for row in vectors("mgmt-cbor.tsv") {
            let bytes = unhex(&row[1]);
            match row[0].as_str() {
                "ok" => {
                    ok += 1;
                    let v = decode(&bytes).unwrap_or_else(|e| panic!("deberia ACEPTAR {} ({}): {e}", row[2], row[1]));
                    assert_eq!(encode(&v).unwrap(), bytes, "no es biyectivo: {}", row[2]);
                }
                _ => {
                    bad += 1;
                    assert!(decode(&bytes).is_err(), "deberia RECHAZAR {} ({:.60})", row[2], row[1]);
                }
            }
        }
        assert!(ok >= 40 && bad >= 50, "{ok} ok, {bad} bad");
    }

    #[test]
    fn las_tramas_de_python_coinciden_byte_a_byte_y_se_decodifican() {
        let rows = vectors("mgmt-frames.tsv");
        assert!(rows.len() >= 9);
        for r in rows {
            let (payload, fr, body) = (unhex(&r[5]), unhex(&r[6]), unhex(&r[4]));
            let m = Msg::decode(&payload).unwrap_or_else(|e| panic!("{}: {e}", r[7]));
            assert_eq!(m.typ as u64, r[0].parse::<u64>().unwrap(), "{}", r[7]);
            assert_eq!(m.id, r[1].parse::<u64>().unwrap());
            assert_eq!(m.op, if r[2] == "-" { None } else { Some(r[2].parse().unwrap()) });
            assert_eq!(m.status, if r[3] == "-" { None } else { Some(r[3].parse().unwrap()) });
            assert_eq!(m.body.is_some(), r[4] != "-");
            if let Some(b) = &m.body {
                assert_eq!(encode(b).unwrap(), body, "el body re-codifica igual");
            }
            assert_eq!(m.encode().unwrap(), payload, "el payload de Rust difiere del de Python: {}", r[7]);
            assert_eq!(frame(&payload).unwrap(), fr, "la trama de Rust difiere de la de Python: {}", r[7]);
            let mut rx = FrameRx::new();
            let got: Vec<_> = fr.iter().filter_map(|&b| rx.push(b)).collect();
            assert_eq!(got, vec![payload]);
        }
    }

    #[test]
    fn el_receptor_se_resincroniza() {
        let f1 = frame(&Msg::req(1, 0, None).encode().unwrap()).unwrap();
        let f2 = frame(&Msg::req(2, 3, None).encode().unwrap()).unwrap();
        let feed = |rx: &mut FrameRx, d: &[u8]| d.iter().filter_map(|&b| rx.push(b)).count();

        // dos tramas pegadas
        let mut rx = FrameRx::new();
        assert_eq!(feed(&mut rx, &[f1.clone(), f2.clone()].concat()), 2);

        // basura antes, en el medio y SYNC0 sueltos
        let mut rx = FrameRx::new();
        let d = [vec![0x55; 7], f1.clone(), vec![0x5E; 3], f2.clone()].concat();
        assert_eq!(feed(&mut rx, &d), 2);
        assert!(rx.stats.junk_bytes > 0);

        // CRC roto y despues una buena
        let mut rx = FrameRx::new();
        let mut roto = f1.clone();
        *roto.last_mut().unwrap() ^= 1;
        assert_eq!(feed(&mut rx, &[roto, f2.clone()].concat()), 1);
        assert_eq!(rx.stats.bad_frames, 1);

        // una trama de verdad que empieza ADENTRO de una corrupta
        let mut rx = FrameRx::new();
        let mut d = vec![SYNC0, SYNC1, 0x00, 0x20];
        d.extend_from_slice(&f2);
        d.extend(std::iter::repeat(0u8).take(40));
        assert_eq!(feed(&mut rx, &d), 1, "no se pierde la trama que empezaba dentro de la corrupta");

        // LEN enorme
        let mut rx = FrameRx::new();
        let d = [vec![SYNC0, SYNC1, 0xFF, 0xFF], f1.clone()].concat();
        assert_eq!(feed(&mut rx, &d), 1);

        // payload maximo, y uno de mas no se arma
        let big = vec![0xA5u8; PAYLOAD_MAX];
        let fr = frame(&big).unwrap();
        assert_eq!(fr.len(), FRAME_MAX);
        let mut rx = FrameRx::new();
        assert_eq!(feed(&mut rx, &fr), 1);
        assert!(frame(&vec![0u8; PAYLOAD_MAX + 1]).is_none());
    }

    #[test]
    fn basura_aleatoria_no_rompe_el_receptor_ni_lo_deja_sin_acotar() {
        let mut rng = StdRng::seed_from_u64(0xC0DE);
        let mut rx = FrameRx::new();
        for _ in 0..300_000 {
            rx.push(rng.gen());
            assert!(rx.buffered() <= FRAME_MAX);
        }
        let f = frame(&Msg::req(9, 1, None).encode().unwrap()).unwrap();
        assert_eq!(f.iter().filter_map(|&b| rx.push(b)).count(), 1, "se recupera de la basura");
    }

    #[test]
    fn mensajes_malformados_se_rechazan() {
        let enc = |m: Vec<(u64, Value)>| encode(&Value::Map(m)).unwrap();
        let u = Value::Uint;
        let base = || vec![(0, u(1)), (1, u(2)), (2, u(7)), (3, u(0))];
        assert!(Msg::decode(&enc(base())).is_ok());
        assert!(matches!(Msg::decode(&enc(vec![(0, u(1)), (1, u(2)), (3, u(0))])), Err(MsgError::Shape)), "sin id");
        let mut m = base(); m.push((6, u(0)));
        assert!(matches!(Msg::decode(&enc(m)), Err(MsgError::UnknownKey(6))));
        let mut m = base(); m.push((4, u(0)));
        assert!(matches!(Msg::decode(&enc(m)), Err(MsgError::Shape)), "REQ con status");
        assert!(matches!(Msg::decode(&enc(vec![(0, u(1)), (1, u(3)), (2, u(7)), (3, u(0))])), Err(MsgError::Shape)), "RSP sin status");
        assert!(matches!(Msg::decode(&enc(vec![(0, u(1)), (1, u(0)), (2, u(0))])), Err(MsgError::Shape)), "HELLO sin body");
        assert!(matches!(Msg::decode(&enc(vec![(0, u(1)), (1, u(9)), (2, u(0))])), Err(MsgError::Shape)), "tipo 9");
        assert!(matches!(Msg::decode(&enc(vec![(0, u(0)), (1, u(2)), (2, u(0)), (3, u(0))])), Err(MsgError::Range)), "ver 0");
        assert!(matches!(Msg::decode(&enc(vec![(0, u(1)), (1, u(2)), (2, Value::Text("x".into())), (3, u(0))])), Err(MsgError::FieldType("id"))));
        assert!(Msg::decode(&encode(&Value::Array(vec![])).unwrap()).is_err(), "un arreglo no es un mensaje");
        assert!(Msg::decode(&[0x18, 0x07]).is_err(), "no canonico");
    }

    fn rand_value(rng: &mut StdRng, depth: usize) -> Value {
        let leaf = depth >= 5 || rng.gen_range(0..10) < 5;
        if leaf {
            return match rng.gen_range(0..7) {
                0 => Value::Uint(rng.gen::<u64>() >> rng.gen_range(0..64)),
                1 => Value::Nint(rng.gen::<u64>() >> rng.gen_range(0..64)),
                2 => Value::Bool(rng.gen()),
                3 => Value::Null,
                4 => Value::Bytes((0..rng.gen_range(0..40)).map(|_| rng.gen()).collect()),
                _ => Value::Text((0..rng.gen_range(0..20)).map(|_| char::from_u32(rng.gen_range(0x20..0x3000)).unwrap_or('x')).collect()),
            };
        }
        if rng.gen() {
            Value::Array((0..rng.gen_range(0..6)).map(|_| rand_value(rng, depth + 1)).collect())
        } else {
            let mut keys: Vec<u64> = (0..rng.gen_range(0..6)).map(|_| rng.gen::<u64>() >> rng.gen_range(0..64)).collect();
            keys.sort_unstable();
            keys.dedup();
            Value::Map(keys.into_iter().map(|k| (k, rand_value(rng, depth + 1))).collect())
        }
    }

    /// PROPIEDADES con semilla fija: ida y vuelta de valores aleatorios, y la BIYECCION bajo mutaciones (lo que se acepta
    /// es exactamente lo que se produce).  Se exprime con SOTHOSTD_FUZZ_ITERS / SOTHOSTD_FUZZ_SEED.
    #[test]
    fn propiedad_ida_y_vuelta_y_biyeccion_bajo_mutacion() {
        let seed = std::env::var("SOTHOSTD_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0xB1_7E_C7u64);
        let iters = std::env::var("SOTHOSTD_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(3000usize);
        let mut rng = StdRng::seed_from_u64(seed);
        let mut aceptados_tras_mutar = 0usize;
        for _ in 0..iters {
            let v = rand_value(&mut rng, 0);
            let Ok(bytes) = encode(&v) else { continue };
            assert_eq!(decode(&bytes).unwrap(), v, "ida y vuelta");
            // mutar: lo que SIGA siendo valido tiene que re-codificar a los mismos bytes
            for _ in 0..6 {
                let mut m = bytes.clone();
                if m.is_empty() {
                    break;
                }
                match rng.gen_range(0..3) {
                    0 => { let i = rng.gen_range(0..m.len()); m[i] ^= 1 << rng.gen_range(0..8); }
                    1 => { let i = rng.gen_range(0..m.len()); m.remove(i); }
                    _ => { let i = rng.gen_range(0..=m.len()); m.insert(i, rng.gen()); }
                }
                if let Ok(w) = decode(&m) {
                    aceptados_tras_mutar += 1;
                    assert_eq!(encode(&w).unwrap(), m, "un valor mutado que se acepta tiene que ser canonico");
                }
            }
        }
        assert!(aceptados_tras_mutar > 0 || iters < 100, "el test no esta ejerciendo la rama de aceptacion");
    }
}
