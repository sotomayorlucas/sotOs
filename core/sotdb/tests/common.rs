// SPDX-License-Identifier: MIT
//! Lo que comparten las pruebas: tipos, generadores de claves y valores, y
//! las dos formas de mirar una base (por su interfaz y por el verificador).

use std::collections::BTreeMap;

use sotdb::{Db, Error, Sha256, Snapshot, KEY_MAX, VAL_MAX};

use crate::rng::Rng;
use crate::simdisk::SimDisk;
use crate::verify::{Report, Verifier};

pub type TestDb = Db<SimDisk, Sha256>;
pub type Model = BTreeMap<Vec<u8>, Vec<u8>>;

/// Multiplicador de iteraciones (`SOTDB_SCALE`, por defecto 1).
pub fn scale() -> u64 {
    std::env::var("SOTDB_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1)
}

pub fn sha(data: &[u8]) -> [u8; 32] {
    sotdb::sha256::sha256(data)
}

pub fn fresh_db(pages: usize) -> TestDb {
    let capacity = pages as u64;
    Db::format(SimDisk::new(pages), capacity).expect("formatear un disco en blanco")
}

pub fn reopen(db: TestDb) -> TestDb {
    let disk = db.into_device();
    let capacity = disk.page_capacity();
    Db::open(disk, capacity).expect("reabrir")
}

/// Verifica todas las invariantes sobre lo que el disco devolvería al leer.
pub fn verify_disk(disk: &SimDisk) -> Result<Report, String> {
    let mut read = |page_no: u64| disk.peek(page_no);
    Verifier::new(&mut read, sha).check()
}

/// Verifica la base y exige que su contenido sea exactamente `model`.
pub fn assert_matches_model(db: &mut TestDb, model: &Model, context: &str) -> Report {
    let report = verify_disk(db.device_mut()).unwrap_or_else(
        |why| panic!("{context}: invariante rota: {why}"),
    );
    assert_eq!(
        report.sb.gen,
        db.committed().gen,
        "{context}: el verificador y la base miran generaciones distintas",
    );
    assert!(report.entries == *model, "{context}: el contenido del árbol difiere del modelo");
    report
}

/// Recorre todo con `seek`, de la primera clave a la última.
pub fn scan_all(db: &mut TestDb, snapshot: Option<&Snapshot>) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Error> {
    let mut items: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut key = [0u8; KEY_MAX];
    let mut val = [0u8; VAL_MAX];
    let mut cursor: Vec<u8> = Vec::new();
    let mut inclusive = true;
    // El tope evita un bucle eterno si un defecto devolviera claves que no crecen.
    for _ in 0..1_000_000 {
        let found = match snapshot {
            Some(s) => db.seek_at(s, &cursor, inclusive, &mut key, &mut val)?,
            None => db.seek(&cursor, inclusive, &mut key, &mut val)?,
        };
        let Some((klen, vlen)) = found else {
            return Ok(items);
        };
        cursor = key[..klen].to_vec();
        inclusive = false;
        items.push((cursor.clone(), val[..vlen].to_vec()));
    }
    panic!("scan_all: el recorrido no termina");
}

pub fn model_items(model: &Model) -> Vec<(Vec<u8>, Vec<u8>)> {
    model.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

pub fn get_vec(db: &mut TestDb, snapshot: Option<&Snapshot>, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let mut val = [0u8; VAL_MAX];
    let found = match snapshot {
        Some(s) => db.get_at(s, key, &mut val)?,
        None => db.get(key, &mut val)?,
    };
    Ok(found.map(|len| val[..len].to_vec()))
}

/// Clave número `id` de un universo fijo: siempre la misma para el mismo
/// `id`. Mezcla la clave vacía, claves cortas con prefijos comunes y claves
/// de longitud máxima.
pub fn key_of(id: u64) -> Vec<u8> {
    if id == 0 {
        return Vec::new();
    }
    let mut rng = Rng::new(id.wrapping_mul(0x5851_f42d_4c95_7f2d));
    let len = match id % 11 {
        0 => KEY_MAX,
        1 | 2 => rng.range(90, KEY_MAX),
        _ => rng.range(1, 24),
    };
    let mut key = rng.bytes(len);
    key[0] = (id % 5) as u8 * 50;
    key
}

pub fn random_value(rng: &mut Rng) -> Vec<u8> {
    let len = match rng.below(20) {
        0 => VAL_MAX,
        1 => 0,
        2 | 3 => rng.range(301, VAL_MAX),
        4..=9 => rng.range(33, 300),
        _ => rng.range(1, 32),
    };
    rng.bytes(len)
}
