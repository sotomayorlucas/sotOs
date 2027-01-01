// SPDX-License-Identifier: MIT
//! Fuzzing del motor entero contra un disco cuyo contenido no se puede creer.
//!
//! Las pruebas de corrupción confían en el hash: una página dañada no pasa de
//! `read_verified`. Acá se saca el hash del medio a propósito. La base se
//! formatea con un "hash" que vale siempre lo mismo, así que cualquier página,
//! dañada o cambiada por otra, pasa la verificación, y cualquier superbloque
//! mutado cierra su suma. Es el modelo de alguien que reescribe el disco y
//! recalcula los hashes.
//!
//! Sin hash sotDB no puede prometer datos correctos, y esta prueba no lo
//! pide. Pide lo que tiene que valer igual: ninguna operación entra en
//! pánico, se cuelga ni rompe una invariante interna (`Error::Internal`).
//! Todo lo que no se pueda interpretar tiene que salir como error.

use sotdb::{Db, Digest, Error, PageHash, KEY_MAX, PAGE_SIZE, VAL_MAX};

use crate::common::*;
use crate::rng::Rng;
use crate::simdisk::SimDisk;

/// No verifica nada. Solo para esta prueba.
struct TrustingHash;

impl PageHash for TrustingHash {
    const ID: u16 = 0x7fff;

    fn hash(_data: &[u8]) -> Digest {
        [0u8; 32]
    }
}

type BlindDb = Db<SimDisk, TrustingHash>;

const DISK_PAGES: u64 = 600;

fn build_image(seed: u64) -> SimDisk {
    let mut rng = Rng::new(seed);
    let mut db: BlindDb = Db::format(SimDisk::new(DISK_PAGES as usize), DISK_PAGES).unwrap();
    for txn in 0..8 {
        db.begin().unwrap();
        for _ in 0..(if txn < 2 { 350 } else { 40 }) {
            let key = key_of(rng.below(1500));
            if txn >= 2 && rng.chance(1, 2) {
                db.delete(&key).unwrap();
            } else {
                db.put(&key, &random_value(&mut rng)).unwrap();
            }
        }
        db.commit().unwrap();
    }
    db.into_device()
}

/// Daña entre una y tres páginas: bits, campos de cabecera, o el contenido
/// entero de otra página (una página válida en el lugar equivocado).
fn damage(disk: &mut SimDisk, used_pages: u64, rng: &mut Rng) {
    for _ in 0..rng.range(1, 3) {
        let victim = rng.below(used_pages);
        match rng.below(5) {
            0 => disk.durable_mut(victim)[rng.range(0, PAGE_SIZE - 1)] ^= 1 << rng.below(8),
            1 => disk.durable_mut(victim)[rng.range(0, 160)] = rng.next() as u8,
            2 => {
                let off = rng.range(0, 150);
                let value = [0u64, 1, 2, 3, 12, 13, 600, 601, u64::MAX][rng.below(9) as usize].to_le_bytes();
                disk.durable_mut(victim)[off..off + 8].copy_from_slice(&value);
            }
            3 => {
                let donor = disk.peek(2 + rng.below(used_pages - 2)).unwrap();
                *disk.durable_mut(victim) = donor;
            }
            _ => {
                let off = rng.range(16, PAGE_SIZE - 2);
                disk.durable_mut(victim)[off..off + 2].copy_from_slice(
                    &(rng.below(1200) as u16).to_le_bytes(),
                );
            }
        }
    }
}

fn must_not_be_internal<T>(result: Result<T, Error>, context: &str) -> Result<T, Error> {
    assert!(!matches!(result, Err(Error::Internal)), "{context}: invariante interna rota");
    result
}

/// Usa la base dañada de todas las formas. Los errores se esperan; lo que no
/// puede pasar es un pánico o un `Internal`. Devuelve cuántas operaciones
/// terminaron en error.
fn exercise(db: &mut BlindDb, rng: &mut Rng, context: &str) -> u64 {
    let mut errors = 0;
    let mut key_out = [0u8; KEY_MAX];
    let mut val_out = [0u8; VAL_MAX];
    let mut count = |failed: bool| errors += u64::from(failed);
    for _ in 0..60 {
        let key = key_of(rng.below(1500));
        match rng.below(8) {
            0 | 1 => count(must_not_be_internal(db.get(&key, &mut val_out), context).is_err()),
            2 => count(
                must_not_be_internal(db.seek(&key, rng.chance(1, 2), &mut key_out, &mut val_out), context)
                    .is_err(),
            ),
            3 => {
                let _ = must_not_be_internal(db.begin(), context);
            }
            4 | 5 => count(must_not_be_internal(db.put(&key, &random_value(rng)), context).is_err()),
            6 => count(must_not_be_internal(db.delete(&key), context).is_err()),
            _ => {
                if must_not_be_internal(db.commit(), context).is_err() {
                    db.abort();
                }
            }
        }
    }
    errors
}

#[test]
fn engine_survives_arbitrary_disk_contents_without_panicking() {
    let iterations = 6000 * scale();
    let images: Vec<SimDisk> = (1..=3).map(build_image).collect();
    let mut rng = Rng::new(0xd15c);
    let (mut opened, mut refused, mut failed_ops) = (0u64, 0u64, 0u64);
    for i in 0..iterations {
        let mut disk = images[(i % 3) as usize].clone();
        let intact: BlindDb = Db::open(disk.clone(), DISK_PAGES).unwrap();
        let used_pages = intact.committed().page_count;
        damage(&mut disk, used_pages, &mut rng);
        let context = format!("iteración {i}");
        match must_not_be_internal(Db::<SimDisk, TrustingHash>::open(disk, DISK_PAGES), &context) {
            Ok(mut db) => {
                opened += 1;
                failed_ops += exercise(&mut db, &mut rng, &context);
            }
            Err(_) => refused += 1,
        }
    }
    println!(
        "fuzz del motor sin hash: {iterations} discos dañados; {opened} abrieron y recibieron 60 \
         operaciones cada uno ({failed_ops} operaciones terminaron en error), {refused} no abrieron; \
         ningún pánico ni invariante interna rota",
    );
    assert!(opened > 0 && failed_ops > 0);
}
