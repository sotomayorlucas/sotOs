// SPDX-License-Identifier: MIT
//! Corrupción de páginas ya estables (sin cortes de energía).
//!
//! Se arma una base con historia, y después, para CADA página del
//! dispositivo, se la daña de varias formas (un bit, ráfaga de bits, todo
//! ceros, basura, el contenido que esa misma página tenía antes, el
//! contenido de otra página) y se vuelve a abrir. Lo que se exige:
//!
//!   - Nunca un dato incorrecto: cada `get` y cada recorrido devuelve lo que
//!     dice el modelo de la generación abierta, o un error. Nada más.
//!   - Si la página dañada es del árbol vigente, el recorrido completo tiene
//!     que dar error: la corrupción se detecta, no se "tolera".
//!   - Si es el superbloque más nuevo, se abre la generación anterior, y esa
//!     generación está entera (verificador completo) con su contenido exacto.
//!   - Si es una página libre o el superbloque viejo, nada cambia.
//!   - Si es de la cadena de libres, las lecturas no cambian y una
//!     transacción que la necesite falla o deja la base íntegra.
//!
//! Lo que esto NO prueba: un atacante que reescribe el disco con hashes
//! coherentes (no hay firma ni ancla externa; ver README).

use sotdb::{Db, Error, Sha256};

use crate::common::*;
use crate::rng::Rng;
use crate::simdisk::{Crash, SimDisk};
use crate::verify::{Report, Verifier};

const DISK_PAGES: usize = 512;

struct Fixture {
    disk: SimDisk,
    /// El mismo disco, cuatro generaciones antes: de ahí sale el "contenido viejo".
    older_disk: SimDisk,
    newest_gen: u64,
    newest: Model,
    previous: Model,
    report: Report,
    previous_report: Report,
}

fn build_fixture() -> Fixture {
    let mut rng = Rng::new(2024);
    let mut db = fresh_db(DISK_PAGES);
    let mut model = Model::new();
    let mut history: Vec<(Model, SimDisk)> = Vec::new();
    for txn in 0..16 {
        db.begin().unwrap();
        for _ in 0..(if txn < 2 { 220 } else { 25 }) {
            let key = key_of(rng.below(300));
            if txn >= 2 && rng.chance(1, 3) {
                db.delete(&key).unwrap();
                model.remove(&key);
            } else {
                let val = random_value(&mut rng);
                db.put(&key, &val).unwrap();
                model.insert(key, val);
            }
        }
        db.commit().unwrap();
        history.push((model.clone(), db.device_mut().clone()));
    }
    let newest_gen = db.committed().gen;
    let disk = db.into_device();
    let report = verify_disk(&disk).unwrap();
    let previous_report = verify_older_superblock(&disk);
    assert!(report.sb.height >= 2 && !report.chain_pages.is_empty(), "la base de prueba es demasiado chica");
    Fixture {
        older_disk: history[history.len() - 5].1.clone(),
        previous: history[history.len() - 2].0.clone(),
        newest: model,
        newest_gen,
        report,
        previous_report,
        disk,
    }
}

/// Verifica la base entera vista desde el superbloque MÁS VIEJO de los dos.
/// Tiene que pasar: es lo que justifica esperar dos generaciones para reciclar.
fn verify_older_superblock(disk: &SimDisk) -> Report {
    let mut read = |page_no: u64| disk.peek(page_no);
    let mut verifier = Verifier::new(&mut read, sha);
    let both = verifier.superblocks();
    assert_eq!(both.len(), 2);
    verifier.check_from(both[1].clone()).expect("la generación anterior tiene que estar entera")
}

#[derive(Clone, Copy, Debug)]
enum Damage {
    FlipBit,
    FlipBurst,
    Zero,
    Garbage,
    OlderContent,
    OtherPage,
}

const DAMAGES: [Damage; 8] = [
    Damage::FlipBit,
    Damage::FlipBit,
    Damage::FlipBit,
    Damage::FlipBurst,
    Damage::Zero,
    Damage::Garbage,
    Damage::OlderContent,
    Damage::OtherPage,
];

/// Daña la página y dice si su contenido cambió de verdad.
fn damage(fixture: &Fixture, disk: &mut SimDisk, page_no: u64, how: Damage, rng: &mut Rng) -> bool {
    let before = *disk.durable_mut(page_no);
    let page = disk.durable_mut(page_no);
    match how {
        Damage::FlipBit => page[rng.range(0, 4095)] ^= 1 << rng.below(8),
        Damage::FlipBurst => {
            let start = rng.range(0, 4095 - 16);
            for byte in &mut page[start..start + 16] {
                *byte ^= rng.next() as u8;
            }
        }
        Damage::Zero => page.fill(0),
        Damage::Garbage => page.copy_from_slice(&rng.bytes(4096)),
        Damage::OlderContent => *page = fixture.older_disk.peek(page_no).unwrap(),
        Damage::OtherPage => {
            let other = 2 + rng.below(fixture.report.sb.page_count - 2);
            *page = fixture.disk.peek(other).unwrap();
        }
    }
    *disk.durable_mut(page_no) != before
}

#[derive(Default)]
struct Tally {
    cases: u64,
    detected_by_reads: u64,
    fell_back: u64,
    harmless: u64,
    chain_detected: u64,
}

/// Lee todo lo que se puede leer y exige: lo que sale bien coincide con el
/// modelo. Devuelve si alguna lectura detectó corrupción.
fn read_everything(db: &mut TestDb, model: &Model, context: &str) -> bool {
    let mut detected = false;
    match scan_all(db, None) {
        Ok(items) => assert_eq!(
            items,
            model_items(model),
            "{context}: el recorrido devolvió datos incorrectos",
        ),
        Err(Error::Corrupt(_)) => detected = true,
        Err(e) => panic!("{context}: error inesperado al recorrer: {e:?}"),
    }
    let absent = (5000..5020).map(key_of);
    for key in model.keys().cloned().chain(absent) {
        match get_vec(db, None, &key) {
            Ok(got) => assert_eq!(
                got.as_ref(),
                model.get(&key),
                "{context}: get devolvió un dato incorrecto",
            ),
            Err(Error::Corrupt(_)) => detected = true,
            Err(e) => panic!("{context}: error inesperado en get: {e:?}"),
        }
    }
    detected
}

/// Una transacción que pide muchas páginas. O falla por corrupción, o la
/// base queda íntegra y con el contenido esperado.
fn write_through_damage(db: &mut TestDb, model: &Model, context: &str) -> bool {
    let mut model = model.clone();
    db.begin().unwrap();
    for i in 0..80u64 {
        let (key, val) = (key_of(1000 + i), vec![i as u8; 600]);
        match db.put(&key, &val) {
            Ok(()) => model.insert(key, val),
            Err(Error::Corrupt(_)) => return true,
            Err(e) => panic!("{context}: error inesperado al escribir: {e:?}"),
        };
    }
    match db.commit() {
        Ok(_) => {
            assert_matches_model(db, &model, context);
            false
        }
        Err(Error::Corrupt(_)) => true,
        Err(e) => panic!("{context}: error inesperado al confirmar: {e:?}"),
    }
}

fn check_one(fixture: &Fixture, page_no: u64, how: Damage, rng: &mut Rng, tally: &mut Tally) {
    let context = format!("página {page_no}, daño {how:?}");
    let mut disk = fixture.disk.clone();
    if !damage(fixture, &mut disk, page_no, how, rng) {
        return;
    }
    tally.cases += 1;
    let newest_slot = fixture.newest_gen % 2;
    let mut db: TestDb = Db::open(disk, DISK_PAGES as u64).unwrap_or_else(
        |e| panic!("{context}: con una sola página dañada tiene que abrir: {e:?}"),
    );
    if page_no == newest_slot {
        assert_eq!(db.committed().gen, fixture.newest_gen - 1, "{context}: no cayó al superbloque anterior");
        assert_matches_model(&mut db, &fixture.previous, &context);
        assert!(
            !read_everything(&mut db, &fixture.previous, &context),
            "{context}: la generación anterior no se lee entera",
        );
        assert_eq!(db.verify(), Ok(fixture.previous.len() as u64), "{context}: verify de la generación anterior");
        tally.fell_back += 1;
        return;
    }
    assert_eq!(db.committed().gen, fixture.newest_gen, "{context}: abrió otra generación");
    let detected = read_everything(&mut db, &fixture.newest, &context);
    let verified = db.verify();
    if fixture.report.tree_pages.contains(&page_no) {
        assert!(detected, "{context}: se dañó una página del árbol y ninguna lectura lo notó");
        assert!(
            matches!(verified, Err(Error::Corrupt(_))),
            "{context}: se dañó una página del árbol y verify no lo notó: {verified:?}",
        );
        tally.detected_by_reads += 1;
        return;
    }
    assert!(!detected, "{context}: una página fuera del árbol afectó las lecturas");
    assert_eq!(verified, Ok(fixture.newest.len() as u64), "{context}: verify con el árbol intacto");
    if write_through_damage(&mut db, &fixture.newest, &context) {
        tally.chain_detected += 1;
    } else {
        tally.harmless += 1;
    }
}

#[test]
fn every_single_page_corruption_is_detected_or_harmless() {
    let fixture = build_fixture();
    assert_eq!(fixture.previous_report.entries, fixture.previous);
    let mut rng = Rng::new(77);
    let mut tally = Tally::default();
    let rounds = scale();
    for _ in 0..rounds {
        for page_no in 0..fixture.report.sb.page_count {
            for how in DAMAGES {
                check_one(&fixture, page_no, how, &mut rng, &mut tally);
            }
        }
    }
    println!(
        "corrupción: {} páginas x {} daños x {rounds} = {} casos; {} detectados al leer (árbol), \
         {} cayeron al superbloque anterior, {} detectados al escribir (cadena de libres), \
         {} sin efecto (páginas libres o superbloque viejo)",
        fixture.report.sb.page_count,
        DAMAGES.len(),
        tally.cases,
        tally.detected_by_reads,
        tally.fell_back,
        tally.chain_detected,
        tally.harmless
    );
    assert!(
        tally.detected_by_reads > 0 && tally.fell_back > 0 && tally.chain_detected > 0 && tally.harmless > 0,
    );
}

#[test]
fn both_superblocks_damaged_means_no_database() {
    let mut disk = build_fixture().disk;
    disk.durable_mut(0)[100] ^= 1;
    disk.durable_mut(1)[4000] ^= 0x80;
    assert!(matches!(Db::<SimDisk, Sha256>::open(disk, DISK_PAGES as u64), Err(Error::NoSuperblock)));
}

/// Lo que justifica esperar DOS generaciones para reciclar (`freelist.rs`).
///
/// Mientras una transacción escribe, en disco están los superbloques de las
/// dos generaciones anteriores. Si esa transacción se corta y además el
/// superbloque más nuevo está dañado, queda el más viejo: lo que escribió la
/// transacción cortada no puede haberle pisado ninguna página. Con la regla
/// de una sola generación esta prueba falla (`tests/mutants.py`).
#[test]
fn interrupted_transaction_plus_damaged_newest_superblock_falls_back_intact() {
    let fixture = build_fixture();
    let mut db: TestDb = Db::open(fixture.disk.clone(), DISK_PAGES as u64).unwrap();
    db.begin().unwrap();
    for i in 0..300u64 {
        db.put(&key_of(2000 + i), &vec![i as u8; 700]).unwrap();
    }
    let mut disk = db.into_device();
    disk.crash(Crash::KeepAll);
    disk.durable_mut(fixture.newest_gen % 2)[30] ^= 0x10;
    let mut db: TestDb = Db::open(disk, DISK_PAGES as u64).unwrap();
    assert_eq!(db.committed().gen, fixture.newest_gen - 1);
    assert_matches_model(&mut db, &fixture.previous, "transacción cortada y superbloque nuevo dañado");
    assert!(!read_everything(&mut db, &fixture.previous, "transacción cortada y superbloque nuevo dañado"));
}

/// El límite documentado: volver el disco entero a una imagen vieja y
/// coherente NO se detecta. La prueba está para que el README no mienta.
#[test]
fn whole_disk_rollback_is_not_detected() {
    let fixture = build_fixture();
    let mut db: TestDb = Db::open(fixture.older_disk.clone(), DISK_PAGES as u64).unwrap();
    assert_eq!(db.committed().gen, fixture.newest_gen - 4);
    assert!(scan_all(&mut db, None).is_ok());
}
