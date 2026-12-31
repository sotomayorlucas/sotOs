// SPDX-License-Identifier: MIT
//! Cortes de energía en cada punto posible.
//!
//! Para cada carga (un guion fijo de transacciones, generado con semilla):
//!   1. Se corre entera sobre el disco hostil para contar sus operaciones de
//!      disco (escrituras y barreras): N.
//!   2. Para CADA k en 0..N se vuelve a correr y se corta la energía después
//!      de k operaciones. Los puntos de corte son exhaustivos.
//!   3. En cada corte, las escrituras pendientes se resuelven de varias
//!      formas: todas perdidas, todas llegadas, y `RANDOM_OUTCOMES` sorteos
//!      (cada una perdida, entera o rota; en orden mezclado). Los
//!      subconjuntos posibles son exponenciales: esto es un muestreo con
//!      semilla, no una enumeración.
//!   4. Sobre cada disco resultante: se abre, corre el verificador de
//!      invariantes, y el contenido tiene que ser exactamente el de la última
//!      transacción confirmada; o el de la que se estaba confirmando, y eso
//!      solo si la escritura de su superbloque ya se había pedido.
//!   5. Se sigue trabajando sobre la base recuperada (más transacciones,
//!      verificadas) para ver que el estado del espacio libre quedó usable.

use sotdb::{Db, Error, Sha256, Snapshot};

use crate::common::*;
use crate::rng::Rng;
use crate::simdisk::{Crash, SimDisk};

const DISK_PAGES: usize = 1024;
const RANDOM_OUTCOMES: u64 = 4;

#[derive(Clone)]
enum Step {
    Begin,
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
    Commit,
    Abort,
    Snapshot,
    Release,
}

/// Lo que se sabe en el momento del corte (o al terminar el guion).
struct Outcome {
    disk: SimDisk,
    /// Contenido de la última transacción cuyo `commit` devolvió `Ok`.
    acked: Model,
    /// Contenido de la transacción cuyo `commit` estaba en curso, si había.
    in_flight: Option<Model>,
    finished: bool,
}

/// Un guion: transacciones de tamaños variados, con valores grandes para que
/// el árbol tenga varios niveles con pocas operaciones, borrados para que
/// haya páginas que reciclar, y snapshots que demoran el reciclado.
fn make_script(seed: u64) -> Vec<Step> {
    let mut rng = Rng::new(seed);
    // Uno de cada tres guiones es grande: llega a un árbol de tres niveles.
    let (key_universe, opening_puts) = if seed % 3 == 0 { (500, 170) } else { (60, 30) };
    let mut script = Vec::new();
    for txn in 0..14 {
        match rng.below(10) {
            0 => script.push(Step::Snapshot),
            1 => script.push(Step::Release),
            _ => {}
        }
        script.push(Step::Begin);
        let ops = if txn < 3 { opening_puts } else { rng.range(1, 14) };
        for _ in 0..ops {
            let key = key_of(rng.below(key_universe));
            if txn >= 3 && rng.chance(2, 5) {
                script.push(Step::Delete(key));
            } else {
                let len = if rng.chance(1, 2) { rng.range(200, 1024) } else { rng.range(0, 60) };
                script.push(Step::Put(key, rng.bytes(len)));
            }
        }
        script.push(if rng.chance(1, 9) { Step::Abort } else { Step::Commit });
    }
    script
}

/// Corre el guion hasta que termina o hasta que el disco deja de responder.
fn run_script(script: &[Step], disk: SimDisk) -> Outcome {
    let mut db: TestDb = Db::open(disk, DISK_PAGES as u64).expect("abrir la base recién formateada");
    let mut acked = Model::new();
    let mut working = Model::new();
    let mut snapshots: Vec<Snapshot> = Vec::new();
    for step in script {
        let result = match step {
            Step::Begin => {
                working = acked.clone();
                db.begin()
            }
            Step::Put(key, val) => {
                working.insert(key.clone(), val.clone());
                db.put(key, val)
            }
            Step::Delete(key) => {
                working.remove(key);
                db.delete(key).map(|_| ())
            }
            Step::Abort => {
                db.abort();
                Ok(())
            }
            Step::Snapshot => db.snapshot().map(|s| snapshots.push(s)),
            Step::Release => {
                if let Some(s) = snapshots.pop() {
                    db.release(s);
                }
                Ok(())
            }
            Step::Commit => match db.commit() {
                Ok(_) => {
                    acked = working.clone();
                    Ok(())
                }
                Err(e) => {
                    assert_eq!(e, Error::Io, "un commit cortado tiene que fallar por E/S");
                    let disk = db.into_device();
                    return Outcome { disk, acked, in_flight: Some(working), finished: false };
                }
            },
        };
        if let Err(e) = result {
            assert_eq!(e, Error::Io, "con el disco cortado el único error esperable es de E/S");
            return Outcome { disk: db.into_device(), acked, in_flight: None, finished: false };
        }
    }
    Outcome { disk: db.into_device(), acked, in_flight: None, finished: true }
}

fn formatted_disk() -> SimDisk {
    fresh_db(DISK_PAGES).into_device()
}

/// Abre el disco que quedó después de un corte y exige las tres cosas:
/// invariantes, contenido admisible, y que se pueda seguir trabajando.
fn check_recovery(
    mut disk: SimDisk,
    how: Crash,
    outcome: &Outcome,
    superblock_was_pending: bool,
    context: &str,
) -> bool {
    disk.crash(how);
    let report = verify_disk(&disk).unwrap_or_else(
        |why| panic!("{context}: invariante rota tras el corte: {why}"),
    );
    let is_acked = report.entries == outcome.acked;
    let is_in_flight = outcome.in_flight.as_ref() == Some(&report.entries);
    assert!(
        is_acked || (is_in_flight && superblock_was_pending),
        "{context}: tras el corte el contenido no es ni el confirmado ni el que se estaba confirmando"
    );
    match how {
        Crash::DropAll => assert!(
            is_acked,
            "{context}: sin ninguna escritura pendiente tiene que valer lo confirmado",
        ),
        Crash::KeepAll if superblock_was_pending => assert!(
            is_in_flight,
            "{context}: con el superbloque nuevo entero tiene que valer la transacción nueva",
        ),
        _ => {}
    }
    let mut model = report.entries.clone();
    let mut db: TestDb = Db::open(disk, DISK_PAGES as u64).unwrap_or_else(
        |e| panic!("{context}: no abre tras el corte: {e:?}"),
    );
    assert_eq!(
        scan_all(&mut db, None).unwrap(),
        model_items(&model),
        "{context}: la interfaz no ve lo mismo que el verificador",
    );
    keep_working(&mut db, &mut model, context);
    is_in_flight && !is_acked
}

/// Tres transacciones más sobre la base recuperada.
fn keep_working(db: &mut TestDb, model: &mut Model, context: &str) {
    let mut rng = Rng::new(model.len() as u64 + 99);
    for _ in 0..3 {
        db.begin().unwrap();
        for _ in 0..12 {
            let key = key_of(rng.below(60));
            if rng.chance(1, 3) {
                db.delete(&key).unwrap();
                model.remove(&key);
            } else {
                let len = rng.range(0, 700);
                let val = rng.bytes(len);
                db.put(&key, &val).unwrap();
                model.insert(key, val);
            }
        }
        db.commit().unwrap();
        assert_matches_model(db, model, &format!("{context}, al seguir trabajando"));
    }
}

#[derive(Default)]
struct Tally {
    cut_points: u64,
    recoveries: u64,
    recovered_to_new: u64,
    cuts_inside_commit: u64,
    tallest: u32,
}

fn crash_everywhere(seed: u64, tally: &mut Tally) {
    let script = make_script(seed);
    let clean_start = formatted_disk();
    let base_ops = clean_start.ops;
    let clean = run_script(&script, clean_start.clone());
    assert!(clean.finished, "el guion sin cortes tiene que terminar");
    let clean_report = verify_disk(&clean.disk).unwrap();
    assert_eq!(clean_report.entries, clean.acked);
    tally.tallest = tally.tallest.max(clean_report.sb.height);
    let total_ops = clean.disk.ops - base_ops;
    for k in 0..total_ops {
        let mut disk = clean_start.clone();
        disk.cut_at = Some(base_ops + k);
        let outcome = run_script(&script, disk);
        assert!(!outcome.finished, "semilla {seed}: el corte {k} no cortó nada");
        let superblock_was_pending = outcome.disk.superblock_write_pending();
        tally.cut_points += 1;
        tally.cuts_inside_commit += u64::from(outcome.in_flight.is_some());
        let randoms = (0..RANDOM_OUTCOMES * scale()).map(|i| Crash::Random(seed * 1_000_003 + k * 131 + i));
        for how in [Crash::DropAll, Crash::KeepAll].into_iter().chain(randoms) {
            let context = format!("semilla {seed}, corte tras {k} de {total_ops} operaciones, {how:?}");
            let got_new = check_recovery(
                outcome.disk.clone(),
                how,
                &outcome,
                superblock_was_pending,
                &context,
            );
            tally.recoveries += 1;
            tally.recovered_to_new += u64::from(got_new);
        }
    }
}

/// Los guiones son independientes: cada uno corre en su hilo.
#[test]
fn power_cut_at_every_point_recovers_to_a_committed_state() {
    let seeds = 6 * scale();
    let tallies: Vec<Tally> = std::thread::scope(|scope| {
        let runs: Vec<_> = (1..=seeds)
            .map(|seed| {
                scope.spawn(move || {
                    let mut tally = Tally::default();
                    crash_everywhere(seed, &mut tally);
                    tally
                })
            })
            .collect();
        runs.into_iter().map(|run| run.join().expect("un guion de cortes falló")).collect()
    });
    let sum = |field: fn(&Tally) -> u64| tallies.iter().map(field).sum::<u64>();
    let tallest = tallies.iter().map(|t| t.tallest).max().unwrap_or(0);
    println!(
        "cortes: {seeds} guiones, {} puntos de corte (todos), {} recuperaciones verificadas; \
         {} cortes cayeron dentro de un commit y {} recuperaciones quedaron en la transacción nueva; \
         altura máxima {tallest}",
        sum(|t| t.cut_points),
        sum(|t| t.recoveries),
        sum(|t| t.cuts_inside_commit),
        sum(|t| t.recovered_to_new)
    );
    assert!(
        sum(|t| t.recovered_to_new) > 0 && sum(|t| t.cuts_inside_commit) > 0,
        "la prueba no ejercitó el commit a medias",
    );
    assert!(tallest >= 3, "ningún guion llegó a un árbol de 3 niveles");
}

/// El corte durante el formateo no es atómico (está documentado): lo que se
/// exige es que el resultado sea una base vacía o ninguna base, nunca otra cosa.
#[test]
fn power_cut_during_format_leaves_empty_or_nothing() {
    for k in 0..3u64 {
        for how in [Crash::DropAll, Crash::KeepAll, Crash::Random(k), Crash::Random(k + 50)] {
            let mut disk = SimDisk::new(64);
            disk.cut_at = Some(k);
            let formatted = Db::<&mut SimDisk, Sha256>::format(&mut disk, 64).is_ok();
            assert!(!formatted, "el corte {k} no cortó el formateo");
            disk.crash(how);
            match Db::<SimDisk, Sha256>::open(disk, 64) {
                Ok(mut db) => assert_eq!(scan_all(&mut db, None).unwrap(), vec![]),
                Err(e) => assert_eq!(e, Error::NoSuperblock),
            }
        }
    }
}
