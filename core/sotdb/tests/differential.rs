// SPDX-License-Identifier: MIT
//! Diferencial contra un modelo de referencia.
//!
//! El modelo es un `BTreeMap` en memoria. Se le aplica a sotDB y al modelo la
//! misma secuencia aleatoria de operaciones (put, delete, get, seek, commit,
//! abort, snapshot, release, reabrir) y se exige que respondan igual. En cada
//! commit, además, corre el verificador de invariantes sobre la base entera.
//!
//! Reproducir una falla: el mensaje dice la semilla y el paso.

use std::ops::Bound;

use sotdb::{Snapshot, KEY_MAX, VAL_MAX};

use crate::common::*;
use crate::rng::Rng;

const DISK_PAGES: usize = 4096;

struct Run {
    db: TestDb,
    rng: Rng,
    committed: Model,
    /// El modelo de la transacción abierta, si hay.
    working: Option<Model>,
    snapshots: Vec<(Snapshot, Model)>,
    /// De cada 100 escrituras, cuántas son borrados. Cambia por tramos para
    /// que el árbol crezca, se achique y vuelva a crecer.
    delete_percent: u64,
    /// Cuántas claves distintas usa la corrida: pocas para que choquen
    /// seguido, muchas para que el árbol llegue a tres niveles.
    key_universe: u64,
    context: String,
}

impl Run {
    fn new(seed: u64, key_universe: u64) -> Run {
        Run {
            db: fresh_db(DISK_PAGES),
            rng: Rng::new(seed),
            committed: Model::new(),
            working: None,
            snapshots: Vec::new(),
            delete_percent: 20,
            key_universe,
            context: String::new(),
        }
    }

    fn random_key(&mut self) -> Vec<u8> {
        key_of(self.rng.below(self.key_universe))
    }

    fn visible(&self) -> &Model {
        self.working.as_ref().unwrap_or(&self.committed)
    }

    fn step(&mut self) {
        if self.working.is_some() {
            self.step_inside_transaction();
        } else {
            self.step_between_transactions();
        }
    }

    fn step_between_transactions(&mut self) {
        match self.rng.below(100) {
            0..=74 => {
                self.db.begin().unwrap();
                self.working = Some(self.committed.clone());
            }
            75..=82 => self.take_snapshot(),
            83..=88 => self.release_snapshot(),
            89..=93 => self.check_a_snapshot(),
            94..=96 => self.reopen(),
            _ => self.check_get(),
        }
    }

    fn step_inside_transaction(&mut self) {
        match self.rng.below(100) {
            0..=64 => {
                if self.rng.below(100) < self.delete_percent {
                    self.do_delete();
                } else {
                    self.do_put();
                }
            }
            65..=74 => self.check_get(),
            75..=82 => self.check_seek(),
            83..=91 => self.do_commit(),
            92..=93 => self.do_abort(),
            94..=95 => self.take_snapshot(),
            96..=97 => self.release_snapshot(),
            _ => self.check_a_snapshot(),
        }
    }

    fn do_put(&mut self) {
        let key = self.random_key();
        let val = random_value(&mut self.rng);
        self.db.put(&key, &val).unwrap_or_else(|e| panic!("{}: put falló: {e:?}", self.context));
        assert_eq!(
            get_vec(&mut self.db, None, &key).unwrap().as_ref(),
            Some(&val),
            "{}: get después de put",
            self.context,
        );
        self.working.as_mut().unwrap().insert(key, val);
    }

    fn do_delete(&mut self) {
        let key = self.random_key();
        let existed = self.db.delete(&key).unwrap_or_else(
            |e| panic!("{}: delete falló: {e:?}", self.context),
        );
        let expected = self.working.as_mut().unwrap().remove(&key).is_some();
        assert_eq!(existed, expected, "{}: delete dijo otra cosa que el modelo", self.context);
    }

    fn check_get(&mut self) {
        let key = self.random_key();
        let got = get_vec(&mut self.db, None, &key).unwrap();
        assert_eq!(got.as_ref(), self.visible().get(&key), "{}: get difiere del modelo", self.context);
        assert_eq!(
            self.db.entry_count(),
            self.visible().len() as u64,
            "{}: cantidad de claves",
            self.context,
        );
    }

    fn check_seek(&mut self) {
        let key = self.random_key();
        let inclusive = self.rng.chance(1, 2);
        let mut key_out = [0u8; KEY_MAX];
        let mut val_out = [0u8; VAL_MAX];
        let got = self.db.seek(&key, inclusive, &mut key_out, &mut val_out).unwrap();
        let got = got.map(|(klen, vlen)| (key_out[..klen].to_vec(), val_out[..vlen].to_vec()));
        let lower = if inclusive { Bound::Included(key) } else { Bound::Excluded(key) };
        let expected = self.visible().range((lower, Bound::Unbounded)).next().map(
            |(k, v)| (k.clone(), v.clone()),
        );
        assert_eq!(got, expected, "{}: seek difiere del modelo", self.context);
    }

    fn do_commit(&mut self) {
        self.db.commit().unwrap_or_else(|e| panic!("{}: commit falló: {e:?}", self.context));
        self.committed = self.working.take().unwrap();
        assert_matches_model(&mut self.db, &self.committed, &self.context);
        if self.rng.chance(1, 4) {
            assert_eq!(
                scan_all(&mut self.db, None).unwrap(),
                model_items(&self.committed),
                "{}: recorrido completo",
                self.context,
            );
        }
    }

    fn do_abort(&mut self) {
        self.db.abort();
        self.working = None;
        assert_matches_model(&mut self.db, &self.committed, &self.context);
    }

    fn take_snapshot(&mut self) {
        if self.snapshots.len() < sotdb::db::MAX_SNAPSHOTS {
            let snapshot = self.db.snapshot().unwrap();
            self.snapshots.push((snapshot, self.committed.clone()));
        }
    }

    fn check_a_snapshot(&mut self) {
        if self.snapshots.is_empty() {
            return;
        }
        let index = self.rng.below(self.snapshots.len() as u64) as usize;
        self.check_snapshot(index);
    }

    /// Un snapshot tiene que seguir mostrando, entero, lo que había cuando se
    /// tomó. Cada página que lee pasa por la verificación de hash, así que
    /// una página reciclada antes de tiempo aparece acá como error.
    fn check_snapshot(&mut self, index: usize) {
        let (snapshot, model) = &self.snapshots[index];
        let scanned = scan_all(&mut self.db, Some(snapshot)).unwrap_or_else(
            |e| panic!("{}: leer un snapshot falló: {e:?}", self.context),
        );
        assert_eq!(scanned, model_items(model), "{}: el snapshot cambió", self.context);
    }

    fn release_snapshot(&mut self) {
        if self.snapshots.is_empty() {
            return;
        }
        let index = self.rng.below(self.snapshots.len() as u64) as usize;
        self.check_snapshot(index);
        let (snapshot, _) = self.snapshots.swap_remove(index);
        self.db.release(snapshot);
    }

    fn reopen(&mut self) {
        self.snapshots.clear();
        let db = std::mem::replace(&mut self.db, fresh_db(3));
        self.db = reopen(db);
        assert_matches_model(&mut self.db, &self.committed, &self.context);
    }
}

fn run_seed(seed: u64, key_universe: u64, steps: usize) -> (u64, u32) {
    let mut run = Run::new(seed, key_universe);
    let mut tallest = 0;
    for step in 0..steps {
        run.context = format!("semilla {seed}, paso {step}");
        // Tramos: crecer, achicar casi hasta vaciar, mezclar.
        run.delete_percent = match (step * 6 / steps) % 3 {
            0 => 15,
            1 => 85,
            _ => 45,
        };
        run.step();
        tallest = tallest.max(run.db.committed().height);
    }
    for index in 0..run.snapshots.len() {
        run.check_snapshot(index);
    }
    (run.db.committed().gen, tallest)
}

/// Las semillas son independientes: cada una corre en su hilo.
#[test]
fn random_operations_match_the_model() {
    let seeds = 12 * scale();
    let plan = |seed: u64| if seed % 3 == 0 { (5000, 16000) } else { (700, 6000) };
    let results: Vec<(u64, u32)> = std::thread::scope(|scope| {
        let runs: Vec<_> =
            (1..=seeds).map(|seed| scope.spawn(move || run_seed(seed, plan(seed).0, plan(seed).1))).collect();
        runs.into_iter().map(|run| run.join().expect("una semilla del diferencial falló")).collect()
    });
    let total_steps: usize = (1..=seeds).map(|seed| plan(seed).1).sum();
    let commits: u64 = results.iter().map(|(gen, _)| gen).sum();
    let tallest = results.iter().map(|(_, height)| *height).max().unwrap_or(0);
    println!(
        "diferencial: {seeds} semillas, {total_steps} pasos, {commits} commits verificados, \
         altura máxima {tallest}",
    );
    assert!(tallest >= 3, "las cargas no llegaron a un árbol de 3 niveles");
}
