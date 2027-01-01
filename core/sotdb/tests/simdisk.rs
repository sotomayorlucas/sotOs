// SPDX-License-Identifier: MIT
//! Disco hostil simulado: el backend de bloques de las pruebas.
//!
//! Modela un disco con caché de escritura volátil. Entre dos `barrier`, lo
//! escrito está "pendiente": se lee de vuelta, pero ante un corte de energía
//! cada escritura pendiente puede, de forma independiente,
//!   - perderse,
//!   - llegar entera,
//!   - llegar rota: algunos sectores de 512 bytes nuevos y otros viejos, solo
//!     un prefijo, o un sector con basura;
//! y las que llegan lo hacen en cualquier orden (si dos pendientes tocan la
//! misma página, puede ganar cualquiera).
//!
//! Lo que este disco NO hace, y por lo tanto las pruebas no cubren: mentir
//! sobre `barrier` (devolver `Ok` y perder lo anterior), corromper en
//! silencio páginas ya estables durante un corte, o devolver en una lectura
//! algo distinto de lo último escrito. La corrupción de páginas estables se
//! prueba aparte (`corruption.rs`), sin cortes.

use sotdb::{BlockDev, DevError, Page, PAGE_SIZE};

use crate::rng::Rng;

const SECTOR: usize = 512;

/// Cómo se resuelven las escrituras pendientes en un corte.
#[derive(Clone, Copy, Debug)]
pub enum Crash {
    /// Se pierden todas.
    DropAll,
    /// Llegan todas, enteras y en orden.
    KeepAll,
    /// Cada una se pierde, llega o se rompe según la semilla, en orden mezclado.
    Random(u64),
}

#[derive(Clone)]
pub struct SimDisk {
    durable: Vec<Page>,
    pending: Vec<(u64, Page)>,
    /// Operaciones (escrituras y barreras) pedidas hasta ahora.
    pub ops: u64,
    /// Si es `Some(n)`: se corta la energía después de `n` operaciones. La
    /// siguiente falla, y desde ahí falla todo, lecturas incluidas.
    pub cut_at: Option<u64>,
    dead: bool,
    pub writes: u64,
    pub barriers: u64,
}

impl SimDisk {
    pub fn new(pages: usize) -> SimDisk {
        SimDisk {
            durable: vec![[0u8; PAGE_SIZE]; pages],
            pending: Vec::new(),
            ops: 0,
            cut_at: None,
            dead: false,
            writes: 0,
            barriers: 0,
        }
    }

    pub fn page_capacity(&self) -> u64 {
        self.durable.len() as u64
    }

    /// Lo que devolvería `read_page`, sin contar como operación.
    pub fn peek(&self, page_no: u64) -> Option<Page> {
        let newest_pending = self.pending.iter().rev().find(|(n, _)| *n == page_no);
        match newest_pending {
            Some((_, data)) => Some(*data),
            None => self.durable.get(page_no as usize).copied(),
        }
    }

    /// Acceso directo al medio estable, para las pruebas de corrupción.
    pub fn durable_mut(&mut self, page_no: u64) -> &mut Page {
        &mut self.durable[page_no as usize]
    }

    /// Verdadero si hay una escritura pendiente sobre alguno de los superbloques.
    pub fn superblock_write_pending(&self) -> bool {
        self.pending.iter().any(|(n, _)| *n < 2)
    }

    /// Corta la energía: resuelve las pendientes según `how` y vuelve a
    /// quedar encendido, con lo que sobrevivió.
    pub fn crash(&mut self, how: Crash) {
        let pending = std::mem::take(&mut self.pending);
        match how {
            Crash::DropAll => {}
            Crash::KeepAll => {
                for (page_no, data) in pending {
                    self.durable[page_no as usize] = data;
                }
            }
            Crash::Random(seed) => self.crash_randomly(pending, &mut Rng::new(seed)),
        }
        self.cut_at = None;
        self.dead = false;
    }

    fn crash_randomly(&mut self, mut pending: Vec<(u64, Page)>, rng: &mut Rng) {
        shuffle(&mut pending, rng);
        for (page_no, data) in pending {
            let target = &mut self.durable[page_no as usize];
            match rng.below(6) {
                0 | 1 => {}
                2 | 3 => *target = data,
                4 => tear_by_sectors(target, &data, rng),
                _ => tear_with_garbage(target, &data, rng),
            }
        }
    }
}

fn shuffle<T>(items: &mut [T], rng: &mut Rng) {
    for i in (1..items.len()).rev() {
        items.swap(i, rng.below(i as u64 + 1) as usize);
    }
}

/// Algunos sectores quedan con lo nuevo y otros con lo viejo. Una de cada
/// tres veces es un prefijo (lo típico de un corte en mitad de la escritura).
fn tear_by_sectors(target: &mut Page, new: &Page, rng: &mut Rng) {
    let sectors = PAGE_SIZE / SECTOR;
    let prefix = if rng.chance(1, 3) { Some(rng.range(1, sectors - 1)) } else { None };
    for s in 0..sectors {
        let take_new = match prefix {
            Some(p) => s < p,
            None => rng.chance(1, 2),
        };
        if take_new {
            target[s * SECTOR..(s + 1) * SECTOR].copy_from_slice(&new[s * SECTOR..(s + 1) * SECTOR]);
        }
    }
}

/// Llega lo nuevo salvo un sector, que queda con basura.
fn tear_with_garbage(target: &mut Page, new: &Page, rng: &mut Rng) {
    *target = *new;
    let s = rng.range(0, PAGE_SIZE / SECTOR - 1);
    let garbage = rng.bytes(SECTOR);
    target[s * SECTOR..(s + 1) * SECTOR].copy_from_slice(&garbage);
}

impl SimDisk {
    /// Cuenta una operación que modifica el disco y dice si se puede hacer.
    /// La primera que cae en el corte apaga el disco para todo lo que sigue.
    fn admit_op(&mut self) -> Result<(), DevError> {
        if self.dead {
            return Err(DevError);
        }
        if self.cut_at == Some(self.ops) {
            self.dead = true;
            return Err(DevError);
        }
        self.ops += 1;
        Ok(())
    }
}

impl BlockDev for SimDisk {
    fn read_page(&mut self, page_no: u64, buf: &mut Page) -> Result<(), DevError> {
        if self.dead {
            return Err(DevError);
        }
        *buf = self.peek(page_no).ok_or(DevError)?;
        Ok(())
    }

    fn write_page(&mut self, page_no: u64, buf: &Page) -> Result<(), DevError> {
        if page_no as usize >= self.durable.len() {
            return Err(DevError);
        }
        self.admit_op()?;
        self.writes += 1;
        self.pending.push((page_no, *buf));
        Ok(())
    }

    fn barrier(&mut self) -> Result<(), DevError> {
        self.admit_op()?;
        self.barriers += 1;
        for (page_no, data) in std::mem::take(&mut self.pending) {
            self.durable[page_no as usize] = data;
        }
        Ok(())
    }
}
