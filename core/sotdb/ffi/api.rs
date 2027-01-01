// SPDX-License-Identifier: MIT
//! La parte segura del borde con C: qué hace cada operación de `sotdb.h`
//! sobre un `Db`, con slices ya armados. Nada de punteros acá.
//!
//! Convención de retorno, la de `sotdb.h`: negativo es error, 0 es "bien" o
//! "no está", 1 es "está".

use sotdb::db::MAX_SNAPSHOTS;
use sotdb::{BlockDev, Db, Error, Sha256, Snapshot, KEY_MAX};

pub const OK: i32 = 0;
pub const E_IO: i32 = -1;
pub const E_CORRUPT: i32 = -2;
pub const E_NO_SUPERBLOCK: i32 = -3;
pub const E_UNSUPPORTED: i32 = -4;
pub const E_TOO_LONG: i32 = -5;
pub const E_BUFFER: i32 = -6;
pub const E_FULL: i32 = -7;
pub const E_STATE: i32 = -8;
pub const E_SNAPSHOTS: i32 = -9;
pub const E_REOPEN: i32 = -10;
pub const E_INTERNAL: i32 = -11;
pub const E_INVALID: i32 = -12;

/// `sotdb_info_t`, campo por campo.
#[repr(C)]
pub struct Info {
    pub generation: u64,
    pub keys: u64,
    pub page_count: u64,
    pub max_pages: u64,
    pub height: u32,
    pub snapshots: u32,
    pub root: [u8; 32],
}

/// El código de `sotdb.h` para cada error del motor.
fn code(error: Error) -> i32 {
    match error {
        Error::Io => E_IO,
        Error::Corrupt(_) => E_CORRUPT,
        Error::NoSuperblock => E_NO_SUPERBLOCK,
        Error::Unsupported => E_UNSUPPORTED,
        Error::KeyTooLong | Error::ValueTooLong => E_TOO_LONG,
        Error::BufferTooSmall => E_BUFFER,
        Error::Full | Error::TreeTooDeep => E_FULL,
        Error::TxnActive | Error::NoTxn | Error::TxnPoisoned => E_STATE,
        Error::TooManySnapshots => E_SNAPSHOTS,
        Error::NeedsReopen => E_REOPEN,
        Error::Internal => E_INTERNAL,
        Error::Invalid => E_INVALID,
    }
}

fn status(result: Result<(), Error>) -> i32 {
    match result {
        Ok(()) => OK,
        Err(error) => code(error),
    }
}

/// Una clave copiada: deja usar el buffer del llamador como salida.
pub struct Key {
    bytes: [u8; KEY_MAX],
    len: usize,
}

impl Key {
    pub fn copy_of(key: &[u8]) -> Option<Key> {
        let mut copy = Key { bytes: [0u8; KEY_MAX], len: key.len() };
        copy.bytes.get_mut(..key.len())?.copy_from_slice(key);
        Some(copy)
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

/// La base del programa y lo que el borde recuerda de ella.
pub struct State<D: BlockDev> {
    db: Db<D, Sha256>,
    open: bool,
    max_pages: u64,
    pinned: [Option<Snapshot>; MAX_SNAPSHOTS],
}

impl<D: BlockDev> State<D> {
    pub const fn new(dev: D) -> State<D> {
        State { db: Db::unopened(dev), open: false, max_pages: 0, pinned: [const { None }; MAX_SNAPSHOTS] }
    }

    fn forget(&mut self) {
        self.open = false;
        self.max_pages = 0;
        for slot in self.pinned.iter_mut() {
            *slot = None;
        }
    }

    fn adopt(&mut self, result: Result<(), Error>, max_pages: u64) -> i32 {
        if result.is_ok() {
            self.open = true;
            self.max_pages = max_pages;
        }
        status(result)
    }

    pub fn format(&mut self, max_pages: u64) -> i32 {
        self.forget();
        let result = self.db.format_in_place(max_pages);
        self.adopt(result, max_pages)
    }

    pub fn open(&mut self, max_pages: u64) -> i32 {
        self.forget();
        let result = self.db.open_in_place(max_pages);
        self.adopt(result, max_pages)
    }

    pub fn is_open(&self) -> i32 {
        self.open as i32
    }

    fn pinned_count(&self) -> u32 {
        self.pinned.iter().filter(|slot| slot.is_some()).count() as u32
    }

    pub fn info(&self) -> Info {
        let sb = self.db.committed();
        Info {
            generation: sb.gen,
            keys: sb.entry_count,
            page_count: if self.open { sb.page_count } else { 0 },
            max_pages: self.max_pages,
            height: sb.height,
            snapshots: self.pinned_count(),
            root: sb.root_hash,
        }
    }

    fn info_of(&self, snapshot: &Snapshot) -> Info {
        Info {
            generation: snapshot.generation(),
            keys: snapshot.entry_count(),
            root: snapshot.root_hash(),
            ..self.info()
        }
    }

    pub fn begin(&mut self) -> i32 {
        if !self.open {
            return E_STATE;
        }
        status(self.db.begin())
    }

    pub fn put(&mut self, key: &[u8], val: &[u8]) -> i32 {
        status(self.db.put(key, val))
    }

    pub fn delete(&mut self, key: &[u8]) -> i32 {
        match self.db.delete(key) {
            Ok(was_there) => was_there as i32,
            Err(error) => code(error),
        }
    }

    pub fn commit(&mut self, generation: Option<&mut u64>) -> i32 {
        match self.db.commit() {
            Ok(confirmed) => {
                if let Some(out) = generation {
                    *out = confirmed;
                }
                OK
            }
            // El motor devuelve el error de E/S que tuvo; lo que quien aloja necesita
            // saber es si además perdió la cuenta de qué generación quedó en el disco.
            Err(_) if self.db.needs_reopen() => E_REOPEN,
            Err(error) => code(error),
        }
    }

    pub fn abort(&mut self) {
        self.db.abort();
    }

    pub fn get(&mut self, key: &[u8], val: &mut [u8], val_len: &mut u32) -> i32 {
        if !self.open {
            return E_STATE;
        }
        match self.db.get(key, val) {
            Ok(Some(len)) => {
                *val_len = len as u32;
                1
            }
            Ok(None) => 0,
            Err(error) => code(error),
        }
    }

    pub fn scan(
        &mut self,
        from: &Key,
        inclusive: bool,
        key_out: &mut [u8],
        key_out_len: &mut u32,
        val: &mut [u8],
        val_len: &mut u32,
    ) -> i32 {
        if !self.open {
            return E_STATE;
        }
        match self.db.seek(from.as_slice(), inclusive, key_out, val) {
            Ok(Some((key_len, len))) => {
                *key_out_len = key_len as u32;
                *val_len = len as u32;
                1
            }
            Ok(None) => 0,
            Err(error) => code(error),
        }
    }

    /// Fija la última generación confirmada en el primer lugar libre.
    pub fn snapshot(&mut self, out: Option<&mut Info>) -> i32 {
        if !self.open {
            return E_STATE;
        }
        let Some(index) = self.pinned.iter().position(|slot| slot.is_none()) else {
            return E_SNAPSHOTS;
        };
        let snapshot = match self.db.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => return code(error),
        };
        if let Some(slot) = self.pinned.get_mut(index) {
            *slot = Some(snapshot);
        }
        self.describe(index, out);
        index as i32
    }

    fn describe(&self, index: usize, out: Option<&mut Info>) {
        if let (Some(out), Some(Some(snapshot))) = (out, self.pinned.get(index)) {
            *out = self.info_of(snapshot);
        }
    }

    pub fn release(&mut self, snapshot: i32) -> i32 {
        let taken = usize::try_from(snapshot).ok().and_then(|index| self.pinned.get_mut(index)).and_then(Option::take);
        match taken {
            Some(pinned) => {
                self.db.release(pinned);
                OK
            }
            None => E_SNAPSHOTS,
        }
    }

    /// `snapshot` negativo: la última generación confirmada.
    pub fn verify(&mut self, snapshot: i32, out: Option<&mut Info>) -> i32 {
        if !self.open {
            return E_STATE;
        }
        if snapshot < 0 {
            let result = self.db.verify();
            if let Some(out) = out {
                *out = self.info();
            }
            return status(result.map(|_| ()));
        }
        let index = snapshot as usize;
        let Some(Some(pinned)) = self.pinned.get(index) else {
            return E_SNAPSHOTS;
        };
        let result = self.db.verify_at(pinned);
        self.describe(index, out);
        status(result.map(|_| ()))
    }
}
