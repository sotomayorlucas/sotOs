// SPDX-License-Identifier: MIT
//! `Db`: transacciones, snapshots y las operaciones sobre el árbol.
//!
//! ## Cómo se lee este archivo
//!
//! 1. Abrir y formatear: elegir el superbloque válido de mayor generación.
//! 2. Transacciones: `begin`, `commit` (el protocolo de cuatro pasos), `abort`.
//! 3. Snapshots: fijar una generación confirmada para leerla más tarde.
//! 4. Lecturas: `get` y `seek`, bajando desde una raíz con hash conocido.
//! 5. Escrituras: `put` y `delete` bajan hasta la hoja anotando el camino y
//!    después `propagate` reescribe ese camino de abajo hacia arriba.
//!
//! ## Qué garantiza
//!
//! - Un solo escritor y un solo hilo: todo método toma `&mut self`.
//! - Una transacción no pisa ninguna página que alcance una generación
//!   confirmada que todavía importe (ver `freelist.rs`). Sí reescribe en el
//!   lugar las páginas que ella misma creó, que nadie más puede ver.
//! - `commit` devuelve `Ok` solo después del segundo `barrier`.
//!
//! ## Qué no
//!
//! - Cada `put` o `delete` reescribe un camino entero, hoja a raíz, y lo manda
//!   al dispositivo en el momento: no hay caché de páginas sucias. Es simple y
//!   lento; alcanza para un almacén frío.
//! - No hay lectores concurrentes de verdad: un snapshot es una raíz fijada
//!   que el mismo hilo lee entre escrituras.

use core::marker::PhantomData;

use crate::blockdev::BlockDev;
use crate::error::{Error, Result, CORRUPT_STRUCTURE};
use crate::format::*;
use crate::freelist::{Alloc, Space};
use crate::hash::{Digest, PageHash, ZERO_DIGEST};
use crate::io::{read_verified, write_hashed};
use crate::node::{self, NodeHeader};
use crate::superblock::Superblock;
use crate::wide::Wide;

/// Cuántos snapshots pueden estar fijados a la vez.
pub const MAX_SNAPSHOTS: usize = 8;

// ---------------------------------------------------------------------- //
// Tipos                                                                   //
// ---------------------------------------------------------------------- //

/// Una raíz de árbol: alcanza para leer una generación entera y verificarla.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    root_page: u64,
    root_hash: Digest,
    height: usize,
}

impl View {
    fn of(sb: &Superblock) -> View {
        View { root_page: sb.root_page, root_hash: sb.root_hash, height: sb.height as usize }
    }

    /// El hash de la raíz: identifica el contenido completo de la generación.
    pub fn root_hash(&self) -> Digest {
        self.root_hash
    }
}

/// Manejador de solo lectura sobre una generación confirmada.
///
/// Mientras exista sin devolverse con `Db::release`, las páginas que esa
/// generación alcanza no se reciclan. No es `Clone`: se devuelve una sola vez.
/// No sobrevive a cerrar la base.
#[derive(Debug)]
pub struct Snapshot {
    gen: u64,
    entry_count: u64,
    view: View,
}

impl Snapshot {
    pub fn generation(&self) -> u64 {
        self.gen
    }

    pub fn entry_count(&self) -> u64 {
        self.entry_count
    }

    pub fn root_hash(&self) -> Digest {
        self.view.root_hash
    }
}

/// Un paso del camino de la raíz a la hoja, anotado al bajar.
#[derive(Clone, Copy)]
struct PathStep {
    page: u64,
    hash: Digest,
    /// Qué hijo se eligió en este nodo (no se usa en la hoja).
    child_index: usize,
    /// La página la creó esta transacción: se puede reescribir en el lugar.
    owned: bool,
}

const NO_STEP: PathStep = PathStep { page: 0, hash: ZERO_DIGEST, child_index: 0, owned: false };

/// Puntero a una página recién escrita, listo para ir a su nodo padre.
#[derive(Clone, Copy)]
struct ChildPtr {
    key: [u8; KEY_MAX],
    key_len: usize,
    page: u64,
    hash: Digest,
}

const NO_CHILD: ChildPtr = ChildPtr { key: [0u8; KEY_MAX], key_len: 0, page: 0, hash: ZERO_DIGEST };

impl ChildPtr {
    fn new(first_key: &[u8], page: u64, hash: Digest) -> Result<ChildPtr> {
        let mut ptr = ChildPtr { key: [0u8; KEY_MAX], key_len: first_key.len(), page, hash };
        ptr.key.get_mut(..first_key.len()).ok_or(Error::Internal)?.copy_from_slice(first_key);
        Ok(ptr)
    }

    fn key(&self) -> &[u8] {
        &self.key[..self.key_len]
    }
}

/// Qué entradas del padre reemplaza el nodo que se acaba de reescribir.
struct Replaced {
    first_index: usize,
    count: usize,
}

pub struct Db<D: BlockDev, H: PageHash> {
    dev: D,
    max_pages: u64,
    /// La última generación confirmada.
    committed: Superblock,
    /// El superbloque en construcción. Solo significa algo si `in_txn`.
    work: Superblock,
    in_txn: bool,
    poisoned: bool,
    needs_reopen: bool,
    pins: [u64; MAX_SNAPSHOTS],
    pin_count: usize,
    space: Space,
    path: [PathStep; MAX_HEIGHT],
    /// El nodo que se está leyendo (o el padre, al subir).
    node: Page,
    /// El hermano con el que se fusiona un nodo que quedó chico.
    sibling: Page,
    /// La página que se está por escribir.
    out: Page,
    wide: Wide,
    _hash: PhantomData<H>,
}

// ---------------------------------------------------------------------- //
// 1. Abrir y formatear                                                    //
// ---------------------------------------------------------------------- //

impl<D: BlockDev, H: PageHash> Db<D, H> {
    /// Un manejador sin base: todavía no se abrió ni se formateó nada.
    ///
    /// Es `const` para que quien aloja a sotDB sin sistema operativo pueda
    /// tener el manejador en memoria estática (`static`), ya armado por el
    /// compilador, y abrirlo en el lugar con `open_in_place` o
    /// `format_in_place`: `Db` ocupa unos 33 KiB y la pila de un PD no es
    /// lugar para eso. En este estado las lecturas ven una base vacía y
    /// `begin` devuelve `NeedsReopen`.
    pub const fn unopened(dev: D) -> Db<D, H> {
        Db {
            dev,
            max_pages: 0,
            committed: Superblock::empty(),
            work: Superblock::empty(),
            in_txn: false,
            poisoned: false,
            needs_reopen: true,
            pins: [0; MAX_SNAPSHOTS],
            pin_count: 0,
            space: Space::new(),
            path: [NO_STEP; MAX_HEIGHT],
            node: [0u8; PAGE_SIZE],
            sibling: [0u8; PAGE_SIZE],
            out: [0u8; PAGE_SIZE],
            wide: Wide::new(),
            _hash: PhantomData,
        }
    }

    /// Crea una base vacía sobre `dev`, que tiene `max_pages` páginas.
    ///
    /// Destruye lo que hubiera. No es atómico: tras un corte durante el
    /// formateo hay que volver a formatear.
    pub fn format(dev: D, max_pages: u64) -> Result<Db<D, H>> {
        let mut db = Db::unopened(dev);
        db.format_in_place(max_pages)?;
        Ok(db)
    }

    /// Abre una base existente. No recorre ni repara nada: lee las dos
    /// ranuras y se queda con el superbloque válido de mayor generación.
    pub fn open(dev: D, max_pages: u64) -> Result<Db<D, H>> {
        let mut db = Db::unopened(dev);
        db.open_in_place(max_pages)?;
        Ok(db)
    }

    /// `format`, sobre este mismo manejador y sin copiarlo. Si falla, el
    /// manejador queda sin base (como recién salido de `unopened`).
    pub fn format_in_place(&mut self, max_pages: u64) -> Result<()> {
        self.close();
        if max_pages <= FIRST_DATA_PAGE {
            return Err(Error::Invalid);
        }
        let empty = Superblock::empty();
        self.out.fill(0);
        self.dev.write_page(1, &self.out).map_err(|_| Error::Io)?;
        empty.encode::<H>(&mut self.out)?;
        self.dev.write_page(0, &self.out).map_err(|_| Error::Io)?;
        self.dev.barrier().map_err(|_| Error::Io)?;
        self.adopt(max_pages, empty);
        Ok(())
    }

    /// `open`, sobre este mismo manejador y sin copiarlo. Sirve también para
    /// reabrir después de `NeedsReopen`. Suelta los snapshots que hubiera. Si
    /// falla, el manejador queda sin base.
    pub fn open_in_place(&mut self, max_pages: u64) -> Result<()> {
        self.close();
        let slot0 = read_slot::<D, H>(&mut self.dev, 0, &mut self.node);
        let slot1 = read_slot::<D, H>(&mut self.dev, 1, &mut self.node);
        let newest = pick_newest(slot0, slot1)?;
        if newest.page_count > max_pages {
            return Err(Error::Invalid);
        }
        self.adopt(max_pages, newest);
        Ok(())
    }

    /// Deja el manejador sin base: nada confirmado a la vista, ningún
    /// snapshot, ninguna transacción.
    fn close(&mut self) {
        self.max_pages = 0;
        self.committed = Superblock::empty();
        self.work = self.committed;
        self.in_txn = false;
        self.poisoned = false;
        self.needs_reopen = true;
        self.pin_count = 0;
    }

    fn adopt(&mut self, max_pages: u64, sb: Superblock) {
        self.max_pages = max_pages;
        self.committed = sb;
        self.work = sb;
        self.needs_reopen = false;
    }

    /// Devuelve el dispositivo. Lo no confirmado se pierde.
    pub fn into_device(self) -> D {
        self.dev
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// Verdadero si no se puede escribir hasta volver a abrir: el manejador
    /// todavía no tiene base, o un `commit` falló mientras cambiaba de
    /// superbloque y ya no se sabe qué generación quedó en el disco.
    pub fn needs_reopen(&self) -> bool {
        self.needs_reopen
    }

    /// El estado de la última generación confirmada.
    pub fn committed(&self) -> &Superblock {
        &self.committed
    }

    /// Cantidad de claves: de la transacción abierta si la hay, si no de lo confirmado.
    pub fn entry_count(&self) -> u64 {
        self.current().entry_count
    }

    fn current(&self) -> &Superblock {
        if self.in_txn {
            &self.work
        } else {
            &self.committed
        }
    }
}

fn read_slot<D: BlockDev, H: PageHash>(dev: &mut D, slot: u64, page: &mut Page) -> Result<Superblock> {
    dev.read_page(slot, page).map_err(|_| Error::Io)?;
    Superblock::decode::<H>(page, slot)
}

/// De dos ranuras, la válida de mayor generación. Si ninguna sirve, el error
/// más informativo: otro formato, error de E/S, o simplemente "no hay".
fn pick_newest(slot0: Result<Superblock>, slot1: Result<Superblock>) -> Result<Superblock> {
    match (slot0, slot1) {
        (Ok(a), Ok(b)) => Ok(if a.gen > b.gen { a } else { b }),
        (Ok(a), Err(_)) => Ok(a),
        (Err(_), Ok(b)) => Ok(b),
        (Err(Error::Unsupported), Err(_)) | (Err(_), Err(Error::Unsupported)) => Err(Error::Unsupported),
        (Err(Error::Io), Err(_)) | (Err(_), Err(Error::Io)) => Err(Error::Io),
        (Err(_), Err(_)) => Err(Error::NoSuperblock),
    }
}

// ---------------------------------------------------------------------- //
// 2. Transacciones                                                        //
// ---------------------------------------------------------------------- //

impl<D: BlockDev, H: PageHash> Db<D, H> {
    /// Abre la transacción de escritura. Hay una sola a la vez.
    pub fn begin(&mut self) -> Result<()> {
        if self.needs_reopen {
            return Err(Error::NeedsReopen);
        }
        if self.in_txn {
            return Err(Error::TxnActive);
        }
        self.work = self.committed;
        self.work.gen = self.committed.gen.checked_add(1).ok_or(Error::Full)?;
        self.space.begin(self.work.gen, self.oldest_pin());
        self.in_txn = true;
        self.poisoned = false;
        Ok(())
    }

    /// Confirma la transacción. Devuelve la generación nueva.
    ///
    /// El protocolo, que es todo el argumento de atomicidad:
    ///   1. Las páginas nuevas ya se escribieron, todas en lugares que ninguna
    ///      generación confirmada vigente alcanza. Falta volcar las liberadas.
    ///   2. `barrier`: todo eso está en medio estable.
    ///   3. Se escribe el superbloque nuevo en la ranura que NO tiene la
    ///      generación vigente.
    ///   4. `barrier`: recién acá la transacción está confirmada.
    /// Un corte antes de 3 deja el superbloque vigente y páginas sueltas que
    /// nadie apunta. Un corte entre 3 y 4 deja el superbloque nuevo entero
    /// (vale la generación nueva, cuyos datos ya son estables por 2) o roto
    /// (su suma no cierra y vale el vigente, que nadie tocó).
    pub fn commit(&mut self) -> Result<u64> {
        self.require_healthy_txn()?;
        if let Err(e) = self.make_data_durable() {
            self.poisoned = true;
            return Err(e);
        }
        if let Err(e) = self.switch_superblock() {
            self.in_txn = false;
            self.needs_reopen = true;
            return Err(e);
        }
        self.committed = self.work;
        self.in_txn = false;
        Ok(self.committed.gen)
    }

    /// Descarta la transacción. Lo que escribió queda como páginas sueltas
    /// que la próxima transacción vuelve a usar.
    pub fn abort(&mut self) {
        self.in_txn = false;
        self.poisoned = false;
    }

    /// Pasos 1 y 2 del commit.
    fn make_data_durable(&mut self) -> Result<()> {
        self.allocator().flush_all::<H>()?;
        self.dev.barrier().map_err(|_| Error::Io)
    }

    /// Pasos 3 y 4 del commit.
    fn switch_superblock(&mut self) -> Result<()> {
        self.work.encode::<H>(&mut self.out)?;
        self.dev.write_page(self.work.slot(), &self.out).map_err(|_| Error::Io)?;
        self.dev.barrier().map_err(|_| Error::Io)
    }

    fn require_healthy_txn(&self) -> Result<()> {
        if !self.in_txn {
            return Err(Error::NoTxn);
        }
        if self.poisoned {
            return Err(Error::TxnPoisoned);
        }
        Ok(())
    }

    /// Si una escritura falla a medio camino, el camino puede haber quedado a
    /// medio reescribir: la transacción ya no se puede confirmar.
    fn poison_on_error<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn allocator(&mut self) -> Alloc<'_, D> {
        Alloc { dev: &mut self.dev, max_pages: self.max_pages, work: &mut self.work, space: &mut self.space }
    }

    fn alloc_page(&mut self) -> Result<u64> {
        self.allocator().alloc::<H>()
    }

    fn free_page(&mut self, page_no: u64) -> Result<()> {
        self.allocator().free::<H>(page_no)
    }
}

// ---------------------------------------------------------------------- //
// 3. Snapshots                                                            //
// ---------------------------------------------------------------------- //

impl<D: BlockDev, H: PageHash> Db<D, H> {
    /// Fija la última generación confirmada (no la transacción abierta).
    pub fn snapshot(&mut self) -> Result<Snapshot> {
        let slot = self.pins.get_mut(self.pin_count).ok_or(Error::TooManySnapshots)?;
        *slot = self.committed.gen;
        self.pin_count += 1;
        Ok(Snapshot {
            gen: self.committed.gen,
            entry_count: self.committed.entry_count,
            view: View::of(&self.committed),
        })
    }

    /// Devuelve un snapshot. Sus páginas pasan a ser reciclables por las
    /// transacciones que empiecen después.
    pub fn release(&mut self, snapshot: Snapshot) {
        let pinned = &mut self.pins[..self.pin_count];
        if let Some(position) = pinned.iter().position(|&gen| gen == snapshot.gen) {
            pinned.swap(position, self.pin_count - 1);
            self.pin_count -= 1;
        }
    }

    fn oldest_pin(&self) -> Option<u64> {
        self.pins[..self.pin_count].iter().copied().min()
    }
}

// ---------------------------------------------------------------------- //
// 4. Lecturas                                                             //
// ---------------------------------------------------------------------- //

impl<D: BlockDev, H: PageHash> Db<D, H> {
    /// Copia en `out` el valor de `key` y devuelve su longitud, o `None`.
    /// Lee la transacción abierta si la hay; si no, lo confirmado.
    pub fn get(&mut self, key: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
        let view = View::of(self.current());
        self.get_in(&view, key, out)
    }

    /// Como `get`, sobre la generación que fijó `snapshot`.
    pub fn get_at(&mut self, snapshot: &Snapshot, key: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
        let view = snapshot.view;
        self.get_in(&view, key, out)
    }

    /// La primera clave mayor o igual que `key` (o estrictamente mayor, si
    /// `inclusive` es falso). Copia clave y valor y devuelve sus longitudes.
    /// Para recorrer un rango: `seek(desde, true)` y después
    /// `seek(última_clave, false)` hasta que devuelva `None`.
    pub fn seek(
        &mut self,
        key: &[u8],
        inclusive: bool,
        key_out: &mut [u8],
        val_out: &mut [u8],
    ) -> Result<Option<(usize, usize)>> {
        let view = View::of(self.current());
        self.seek_in(&view, key, inclusive, key_out, val_out)
    }

    /// Como `seek`, sobre la generación que fijó `snapshot`.
    pub fn seek_at(
        &mut self,
        snapshot: &Snapshot,
        key: &[u8],
        inclusive: bool,
        key_out: &mut [u8],
        val_out: &mut [u8],
    ) -> Result<Option<(usize, usize)>> {
        let view = snapshot.view;
        self.seek_in(&view, key, inclusive, key_out, val_out)
    }

    /// Recorre entera la última generación confirmada y devuelve cuántas
    /// claves tiene. Cada página del árbol se lee al menos una vez, comparada
    /// con el hash que guarda quien la apunta (desde la raíz, que está en el
    /// superbloque), y la cantidad de claves tiene que ser la que el
    /// superbloque declara. Cualquier diferencia es `Corrupt`.
    ///
    /// Qué no mira: la cadena de libres (se verifica al usarla, al escribir)
    /// ni las páginas que ya nadie apunta. Costo: baja desde la raíz por cada
    /// clave, así que son `claves x niveles` lecturas de página.
    pub fn verify(&mut self) -> Result<u64> {
        let view = View::of(&self.committed);
        let expected = self.committed.entry_count;
        self.verify_in(&view, expected)
    }

    /// Como `verify`, sobre la generación que fijó `snapshot`.
    pub fn verify_at(&mut self, snapshot: &Snapshot) -> Result<u64> {
        let view = snapshot.view;
        self.verify_in(&view, snapshot.entry_count)
    }

    fn verify_in(&mut self, view: &View, expected: u64) -> Result<u64> {
        let mut cursor = [0u8; KEY_MAX];
        let mut cursor_len = 0;
        let mut key = [0u8; KEY_MAX];
        let mut val = [0u8; VAL_MAX];
        let mut seen = 0u64;
        // A lo sumo `expected + 1` vueltas: una clave de más ya es corrupción.
        loop {
            let from = cursor.get(..cursor_len).ok_or(Error::Internal)?;
            let found = self.seek_in(view, from, seen == 0, &mut key, &mut val)?;
            let Some((key_len, _)) = found else {
                break;
            };
            if seen >= expected {
                return Err(CORRUPT_STRUCTURE);
            }
            seen += 1;
            cursor = key;
            cursor_len = key_len;
        }
        if seen != expected {
            return Err(CORRUPT_STRUCTURE);
        }
        Ok(seen)
    }

    fn get_in(&mut self, view: &View, key: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
        let (mut page, mut hash) = (view.root_page, view.root_hash);
        for depth in 0..view.height {
            let level = view.height - 1 - depth;
            let hdr = self.load_node(page, &hash, level, depth == 0)?;
            let payload = node::payload(&self.node, &hdr)?;
            if level > 0 {
                let child = node::branch_search(payload, key)?;
                page = child.page;
                hash = child.hash;
                continue;
            }
            let slot = node::leaf_search(payload, key)?;
            if !slot.found {
                return Ok(None);
            }
            let entry = node::leaf_entry_at(payload, slot.start)?;
            return copy_out(entry.val, out).map(Some);
        }
        Ok(None)
    }

    fn seek_in(
        &mut self,
        view: &View,
        key: &[u8],
        inclusive: bool,
        key_out: &mut [u8],
        val_out: &mut [u8],
    ) -> Result<Option<(usize, usize)>> {
        // Al bajar se recuerda el subárbol inmediatamente a la derecha del
        // camino: si la hoja no tiene nada desde `key`, la respuesta es la
        // primera clave de ese subárbol.
        let mut right_neighbour: Option<(u64, Digest, usize)> = None;
        let (mut page, mut hash) = (view.root_page, view.root_hash);
        for depth in 0..view.height {
            let level = view.height - 1 - depth;
            let hdr = self.load_node(page, &hash, level, depth == 0)?;
            let payload = node::payload(&self.node, &hdr)?;
            if level > 0 {
                let child = node::branch_search(payload, key)?;
                if child.index + 1 < hdr.nkeys {
                    let next = node::branch_child(payload, child.index + 1)?;
                    right_neighbour = Some((next.page, next.hash, depth + 1));
                }
                page = child.page;
                hash = child.hash;
                continue;
            }
            let slot = node::leaf_search(payload, key)?;
            let start = if slot.found && !inclusive { slot.end } else { slot.start };
            if start < payload.len() {
                let entry = node::leaf_entry_at(payload, start)?;
                return Ok(Some((copy_out(entry.key, key_out)?, copy_out(entry.val, val_out)?)));
            }
        }
        match right_neighbour {
            Some((page, hash, depth)) => {
                self.first_entry_below(view, page, hash, depth, key_out, val_out).map(Some)
            }
            None => Ok(None),
        }
    }

    /// La primera entrada del subárbol cuya raíz está en `page`, a
    /// profundidad `from_depth` dentro de `view`.
    fn first_entry_below(
        &mut self,
        view: &View,
        mut page: u64,
        mut hash: Digest,
        from_depth: usize,
        key_out: &mut [u8],
        val_out: &mut [u8],
    ) -> Result<(usize, usize)> {
        for depth in from_depth..view.height {
            let level = view.height - 1 - depth;
            let hdr = self.load_node(page, &hash, level, depth == 0)?;
            let payload = node::payload(&self.node, &hdr)?;
            if level > 0 {
                let child = node::branch_child(payload, 0)?;
                page = child.page;
                hash = child.hash;
                continue;
            }
            let entry = node::leaf_entry_at(payload, 0)?;
            return Ok((copy_out(entry.key, key_out)?, copy_out(entry.val, val_out)?));
        }
        Err(CORRUPT_STRUCTURE)
    }

    /// Lee un nodo a `self.node`: hash, formato, nivel esperado y relleno
    /// mínimo (salvo la raíz). Después de esto sus campos se pueden usar.
    fn load_node(&mut self, page: u64, hash: &Digest, level: usize, is_root: bool) -> Result<NodeHeader> {
        let page_count = self.current().page_count;
        read_verified::<D, H>(&mut self.dev, page, hash, page_count, &mut self.node)?;
        let hdr = node::validate(&self.node)?;
        check_place_in_tree(&hdr, level, is_root)?;
        Ok(hdr)
    }
}

fn check_place_in_tree(hdr: &NodeHeader, level: usize, is_root: bool) -> Result<()> {
    let filled_enough = is_root || hdr.used - NODE_HEADER >= NODE_MIN_FILL;
    if hdr.level == level && filled_enough {
        Ok(())
    } else {
        Err(CORRUPT_STRUCTURE)
    }
}

fn copy_out(src: &[u8], out: &mut [u8]) -> Result<usize> {
    out.get_mut(..src.len()).ok_or(Error::BufferTooSmall)?.copy_from_slice(src);
    Ok(src.len())
}

// ---------------------------------------------------------------------- //
// 5. Escrituras                                                           //
// ---------------------------------------------------------------------- //

impl<D: BlockDev, H: PageHash> Db<D, H> {
    /// Asocia `val` a `key`, reemplazando el valor anterior si lo había.
    pub fn put(&mut self, key: &[u8], val: &[u8]) -> Result<()> {
        if key.len() > KEY_MAX {
            return Err(Error::KeyTooLong);
        }
        if val.len() > VAL_MAX {
            return Err(Error::ValueTooLong);
        }
        self.require_healthy_txn()?;
        let result = self.put_unchecked(key, val);
        self.poison_on_error(result)
    }

    /// Borra `key`. Devuelve si existía.
    pub fn delete(&mut self, key: &[u8]) -> Result<bool> {
        self.require_healthy_txn()?;
        let result = self.delete_unchecked(key);
        self.poison_on_error(result)
    }

    fn put_unchecked(&mut self, key: &[u8], val: &[u8]) -> Result<()> {
        if self.work.root_page == 0 {
            return self.plant_first_leaf(key, val);
        }
        let hdr = self.descend(key)?;
        let payload = node::payload(&self.node, &hdr)?;
        let slot = node::leaf_search(payload, key)?;
        let entries_after = hdr.nkeys - slot.index - usize::from(slot.found);
        self.wide.clear();
        self.wide.push_raw(rd_bytes(payload, 0, slot.start)?, slot.index)?;
        self.wide.push_leaf(key, val)?;
        self.wide.push_raw(rd_bytes(payload, slot.end, payload.len() - slot.end)?, entries_after)?;
        if !slot.found {
            self.work.entry_count = self.work.entry_count.checked_add(1).ok_or(CORRUPT_STRUCTURE)?;
        }
        self.propagate()
    }

    fn delete_unchecked(&mut self, key: &[u8]) -> Result<bool> {
        if self.work.root_page == 0 {
            return Ok(false);
        }
        let hdr = self.descend(key)?;
        let payload = node::payload(&self.node, &hdr)?;
        let slot = node::leaf_search(payload, key)?;
        if !slot.found {
            return Ok(false);
        }
        self.wide.clear();
        self.wide.push_raw(rd_bytes(payload, 0, slot.start)?, slot.index)?;
        let entries_after = hdr.nkeys - slot.index - 1;
        self.wide.push_raw(rd_bytes(payload, slot.end, payload.len() - slot.end)?, entries_after)?;
        self.work.entry_count = self.work.entry_count.checked_sub(1).ok_or(CORRUPT_STRUCTURE)?;
        self.propagate()?;
        Ok(true)
    }

    fn plant_first_leaf(&mut self, key: &[u8], val: &[u8]) -> Result<()> {
        self.wide.clear();
        self.wide.push_leaf(key, val)?;
        let page = self.alloc_page()?;
        let root = self.write_wide_range(KIND_LEAF, 0, 0, self.wide.len(), 1, page)?;
        self.set_root(&root, 1);
        self.work.entry_count = 1;
        Ok(())
    }

    /// Baja hasta la hoja donde va `key`, anotando el camino en `self.path`.
    /// Deja la hoja en `self.node`.
    fn descend(&mut self, key: &[u8]) -> Result<NodeHeader> {
        let height = self.work.height as usize;
        let (mut page, mut hash) = (self.work.root_page, self.work.root_hash);
        for depth in 0..height {
            let level = height - 1 - depth;
            let hdr = self.load_node(page, &hash, level, depth == 0)?;
            let owned = hdr.gen == self.work.gen;
            self.path[depth] = PathStep { page, hash, child_index: 0, owned };
            if level == 0 {
                return Ok(hdr);
            }
            let child = node::branch_search(node::payload(&self.node, &hdr)?, key)?;
            self.path[depth].child_index = child.index;
            page = child.page;
            hash = child.hash;
        }
        Err(Error::Internal)
    }

    /// Reescribe el camino anotado, de la hoja a la raíz.
    ///
    /// Al entrar, `self.wide` tiene el contenido nuevo de la hoja. En cada
    /// nivel: si el nodo quedó chico se le suma un hermano; se emite en una o
    /// dos páginas; y el contenido nuevo del padre (con los punteros a esas
    /// páginas) pasa a ser el `wide` de la vuelta siguiente.
    fn propagate(&mut self) -> Result<()> {
        let height = self.work.height as usize;
        let mut depth = height.checked_sub(1).ok_or(Error::Internal)?;
        loop {
            let level = height - 1 - depth;
            let kind = if level == 0 { KIND_LEAF } else { KIND_BRANCH };
            let step = self.path[depth];
            if depth == 0 {
                return self.replace_root(kind, level, &step);
            }
            let mut replaced = Replaced { first_index: self.path[depth - 1].child_index, count: 1 };
            let mut parent: Option<NodeHeader> = None;
            if self.wide.len() < NODE_MIN_FILL {
                let parent_hdr = self.load_parent(depth, level)?;
                replaced = self.absorb_sibling(&parent_hdr, replaced.first_index, level)?;
                parent = Some(parent_hdr);
            }
            let (children, child_count) = self.emit_wide(kind, level, &step)?;
            let parent_hdr = match parent {
                Some(hdr) => hdr,
                None => self.load_parent(depth, level)?,
            };
            self.rebuild_parent(&parent_hdr, &replaced, &children[..child_count])?;
            depth -= 1;
        }
    }

    /// Lee a `self.node` el padre del nodo que está a profundidad `depth`.
    fn load_parent(&mut self, depth: usize, level: usize) -> Result<NodeHeader> {
        let parent = self.path[depth - 1];
        self.load_node(parent.page, &parent.hash, level + 1, depth - 1 == 0)
    }

    /// Suma al `wide` las entradas de un hermano del nodo (el de la derecha
    /// si existe, si no el de la izquierda) y libera la página del hermano.
    /// El padre tiene que estar en `self.node`.
    fn absorb_sibling(&mut self, parent: &NodeHeader, index: usize, level: usize) -> Result<Replaced> {
        let take_right = index + 1 < parent.nkeys;
        if !take_right && index == 0 {
            return Err(CORRUPT_STRUCTURE);
        }
        let sibling_index = if take_right { index + 1 } else { index - 1 };
        let sibling_ref = node::branch_child(node::payload(&self.node, parent)?, sibling_index)?;
        let page_count = self.work.page_count;
        let (page, hash) = (sibling_ref.page, sibling_ref.hash);
        read_verified::<D, H>(&mut self.dev, page, &hash, page_count, &mut self.sibling)?;
        let hdr = node::validate(&self.sibling)?;
        check_place_in_tree(&hdr, level, false)?;
        let entries = node::payload(&self.sibling, &hdr)?;
        if take_right {
            self.wide.push_raw(entries, hdr.nkeys)?;
        } else {
            self.wide.prepend_raw(entries, hdr.nkeys)?;
        }
        self.free_page(sibling_ref.page)?;
        Ok(Replaced { first_index: index.min(sibling_index), count: 2 })
    }

    /// Escribe el `wide` como una página, o como dos si no entra en una.
    /// La primera va en el lugar del nodo viejo si esta transacción lo creó;
    /// si no, en una página nueva, y la vieja se libera.
    fn emit_wide(&mut self, kind: u8, level: usize, old: &PathStep) -> Result<([ChildPtr; 2], usize)> {
        let first_page = if old.owned {
            old.page
        } else {
            self.free_page(old.page)?;
            self.alloc_page()?
        };
        let (len, count) = (self.wide.len(), self.wide.count());
        match self.wide.split_point(kind)? {
            None => {
                let only = self.write_wide_range(kind, level, 0, len, count, first_page)?;
                Ok(([only, NO_CHILD], 1))
            }
            Some((cut, left_count)) => {
                let left = self.write_wide_range(kind, level, 0, cut, left_count, first_page)?;
                let second_page = self.alloc_page()?;
                let right = self.write_wide_range(kind, level, cut, len, count - left_count, second_page)?;
                Ok(([left, right], 2))
            }
        }
    }

    /// Emite `[from, to)` del `wide` en `page_no` y devuelve el puntero para el padre.
    fn write_wide_range(
        &mut self,
        kind: u8,
        level: usize,
        from: usize,
        to: usize,
        count: usize,
        page_no: u64,
    ) -> Result<ChildPtr> {
        self.wide.emit(kind, level, self.work.gen, from, to, count, &mut self.out)?;
        let hash = write_hashed::<D, H>(&mut self.dev, page_no, self.max_pages, &self.out)?;
        ChildPtr::new(self.wide.key_at(kind, from)?, page_no, hash)
    }

    /// Arma en el `wide` el contenido nuevo del padre (que está en
    /// `self.node`): sus entradas, con las `replaced` cambiadas por `children`.
    fn rebuild_parent(
        &mut self,
        parent: &NodeHeader,
        replaced: &Replaced,
        children: &[ChildPtr],
    ) -> Result<()> {
        let payload = node::payload(&self.node, parent)?;
        let after_index = replaced.first_index + replaced.count;
        let entries_after = parent.nkeys.checked_sub(after_index).ok_or(CORRUPT_STRUCTURE)?;
        let cut_start = node::offset_of(KIND_BRANCH, payload, replaced.first_index)?;
        let cut_end = node::offset_of(KIND_BRANCH, payload, after_index)?;
        self.wide.clear();
        self.wide.push_raw(rd_bytes(payload, 0, cut_start)?, replaced.first_index)?;
        for child in children {
            self.wide.push_branch(child.key(), child.page, &child.hash)?;
        }
        self.wide.push_raw(rd_bytes(payload, cut_end, payload.len() - cut_end)?, entries_after)
    }

    /// El último paso de `propagate`: el `wide` es el contenido nuevo de la raíz.
    fn replace_root(&mut self, kind: u8, level: usize, old: &PathStep) -> Result<()> {
        if self.wide.count() == 0 {
            self.free_page(old.page)?;
            self.set_root(&NO_CHILD, 0);
            return Ok(());
        }
        if kind == KIND_BRANCH && self.wide.count() == 1 {
            return self.promote_only_child(old);
        }
        let (children, child_count) = self.emit_wide(kind, level, old)?;
        if child_count == 1 {
            self.set_root(&children[0], level + 1);
            return Ok(());
        }
        self.grow_root(&children, level + 1)
    }

    /// Una raíz interna con un solo hijo no aporta nada: el hijo pasa a ser la raíz.
    fn promote_only_child(&mut self, old_root: &PathStep) -> Result<()> {
        let only = node::branch_entry_at(self.wide.bytes(), 0)?;
        let child = ChildPtr::new(only.key, only.child, only.hash)?;
        self.free_page(old_root.page)?;
        let height = self.work.height as usize - 1;
        self.set_root(&child, height);
        Ok(())
    }

    /// La raíz se partió en dos: hace falta un nivel más arriba.
    fn grow_root(&mut self, halves: &[ChildPtr; 2], new_level: usize) -> Result<()> {
        if new_level + 1 > MAX_HEIGHT {
            return Err(Error::TreeTooDeep);
        }
        self.wide.clear();
        for half in halves {
            self.wide.push_branch(half.key(), half.page, &half.hash)?;
        }
        let page = self.alloc_page()?;
        let root = self.write_wide_range(KIND_BRANCH, new_level, 0, self.wide.len(), 2, page)?;
        self.set_root(&root, new_level + 1);
        Ok(())
    }

    fn set_root(&mut self, root: &ChildPtr, height: usize) {
        self.work.root_page = root.page;
        self.work.root_hash = root.hash;
        self.work.height = height as u32;
    }
}
