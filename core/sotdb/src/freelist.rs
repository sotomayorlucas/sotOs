// SPDX-License-Identifier: MIT
//! Espacio libre: qué páginas se pueden volver a usar, y cuándo.
//!
//! ## La cadena de libres
//!
//! Cada página que una transacción deja de usar se anota como *entrada* en una
//! página de la cadena de libres. Las páginas de la cadena son inmutables y
//! cada una apunta (número + hash) a la anterior, más vieja: es una pila cuyo
//! tope guarda el superbloque, así que la cadena queda autenticada igual que
//! el árbol. Todas las entradas de una página las liberó la misma transacción
//! (`gen`).
//!
//! Las entradas tienen un número de secuencia global. Se reutilizan en orden,
//! de la más vieja a la más nueva, y el superbloque guarda cuántas se
//! reutilizaron ya (`fl_consumed`). Las páginas de la cadena que quedan por
//! debajo de ese cursor no se leen nunca más: cuando el cursor termina de
//! pasar una, esa página de cadena se libera como cualquier otra.
//!
//! ## Cuándo se puede reutilizar
//!
//! Una entrada liberada por la transacción F se puede usar en la transacción T
//! solo si se cumplen las dos:
//!   - F <= T - 2: lo que liberó F se vio por última vez en la generación
//!     F-1, o sea T-3 o anterior. Así T no pisa nada de T-1 ni de T-2, que
//!     son los dos superbloques que hay en disco mientras T escribe.
//!     Para sobrevivir a un corte alcanzaría F <= T - 1 (pisar cosas de T-2).
//!     El margen cubre una falla doble: T se corta a medio escribir Y el
//!     superbloque de T-1 está dañado; entonces vale T-2, y tiene que estar
//!     entero. Con la base en reposo (sin transacción a medias) los dos
//!     superbloques apuntan a árboles sanos con cualquiera de las dos reglas.
//!     El precio es que lo liberado tarda una generación más en volver.
//!   - F <= S para todo snapshot fijado S: lo que liberó una transacción
//!     posterior a S todavía es visible desde S.
//!
//! Como la cadena está ordenada por generación, las entradas reutilizables son
//! un prefijo: al llegar a la primera que no cumple, se deja de mirar y se
//! estrenan páginas del final del dispositivo.
//!
//! ## Qué no hace
//!
//! No compacta ni achica la base: `page_count` nunca baja. Una página liberada
//! y vuelta a pedir en la misma transacción igual espera dos generaciones.

use crate::blockdev::BlockDev;
use crate::error::{Error, Result, CORRUPT_RANGE, CORRUPT_STRUCTURE};
use crate::format::*;
use crate::hash::{Digest, PageHash, ZERO_DIGEST};
use crate::io::{read_verified, write_hashed};
use crate::superblock::{is_data_page, Superblock};

// ---------------------------------------------------------------------- //
// Formato de una página de la cadena                                      //
// ---------------------------------------------------------------------- //

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainHeader {
    pub count: usize,
    pub gen: u64,
    pub first_seq: u64,
    pub next_page: u64,
    pub next_hash: Digest,
}

pub fn validate(page: &Page) -> Result<ChainHeader> {
    let hdr = ChainHeader {
        count: rd_u16(page, FL_OFF_COUNT)? as usize,
        gen: rd_u64(page, FL_OFF_GEN)?,
        first_seq: rd_u64(page, FL_OFF_FIRST_SEQ)?,
        next_page: rd_u64(page, FL_OFF_NEXT_PAGE)?,
        next_hash: rd_digest(page, FL_OFF_NEXT_HASH)?,
    };
    let fixed_fields_ok = rd_u8(page, FL_OFF_KIND)? == KIND_FREELIST
        && rd_u8(page, FL_OFF_RESERVED8)? == 0
        && rd_u32(page, FL_OFF_RESERVED32)? == 0;
    let count_ok = hdr.count >= 1 && hdr.count <= FL_PER_PAGE;
    // La primera página de la historia (secuencia 0) no apunta a nadie; todas
    // las demás apuntan a una página de datos.
    let link_ok = if hdr.first_seq == 0 {
        hdr.next_page == 0 && hdr.next_hash == ZERO_DIGEST
    } else {
        hdr.next_page >= FIRST_DATA_PAGE
    };
    let seq_ok = hdr.first_seq.checked_add(hdr.count as u64).is_some();
    if !(fixed_fields_ok && count_ok && link_ok && seq_ok) {
        return Err(CORRUPT_STRUCTURE);
    }
    if !is_zero_from(page, FL_HEADER + 8 * hdr.count) {
        return Err(CORRUPT_STRUCTURE);
    }
    for i in 0..hdr.count {
        if entry(page, i)? < FIRST_DATA_PAGE {
            return Err(CORRUPT_STRUCTURE);
        }
    }
    Ok(hdr)
}

/// La entrada número `index` de una página de cadena ya validada.
pub fn entry(page: &Page, index: usize) -> Result<u64> {
    rd_u64(page, FL_HEADER + 8 * index)
}

pub fn encode(
    page: &mut Page,
    gen: u64,
    first_seq: u64,
    next_page: u64,
    next_hash: &Digest,
    entries: &[u64],
) -> Result<()> {
    if entries.is_empty() || entries.len() > FL_PER_PAGE {
        return Err(Error::Internal);
    }
    page.fill(0);
    page[FL_OFF_KIND] = KIND_FREELIST;
    wr_u16(page, FL_OFF_COUNT, entries.len() as u16)?;
    wr_u64(page, FL_OFF_GEN, gen)?;
    wr_u64(page, FL_OFF_FIRST_SEQ, first_seq)?;
    wr_u64(page, FL_OFF_NEXT_PAGE, next_page)?;
    wr_bytes(page, FL_OFF_NEXT_HASH, next_hash)?;
    for (i, e) in entries.iter().enumerate() {
        wr_u64(page, FL_HEADER + 8 * i, *e)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------- //
// Estado del asignador durante una transacción                            //
// ---------------------------------------------------------------------- //

/// Lugar de sobra en `freed`: pedir la página donde volcar las liberadas
/// puede, a su vez, liberar una página de cadena.
const FREED_SLACK: usize = 8;

/// Memoria de trabajo del asignador. Vive mientras dura una transacción y no
/// se persiste: lo persistente son la cadena y los contadores del superbloque.
pub struct Space {
    /// Hasta qué generación de liberación se puede reutilizar. `None`: nada.
    reuse_limit: Option<u64>,
    /// Páginas liberadas por esta transacción que todavía no se volcaron.
    freed: [u64; FL_PER_PAGE + FREED_SLACK],
    freed_len: usize,
    /// Entradas reutilizables de la página de cadena donde está el cursor.
    avail: [u64; FL_PER_PAGE],
    avail_pos: usize,
    avail_len: usize,
    avail_page: u64,
    /// Ya se vio que no queda nada reutilizable en esta transacción.
    exhausted: bool,
    buf: Page,
}

impl Space {
    pub const fn new() -> Space {
        Space {
            reuse_limit: None,
            freed: [0; FL_PER_PAGE + FREED_SLACK],
            freed_len: 0,
            avail: [0; FL_PER_PAGE],
            avail_pos: 0,
            avail_len: 0,
            avail_page: 0,
            exhausted: false,
            buf: [0u8; PAGE_SIZE],
        }
    }

    /// Prepara el asignador para la transacción `txn_gen`. `oldest_pin` es la
    /// generación del snapshot fijado más viejo, si hay alguno.
    pub fn begin(&mut self, txn_gen: u64, oldest_pin: Option<u64>) {
        self.reuse_limit = reuse_limit(txn_gen, oldest_pin);
        self.freed_len = 0;
        self.avail_pos = 0;
        self.avail_len = 0;
        self.avail_page = 0;
        self.exhausted = false;
    }

    fn remember_freed(&mut self, page_no: u64) -> Result<()> {
        let slot = self.freed.get_mut(self.freed_len).ok_or(Error::Internal)?;
        *slot = page_no;
        self.freed_len += 1;
        Ok(())
    }
}

impl Default for Space {
    fn default() -> Self {
        Space::new()
    }
}

/// La regla de reutilización del encabezado, en una función.
fn reuse_limit(txn_gen: u64, oldest_pin: Option<u64>) -> Option<u64> {
    let two_back = txn_gen.checked_sub(2)?;
    Some(match oldest_pin {
        Some(pin) => two_back.min(pin),
        None => two_back,
    })
}

// ---------------------------------------------------------------------- //
// Pedir y liberar páginas                                                 //
// ---------------------------------------------------------------------- //

/// Lo que necesita el asignador de la transacción en curso.
pub struct Alloc<'a, D: BlockDev> {
    pub dev: &'a mut D,
    pub max_pages: u64,
    /// El superbloque en construcción de la transacción.
    pub work: &'a mut Superblock,
    pub space: &'a mut Space,
}

impl<D: BlockDev> Alloc<'_, D> {
    /// Devuelve una página donde esta transacción puede escribir: una
    /// reutilizable si hay, si no una sin estrenar.
    ///
    /// Pedir también puede liberar: al terminar de pasar una página de cadena,
    /// esa página queda libre. Una transacción que solo pide (parte nodos
    /// propios y no suelta ninguno de antes) junta así tantas liberadas como
    /// páginas de cadena pase, y por eso acá se vuelca igual que en `free`.
    pub fn alloc<H: PageHash>(&mut self) -> Result<u64> {
        self.make_room::<H>()?;
        self.next_page::<H>()
    }

    /// Deja lugar en `freed` para una más, volcando una página de cadena si está llena.
    fn make_room<H: PageHash>(&mut self) -> Result<()> {
        if self.space.freed_len >= FL_PER_PAGE {
            self.flush_one::<H>()?;
        }
        Ok(())
    }

    /// Lo que hace `alloc` sin volcar: es lo que usa el propio volcado para
    /// pedir su página, y agrega a lo sumo una liberada (`FREED_SLACK`).
    fn next_page<H: PageHash>(&mut self) -> Result<u64> {
        if self.space.avail_pos == self.space.avail_len && !self.space.exhausted {
            self.refill::<H>()?;
        }
        if self.space.avail_pos < self.space.avail_len {
            return self.take_reusable();
        }
        self.take_fresh()
    }

    /// Anota que `page_no` deja de usarse a partir de esta transacción.
    pub fn free<H: PageHash>(&mut self, page_no: u64) -> Result<()> {
        self.make_room::<H>()?;
        self.space.remember_freed(page_no)
    }

    /// Vuelca a la cadena todo lo liberado. Se llama una vez, al confirmar.
    pub fn flush_all<H: PageHash>(&mut self) -> Result<()> {
        while self.space.freed_len > 0 {
            self.flush_one::<H>()?;
        }
        Ok(())
    }

    fn take_reusable(&mut self) -> Result<u64> {
        let page_no = self.space.avail[self.space.avail_pos];
        self.space.avail_pos += 1;
        self.work.fl_consumed = self.work.fl_consumed.checked_add(1).ok_or(CORRUPT_STRUCTURE)?;
        if self.space.avail_pos == self.space.avail_len {
            // El cursor terminó de pasar esta página de cadena: queda libre.
            let passed = self.space.avail_page;
            self.space.remember_freed(passed)?;
        }
        Ok(page_no)
    }

    fn take_fresh(&mut self) -> Result<u64> {
        if self.work.page_count >= self.max_pages {
            return Err(Error::Full);
        }
        let page_no = self.work.page_count;
        self.work.page_count += 1;
        Ok(page_no)
    }

    /// Busca la página de cadena donde está el cursor, bajando desde el tope,
    /// y si es reutilizable carga sus entradas pendientes en `avail`.
    fn refill<H: PageHash>(&mut self) -> Result<()> {
        self.space.avail_pos = 0;
        self.space.avail_len = 0;
        if self.work.fl_consumed >= self.work.fl_next_seq {
            self.space.exhausted = true;
            return Ok(());
        }
        let (page_no, hdr) = self.find_cursor_page::<H>()?;
        let reusable = matches!(self.space.reuse_limit, Some(limit) if hdr.gen <= limit);
        if !reusable {
            self.space.exhausted = true;
            return Ok(());
        }
        self.load_avail(page_no, &hdr)
    }

    /// Deja en `space.buf` la página de cadena que contiene la entrada número
    /// `fl_consumed`. Verifica hash, formato y continuidad de secuencias de
    /// cada página por la que pasa. Termina: `first_seq` baja en cada paso.
    fn find_cursor_page<H: PageHash>(&mut self) -> Result<(u64, ChainHeader)> {
        let mut page_no = self.work.fl_top_page;
        let mut hash = self.work.fl_top_hash;
        let mut expected_end = self.work.fl_next_seq;
        loop {
            read_verified::<D, H>(self.dev, page_no, &hash, self.work.page_count, &mut self.space.buf)?;
            let hdr = validate(&self.space.buf)?;
            if hdr.first_seq + hdr.count as u64 != expected_end {
                return Err(CORRUPT_STRUCTURE);
            }
            if hdr.first_seq <= self.work.fl_consumed {
                return Ok((page_no, hdr));
            }
            expected_end = hdr.first_seq;
            page_no = hdr.next_page;
            hash = hdr.next_hash;
        }
    }

    fn load_avail(&mut self, page_no: u64, hdr: &ChainHeader) -> Result<()> {
        let skip = (self.work.fl_consumed - hdr.first_seq) as usize;
        let mut len = 0;
        for i in skip..hdr.count {
            let e = entry(&self.space.buf, i)?;
            if !is_data_page(e, self.work.page_count) {
                return Err(CORRUPT_RANGE);
            }
            self.space.avail[len] = e;
            len += 1;
        }
        self.space.avail_len = len;
        self.space.avail_page = page_no;
        Ok(())
    }

    /// Escribe una página de cadena con hasta `FL_PER_PAGE` de las liberadas
    /// y la deja como tope nuevo.
    fn flush_one<H: PageHash>(&mut self) -> Result<()> {
        let chain_page = self.next_page::<H>()?;
        let n = self.space.freed_len.min(FL_PER_PAGE);
        encode(
            &mut self.space.buf,
            self.work.gen,
            self.work.fl_next_seq,
            self.work.fl_top_page,
            &self.work.fl_top_hash,
            &self.space.freed[..n],
        )?;
        let hash = write_hashed::<D, H>(self.dev, chain_page, self.max_pages, &self.space.buf)?;
        self.work.fl_top_page = chain_page;
        self.work.fl_top_hash = hash;
        self.work.fl_next_seq = self.work.fl_next_seq.checked_add(n as u64).ok_or(CORRUPT_STRUCTURE)?;
        self.space.freed.copy_within(n..self.space.freed_len, 0);
        self.space.freed_len -= n;
        Ok(())
    }
}

#[cfg(kani)]
#[path = "../tests/kani/freelist.rs"]
mod proofs;
