// SPDX-License-Identifier: MIT
//! El superbloque: la única página de sotDB que se sobrescribe.
//!
//! Hay dos ranuras (páginas 0 y 1). La generación `g` vive en la ranura
//! `g % 2`, así que confirmar la generación `g` pisa la `g - 2` y deja intacta
//! la `g - 1`. Un superbloque es válido solo si su suma de control cierra, y
//! al abrir se elige el válido de mayor generación: eso es toda la
//! "recuperación" que hay.
//!
//! Lo que el superbloque autentica: la raíz del árbol (y por los hashes de
//! los punteros, el árbol entero) y el tope de la cadena de libres.
//! Lo que no: nada está firmado. Quien puede escribir el disco puede armar un
//! superbloque coherente con otro contenido.

use crate::error::{Error, Result, CORRUPT_HASH, CORRUPT_STRUCTURE};
use crate::format::*;
use crate::hash::{Digest, PageHash, ZERO_DIGEST};

/// El estado completo de una generación confirmada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Superblock {
    pub gen: u64,
    /// Primera página que nunca se usó. Las páginas de datos son `[2, page_count)`.
    pub page_count: u64,
    pub root_page: u64,
    pub root_hash: Digest,
    pub height: u32,
    pub entry_count: u64,
    pub fl_top_page: u64,
    pub fl_top_hash: Digest,
    pub fl_next_seq: u64,
    pub fl_consumed: u64,
}

impl Superblock {
    /// La generación 0: base recién formateada, sin claves ni páginas libres.
    pub const fn empty() -> Superblock {
        Superblock {
            gen: 0,
            page_count: FIRST_DATA_PAGE,
            root_page: 0,
            root_hash: ZERO_DIGEST,
            height: 0,
            entry_count: 0,
            fl_top_page: 0,
            fl_top_hash: ZERO_DIGEST,
            fl_next_seq: 0,
            fl_consumed: 0,
        }
    }

    /// Ranura (página 0 o 1) que le corresponde a esta generación.
    pub fn slot(&self) -> u64 {
        self.gen % SUPERBLOCK_SLOTS
    }

    pub fn encode<H: PageHash>(&self, page: &mut Page) -> Result<()> {
        page.fill(0);
        wr_bytes(page, SB_OFF_MAGIC, &SB_MAGIC)?;
        wr_u32(page, SB_OFF_VERSION, FORMAT_VERSION)?;
        wr_u32(page, SB_OFF_PAGE_SIZE, PAGE_SIZE as u32)?;
        wr_u16(page, SB_OFF_HASH_ID, H::ID)?;
        wr_u16(page, SB_OFF_HASH_LEN, HASH_LEN as u16)?;
        wr_u16(page, SB_OFF_KEY_MAX, KEY_MAX as u16)?;
        wr_u16(page, SB_OFF_VAL_MAX, VAL_MAX as u16)?;
        wr_u64(page, SB_OFF_GEN, self.gen)?;
        wr_u64(page, SB_OFF_PAGE_COUNT, self.page_count)?;
        wr_u64(page, SB_OFF_ROOT_PAGE, self.root_page)?;
        wr_bytes(page, SB_OFF_ROOT_HASH, &self.root_hash)?;
        wr_u32(page, SB_OFF_HEIGHT, self.height)?;
        wr_u64(page, SB_OFF_ENTRY_COUNT, self.entry_count)?;
        wr_u64(page, SB_OFF_FL_TOP_PAGE, self.fl_top_page)?;
        wr_bytes(page, SB_OFF_FL_TOP_HASH, &self.fl_top_hash)?;
        wr_u64(page, SB_OFF_FL_NEXT_SEQ, self.fl_next_seq)?;
        wr_u64(page, SB_OFF_FL_CONSUMED, self.fl_consumed)?;
        let checksum = H::hash(rd_bytes(page, 0, SB_OFF_CHECKSUM)?);
        wr_bytes(page, SB_OFF_CHECKSUM, &checksum)
    }

    /// Decodifica la página leída de la ranura `slot`. Acepta solo lo que
    /// `encode` pudo haber escrito en esa ranura.
    ///
    /// `Unsupported`: es un superbloque íntegro de sotDB, pero de otro
    /// formato. Cualquier otro error: no es un superbloque válido.
    pub fn decode<H: PageHash>(page: &Page, slot: u64) -> Result<Superblock> {
        check_magic(page)?;
        check_format_parameters::<H>(page)?;
        check_checksum::<H>(page)?;
        let sb = read_fields(page)?;
        check_consistency(&sb, page, slot)?;
        Ok(sb)
    }
}

fn check_magic(page: &Page) -> Result<()> {
    if rd_bytes(page, SB_OFF_MAGIC, SB_MAGIC.len())? != SB_MAGIC {
        return Err(CORRUPT_STRUCTURE);
    }
    Ok(())
}

/// Hasta que la suma no cierra, ningún campo merece confianza. Los
/// parámetros de formato se miran antes solo para poder decir "es de otro
/// formato": con otro hash la suma ni siquiera se puede calcular.
fn check_checksum<H: PageHash>(page: &Page) -> Result<()> {
    let stored = rd_digest(page, SB_OFF_CHECKSUM)?;
    let computed = H::hash(rd_bytes(page, 0, SB_OFF_CHECKSUM)?);
    if stored != computed {
        return Err(CORRUPT_HASH);
    }
    Ok(())
}

fn check_format_parameters<H: PageHash>(page: &Page) -> Result<()> {
    let same_format = rd_u32(page, SB_OFF_VERSION)? == FORMAT_VERSION
        && rd_u32(page, SB_OFF_PAGE_SIZE)? == PAGE_SIZE as u32
        && rd_u16(page, SB_OFF_HASH_ID)? == H::ID
        && rd_u16(page, SB_OFF_HASH_LEN)? == HASH_LEN as u16
        && rd_u16(page, SB_OFF_KEY_MAX)? == KEY_MAX as u16
        && rd_u16(page, SB_OFF_VAL_MAX)? == VAL_MAX as u16;
    if !same_format {
        return Err(Error::Unsupported);
    }
    Ok(())
}

fn read_fields(page: &Page) -> Result<Superblock> {
    Ok(Superblock {
        gen: rd_u64(page, SB_OFF_GEN)?,
        page_count: rd_u64(page, SB_OFF_PAGE_COUNT)?,
        root_page: rd_u64(page, SB_OFF_ROOT_PAGE)?,
        root_hash: rd_digest(page, SB_OFF_ROOT_HASH)?,
        height: rd_u32(page, SB_OFF_HEIGHT)?,
        entry_count: rd_u64(page, SB_OFF_ENTRY_COUNT)?,
        fl_top_page: rd_u64(page, SB_OFF_FL_TOP_PAGE)?,
        fl_top_hash: rd_digest(page, SB_OFF_FL_TOP_HASH)?,
        fl_next_seq: rd_u64(page, SB_OFF_FL_NEXT_SEQ)?,
        fl_consumed: rd_u64(page, SB_OFF_FL_CONSUMED)?,
    })
}

/// Relaciones entre campos que todo superbloque escrito por sotDB cumple.
/// La suma ya cerró, así que esto no detecta accidentes del disco: detecta un
/// superbloque armado a mano, o un defecto de quien lo escribió.
fn check_consistency(sb: &Superblock, page: &Page, slot: u64) -> Result<()> {
    let padding_is_zero = rd_u32(page, SB_OFF_RESERVED)? == 0
        && rd_bytes(page, SB_OFF_PADDING, SB_OFF_CHECKSUM - SB_OFF_PADDING)?.iter().all(|&b| b == 0);
    let in_its_slot = sb.slot() == slot;
    let pages_ok = sb.page_count >= FIRST_DATA_PAGE;
    let tree_ok = if sb.root_page == 0 {
        sb.height == 0 && sb.entry_count == 0 && sb.root_hash == ZERO_DIGEST
    } else {
        is_data_page(sb.root_page, sb.page_count) && sb.height >= 1 && sb.height as usize <= MAX_HEIGHT
    };
    let freelist_ok = if sb.fl_top_page == 0 {
        sb.fl_next_seq == 0 && sb.fl_consumed == 0 && sb.fl_top_hash == ZERO_DIGEST
    } else {
        is_data_page(sb.fl_top_page, sb.page_count) && sb.fl_next_seq >= 1 && sb.fl_consumed <= sb.fl_next_seq
    };
    if padding_is_zero && in_its_slot && pages_ok && tree_ok && freelist_ok {
        Ok(())
    } else {
        Err(CORRUPT_STRUCTURE)
    }
}

/// Verdadero si `page_no` es una página de datos ya usada alguna vez.
pub fn is_data_page(page_no: u64, page_count: u64) -> bool {
    page_no >= FIRST_DATA_PAGE && page_no < page_count
}

#[cfg(kani)]
#[path = "../tests/kani/superblock.rs"]
mod proofs;
