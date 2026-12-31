// SPDX-License-Identifier: MIT
//! Nodos del árbol: validar una página y leer sus entradas.
//!
//! Una página de nodo es una cabecera de 16 bytes y después las entradas, una
//! atrás de otra, ordenadas por clave. No hay tabla de offsets: para llegar a
//! la entrada `i` se camina desde la primera. Es más lento que una búsqueda
//! binaria y mucho más fácil de auditar; una página tiene a lo sumo unas
//! pocas centenas de entradas.
//!
//! `validate` es la única puerta: revisa la página entera antes de que nadie
//! lea un campo. Las funciones de lectura de abajo trabajan sobre el
//! *payload* (los bytes de entradas, sin cabecera) y aun así comprueban
//! límites y devuelven error en vez de entrar en pánico.
//!
//! Qué no hace: no sabe de hashes ni de E/S, y no puede saber si un número de
//! página hija existe (eso lo comprueba quien la va a leer).

use crate::error::{Result, CORRUPT_STRUCTURE};
use crate::format::*;
use crate::hash::Digest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeHeader {
    pub kind: u8,
    pub level: usize,
    pub nkeys: usize,
    /// Offset, dentro de la página, del primer byte libre.
    pub used: usize,
    pub gen: u64,
}

pub struct LeafEntry<'a> {
    pub key: &'a [u8],
    pub val: &'a [u8],
    /// Offset del payload donde termina esta entrada.
    pub end: usize,
}

pub struct BranchEntry<'a> {
    pub key: &'a [u8],
    pub child: u64,
    pub hash: Digest,
    pub end: usize,
}

/// Dónde está, o dónde iría, una clave dentro de una hoja.
pub struct LeafSlot {
    pub found: bool,
    pub index: usize,
    pub start: usize,
    /// Fin de la entrada si `found`; si no, igual a `start`.
    pub end: usize,
}

/// Un hijo de un nodo interno y su posición en el payload.
pub struct ChildRef {
    pub index: usize,
    pub page: u64,
    pub hash: Digest,
}

// ---------------------------------------------------------------------- //
// Validación de una página entera                                         //
// ---------------------------------------------------------------------- //

/// Acepta solo páginas que `Wide::emit` pudo haber escrito.
pub fn validate(page: &Page) -> Result<NodeHeader> {
    let hdr = read_header(page)?;
    check_header(&hdr)?;
    if !is_zero_from(page, hdr.used) {
        return Err(CORRUPT_STRUCTURE);
    }
    check_entries(payload(page, &hdr)?, &hdr)?;
    Ok(hdr)
}

/// Los bytes de entradas de una página ya validada.
pub fn payload<'a>(page: &'a Page, hdr: &NodeHeader) -> Result<&'a [u8]> {
    let len = hdr.used.checked_sub(NODE_HEADER).ok_or(CORRUPT_STRUCTURE)?;
    rd_bytes(page, NODE_HEADER, len)
}

fn read_header(page: &Page) -> Result<NodeHeader> {
    Ok(NodeHeader {
        kind: rd_u8(page, NODE_OFF_KIND)?,
        level: rd_u8(page, NODE_OFF_LEVEL)? as usize,
        nkeys: rd_u16(page, NODE_OFF_NKEYS)? as usize,
        used: rd_u32(page, NODE_OFF_USED)? as usize,
        gen: rd_u64(page, NODE_OFF_GEN)?,
    })
}

fn check_header(hdr: &NodeHeader) -> Result<()> {
    let kind_matches_level = match hdr.kind {
        KIND_LEAF => hdr.level == 0 && hdr.nkeys >= 1,
        KIND_BRANCH => hdr.level >= 1 && hdr.level < MAX_HEIGHT && hdr.nkeys >= 2,
        _ => false,
    };
    let used_in_page = hdr.used >= NODE_HEADER && hdr.used <= PAGE_SIZE;
    if kind_matches_level && used_in_page {
        Ok(())
    } else {
        Err(CORRUPT_STRUCTURE)
    }
}

/// Camina exactamente `nkeys` entradas: cada una entra en el payload, las
/// claves crecen estrictamente y la última termina justo donde dice `used`.
fn check_entries(payload: &[u8], hdr: &NodeHeader) -> Result<()> {
    let mut off = 0;
    let mut previous: Option<&[u8]> = None;
    for _ in 0..hdr.nkeys {
        let key = entry_key(hdr.kind, payload, off)?;
        if hdr.kind == KIND_BRANCH && branch_entry_at(payload, off)?.child < FIRST_DATA_PAGE {
            return Err(CORRUPT_STRUCTURE);
        }
        if let Some(prev) = previous {
            if prev >= key {
                return Err(CORRUPT_STRUCTURE);
            }
        }
        previous = Some(key);
        off = entry_end(hdr.kind, payload, off)?;
    }
    if off != payload.len() {
        return Err(CORRUPT_STRUCTURE);
    }
    Ok(())
}

// ---------------------------------------------------------------------- //
// Lectura de entradas sobre un payload                                    //
// ---------------------------------------------------------------------- //

pub fn leaf_entry_at(payload: &[u8], off: usize) -> Result<LeafEntry<'_>> {
    let klen = rd_u16(payload, off)? as usize;
    let vlen = rd_u16(payload, off + 2)? as usize;
    if klen > KEY_MAX || vlen > VAL_MAX {
        return Err(CORRUPT_STRUCTURE);
    }
    let key_off = off + LEAF_ENTRY_HEADER;
    Ok(LeafEntry {
        key: rd_bytes(payload, key_off, klen)?,
        val: rd_bytes(payload, key_off + klen, vlen)?,
        end: key_off + klen + vlen,
    })
}

pub fn branch_entry_at(payload: &[u8], off: usize) -> Result<BranchEntry<'_>> {
    let klen = rd_u16(payload, off)? as usize;
    if klen > KEY_MAX {
        return Err(CORRUPT_STRUCTURE);
    }
    let key_off = off + BRANCH_ENTRY_HEADER;
    Ok(BranchEntry {
        key: rd_bytes(payload, key_off, klen)?,
        child: rd_u64(payload, off + 2)?,
        hash: rd_digest(payload, off + 10)?,
        end: key_off + klen,
    })
}

pub fn entry_key(kind: u8, payload: &[u8], off: usize) -> Result<&[u8]> {
    match kind {
        KIND_LEAF => Ok(leaf_entry_at(payload, off)?.key),
        KIND_BRANCH => Ok(branch_entry_at(payload, off)?.key),
        _ => Err(CORRUPT_STRUCTURE),
    }
}

pub fn entry_end(kind: u8, payload: &[u8], off: usize) -> Result<usize> {
    match kind {
        KIND_LEAF => Ok(leaf_entry_at(payload, off)?.end),
        KIND_BRANCH => Ok(branch_entry_at(payload, off)?.end),
        _ => Err(CORRUPT_STRUCTURE),
    }
}

/// Offset de la entrada número `index`. `index` puede ser la cantidad de
/// entradas: en ese caso devuelve el final del payload.
pub fn offset_of(kind: u8, payload: &[u8], index: usize) -> Result<usize> {
    let mut off = 0;
    for _ in 0..index {
        off = entry_end(kind, payload, off)?;
    }
    if off > payload.len() {
        return Err(CORRUPT_STRUCTURE);
    }
    Ok(off)
}

// ---------------------------------------------------------------------- //
// Búsqueda                                                                //
// ---------------------------------------------------------------------- //

/// Primera entrada de la hoja con clave mayor o igual que `key`.
pub fn leaf_search(payload: &[u8], key: &[u8]) -> Result<LeafSlot> {
    let mut off = 0;
    let mut index = 0;
    while off < payload.len() {
        let entry = leaf_entry_at(payload, off)?;
        if entry.key >= key {
            let found = entry.key == key;
            let end = if found { entry.end } else { off };
            return Ok(LeafSlot { found, index, start: off, end });
        }
        off = entry.end;
        index += 1;
    }
    Ok(LeafSlot { found: false, index, start: off, end: off })
}

/// El hijo que puede contener `key`: el último cuya clave es menor o igual,
/// o el primero si `key` es menor que todas.
pub fn branch_search(payload: &[u8], key: &[u8]) -> Result<ChildRef> {
    let first = branch_entry_at(payload, 0)?;
    let mut chosen = ChildRef { index: 0, page: first.child, hash: first.hash };
    let mut off = first.end;
    let mut index = 1;
    while off < payload.len() {
        let entry = branch_entry_at(payload, off)?;
        if entry.key > key {
            break;
        }
        chosen = ChildRef { index, page: entry.child, hash: entry.hash };
        off = entry.end;
        index += 1;
    }
    Ok(chosen)
}

/// El hijo número `index` de un nodo interno.
pub fn branch_child(payload: &[u8], index: usize) -> Result<ChildRef> {
    let off = offset_of(KIND_BRANCH, payload, index)?;
    let entry = branch_entry_at(payload, off)?;
    Ok(ChildRef { index, page: entry.child, hash: entry.hash })
}

#[cfg(kani)]
#[path = "../tests/kani/node.rs"]
mod proofs;
