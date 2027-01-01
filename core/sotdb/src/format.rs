// SPDX-License-Identifier: MIT
//! El formato en disco de sotDB, byte a byte.
//!
//! Todo entero es little-endian, sin alineación ni relleno implícito. Todo
//! byte que el formato no usa vale cero y se verifica que valga cero: hay una
//! sola forma válida de escribir cada página (forma canónica). El README
//! repite estas tablas en prosa; si difieren, manda este archivo.
//!
//! Este módulo solo tiene constantes y lectura/escritura de enteros. Quien
//! interpreta cada tipo de página está en `superblock`, `node` y `freelist`.

use crate::error::{Result, CORRUPT_STRUCTURE};
use crate::hash::Digest;

// ---------------------------------------------------------------------- //
// Parámetros del formato                                                  //
// ---------------------------------------------------------------------- //

pub const PAGE_SIZE: usize = 4096;
pub type Page = [u8; PAGE_SIZE];

pub const HASH_LEN: usize = 32;
pub const FORMAT_VERSION: u32 = 1;

/// Longitud máxima de una clave y de un valor. Son parte del formato (van en
/// el superbloque): de ellas depende que una partición de página siempre
/// deje dos mitades válidas (ver `wide.rs`).
pub const KEY_MAX: usize = 128;
pub const VAL_MAX: usize = 1024;

/// Niveles máximos del árbol. Con el relleno mínimo de abajo un nodo interno
/// tiene al menos 5 hijos, así que 12 niveles no se alcanzan en un disco real.
pub const MAX_HEIGHT: usize = 12;

/// Las páginas 0 y 1 son los dos superbloques. Los datos empiezan en la 2.
pub const SUPERBLOCK_SLOTS: u64 = 2;
pub const FIRST_DATA_PAGE: u64 = 2;

// ---------------------------------------------------------------------- //
// Superbloque (páginas 0 y 1)                                             //
// ---------------------------------------------------------------------- //

pub const SB_MAGIC: [u8; 8] = *b"SOTDB\0SB";
pub const SB_OFF_MAGIC: usize = 0; //         8  "SOTDB\0SB"
pub const SB_OFF_VERSION: usize = 8; //       u32 = 1
pub const SB_OFF_PAGE_SIZE: usize = 12; //    u32 = 4096
pub const SB_OFF_HASH_ID: usize = 16; //      u16 (1 = SHA-256)
pub const SB_OFF_HASH_LEN: usize = 18; //     u16 = 32
pub const SB_OFF_KEY_MAX: usize = 20; //      u16 = 128
pub const SB_OFF_VAL_MAX: usize = 22; //      u16 = 1024
pub const SB_OFF_GEN: usize = 24; //          u64 generación (ranura = gen % 2)
pub const SB_OFF_PAGE_COUNT: usize = 32; //   u64 primera página nunca usada
pub const SB_OFF_ROOT_PAGE: usize = 40; //    u64 raíz del árbol (0 = vacío)
pub const SB_OFF_ROOT_HASH: usize = 48; //    32  hash de la página raíz
pub const SB_OFF_HEIGHT: usize = 80; //       u32 niveles del árbol (0 = vacío)
pub const SB_OFF_RESERVED: usize = 84; //     u32 = 0
pub const SB_OFF_ENTRY_COUNT: usize = 88; //  u64 cantidad de claves
pub const SB_OFF_FL_TOP_PAGE: usize = 96; //  u64 tope de la cadena de libres (0 = no hay)
pub const SB_OFF_FL_TOP_HASH: usize = 104; // 32  hash de esa página
pub const SB_OFF_FL_NEXT_SEQ: usize = 136; // u64 entradas de libres escritas en total
pub const SB_OFF_FL_CONSUMED: usize = 144; // u64 entradas de libres ya reutilizadas
pub const SB_OFF_PADDING: usize = 152; //     ceros hasta SB_OFF_CHECKSUM
pub const SB_OFF_CHECKSUM: usize = PAGE_SIZE - HASH_LEN; // hash de los bytes [0, 4064)

// ---------------------------------------------------------------------- //
// Nodo del árbol (hoja o interno)                                         //
// ---------------------------------------------------------------------- //

pub const KIND_LEAF: u8 = 1;
pub const KIND_BRANCH: u8 = 2;
pub const KIND_FREELIST: u8 = 3;

pub const NODE_OFF_KIND: usize = 0; //   u8  1 = hoja, 2 = interno
pub const NODE_OFF_LEVEL: usize = 1; //  u8  0 en las hojas, +1 por nivel
pub const NODE_OFF_NKEYS: usize = 2; //  u16 cantidad de entradas
pub const NODE_OFF_USED: usize = 4; //   u32 offset del primer byte libre
pub const NODE_OFF_GEN: usize = 8; //    u64 generación que escribió la página
pub const NODE_HEADER: usize = 16;

/// Bytes de entradas que entran en un nodo.
pub const NODE_CAPACITY: usize = PAGE_SIZE - NODE_HEADER;

/// Relleno mínimo, en bytes de entradas, de todo nodo que no sea la raíz.
pub const NODE_MIN_FILL: usize = NODE_CAPACITY / 5;

/// Entrada de hoja:    klen u16 | vlen u16 | clave | valor
pub const LEAF_ENTRY_HEADER: usize = 4;
pub const LEAF_ENTRY_MAX: usize = LEAF_ENTRY_HEADER + KEY_MAX + VAL_MAX;

/// Entrada de interno: klen u16 | hijo u64 | hash del hijo (32) | clave
/// La clave es la primera clave de la página hija, exacta.
pub const BRANCH_ENTRY_HEADER: usize = 2 + 8 + HASH_LEN;
pub const BRANCH_ENTRY_MAX: usize = BRANCH_ENTRY_HEADER + KEY_MAX;

// ---------------------------------------------------------------------- //
// Página de la cadena de libres                                           //
// ---------------------------------------------------------------------- //

pub const FL_OFF_KIND: usize = 0; //       u8  = 3
pub const FL_OFF_RESERVED8: usize = 1; //  u8  = 0
pub const FL_OFF_COUNT: usize = 2; //      u16 entradas en esta página (1..=504)
pub const FL_OFF_RESERVED32: usize = 4; // u32 = 0
pub const FL_OFF_GEN: usize = 8; //        u64 transacción que liberó estas páginas
pub const FL_OFF_FIRST_SEQ: usize = 16; // u64 número de secuencia de la primera entrada
pub const FL_OFF_NEXT_PAGE: usize = 24; // u64 página anterior (más vieja) de la cadena, 0 si first_seq = 0
pub const FL_OFF_NEXT_HASH: usize = 32; // 32  hash de esa página
pub const FL_HEADER: usize = 64; //        después: `count` números de página u64
pub const FL_PER_PAGE: usize = (PAGE_SIZE - FL_HEADER) / 8;

// ---------------------------------------------------------------------- //
// Enteros little-endian con límites comprobados                           //
// ---------------------------------------------------------------------- //
// Ninguna de estas funciones entra en pánico: un offset fuera de rango es un
// error de estructura, igual que cualquier otro dato inválido del disco.

pub fn rd_bytes(buf: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    let end = off.checked_add(len).ok_or(CORRUPT_STRUCTURE)?;
    buf.get(off..end).ok_or(CORRUPT_STRUCTURE)
}

pub fn rd_u8(buf: &[u8], off: usize) -> Result<u8> {
    buf.get(off).copied().ok_or(CORRUPT_STRUCTURE)
}

pub fn rd_u16(buf: &[u8], off: usize) -> Result<u16> {
    let b = rd_bytes(buf, off, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

pub fn rd_u32(buf: &[u8], off: usize) -> Result<u32> {
    let b = rd_bytes(buf, off, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn rd_u64(buf: &[u8], off: usize) -> Result<u64> {
    let b = rd_bytes(buf, off, 8)?;
    Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

pub fn rd_digest(buf: &[u8], off: usize) -> Result<Digest> {
    let mut d = [0u8; HASH_LEN];
    d.copy_from_slice(rd_bytes(buf, off, HASH_LEN)?);
    Ok(d)
}

pub fn wr_bytes(buf: &mut [u8], off: usize, src: &[u8]) -> Result<()> {
    let end = off.checked_add(src.len()).ok_or(CORRUPT_STRUCTURE)?;
    buf.get_mut(off..end).ok_or(CORRUPT_STRUCTURE)?.copy_from_slice(src);
    Ok(())
}

pub fn wr_u16(buf: &mut [u8], off: usize, v: u16) -> Result<()> {
    wr_bytes(buf, off, &v.to_le_bytes())
}

pub fn wr_u32(buf: &mut [u8], off: usize, v: u32) -> Result<()> {
    wr_bytes(buf, off, &v.to_le_bytes())
}

pub fn wr_u64(buf: &mut [u8], off: usize, v: u64) -> Result<()> {
    wr_bytes(buf, off, &v.to_le_bytes())
}

/// Verdadero si todo `buf[from..]` es cero (y `from` está dentro de `buf`).
pub fn is_zero_from(buf: &[u8], from: usize) -> bool {
    match buf.get(from..) {
        Some(tail) => tail.iter().all(|&b| b == 0),
        None => false,
    }
}

#[cfg(kani)]
#[path = "../tests/kani/format.rs"]
mod proofs;
