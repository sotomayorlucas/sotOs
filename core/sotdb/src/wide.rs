// SPDX-License-Identifier: MIT
//! `Wide`: la mesa de trabajo donde se arma el contenido nuevo de un nodo.
//!
//! sotDB nunca edita una página en el lugar. Para cambiar un nodo copia sus
//! entradas acá (con la entrada nueva intercalada, o sin la borrada, o junto
//! con las de un hermano) y después las emite en una página, o en dos si no
//! entran en una. Como las entradas se guardan una atrás de otra, concatenar
//! bytes de entradas es concatenar nodos.
//!
//! Por qué partir siempre funciona. Se parte en la primera entrada donde la
//! mitad izquierda llega a la mitad del total. Con T = bytes totales y
//! E = tamaño máximo de una entrada del tipo de nodo:
//!     T/2 <= izquierda < T/2 + E        y        T/2 - E < derecha <= T/2
//! Solo se parte cuando T > NODE_CAPACITY (4080), y T nunca pasa de
//! NODE_CAPACITY + LEAF_ENTRY_MAX (5236). Entonces la izquierda entra en una
//! página (< 3774) y la derecha queda por encima del relleno mínimo
//! (> 884 > NODE_MIN_FILL = 816). `tests/` lo ejercita con entradas de tamaño
//! máximo. Kani comprueba esas cotas sobre `split_point`, para cualquier
//! cantidad de entradas, suponiendo entradas bien formadas y el máximo de T
//! (`tests/kani/wide.rs` dice qué queda como argumento). No es una prueba formal.

use crate::error::{Error, Result};
use crate::format::*;
use crate::hash::Digest;
use crate::node;

pub const WIDE_SIZE: usize = 2 * PAGE_SIZE;

pub struct Wide {
    buf: [u8; WIDE_SIZE],
    len: usize,
    count: usize,
}

impl Wide {
    pub const fn new() -> Wide {
        Wide { buf: [0u8; WIDE_SIZE], len: 0, count: 0 }
    }

    pub fn clear(&mut self) {
        self.len = 0;
        self.count = 0;
    }

    /// Bytes de entradas acumulados.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Cantidad de entradas acumuladas.
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Agrega al final `count` entradas ya serializadas.
    pub fn push_raw(&mut self, entries: &[u8], count: usize) -> Result<()> {
        wr_bytes(&mut self.buf, self.len, entries).map_err(|_| Error::Internal)?;
        self.len += entries.len();
        self.count += count;
        Ok(())
    }

    /// Agrega al principio `count` entradas ya serializadas.
    pub fn prepend_raw(&mut self, entries: &[u8], count: usize) -> Result<()> {
        let new_len = self.len + entries.len();
        if new_len > WIDE_SIZE {
            return Err(Error::Internal);
        }
        self.buf.copy_within(0..self.len, entries.len());
        self.buf[..entries.len()].copy_from_slice(entries);
        self.len = new_len;
        self.count += count;
        Ok(())
    }

    pub fn push_leaf(&mut self, key: &[u8], val: &[u8]) -> Result<()> {
        if key.len() > KEY_MAX || val.len() > VAL_MAX {
            return Err(Error::Internal);
        }
        let mut header = [0u8; LEAF_ENTRY_HEADER];
        header[..2].copy_from_slice(&(key.len() as u16).to_le_bytes());
        header[2..].copy_from_slice(&(val.len() as u16).to_le_bytes());
        self.push_raw(&header, 0)?;
        self.push_raw(key, 0)?;
        self.push_raw(val, 1)
    }

    pub fn push_branch(&mut self, key: &[u8], child: u64, hash: &Digest) -> Result<()> {
        if key.len() > KEY_MAX {
            return Err(Error::Internal);
        }
        self.push_raw(&(key.len() as u16).to_le_bytes(), 0)?;
        self.push_raw(&child.to_le_bytes(), 0)?;
        self.push_raw(hash, 0)?;
        self.push_raw(key, 1)
    }

    /// `None` si todo entra en una página. Si no, dónde partir: el offset
    /// donde empieza la mitad derecha y cuántas entradas quedan a la izquierda.
    pub fn split_point(&self, kind: u8) -> Result<Option<(usize, usize)>> {
        if self.len <= NODE_CAPACITY {
            return Ok(None);
        }
        let half = self.len / 2;
        let mut off = 0;
        let mut left_count = 0;
        while off < half {
            off = node::entry_end(kind, self.bytes(), off).map_err(|_| Error::Internal)?;
            left_count += 1;
        }
        let both_halves_fit = off <= NODE_CAPACITY && self.len - off <= NODE_CAPACITY && off < self.len;
        if !both_halves_fit {
            return Err(Error::Internal);
        }
        Ok(Some((off, left_count)))
    }

    /// Escribe en `out` la página de nodo con las `count` entradas de
    /// `[from, to)`. Es la única función de sotDB que arma una página de nodo.
    pub fn emit(
        &self,
        kind: u8,
        level: usize,
        gen: u64,
        from: usize,
        to: usize,
        count: usize,
        out: &mut Page,
    ) -> Result<()> {
        let entries = rd_bytes(self.bytes(), from, to.saturating_sub(from)).map_err(|_| Error::Internal)?;
        if entries.len() > NODE_CAPACITY || level >= MAX_HEIGHT || count > u16::MAX as usize {
            return Err(Error::Internal);
        }
        out.fill(0);
        out[NODE_OFF_KIND] = kind;
        out[NODE_OFF_LEVEL] = level as u8;
        wr_u16(out, NODE_OFF_NKEYS, count as u16)?;
        wr_u32(out, NODE_OFF_USED, (NODE_HEADER + entries.len()) as u32)?;
        wr_u64(out, NODE_OFF_GEN, gen)?;
        wr_bytes(out, NODE_HEADER, entries)
    }

    /// Clave de la entrada que empieza en `off`.
    pub fn key_at(&self, kind: u8, off: usize) -> Result<&[u8]> {
        node::entry_key(kind, self.bytes(), off).map_err(|_| Error::Internal)
    }
}

impl Default for Wide {
    fn default() -> Self {
        Wide::new()
    }
}

#[cfg(kani)]
#[path = "../tests/kani/wide.rs"]
mod proofs;
