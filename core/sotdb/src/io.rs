// SPDX-License-Identifier: MIT
//! Los dos únicos caminos por los que una página de datos entra o sale.
//!
//! Leer es siempre "leer y comparar con el hash que yo ya tenía". Escribir es
//! siempre "escribir y devolver el hash", para que quien apunte a la página lo
//! guarde. Ninguna otra parte de sotDB llama a `read_page`/`write_page` para
//! páginas de datos; los superbloques se manejan en `db.rs`.

use crate::blockdev::BlockDev;
use crate::error::{Error, Result, CORRUPT_HASH, CORRUPT_RANGE};
use crate::format::{Page, FIRST_DATA_PAGE};
use crate::hash::{Digest, PageHash};
use crate::superblock::is_data_page;

/// Lee `page_no` y la acepta solo si su hash es `expected`.
///
/// `page_count` es el límite de la generación más nueva: un puntero que cae
/// fuera es corrupción y no llega al dispositivo.
pub fn read_verified<D: BlockDev, H: PageHash>(
    dev: &mut D,
    page_no: u64,
    expected: &Digest,
    page_count: u64,
    buf: &mut Page,
) -> Result<()> {
    if !is_data_page(page_no, page_count) {
        return Err(CORRUPT_RANGE);
    }
    dev.read_page(page_no, buf).map_err(|_| Error::Io)?;
    if H::hash(buf) != *expected {
        return Err(CORRUPT_HASH);
    }
    Ok(())
}

/// Escribe `buf` en `page_no` y devuelve su hash. No hace `barrier`.
pub fn write_hashed<D: BlockDev, H: PageHash>(
    dev: &mut D,
    page_no: u64,
    max_pages: u64,
    buf: &Page,
) -> Result<Digest> {
    if page_no < FIRST_DATA_PAGE || page_no >= max_pages {
        return Err(Error::Internal);
    }
    dev.write_page(page_no, buf).map_err(|_| Error::Io)?;
    Ok(H::hash(buf))
}

#[cfg(kani)]
#[path = "../tests/kani/io.rs"]
mod proofs;
