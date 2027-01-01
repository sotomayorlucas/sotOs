// SPDX-License-Identifier: MIT
//! El hash de página es un parámetro del formato, no una decisión cableada.
//!
//! El superbloque guarda el identificador del hash con que se escribió la
//! base; abrir con otro hash falla con `Unsupported`. Hoy hay uno solo
//! (`Sha256`, id 1). El id 2 queda reservado para BLAKE3.

use crate::format::HASH_LEN;

pub type Digest = [u8; HASH_LEN];

pub const ZERO_DIGEST: Digest = [0u8; HASH_LEN];

pub trait PageHash {
    /// Identificador que se graba en el superbloque (`format::SB_HASH_ID`).
    const ID: u16;

    fn hash(data: &[u8]) -> Digest;
}
