// SPDX-License-Identifier: MIT
//! sotDB · núcleo: el motor, sin sistema operativo y sin `unsafe`.
//!
//! Qué es: un almacén clave-valor ordenado sobre un B-Tree copy-on-write con
//! punteros Merkle y un superbloque dual. Solo sabe tres cosas: gestionar
//! páginas, confirmar transacciones de forma atómica y verificar lo que lee.
//!
//! Qué garantiza este crate:
//!   - `no_std`, sin `alloc`, sin dependencias, sin `unsafe` (prohibido abajo)
//!     y sin recursión: todo límite es una constante de `format.rs`.
//!   - No hace E/S por su cuenta: habla con el disco por las tres primitivas
//!     de `BlockDev` (`read_page`, `write_page`, `barrier`) y nada más.
//!   - Toda página leída se compara con el hash que guardaba quien la apunta,
//!     y después se valida su estructura, antes de usar un solo campo.
//!
//! Qué NO garantiza: está en `README.md` (modelo de fallos y límites).
//!
//! Orden de lectura sugerido: `format` (el disco, byte a byte), `superblock`,
//! `node`, `wide`, `freelist`, y al final `db` (transacciones y árbol).
#![no_std]
#![forbid(unsafe_code)]
#![deny(warnings)]

pub mod blockdev;
pub mod db;
pub mod error;
pub mod format;
pub mod freelist;
pub mod hash;
pub mod io;
pub mod node;
pub mod sha256;
pub mod superblock;
pub mod wide;

pub use blockdev::{BlockDev, DevError};
pub use db::{Db, Snapshot, View};
pub use error::{Corruption, Error};
pub use format::{Page, KEY_MAX, PAGE_SIZE, VAL_MAX};
pub use hash::{Digest, PageHash};
pub use sha256::Sha256;

#[cfg(kani)]
#[path = "../tests/kani/support.rs"]
mod kani_support;
