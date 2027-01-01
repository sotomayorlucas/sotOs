// SPDX-License-Identifier: MIT
//! sotdb_ffi · sotDB para un programa en C sin sistema operativo.
//!
//! Qué es: la biblioteca estática (`libsotdb_ffi.a`) que enlaza el PD `sotfs`.
//! Une el motor de `core/sotdb/src/` (que no cambia y sigue bajo
//! `forbid(unsafe_code)`) con la interfaz de `sotdb.h`.
//!
//! Está partida en dos para que lo que hay que auditar a mano sea poco:
//!
//!   - `api.rs`: todo lo que decide algo (códigos de error, la tabla de
//!     generaciones fijadas, qué es "abierta"). Rust seguro: `forbid(unsafe_code)`.
//!   - `raw.rs`: la frontera con C y nada más. Es el único archivo de sotDB
//!     con `unsafe`: convierte punteros en slices, llama a las cuatro
//!     funciones que pone quien aloja y guarda el estado estático. No decide.
//!
//! Qué garantiza: `no_std`, sin `alloc`, sin recursión; el estado (el `Db`,
//! unos 33 KiB) es una variable estática armada por el compilador y se abre
//! en el lugar, así que no pasa por la pila.
//! Qué no: ver `sotdb.h` y el README de `core/sotdb/`.
#![no_std]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(warnings)]

#[forbid(unsafe_code)]
mod api;
#[allow(unsafe_code)]
mod raw;
