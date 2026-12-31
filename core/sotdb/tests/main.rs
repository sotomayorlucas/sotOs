// SPDX-License-Identifier: MIT
//! Batería de pruebas de sotDB (host). Cómo correrla y qué cubre cada
//! archivo: `README.md`, sección "Pruebas".

mod common;
mod rng;
mod simdisk;
mod verify;

mod basic;
mod corruption;
mod crash;
mod differential;
mod file_backend;
mod fuzz_decode;
mod fuzz_engine;
mod sha256_test;
mod space;

#[path = "../adapters/file_dev.rs"]
mod file_dev;
