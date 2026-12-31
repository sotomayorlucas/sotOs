// SPDX-License-Identifier: MIT
//! Arneses de `wide`: la regla de partición, y armar una página y validarla.
//!
//! ## Por qué la partición vale para cualquier cantidad de entradas
//!
//! `split_point` avanza de entrada en entrada hasta pasar la mitad. Dónde
//! corta depende solo de dónde empezaba la ÚLTIMA entrada que leyó y de su
//! tamaño, no de cuántas hubo antes. `any_run_end` reemplaza `entry_end` y
//! resume en una sola llamada todas las entradas que terminan antes de la
//! mitad (un punto cualquiera entre 0 y la mitad), y después da la última.
//! Toda ejecución real tiene así una abreviada que corta en el mismo lugar,
//! y Kani recorre todas las abreviadas, sobre el código real de `split_point`.
//!
//! Lo que Kani NO comprueba: ese párrafo; que `T` no pase de NODE_CAPACITY +
//! LEAF_ENTRY_MAX (sale de cómo arma `db.rs` el `wide`); y que las entradas
//! del `wide` estén bien formadas. Que una entrada mida lo que dice el stub
//! es lo que comprueban `node::proofs::{leaf,branch}_entry_stays_inside`.
#![allow(dead_code)] // los stubs se nombran solo en atributos

use super::*;

fn any_run_end(kind: u8, payload: &[u8], off: usize) -> Result<usize> {
    let half = payload.len() / 2;
    let end: usize = kani::any();
    if off == 0 && kani::any() {
        kani::assume(end > 0 && end < half);
        return Ok(end);
    }
    let (min, max) = if kind == KIND_LEAF { (4, 4 + 128 + 1024) } else { (42, 42 + 128) };
    kani::assume(end >= half && end >= off + min && end <= off + max && end <= payload.len());
    Ok(end)
}

fn halves_are_valid(kind: u8) {
    let mut wide = Wide::new();
    wide.len = kani::any_where(|&n| n <= NODE_CAPACITY + LEAF_ENTRY_MAX);
    let split = wide.split_point(kind);
    if wide.len <= NODE_CAPACITY {
        assert!(split == Ok(None));
        return;
    }
    let (left, left_count) = split.unwrap().unwrap();
    let right = wide.len - left;
    assert!(left <= NODE_CAPACITY && right <= NODE_CAPACITY);
    assert!(left >= NODE_MIN_FILL && right >= NODE_MIN_FILL);
    assert!(left_count >= 1);
    kani::cover!(wide.len == NODE_CAPACITY + LEAF_ENTRY_MAX);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::node::entry_end, any_run_end)]
fn leaf_halves_are_valid() {
    halves_are_valid(KIND_LEAF);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::node::entry_end, any_run_end)]
fn branch_halves_are_valid() {
    halves_are_valid(KIND_BRANCH);
}

/// Dos entradas con longitudes fijas y contenido cualquiera.
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::format::is_zero_from, crate::kani_support::is_zero_from_stub)]
fn leaf_page_round_trip() {
    let (key_a, val_a, key_b, val_b): ([u8; 1], [u8; 2], [u8; 2], [u8; 1]) = kani::any();
    kani::assume(key_a[..] < key_b[..]);
    let mut wide = Wide::new();
    assert!(wide.push_leaf(&key_a, &val_a).is_ok() && wide.push_leaf(&key_b, &val_b).is_ok());
    let gen: u64 = kani::any();
    let mut page: Page = [0u8; PAGE_SIZE];
    assert!(wide.emit(KIND_LEAF, 0, gen, 0, wide.len(), 2, &mut page).is_ok());
    let hdr = node::validate(&page).unwrap();
    assert!(hdr.kind == KIND_LEAF && hdr.level == 0 && hdr.nkeys == 2 && hdr.gen == gen);
    let payload = node::payload(&page, &hdr).unwrap();
    let a = node::leaf_entry_at(payload, 0).unwrap();
    assert!(a.key == key_a && a.val == val_a);
    let b = node::leaf_entry_at(payload, a.end).unwrap();
    assert!(b.key == key_b && b.val == val_b && b.end == payload.len());
    kani::cover!(key_a[0] == key_b[0]);
}

/// Sin `emit` ni `validate`: con la página entera no entra en 2 GB. `emit` no
/// distingue tipos de nodo (solo anota `kind`), y está en el arnés de arriba.
#[kani::proof]
#[kani::unwind(4)]
fn branch_entries_round_trip() {
    let (key_a, key_b): ([u8; 1], [u8; 2]) = kani::any();
    let (child_a, child_b): (u64, u64) = kani::any();
    let (hash_a, hash_b): (Digest, Digest) = kani::any();
    let mut wide = Wide::new();
    assert!(wide.push_branch(&key_a, child_a, &hash_a).is_ok());
    assert!(wide.push_branch(&key_b, child_b, &hash_b).is_ok());
    let a = node::branch_entry_at(wide.bytes(), 0).unwrap();
    assert!(a.key == key_a && a.child == child_a && a.hash == hash_a);
    let b = node::branch_entry_at(wide.bytes(), a.end).unwrap();
    assert!(b.key == key_b && b.child == child_b && b.hash == hash_b);
    assert!(b.end == wide.len() && wide.count() == 2);
    kani::cover!(true);
}
