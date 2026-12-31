// SPDX-License-Identifier: MIT
//! Arneses de `node`.
//!
//! Leer UNA entrada se comprueba sobre cualquier contenido y cualquier offset
//! (no hay bucles). Lo que recorre entradas se comprueba con pocas y claves
//! cortas: ahí está la cota, y con más entradas no dice nada. `validate` se
//! parte en dos: todo menos el recorrido, sobre una página cualquiera
//! (`validate_any_page`); y el recorrido, `check_entries`, sobre un payload
//! corto. Que las dos mitades juntas sean `validate` se ve leyéndola.
#![allow(dead_code)] // los stubs se nombran solo en atributos

use core::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::kani_support::pick_witness;
use crate::wide::WIDE_SIZE;

// ---------------------------------------------------------------------- //
// Una entrada, en cualquier lado                                          //
// ---------------------------------------------------------------------- //

#[kani::proof]
fn leaf_entry_stays_inside() {
    let bytes: [u8; WIDE_SIZE] = kani::any();
    let payload = &bytes[..kani::any_where(|&n| n <= WIDE_SIZE)];
    let off: usize = kani::any();
    if let Ok(e) = leaf_entry_at(payload, off) {
        assert!(e.end <= payload.len());
        assert!(e.end == off + 4 + e.key.len() + e.val.len());
        assert!(e.key.len() <= 128 && e.val.len() <= 1024);
        kani::cover!(e.key.len() == 128 && e.val.len() == 1024);
    }
}

#[kani::proof]
fn branch_entry_stays_inside() {
    let bytes: [u8; WIDE_SIZE] = kani::any();
    let payload = &bytes[..kani::any_where(|&n| n <= WIDE_SIZE)];
    let off: usize = kani::any();
    if let Ok(e) = branch_entry_at(payload, off) {
        assert!(e.end <= payload.len());
        assert!(e.end == off + 42 + e.key.len());
        assert!(e.key.len() <= 128);
        kani::cover!(e.key.len() == 128);
    }
}

/// Índice y clave cualesquiera sobre bytes que nadie validó.
#[kani::proof]
#[kani::unwind(5)]
fn walks_on_any_bytes() {
    let bytes: [u8; 11] = kani::any();
    let payload = &bytes[..kani::any_where(|&n| n <= 11)];
    let key_bytes: [u8; 2] = kani::any();
    let key = &key_bytes[..kani::any_where(|&n| n <= 2)];
    if let Ok(off) = offset_of(kani::any(), payload, kani::any()) {
        assert!(off <= payload.len());
    }
    if let Ok(slot) = leaf_search(payload, key) {
        assert!(slot.start <= slot.end && slot.end <= payload.len());
        kani::cover!(slot.found && slot.index == 1);
    }
    assert!(branch_search(payload, key).is_err() && branch_child(payload, kani::any()).is_err());
}

// ---------------------------------------------------------------------- //
// Qué acepta `validate`                                                   //
// ---------------------------------------------------------------------- //

static ENTRIES_CHECKED: AtomicBool = AtomicBool::new(false);

/// En lugar de `check_entries`: acepta o rechaza cualquier cosa.
fn any_check_entries(payload: &[u8], hdr: &NodeHeader) -> Result<()> {
    assert!(hdr.used >= NODE_HEADER && payload.len() == hdr.used - NODE_HEADER);
    ENTRIES_CHECKED.store(true, Ordering::Relaxed);
    if kani::any() {
        Ok(())
    } else {
        Err(CORRUPT_STRUCTURE)
    }
}

#[kani::proof]
#[kani::stub(crate::format::is_zero_from, crate::kani_support::is_zero_from_stub)]
#[kani::stub(crate::node::check_entries, any_check_entries)]
fn validate_any_page() {
    let page: Page = kani::any();
    let w = pick_witness(PAGE_SIZE);
    if let Ok(h) = validate(&page) {
        assert!(ENTRIES_CHECKED.load(Ordering::Relaxed));
        assert!(rd_u8(&page, 0) == Ok(h.kind) && rd_u8(&page, 1) == Ok(h.level as u8));
        assert!(rd_u16(&page, 2) == Ok(h.nkeys as u16) && rd_u32(&page, 4) == Ok(h.used as u32));
        assert!(rd_u64(&page, 8) == Ok(h.gen));
        let leaf = h.kind == 1 && h.level == 0 && h.nkeys >= 1;
        let branch = h.kind == 2 && h.level >= 1 && h.level <= 11 && h.nkeys >= 2;
        assert!(leaf || branch);
        assert!(h.used >= 16 && h.used <= 4096);
        assert!(w < h.used || page[w] == 0);
        kani::cover!(leaf);
        kani::cover!(branch);
    }
}

/// Una entrada tal como la ve el recorrido de `well_formed`.
#[derive(Clone, Copy)]
struct Seen<'a> {
    key: &'a [u8],
    start: usize,
    end: usize,
    child: u64,
    hash: Digest,
}

const NOT_SEEN: Seen = Seen { key: &[], start: 0, end: 0, child: 2, hash: [0; HASH_LEN] };

fn see(kind: u8, payload: &[u8], start: usize) -> Option<Seen<'_>> {
    if kind == KIND_LEAF {
        let e = leaf_entry_at(payload, start).ok()?;
        return Some(Seen { key: e.key, start, end: e.end, ..NOT_SEEN });
    }
    let e = branch_entry_at(payload, start).ok()?;
    Some(Seen { key: e.key, start, end: e.end, child: e.child, hash: e.hash })
}

/// La especificación: exactamente `N` entradas, claves estrictamente
/// crecientes, hijos de datos, y la última termina donde termina el payload.
fn well_formed<const N: usize>(kind: u8, payload: &[u8]) -> Option<[Seen<'_>; N]> {
    let mut entries = [NOT_SEEN; N];
    let mut off = 0;
    for i in 0..N {
        let e = see(kind, payload, off)?;
        if e.child < 2 || i > 0 && entries[i - 1].key >= e.key {
            return None;
        }
        entries[i] = e;
        off = e.end;
    }
    if off == payload.len() {
        Some(entries)
    } else {
        None
    }
}

fn accepts_only_well_formed<const N: usize, const BYTES: usize>(kind: u8) {
    let bytes: [u8; BYTES] = kani::any();
    let payload = &bytes[..kani::any_where(|&n| n <= BYTES)];
    let hdr = NodeHeader { kind, level: 0, nkeys: N, used: 0, gen: 0 };
    if check_entries(payload, &hdr).is_ok() {
        assert!(well_formed::<N>(kind, payload).is_some());
        kani::cover!(true);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn leaf_accepts_only_well_formed() {
    accepts_only_well_formed::<3, 16>(KIND_LEAF);
}

#[kani::proof]
#[kani::unwind(4)]
fn branch_accepts_only_well_formed() {
    accepts_only_well_formed::<2, 87>(KIND_BRANCH);
}

// ---------------------------------------------------------------------- //
// Buscar en lo que `validate` aceptó                                      //
// ---------------------------------------------------------------------- //

#[kani::proof]
#[kani::unwind(4)]
fn leaf_search_finds_the_slot() {
    const N: usize = 2;
    let bytes: [u8; 13] = kani::any();
    let payload = &bytes[..kani::any_where(|&n| n <= 13)];
    let key_bytes: [u8; 2] = kani::any();
    let key = &key_bytes[..kani::any_where(|&n| n <= 2)];
    let Some(entries) = well_formed::<N>(KIND_LEAF, payload) else { return };
    let slot = leaf_search(payload, key).unwrap();
    assert!(slot.index <= N);
    for i in 0..N {
        assert!((entries[i].key < key) == (i < slot.index));
    }
    if slot.index == N {
        assert!(!slot.found && slot.start == payload.len() && slot.end == slot.start);
    } else {
        let e = entries[slot.index];
        assert!(slot.start == e.start && slot.found == (e.key == key));
        assert!(slot.end == if slot.found { e.end } else { e.start });
    }
    kani::cover!(slot.found && slot.index == 1);
}

#[kani::proof]
#[kani::unwind(4)]
fn branch_search_finds_the_child() {
    const N: usize = 2;
    let bytes: [u8; 86] = kani::any();
    let payload = &bytes[..kani::any_where(|&n| n <= 86)];
    let key_bytes: [u8; 1] = kani::any();
    let key = &key_bytes[..kani::any_where(|&n| n <= 1)];
    let Some(entries) = well_formed::<N>(KIND_BRANCH, payload) else { return };
    let chosen = branch_search(payload, key).unwrap();
    assert!(chosen.index < N);
    assert!((entries[1].key <= key) == (chosen.index == 1));
    let b: usize = kani::any_where(|&b| b < HASH_LEN);
    let e = entries[chosen.index];
    assert!(chosen.page == e.child && chosen.hash[b] == e.hash[b]);
    kani::cover!(chosen.index == 1);
}
