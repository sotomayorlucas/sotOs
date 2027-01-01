// SPDX-License-Identifier: MIT
//! Arneses de `freelist`: la regla de reciclado, la página de la cadena, y el
//! invariante del asignador por inducción: desde CUALQUIER estado que lo
//! cumple (no solo los alcanzables), una operación lo conserva.
#![allow(dead_code)] // los stubs se nombran solo en atributos

use core::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::kani_support::{pick_witness, AnyDev, AnyHash};

// ---------------------------------------------------------------------- //
// La regla y la página                                                    //
// ---------------------------------------------------------------------- //

/// F <= T - 2 y F <= S, para todo T, F y S de 64 bits.
#[kani::proof]
fn reuse_limit_follows_both_rules() {
    let txn: u64 = kani::any();
    let pin: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
    let freed_by: u64 = kani::any();
    let two_generations = freed_by as u128 + 2 <= txn as u128;
    let unseen_by_pin = pin.is_none_or(|s| freed_by <= s);
    let reusable = matches!(reuse_limit(txn, pin), Some(limit) if freed_by <= limit);
    assert!(reusable == (two_generations && unseen_by_pin));
    kani::cover!(reusable && pin.is_some());
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(crate::format::is_zero_from, crate::kani_support::is_zero_from_stub)]
fn validate_any_chain_page() {
    let page: Page = kani::any();
    kani::assume(rd_u16(&page, FL_OFF_COUNT).unwrap() <= 3);
    let w = pick_witness(PAGE_SIZE);
    if let Ok(h) = validate(&page) {
        assert!(h.count >= 1 && h.first_seq.checked_add(h.count as u64).is_some());
        assert!(if h.first_seq == 0 { h.next_page == 0 } else { h.next_page >= 2 });
        let i: usize = kani::any_where(|&i| i < h.count);
        assert!(entry(&page, i).unwrap() >= 2);
        assert!(w < 64 + 8 * h.count || page[w] == 0);
        kani::cover!(h.count == 3 && h.first_seq != 0);
    }
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::format::is_zero_from, crate::kani_support::is_zero_from_stub)]
fn chain_page_round_trip() {
    let entries: [u64; 2] = kani::any();
    let gen: u64 = kani::any();
    let first_seq: u64 = kani::any_where(|&s| s <= u64::MAX - 2);
    let next_page: u64 = kani::any();
    let next_hash: Digest = kani::any();
    kani::assume(entries[0] >= 2 && entries[1] >= 2);
    kani::assume(if first_seq == 0 { next_page == 0 && next_hash == ZERO_DIGEST } else { next_page >= 2 });
    let mut page: Page = [0u8; PAGE_SIZE];
    assert!(encode(&mut page, gen, first_seq, next_page, &next_hash, &entries).is_ok());
    assert!(validate(&page) == Ok(ChainHeader { count: 2, gen, first_seq, next_page, next_hash }));
    assert!(entry(&page, 0) == Ok(entries[0]) && entry(&page, 1) == Ok(entries[1]));
    kani::cover!(first_seq != 0);
}

// ---------------------------------------------------------------------- //
// El invariante del asignador                                             //
// ---------------------------------------------------------------------- //

const FREED_MAX: usize = FL_PER_PAGE + FREED_SLACK;

fn is_data(page_no: u64, page_count: u64) -> bool {
    2 <= page_no && page_no < page_count
}

/// Los "para todo i" se evalúan en un índice `w`: se supone para los índices
/// que la operación usa y se demuestra para uno cualquiera.
fn invariant(space: &Space, work: &Superblock, max_pages: u64, w: usize) -> bool {
    let n = work.page_count;
    if space.freed_len > FREED_MAX || space.avail_pos > space.avail_len || space.avail_len > FL_PER_PAGE {
        return false;
    }
    let pending = (space.avail_len - space.avail_pos) as u64;
    let avail_page_ok = pending == 0 || is_data(space.avail_page, n);
    let avail_w_ok = w < space.avail_pos || w >= space.avail_len || is_data(space.avail[w], n);
    let chain_ok = if work.fl_top_page == 0 {
        work.fl_next_seq == 0 && work.fl_consumed == 0
    } else {
        is_data(work.fl_top_page, n) && work.fl_next_seq >= 1
    };
    let cursor_ok = work.fl_consumed <= work.fl_next_seq && pending <= work.fl_next_seq - work.fl_consumed;
    2 <= n && n <= max_pages && avail_page_ok && avail_w_ok && chain_ok && cursor_ok
}

fn any_work() -> Superblock {
    let mut work = Superblock::empty();
    work.gen = kani::any();
    work.page_count = kani::any();
    work.fl_top_page = kani::any();
    work.fl_top_hash = kani::any();
    work.fl_next_seq = kani::any();
    work.fl_consumed = kani::any();
    work
}

fn any_space(freed_len: usize) -> Space {
    Space {
        reuse_limit: if kani::any() { Some(kani::any()) } else { None },
        freed: kani::any(),
        freed_len,
        avail: kani::any(),
        avail_pos: kani::any(),
        avail_len: kani::any(),
        avail_page: kani::any(),
        exhausted: kani::any(),
        buf: kani::any(),
    }
}

/// La generación de la última página de cadena que aceptó `any_header`.
static CHAIN_GEN: AtomicU64 = AtomicU64::new(0);

/// En lugar de `validate`: rechaza cuando quiere, y si acepta devuelve
/// cualquier cabecera que cumpla lo que comprueba `validate_any_chain_page`.
fn any_header(_page: &Page) -> Result<ChainHeader> {
    if kani::any() {
        return Err(CORRUPT_STRUCTURE);
    }
    let h = ChainHeader {
        count: kani::any_where(|&n| n >= 1 && n <= FL_PER_PAGE),
        gen: kani::any(),
        first_seq: kani::any(),
        next_page: kani::any(),
        next_hash: kani::any(),
    };
    kani::assume(h.first_seq.checked_add(h.count as u64).is_some());
    kani::assume(if h.first_seq == 0 { h.next_page == 0 } else { h.next_page >= 2 });
    CHAIN_GEN.store(h.gen, Ordering::Relaxed);
    Ok(h)
}

/// En lugar de `entry`: el disco devuelve cualquier página, así que la
/// entrada puede ser cualquier número.
fn any_entry(_page: &Page, index: usize) -> Result<u64> {
    assert!(index < FL_PER_PAGE);
    Ok(kani::any())
}

/// `next_page` entero (lo que hace `alloc` después de asegurar lugar en
/// `freed`): tomar una reciclable, estrenar una, o cargar otra página de la
/// cadena (y bajar por ella). Cota: a lo sumo 2 entradas por reciclar.
///
/// Supone que en `freed` queda lugar. Que lo haya siempre que se la llama lo
/// comprueban `alloc_without_flush` y `alloc_with_flush`. Hasta v0.6 el motor no
/// lo garantizaba: pedir también libera, y solo `free` volcaba. Con `freed`
/// lleno `alloc` devolvía `Internal`; la regresión está en `tests/space.rs`.
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::freelist::validate, any_header)]
#[kani::stub(crate::freelist::entry, any_entry)]
fn next_page_keeps_invariant() {
    let (mut work, mut space) = (any_work(), any_space(kani::any()));
    let max_pages: u64 = kani::any();
    let w: usize = kani::any();
    kani::assume(invariant(&space, &work, max_pages, w) && invariant(&space, &work, max_pages, space.avail_pos));
    kani::assume(space.freed_len < FREED_MAX);
    kani::assume(work.fl_next_seq - work.fl_consumed <= 2);
    let refills = space.avail_pos == space.avail_len;
    let (limit, freed_before, before) = (space.reuse_limit, space.freed_len, work);
    let mut dev = AnyDev { max_pages };
    let mut alloc = Alloc { dev: &mut dev, max_pages, work: &mut work, space: &mut space };
    match alloc.next_page::<AnyHash>() {
        Ok(page_no) => {
            assert!(is_data(page_no, work.page_count) && page_no < max_pages);
            assert!(invariant(&space, &work, max_pages, w));
            assert!(space.freed_len - freed_before <= 1);
            assert!(work.fl_top_page == before.fl_top_page && work.fl_next_seq == before.fl_next_seq);
            let fresh = page_no == before.page_count;
            assert!(work.fl_consumed == before.fl_consumed + u64::from(!fresh));
            assert!(work.page_count == before.page_count + u64::from(fresh));
            let old_enough = matches!(limit, Some(l) if CHAIN_GEN.load(Ordering::Relaxed) <= l);
            assert!(fresh || !refills || old_enough);
            kani::cover!(refills && !fresh);
            kani::cover!(!refills && !fresh);
            kani::cover!(fresh);
        }
        Err(e) => assert!(e != Error::Internal && (e != Error::Full || before.page_count == max_pages)),
    }
}

static ENCODED_SEQ: AtomicU64 = AtomicU64::new(0);
static ENCODED_NEXT: AtomicU64 = AtomicU64::new(0);

/// En lugar de `Alloc::next_page`: falla cuando quiere, y si no, deja cualquier
/// estado que cumpla lo que demuestra `next_page_keeps_invariant`, salvo uno: que
/// haya anotado además una página de cadena en `freed` (ver abajo).
fn any_alloc<'a, D: BlockDev, H: PageHash>(alloc: &mut Alloc<'a, D>) -> Result<u64>
where
    'a: 'a,
{
    if kani::any() {
        return Err(Error::Io);
    }
    alloc.space.avail_pos = kani::any();
    alloc.space.avail_len = kani::any();
    alloc.space.avail_page = kani::any();
    alloc.work.fl_consumed = kani::any();
    alloc.work.page_count = kani::any_where(|&n| n >= alloc.work.page_count);
    kani::assume(invariant(alloc.space, alloc.work, alloc.max_pages, 0));
    Ok(kani::any_where(|&p| is_data(p, alloc.work.page_count)))
}

/// En lugar de `encode`: los mismos errores, y cualquier contenido.
fn any_encode(page: &mut Page, _: u64, seq: u64, next: u64, _: &Digest, entries: &[u64]) -> Result<()> {
    if entries.is_empty() || entries.len() > FL_PER_PAGE {
        return Err(Error::Internal);
    }
    ENCODED_SEQ.store(seq, Ordering::Relaxed);
    ENCODED_NEXT.store(next, Ordering::Relaxed);
    *page = kani::any();
    Ok(())
}

fn free_from(freed_len: usize) {
    let (mut work, mut space) = (any_work(), any_space(freed_len));
    let max_pages: u64 = kani::any();
    kani::assume(invariant(&space, &work, max_pages, 0));
    let before = work;
    let page_no: u64 = kani::any_where(|&p| is_data(p, work.page_count));
    let mut dev = AnyDev { max_pages };
    let mut alloc = Alloc { dev: &mut dev, max_pages, work: &mut work, space: &mut space };
    let result = alloc.free::<AnyHash>(page_no);
    assert!(result != Err(Error::Internal));
    if result.is_ok() {
        assert!(space.freed_len >= 1 && space.freed_len <= FL_PER_PAGE);
        assert!(space.freed[space.freed_len - 1] == page_no);
        assert!(invariant(&space, &work, max_pages, 0));
        if freed_len >= FL_PER_PAGE {
            assert!(ENCODED_SEQ.load(Ordering::Relaxed) == before.fl_next_seq);
            assert!(ENCODED_NEXT.load(Ordering::Relaxed) == before.fl_top_page);
            assert!(work.fl_next_seq == before.fl_next_seq + 504);
        }
        kani::cover!(true);
    }
}

/// `alloc` desde un estado con `freed_len` liberadas pendientes: nunca se queda
/// sin lugar donde anotar, y al volver queda lugar para la siguiente.
fn alloc_from(freed_len: usize) {
    let (mut work, mut space) = (any_work(), any_space(freed_len));
    let max_pages: u64 = kani::any();
    kani::assume(invariant(&space, &work, max_pages, 0));
    let before = work;
    let mut dev = AnyDev { max_pages };
    let mut alloc = Alloc { dev: &mut dev, max_pages, work: &mut work, space: &mut space };
    let result = alloc.alloc::<AnyHash>();
    assert!(result != Err(Error::Internal));
    if let Ok(page_no) = result {
        assert!(is_data(page_no, work.page_count));
        assert!(space.freed_len < FL_PER_PAGE);
        assert!(invariant(&space, &work, max_pages, 0));
        assert!(work.fl_next_seq == before.fl_next_seq + if freed_len >= FL_PER_PAGE { 504 } else { 0 });
        kani::cover!(true);
    }
}

// `free` cambia de comportamiento según cuántas liberadas hay pendientes. Se
// comprueban dos bordes: la última que no vuelca y la primera que sí.
//
// SIN VERIFICAR: que al volcar sobren liberadas (505 o más, porque `alloc`
// terminó de pasar una página de cadena, y `copy_within` mueve el sobrante). La
// regresión de `tests/space.rs` recorre ese camino con el motor de verdad.
// Se probó con 504 más una y con 511 más una: Kani no encuentra fallas pero
// tampoco llega al final del camino (el `cover!` no se alcanza), así que ese
// resultado es vacío y no se cuenta. No se averiguó por qué.

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::freelist::encode, any_encode)]
#[kani::stub(crate::freelist::Alloc::next_page, any_alloc)]
fn free_without_flush() {
    free_from(FL_PER_PAGE - 1);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::freelist::encode, any_encode)]
#[kani::stub(crate::freelist::Alloc::next_page, any_alloc)]
fn free_with_flush() {
    free_from(FL_PER_PAGE);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::freelist::encode, any_encode)]
#[kani::stub(crate::freelist::Alloc::next_page, any_alloc)]
fn alloc_without_flush() {
    alloc_from(FL_PER_PAGE - 1);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(crate::freelist::encode, any_encode)]
#[kani::stub(crate::freelist::Alloc::next_page, any_alloc)]
fn alloc_with_flush() {
    alloc_from(FL_PER_PAGE);
}
