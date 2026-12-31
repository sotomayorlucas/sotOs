// SPDX-License-Identifier: MIT
//! Arneses de `superblock`: la página es cualquiera, entera (4096 bytes).
//! `Iter::all` se reemplaza por `all_stub` (ver `support.rs`).
use super::*;
use crate::kani_support::{pick_witness, AnyHash, PickHash};

/// Las relaciones que promete `check_consistency`, escritas otra vez, con los
/// números del formato a mano y sin llamar al código que se comprueba.
fn relations_hold(sb: &Superblock, slot: u64) -> bool {
    let tree = if sb.root_page == 0 {
        sb.height == 0 && sb.entry_count == 0 && sb.root_hash == ZERO_DIGEST
    } else {
        2 <= sb.root_page && sb.root_page < sb.page_count && 1 <= sb.height && sb.height <= 12
    };
    let freelist = if sb.fl_top_page == 0 {
        sb.fl_next_seq == 0 && sb.fl_consumed == 0 && sb.fl_top_hash == ZERO_DIGEST
    } else {
        2 <= sb.fl_top_page
            && sb.fl_top_page < sb.page_count
            && 1 <= sb.fl_next_seq
            && sb.fl_consumed <= sb.fl_next_seq
    };
    sb.gen % 2 == slot && sb.page_count >= 2 && tree && freelist
}

#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(<core::slice::Iter<'_, u8> as core::iter::Iterator>::all, crate::kani_support::all_stub)]
fn decode_any_page() {
    let page: Page = kani::any();
    let slot: u64 = kani::any();
    let w = pick_witness(SB_OFF_CHECKSUM - SB_OFF_PADDING);
    if let Ok(sb) = Superblock::decode::<AnyHash>(&page, slot) {
        assert!(relations_hold(&sb, slot));
        assert!(rd_u8(&page, SB_OFF_PADDING + w) == Ok(0));
        kani::cover!(sb.root_page != 0 && sb.fl_top_page != 0);
    }
}

#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(<core::slice::Iter<'_, u8> as core::iter::Iterator>::all, crate::kani_support::all_stub)]
fn encode_then_decode() {
    let sb = Superblock {
        gen: kani::any(),
        page_count: kani::any(),
        root_page: kani::any(),
        root_hash: kani::any(),
        height: kani::any(),
        entry_count: kani::any(),
        fl_top_page: kani::any(),
        fl_top_hash: kani::any(),
        fl_next_seq: kani::any(),
        fl_consumed: kani::any(),
    };
    kani::assume(relations_hold(&sb, sb.gen % 2));
    let mut page: Page = [0u8; PAGE_SIZE];
    assert!(sb.encode::<PickHash>(&mut page).is_ok());
    assert!(Superblock::decode::<PickHash>(&page, sb.gen % 2) == Ok(sb));
    kani::cover!(sb.root_page != 0 && sb.fl_top_page != 0);
}
