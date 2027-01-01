// SPDX-License-Identifier: MIT
//! Arneses de `io`: al disco solo llegan páginas de datos que existen
//! (`AnyDev` lo comprueba en cada pedido). El hash es `AnyHash`, así que esto
//! no dice nada de SHA-256.
use super::*;
use crate::kani_support::{AnyDev, AnyHash};

#[kani::proof]
#[kani::unwind(34)]
fn only_data_pages_reach_the_device() {
    let max_pages: u64 = kani::any();
    let page_count: u64 = kani::any_where(|&n| n <= max_pages);
    let page_no: u64 = kani::any();
    let mut dev = AnyDev { max_pages };
    let mut buf: Page = kani::any();
    let in_range = page_no >= 2 && page_no < page_count;
    let read = read_verified::<AnyDev, AnyHash>(&mut dev, page_no, &kani::any(), page_count, &mut buf);
    assert!(in_range || read == Err(CORRUPT_RANGE));
    let written = write_hashed::<AnyDev, AnyHash>(&mut dev, page_no, max_pages, &buf);
    assert!(written.is_err() || page_no >= 2 && page_no < max_pages);
    kani::cover!(read.is_ok() && written.is_ok());
}
