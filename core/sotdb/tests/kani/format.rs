// SPDX-License-Identifier: MIT
//! Arneses de `format`: los enteros con límites comprobados. Offset: cualquier
//! `usize`. Buffer: cualquier contenido, de 0 a `BYTES` bytes.
use super::*;

const BYTES: usize = 40;

fn fits(off: usize, n: usize, len: usize) -> bool {
    off as u128 + n as u128 <= len as u128
}

#[kani::proof]
fn reads_ok_iff_in_range() {
    let bytes: [u8; BYTES] = kani::any();
    let len: usize = kani::any_where(|&n| n <= BYTES);
    let off: usize = kani::any();
    let n: usize = kani::any();
    let buf = &bytes[..len];
    assert!(rd_u8(buf, off).is_ok() == fits(off, 1, len));
    assert!(rd_u32(buf, off).is_ok() == fits(off, 4, len));
    assert!(rd_u64(buf, off).is_ok() == fits(off, 8, len));
    assert!(rd_digest(buf, off).is_ok() == fits(off, HASH_LEN, len));
    assert!(rd_u16(buf, off).is_ok() == fits(off, 2, len));
    if let Ok(v) = rd_u16(buf, off) {
        assert!(v as usize == buf[off] as usize + 256 * buf[off + 1] as usize);
    }
    match rd_bytes(buf, off, n) {
        Ok(part) => assert!(fits(off, n, len) && part.len() == n),
        Err(_) => assert!(!fits(off, n, len)),
    }
    kani::cover!(rd_digest(buf, off).is_ok() && off > 0);
}

#[kani::proof]
fn writes_ok_iff_in_range() {
    let before: [u8; BYTES] = kani::any();
    let len: usize = kani::any_where(|&n| n <= BYTES);
    let off: usize = kani::any();
    let other: usize = kani::any_where(|&i| i < BYTES);
    let v: u64 = kani::any();
    let mut bytes = before;
    let written = wr_u64(&mut bytes[..len], off, v).is_ok();
    assert!(written == fits(off, 8, len));
    if written {
        assert!(rd_u64(&bytes, off) == Ok(v));
    }
    // Nada cambia fuera de lo escrito, ni cuando falla.
    assert!(written && other >= off && other - off < 8 || bytes[other] == before[other]);
    assert!(wr_u32(&mut bytes[..len], off, v as u32).is_ok() == fits(off, 4, len));
    assert!(wr_u16(&mut bytes[..len], off, v as u16).is_ok() == fits(off, 2, len));
    kani::cover!(written && off > 0);
}

/// La función real, sin stub: es la que `support.rs` reemplaza.
#[kani::proof]
#[kani::unwind(18)]
fn is_zero_from_is_exact() {
    let bytes: [u8; 16] = kani::any();
    let len: usize = kani::any_where(|&n| n <= 16);
    let from: usize = kani::any();
    let mut expected = from <= len;
    for i in 0..len {
        expected = expected && (i < from || bytes[i] == 0);
    }
    assert!(is_zero_from(&bytes[..len], from) == expected);
    kani::cover!(expected && from + 2 < len);
}
