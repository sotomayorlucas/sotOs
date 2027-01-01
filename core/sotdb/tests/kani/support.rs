// SPDX-License-Identifier: MIT
//! Piezas comunes de los arneses de Kani: stubs, un disco y dos hashes de juguete.
//!
//! Esto no entra en ningún binario: solo existe con `cfg(kani)`. Qué comprueba
//! cada arnés, con qué cotas, está en `run.py`; acá está por qué es válido
//! reemplazar lo que se reemplaza. Un stub es válido si permite TODO lo que
//! la función real puede hacer (y quizás más): así, lo que se cumple con el
//! stub se cumple con la función real. Lo que Kani no comprueba es que esa
//! frase sea cierta: es un argumento, y está escrito al lado de cada uno.
#![allow(dead_code)] // los stubs se nombran solo en atributos y rustc los ve sin uso

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::blockdev::{BlockDev, DevError};
use crate::format::{Page, FIRST_DATA_PAGE};
use crate::hash::{Digest, PageHash};

// ---------------------------------------------------------------------- //
// "Todos los bytes cumplen", sin recorrer 4096                            //
// ---------------------------------------------------------------------- //

/// Un índice cualquiera, elegido por el arnés antes de llamar al código. Lo
/// que se demuestra para él se demuestra para todos, porque es arbitrario.
static WITNESS: AtomicUsize = AtomicUsize::new(0);

pub fn pick_witness(limit: usize) -> usize {
    let w: usize = kani::any_where(|&w| w < limit);
    WITNESS.store(w, Ordering::Relaxed);
    w
}

/// En lugar de `format::is_zero_from`. Falso solo si existe un byte distinto
/// de cero desde `from` (o `from` cae afuera): igual que la real. Verdadero
/// exige que sea cero el byte testigo, no todos: permite más que la real.
pub fn is_zero_from_stub(buf: &[u8], from: usize) -> bool {
    if from > buf.len() {
        return false;
    }
    if kani::any() {
        let w = WITNESS.load(Ordering::Relaxed);
        kani::assume(w < from || w >= buf.len() || buf[w] == 0);
        return true;
    }
    let nonzero: usize = kani::any_where(|&i| i >= from && i < buf.len());
    kani::assume(buf[nonzero] != 0);
    false
}

/// En lugar de `slice::Iter::all`, con el mismo criterio. El testigo es acá
/// relativo al comienzo de lo que se recorre. Lo usa `superblock`, que mira
/// sus 3912 bytes de relleno sin pasar por `is_zero_from`.
pub fn all_stub<'a, T, F: FnMut(&'a T) -> bool>(iter: &mut core::slice::Iter<'a, T>, mut f: F) -> bool {
    let items = iter.as_slice();
    if kani::any() {
        let w = WITNESS.load(Ordering::Relaxed);
        if w < items.len() {
            kani::assume(f(&items[w]));
        }
        return true;
    }
    let failing: usize = kani::any_where(|&i| i < items.len());
    kani::assume(!f(&items[failing]));
    false
}

// ---------------------------------------------------------------------- //
// Hashes y disco de juguete                                               //
// ---------------------------------------------------------------------- //

/// Un hash que devuelve cualquier cosa: incluye a SHA-256 y a cualquier otro,
/// también a uno con colisiones a pedido.
pub struct AnyHash;

impl PageHash for AnyHash {
    const ID: u16 = 77;

    fn hash(_data: &[u8]) -> Digest {
        kani::any()
    }
}

/// Un hash determinista y barato: 32 bytes de los datos. Para ida y vuelta,
/// donde hace falta que hashear dos veces lo mismo dé lo mismo.
pub struct PickHash;

impl PageHash for PickHash {
    const ID: u16 = 78;

    fn hash(data: &[u8]) -> Digest {
        let mut d = [0u8; 32];
        d.copy_from_slice(&data[24..56]);
        d
    }
}

/// Un disco que devuelve cualquier página y falla cuando quiere. Lo que
/// comprueba es el pedido: solo páginas de datos dentro del dispositivo.
pub struct AnyDev {
    pub max_pages: u64,
}

fn any_outcome() -> Result<(), DevError> {
    if kani::any() {
        Ok(())
    } else {
        Err(DevError)
    }
}

impl BlockDev for AnyDev {
    fn read_page(&mut self, page_no: u64, buf: &mut Page) -> Result<(), DevError> {
        assert!(page_no >= FIRST_DATA_PAGE && page_no < self.max_pages);
        *buf = kani::any();
        any_outcome()
    }

    fn write_page(&mut self, page_no: u64, _buf: &Page) -> Result<(), DevError> {
        assert!(page_no >= FIRST_DATA_PAGE && page_no < self.max_pages);
        any_outcome()
    }

    fn barrier(&mut self) -> Result<(), DevError> {
        any_outcome()
    }
}
