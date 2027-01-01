// SPDX-License-Identifier: MIT
// cvm_ffi · comic-vm (heredada de MercuriOS, sin cambios) expuesta a C.
//
// mercury_shadow la usa para recalcular, con una implementación distinta, el
// veredicto que mercury_gate obtuvo con el reconocedor C generado. Son dos
// backends del mismo compilador: una diferencia entre ambos es un defecto de
// comic, no del mensaje.
//
// Desde v0.4 guarda un contrato por slot auditado (hoy dos: Modbus/TCP y DNP3).
// Quien llama los nombra por índice; un índice fuera de la tabla no carga ni
// acepta nada.
//
// Todo el código de la máquina (mercury/langsec/cvm/) sigue bajo
// forbid(unsafe_code). Lo único `unsafe` de este archivo es la frontera con C:
// armar slices desde punteros y el estado estático de los contratos cargados.
#![no_std]

#[forbid(unsafe_code)]
#[allow(dead_code, unused_imports)]
mod cvm {
    include!(env!("COMIC_VM"));
}

use core::panic::PanicInfo;
use cvm::{cvm_load, CvmSlot, VmError};

/// Cuántos contratos caben: uno por gemelo de mercury_shadow.
const CONTRACTS: usize = 4;

static mut CONTRACT: [CvmSlot; CONTRACTS] = [CvmSlot::new(), CvmSlot::new(), CvmSlot::new(), CvmSlot::new()];
static mut LOADED: [bool; CONTRACTS] = [false; CONTRACTS];

/// Carga y verifica un contenedor `.cvm1` en el lugar `contract`. Devuelve 0 si
/// `verify()` lo aceptó y copia su `bytecode_hash` (32 bytes) a `hash_out`.
///
/// # Safety
/// `bytes` debe apuntar a `len` bytes legibles y `hash_out` a 32 escribibles.
#[no_mangle]
pub unsafe extern "C" fn mc_cvm_load(contract: u32, bytes: *const u8, len: usize, hash_out: *mut u8) -> i32 {
    let index = contract as usize;
    if index >= CONTRACTS {
        return 1;
    }
    let container = core::slice::from_raw_parts(bytes, len);
    let slot = &mut (*core::ptr::addr_of_mut!(CONTRACT))[index];
    (*core::ptr::addr_of_mut!(LOADED))[index] = false;
    match cvm_load(container, slot) {
        Ok(()) => {
            core::ptr::copy_nonoverlapping(slot.bytecode_hash.as_ptr(), hash_out, 32);
            (*core::ptr::addr_of_mut!(LOADED))[index] = true;
            0
        }
        Err(_) => 1,
    }
}

/// Veredicto de comic-vm sobre un mensaje con el contrato del lugar `contract`:
/// 1 acepta, 0 rechaza, -1 si ese lugar no tiene un contrato cargado, o si la
/// máquina se quedó sin combustible o rompió un invariante interno (eso es un
/// defecto de la máquina o del contenedor, nunca del mensaje).
///
/// # Safety
/// `msg` debe apuntar a `len` bytes legibles.
#[no_mangle]
pub unsafe extern "C" fn mc_cvm_accepts(contract: u32, msg: *const u8, len: usize) -> i32 {
    let index = contract as usize;
    if index >= CONTRACTS || !(*core::ptr::addr_of!(LOADED))[index] {
        return -1;
    }
    let input = core::slice::from_raw_parts(msg, len);
    let slot = &(*core::ptr::addr_of!(CONTRACT))[index];
    match slot.check(input) {
        Ok(()) => 1,
        Err(VmError::FuelExhausted) | Err(VmError::InternalInvariant) => -1,
        Err(_) => 0,
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
