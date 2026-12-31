// SPDX-License-Identifier: MIT
//! La frontera con C. Es el ÚNICO archivo de sotDB con `unsafe`.
//!
//! Qué hay acá, y nada más:
//!   1. las cuatro funciones que pone quien aloja (`extern "C"`),
//!   2. el estado estático y la única forma de llegar a él (`with`),
//!   3. tres conversiones de puntero a referencia (`bytes`, `bytes_mut`, `out`),
//!   4. los símbolos de `sotdb.h`, que convierten sus argumentos y llaman a
//!      `api.rs` sin decidir nada.
//!
//! Hay OCHO bloques `unsafe`, cada uno con su comentario `SAFETY`:
//! tres llamadas al dispositivo, la del pánico, el acceso al estado y las
//! tres conversiones. `tests/check_unsafe.py` comprueba que sigan siendo ocho
//! y que no haya `unsafe` en ningún otro archivo (`make -C core/sotdb check-unsafe`).
//!
//! De qué depende que sean correctos (es el contrato de `sotdb.h`, y lo
//! cumple quien llama, no este archivo): los punteros apuntan a tantos bytes
//! como dice su longitud, legibles o escribibles según el caso; dos buffers
//! de salida de una misma llamada no se pisan; y hay un solo hilo.

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use sotdb::{BlockDev, DevError, Page};

use crate::api::{self, Info, Key, State};

// ---------------------------------------------------------------------- //
// 1. Lo que pone quien aloja                                              //
// ---------------------------------------------------------------------- //

extern "C" {
    fn sotdb_dev_read(page_no: u64, buf: *mut u8) -> i32;
    fn sotdb_dev_write(page_no: u64, buf: *const u8) -> i32;
    fn sotdb_dev_barrier() -> i32;
    fn sotdb_host_panic(file: *const u8, file_len: u32, line: u32);
}

/// El dispositivo de quien aloja, visto como `BlockDev`.
struct HostDev;

fn dev_result(rc: i32) -> Result<(), DevError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(DevError)
    }
}

impl BlockDev for HostDev {
    fn read_page(&mut self, page_no: u64, buf: &mut Page) -> Result<(), DevError> {
        // SAFETY: `buf` es una página entera, escribible y exclusiva mientras dura la
        // llamada; el contrato de `sotdb.h` le da al otro lado exactamente esos 4096 bytes.
        dev_result(unsafe { sotdb_dev_read(page_no, buf.as_mut_ptr()) })
    }

    fn write_page(&mut self, page_no: u64, buf: &Page) -> Result<(), DevError> {
        // SAFETY: `buf` es una página entera y legible mientras dura la llamada; el otro
        // lado solo la lee.
        dev_result(unsafe { sotdb_dev_write(page_no, buf.as_ptr()) })
    }

    fn barrier(&mut self) -> Result<(), DevError> {
        // SAFETY: no pasa memoria.
        dev_result(unsafe { sotdb_dev_barrier() })
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let (file, line) = match info.location() {
        Some(location) => (location.file(), location.line()),
        None => ("", 0),
    };
    // SAFETY: `file` es un `&str` vivo: el puntero vale para `file.len()` bytes de lectura.
    unsafe { sotdb_host_panic(file.as_ptr(), file.len() as u32, line) };
    // Quien aloja no debía volver. Si volvió, no se sigue ejecutando el motor.
    loop {
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------- //
// 2. El estado                                                            //
// ---------------------------------------------------------------------- //

static mut STATE: State<HostDev> = State::new(HostDev);
/// Una llamada en curso. Hace que `with` nunca entregue dos `&mut` al estado.
static BUSY: AtomicBool = AtomicBool::new(false);

/// Corre `f` con el estado. Si ya hay una llamada en curso (el dispositivo
/// volvió a llamar a `sotdb_*`, u otro hilo), no entra y devuelve `busy`.
fn with<R>(busy: R, f: impl FnOnce(&mut State<HostDev>) -> R) -> R {
    if BUSY.swap(true, Ordering::Acquire) {
        return busy;
    }
    // SAFETY: `BUSY` garantiza que esta es la única referencia a `STATE` que existe
    // ahora: se toma acá, vive lo que dura `f` y nadie más lo nombra.
    let state = unsafe { &mut *core::ptr::addr_of_mut!(STATE) };
    let result = f(state);
    BUSY.store(false, Ordering::Release);
    result
}

// ---------------------------------------------------------------------- //
// 3. De puntero a referencia                                              //
// ---------------------------------------------------------------------- //

/// `len` bytes legibles en `ptr`. `None` si el puntero es nulo y `len` no es 0.
fn bytes<'a>(ptr: *const u8, len: u32) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: no es nulo y, por el contrato de `sotdb.h`, apunta a `len` bytes legibles
    // que nadie modifica mientras dura la llamada exportada que nos llamó.
    Some(unsafe { core::slice::from_raw_parts(ptr, len as usize) })
}

/// `len` bytes escribibles en `ptr`. `None` si el puntero es nulo y `len` no es 0.
fn bytes_mut<'a>(ptr: *mut u8, len: u32) -> Option<&'a mut [u8]> {
    if len == 0 {
        return Some(&mut []);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: no es nulo y, por el contrato de `sotdb.h`, apunta a `len` bytes escribibles
    // que nadie más usa mientras dura la llamada exportada que nos llamó.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr, len as usize) })
}

/// Un parámetro de salida. `None` si el llamador pasó nulo.
fn out<'a, T>(ptr: *mut T) -> Option<&'a mut T> {
    // SAFETY: si no es nulo, por el contrato de `sotdb.h` apunta a un `T` alineado y
    // escribible que nadie más usa mientras dura la llamada. Los `T` que se usan acá
    // (`u32`, `u64`, `Info`) no tienen valores inválidos.
    unsafe { ptr.as_mut() }
}

// ---------------------------------------------------------------------- //
// 4. Los símbolos de sotdb.h                                              //
// ---------------------------------------------------------------------- //
// Todos son `unsafe` por lo mismo: confían en los punteros que reciben
// (ver el encabezado). Ninguno tiene un bloque `unsafe` propio.

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_format(max_pages: u64) -> i32 {
    with(api::E_STATE, |state| state.format(max_pages))
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_open(max_pages: u64) -> i32 {
    with(api::E_STATE, |state| state.open(max_pages))
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_is_open() -> i32 {
    with(0, |state| state.is_open())
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_info(info: *mut Info) {
    if let Some(info) = out(info) {
        with((), |state| *info = state.info());
    }
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_begin() -> i32 {
    with(api::E_STATE, |state| state.begin())
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_put(key: *const u8, key_len: u32, val: *const u8, val_len: u32) -> i32 {
    let (Some(key), Some(val)) = (bytes(key, key_len), bytes(val, val_len)) else {
        return api::E_INVALID;
    };
    with(api::E_STATE, |state| state.put(key, val))
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_delete(key: *const u8, key_len: u32) -> i32 {
    let Some(key) = bytes(key, key_len) else {
        return api::E_INVALID;
    };
    with(api::E_STATE, |state| state.delete(key))
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_commit(generation: *mut u64) -> i32 {
    let generation = out(generation);
    with(api::E_STATE, |state| state.commit(generation))
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_abort() {
    with((), |state| state.abort());
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_get(key: *const u8, key_len: u32, val: *mut u8, val_cap: u32, val_len: *mut u32) -> i32 {
    let (Some(key), Some(val), Some(val_len)) = (bytes(key, key_len), bytes_mut(val, val_cap), out(val_len)) else {
        return api::E_INVALID;
    };
    with(api::E_STATE, |state| state.get(key, val, val_len))
}

/// # Safety
/// Ver el encabezado del archivo. `key_out` puede ser el mismo buffer que
/// `key`: la clave de partida se copia antes de armar la salida.
#[no_mangle]
pub unsafe extern "C" fn sotdb_scan(
    key: *const u8,
    key_len: u32,
    inclusive: i32,
    key_out: *mut u8,
    key_cap: u32,
    key_out_len: *mut u32,
    val: *mut u8,
    val_cap: u32,
    val_len: *mut u32,
) -> i32 {
    let Some(from) = bytes(key, key_len).map(Key::copy_of) else {
        return api::E_INVALID;
    };
    let Some(from) = from else {
        return api::E_TOO_LONG;
    };
    let (Some(key_out), Some(key_out_len), Some(val), Some(val_len)) =
        (bytes_mut(key_out, key_cap), out(key_out_len), bytes_mut(val, val_cap), out(val_len))
    else {
        return api::E_INVALID;
    };
    with(api::E_STATE, |state| state.scan(&from, inclusive != 0, key_out, key_out_len, val, val_len))
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_snapshot(info: *mut Info) -> i32 {
    let info = out(info);
    with(api::E_STATE, |state| state.snapshot(info))
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_release(snapshot: i32) -> i32 {
    with(api::E_STATE, |state| state.release(snapshot))
}

/// # Safety
/// Ver el encabezado del archivo.
#[no_mangle]
pub unsafe extern "C" fn sotdb_verify(snapshot: i32, info: *mut Info) -> i32 {
    let info = out(info);
    with(api::E_STATE, |state| state.verify(snapshot, info))
}

/// Solo en la variante de prueba (`--cfg sotdb_panic_probe`): un defecto del
/// motor a pedido, para comprobar qué hace quien aloja cuando sotDB entra en
/// pánico. La biblioteca que se enlaza en el sistema no tiene este símbolo.
///
/// # Safety
/// No vuelve.
#[cfg(sotdb_panic_probe)]
#[no_mangle]
pub unsafe extern "C" fn sotdb_panic_probe() {
    with((), |_| panic!("sonda de panico pedida por quien aloja"));
}
