// SPDX-License-Identifier: MIT
//! gauge.exe · el "código legado" de Windows del slot 4: un medidor que habla Modbus/TCP.
//!
//! Un ejecutable de consola PE32+ para Windows ARM64, sin biblioteca estándar: usa kernel32 y
//! ws2_32 por su nombre, como cualquier programa de la época que se quiere confinar, y no sabe
//! que existe Mercury ni seL4. Lo compila el mismo rustc fijado del repositorio, para el destino
//! `aarch64-pc-windows-msvc`, con el enlazador que trae (rust-lld).
//!
//! Atiende las funciones 3 (leer registros) y 6 (escribir uno) sobre 256 registros, de a un
//! cliente. Es descuidado a propósito, como es la razón de ponerle una frontera delante: no mira
//! el identificador de protocolo ni si la longitud declarada es la real.
//!
//! No se probó en un Windows: acá no hay ninguno. Que el archivo es un PE32+ ARM64 bien formado
//! lo dicen `file` y el cargador; que un Windows lo correría, nadie.
#![no_std]
#![no_main]
use core::ffi::c_void;
use core::ptr::{addr_of_mut, null_mut};

type Handle = *mut c_void;
type Socket = usize;
const INVALID: Socket = usize::MAX;
const STD_OUTPUT: u32 = 0xFFFF_FFF5;
/// El primer registro. La imagen con la que se prueba cargar desde sotDB (Makefile) empieza en otro.
const FIRST: u16 = if cfg!(gauge_v2) { 2000 } else { 1000 };
const REGISTERS: usize = 256;

#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    fn ExitProcess(code: u32) -> !;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(file: Handle, data: *const u8, len: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn GetProcessHeap() -> Handle;
    fn HeapAlloc(heap: Handle, flags: u32, bytes: usize) -> *mut c_void;
}
#[link(name = "ws2_32", kind = "raw-dylib")]
extern "system" {
    fn WSAStartup(version: u16, data: *mut u8) -> i32;
    fn WSAGetLastError() -> i32;
    fn socket(family: i32, kind: i32, protocol: i32) -> Socket;
    fn bind(s: Socket, address: *const u8, len: i32) -> i32;
    fn listen(s: Socket, backlog: i32) -> i32;
    fn accept(s: Socket, address: *mut u8, len: *mut i32) -> Socket;
    fn recv(s: Socket, data: *mut u8, len: i32, flags: i32) -> i32;
    fn send(s: Socket, data: *const u8, len: i32, flags: i32) -> i32;
    fn closesocket(s: Socket) -> i32;
}

#[panic_handler]
fn on_panic(_: &core::panic::PanicInfo) -> ! {
    say(b"gauge: fallo interno\r\n");
    unsafe { ExitProcess(3) }
}

/// Un mensaje fijo, en memoria con direcciones: hace que el ejecutable tenga reubicaciones.
#[used]
static BANNER: &[u8] = b"gauge.exe 1.4 (Modbus/TCP) escuchando\r\n";

fn say(text: &[u8]) {
    let mut written = 0u32;
    unsafe { WriteFile(GetStdHandle(STD_OUTPUT), text.as_ptr(), text.len() as u32, &mut written, null_mut()) };
}

fn fail(what: &[u8], code: u32) -> ! {
    say(what);
    unsafe { ExitProcess(code) }
}

fn be16(b: &[u8], at: usize) -> usize {
    ((b[at] as usize) << 8) | b[at + 1] as usize
}

/// Lee exactamente `buf.len()` bytes. Falso si el otro lado cerró.
fn read_exact(s: Socket, buf: &mut [u8]) -> bool {
    let mut have = 0;
    while have < buf.len() {
        let n = unsafe { recv(s, buf[have..].as_mut_ptr(), (buf.len() - have) as i32, 0) };
        if n <= 0 {
            return false;
        }
        have += n as usize;
    }
    true
}

/// Contesta un pedido en `m[..len]` dentro del mismo buffer. Devuelve el largo de la respuesta.
fn answer(m: &mut [u8; 260], regs: &mut [u16], len: usize) -> usize {
    let (function, address, value) = (m[7], be16(m, 8), be16(m, 10));
    let exception = |m: &mut [u8; 260], code: u8| {
        m[7] = function | 0x80;
        m[8] = code;
        9
    };
    let total = match function {
        3 if len >= 12 && value >= 1 && value <= 125 && address + value <= REGISTERS => {
            m[8] = (value * 2) as u8;
            for i in 0..value {
                m[9 + 2 * i..11 + 2 * i].copy_from_slice(&regs[address + i].to_be_bytes());
            }
            9 + 2 * value
        }
        6 if len >= 12 && address < REGISTERS => {
            regs[address] = value as u16;
            say(b"gauge: escritura\r\n");
            12
        }
        3 | 6 => exception(m, 2),
        _ => exception(m, 1),
    };
    m[4..6].copy_from_slice(&((total - 6) as u16).to_be_bytes());
    total
}

fn serve(s: Socket, regs: &mut [u16]) {
    let mut m = [0u8; 260];
    while read_exact(s, &mut m[..6]) {
        let rest = be16(&m, 4);
        if rest < 2 || rest > 254 || !read_exact(s, &mut m[6..6 + rest]) {
            break;
        }
        let n = answer(&mut m, regs, 6 + rest);
        if unsafe { send(s, m.as_ptr(), n as i32, 0) } != n as i32 {
            break;
        }
    }
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    static mut WSA: [u8; 408] = [0; 408];
    unsafe {
        if WSAStartup(0x0202, addr_of_mut!(WSA) as *mut u8) != 0 {
            fail(b"gauge: sin winsock\r\n", 1);
        }
        let memory = HeapAlloc(GetProcessHeap(), 8, REGISTERS * 2) as *mut u16;
        if memory.is_null() {
            fail(b"gauge: sin memoria\r\n", GetLastError());
        }
        let regs = core::slice::from_raw_parts_mut(memory, REGISTERS);
        for (i, r) in regs.iter_mut().enumerate() {
            *r = FIRST + i as u16;          // contenido inicial reconocible
        }
        let listener = socket(2, 1, 6);
        let address: [u8; 16] = [2, 0, 0x13, 0xA6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; // 0.0.0.0:5030
        if listener == INVALID || bind(listener, address.as_ptr(), 16) != 0 || listen(listener, 4) != 0 {
            fail(b"gauge: no pude escuchar\r\n", WSAGetLastError() as u32);
        }
        say(core::ptr::read_volatile(&BANNER));
        loop {
            let s = accept(listener, null_mut(), null_mut());
            if s == INVALID {
                fail(b"gauge: accept fallo\r\n", WSAGetLastError() as u32);
            }
            serve(s, regs);
            closesocket(s);
        }
    }
}
