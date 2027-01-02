// SPDX-License-Identifier: MIT
//! httpd.exe · un micro-servicio HTTP de Windows: el "código legado" del slot 6 (v1.4).
//!
//! Un ejecutable de consola PE32+ para Windows ARM64, sin biblioteca estándar, como gauge.exe. Es el
//! mismo servidor de notas que corre sobre LucAs en el slot 5 (execution/lucas/guest/http), escrito
//! de nuevo como lo escribiría alguien para Windows: kernel32 y ws2_32 por su nombre.
//!
//!     GET  /                    una página chica, con el nombre que recibió por argumento
//!     GET  /api/v1/status       un contador, en JSON
//!     GET  /api/v1/notes        la nota
//!     POST /api/v1/notes        guarda el cuerpo como nota (PUT la reemplaza, DELETE la borra)
//!     HEAD de cualquiera de los GET: las cabeceras, sin cuerpo
//!
//! Existe para ejercitar lo que gauge.exe no ejercita del cargador y de la API (v1.4):
//!  - datos inicializados que se escriben (`.data`): la nota arranca diciendo "sin novedad";
//!  - una tabla de rutas con punteros a texto y a funciones (`.rdata` con direcciones absolutas):
//!    como la imagen no se carga donde el archivo prefiere, cada una pasa por una reubicación;
//!  - argumentos (`--name planta --port 8081`) y entorno (`SOTOS_SLOT`), que lee al arrancar;
//!  - las siete funciones nuevas de dave_api.h.
//!
//! LO QUE CONTESTA está dentro del subconjunto de la frontera (mercury/http/http_wire.h): menos de
//! 292 bytes, Content-Length exacto, y la respuesta a un HEAD sin Content-Length ni cuerpo.
//! LO QUE ACEPTA es más, a propósito, como el servidor del slot 5: fines de línea de un solo LF,
//! cualquier versión, Content-Length con signo, pedidos sin Host. Es la línea de base contra la que
//! compara Shadow Twin.
//!
//! No se probó en un Windows: acá no hay ninguno.
#![no_std]
#![no_main]
use core::ffi::c_void;
use core::ptr::{addr_of, addr_of_mut, null_mut};

type Handle = *mut c_void;
type Socket = usize;
const INVALID: Socket = usize::MAX;
const STD_OUTPUT: u32 = 0xFFFF_FFF5;
const IN_MAX: usize = 1024;
const OUT_MAX: usize = 292; // lo que entra en una cápsula de la frontera
const NOTE_MAX: usize = 200;

#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    fn ExitProcess(code: u32) -> !;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(file: Handle, data: *const u8, len: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn GetProcessHeap() -> Handle;
    fn HeapAlloc(heap: Handle, flags: u32, bytes: usize) -> *mut c_void;
    fn GetCommandLineA() -> *const u8;
    fn GetEnvironmentVariableA(name: *const u8, buffer: *mut u8, size: u32) -> u32;
    fn GetCurrentProcessId() -> u32;
    fn QueryPerformanceCounter(count: *mut i64) -> i32;
    fn SetConsoleCtrlHandler(handler: *const c_void, add: i32) -> i32;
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
    fn shutdown(s: Socket, how: i32) -> i32;
    fn getsockname(s: Socket, address: *mut u8, len: *mut i32) -> i32;
}

#[panic_handler]
fn on_panic(_: &core::panic::PanicInfo) -> ! {
    say(b"httpd: fallo interno\r\n");
    unsafe { ExitProcess(3) }
}

// ---- lo que un programa de Visual Studio importaría de vcruntime140.dll ----
//
// Este programa ya no es tan chico como para que el compilador no necesite copiar, comparar y
// llenar memoria. En Windows eso viene de la biblioteca de C de Microsoft, que dAVE no ofrece (no es
// kernel32 ni ws2_32): va acá adentro. Se escriben con lecturas y escrituras volátiles para que el
// compilador no las reconozca y las reemplace por una llamada a sí mismas.

#[no_mangle]
pub unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        dest.add(i).write_volatile(src.add(i).read_volatile());
        i += 1;
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memmove(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dest as usize) <= (src as usize) {
        return memcpy(dest, src, n);
    }
    let mut i = n;
    while i > 0 {
        i -= 1;
        dest.add(i).write_volatile(src.add(i).read_volatile());
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memset(dest: *mut u8, value: i32, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        dest.add(i).write_volatile(value as u8);
        i += 1;
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        let (x, y) = (a.add(i).read_volatile(), b.add(i).read_volatile());
        if x != y {
            return x as i32 - y as i32;
        }
        i += 1;
    }
    0
}

/// El manejador de excepciones de C++ que el enlazador espera encontrar. Este programa no lanza
/// ninguna (panic = abort): nunca se llama.
#[no_mangle]
pub extern "C" fn __CxxFrameHandler3() {}

// ---- estado: datos inicializados que se escriben (.data) y en cero (.bss) ----

/// La nota. Arranca con texto: esos bytes están en el archivo y el cargador los tiene que copiar.
static mut NOTE: [u8; NOTE_MAX] = {
    let mut n = [0u8; NOTE_MAX];
    let text = b"sin novedad";
    let mut i = 0;
    while i < text.len() {
        n[i] = text[i];
        i += 1;
    }
    n
};
static mut NOTE_LEN: usize = 11;
static mut SERVED: u32 = 0;
static mut NAME: [u8; 24] = [0; 24];
static mut NAME_LEN: usize = 0;
static mut SLOT: [u8; 8] = [0; 8];
static mut SLOT_LEN: usize = 0;

fn say(text: &[u8]) {
    let mut written = 0u32;
    unsafe { WriteFile(GetStdHandle(STD_OUTPUT), text.as_ptr(), text.len() as u32, &mut written, null_mut()) };
}

fn fail(what: &[u8], code: u32) -> ! {
    say(what);
    unsafe { ExitProcess(code) }
}

// ---- un texto que se arma de a partes, sin pasarse ----

struct Out {
    bytes: [u8; OUT_MAX],
    len: usize,
}

impl Out {
    fn new() -> Out {
        Out { bytes: [0; OUT_MAX], len: 0 }
    }
    fn put(&mut self, text: &[u8]) {
        for &b in text {
            if self.len < OUT_MAX {
                self.bytes[self.len] = b;
                self.len += 1;
            }
        }
    }
    fn number(&mut self, mut v: u32) {
        let mut digits = [0u8; 10];
        let mut n = 0;
        loop {
            digits[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            self.put(&digits[n..n + 1]);
        }
    }
}

// ---- respuestas ----

/// Lo que una ruta contesta: estado, tipo, una cabecera más y el cuerpo.
struct Reply {
    status: &'static [u8],
    kind: &'static [u8],
    extra: &'static [u8],
    body: Out,
}

fn reply(status: &'static [u8], kind: &'static [u8], text: &[u8]) -> Reply {
    let mut body = Out::new();
    body.put(text);
    Reply { status, kind, extra: b"", body }
}

/// Manda una respuesta entera. Con `head`, la de un HEAD: sin Content-Length ni cuerpo.
fn send_reply(s: Socket, head: bool, r: &Reply) {
    let mut out = Out::new();
    out.put(b"HTTP/1.1 ");
    out.put(r.status);
    out.put(b"\r\nContent-Type: ");
    out.put(r.kind);
    out.put(b"\r\n");
    out.put(r.extra);
    if !head {
        out.put(b"Content-Length: ");
        out.number(r.body.len as u32);
        out.put(b"\r\n");
    }
    out.put(b"\r\n");
    if !head {
        out.put(&r.body.bytes[..r.body.len]);
    }
    unsafe { send(s, out.bytes.as_ptr(), out.len as i32, 0) };
}

// ---- las rutas: una tabla con punteros a texto y a funciones (.rdata, con reubicaciones) ----

struct Request<'a> {
    method: &'a [u8],
    body: &'a [u8],
}

type Handler = fn(&Request) -> Reply;

struct Route {
    path: &'static [u8],
    reads: Handler,
    writes: Option<Handler>,
    allow: &'static [u8],
}

fn home(_: &Request) -> Reply {
    let mut r = reply(b"200 OK", b"text/html", b"<h1>Notas de ");
    unsafe { r.body.put(&(&(*addr_of!(NAME)))[..NAME_LEN]) };
    r
}

fn status(_: &Request) -> Reply {
    let mut r = reply(b"200 OK", b"application/json", b"{\"status\":\"ok\",\"requests\":");
    unsafe {
        r.body.number(SERVED);
        r.body.put(b",\"note_bytes\":");
        r.body.number(NOTE_LEN as u32);
        r.body.put(b",\"pid\":");
        r.body.number(GetCurrentProcessId());
        r.body.put(b",\"slot\":\"");
        r.body.put(&(&(*addr_of!(SLOT)))[..SLOT_LEN]);
    }
    r.body.put(b"\"}");
    r
}

fn note_read(_: &Request) -> Reply {
    unsafe { reply(b"200 OK", b"text/plain", &(&(*addr_of!(NOTE)))[..NOTE_LEN]) }
}

fn note_write(q: &Request) -> Reply {
    if q.method == b"DELETE" {
        unsafe { NOTE_LEN = 0 };
        return reply(b"200 OK", b"application/json", b"{\"deleted\":true}");
    }
    if q.method != b"POST" && q.method != b"PUT" {
        let mut r = reply(b"405 Method Not Allowed", b"text/plain", b"ese metodo no\n");
        r.extra = b"Allow: GET, HEAD, POST, PUT, DELETE\r\n";
        return r;
    }
    if q.body.len() > NOTE_MAX {
        return reply(b"413 Content Too Large", b"text/plain", b"la nota no entra\n");
    }
    unsafe {
        (&mut (*addr_of_mut!(NOTE)))[..q.body.len()].copy_from_slice(q.body);
        NOTE_LEN = q.body.len();
    }
    let mut r = reply(if q.method == b"POST" { b"201 Created" } else { b"200 OK" }, b"application/json", b"{\"saved\":");
    r.body.number(q.body.len() as u32);
    r.body.put(b"}");
    r
}

static ROUTES: [Route; 3] = [
    Route { path: b"/", reads: home, writes: None, allow: b"Allow: GET, HEAD\r\n" },
    Route { path: b"/api/v1/status", reads: status, writes: None, allow: b"Allow: GET, HEAD\r\n" },
    Route { path: b"/api/v1/notes", reads: note_read, writes: Some(note_write), allow: b"" },
];

/// Atiende un pedido ya partido.
fn run(s: Socket, method: &[u8], path: &[u8], body: &[u8]) {
    let head = method == b"HEAD";
    let reads = head || method == b"GET";
    let q = Request { method, body };
    unsafe { SERVED += 1 };
    // La tabla se recorre por su dirección: así el compilador no la deshace en comparaciones sueltas.
    let routes = unsafe { core::ptr::read_volatile(&addr_of!(ROUTES)) };
    for route in unsafe { (*routes).iter() } {
        if route.path != path {
            continue;
        }
        if reads {
            send_reply(s, head, &(route.reads)(&q));
        } else if let Some(writes) = route.writes {
            send_reply(s, false, &writes(&q));
        } else {
            let mut r = reply(b"405 Method Not Allowed", b"text/plain", b"ese metodo no\n");
            r.extra = route.allow;
            send_reply(s, false, &r);
        }
        return;
    }
    send_reply(s, head, &reply(b"404 Not Found", b"text/plain", b"no existe\n"));
}

// ---- lectura tolerante de un pedido ----

fn is_blank(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// Dónde terminan las cabeceras: después de una línea vacía, termine como termine. 0 si no llegó.
fn head_end(b: &[u8]) -> usize {
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'\n' {
            if b[i + 1] == b'\n' {
                return i + 2;
            }
            if i + 2 < b.len() && b[i + 1] == b'\r' && b[i + 2] == b'\n' {
                return i + 3;
            }
        }
        i += 1;
    }
    0
}

/// El valor de Content-Length, o 0. Tolerante: sin mirar mayúsculas, con espacios o un signo.
fn content_length(head: &[u8]) -> usize {
    let name = b"content-length:";
    let mut i = 0;
    while i + name.len() < head.len() {
        let at_line_start = i == 0 || head[i - 1] == b'\n';
        if at_line_start && head[i..i + name.len()].eq_ignore_ascii_case(name) {
            let mut at = i + name.len();
            let mut v = 0usize;
            while at < head.len() && (is_blank(head[at]) || head[at] == b'+') {
                at += 1;
            }
            while at < head.len() && head[at].is_ascii_digit() && v < 100_000 {
                v = v * 10 + (head[at] - b'0') as usize;
                at += 1;
            }
            return v;
        }
        i += 1;
    }
    0
}

/// La palabra que empieza en `at`: hasta un blanco, un fin de línea o `stop`.
fn word(b: &[u8], mut at: usize, stop: u8) -> (usize, usize) {
    while at < b.len() && is_blank(b[at]) {
        at += 1;
    }
    let start = at;
    while at < b.len() && !is_blank(b[at]) && b[at] != b'\r' && b[at] != b'\n' && b[at] != stop {
        at += 1;
    }
    (start, at)
}

fn serve(s: Socket, input: &mut [u8]) {
    let mut have = 0;
    loop {
        let end = head_end(&input[..have]);
        let total = if end > 0 { end + content_length(&input[..end]) } else { 0 };
        if end > 0 && total <= have {
            let (m0, m1) = word(&input[..end], 0, 0);
            let (p0, p1) = word(&input[..end], m1, b'?');
            if m1 == m0 || p1 == p0 || m1 - m0 > 7 {
                send_reply(s, false, &reply(b"400 Bad Request", b"text/plain", b"no entiendo el pedido\n"));
                return;
            }
            let mut method = [0u8; 8];
            for (i, c) in input[m0..m1].iter().enumerate() {
                method[i] = c.to_ascii_uppercase();
            }
            run(s, &method[..m1 - m0], &input[p0..p1], &input[end..total]);
            input.copy_within(total..have, 0); // lo que sigue es otro pedido
            have -= total;
            continue;
        }
        if have == IN_MAX - 1 || total >= IN_MAX {
            send_reply(s, false, &reply(b"413 Content Too Large", b"text/plain", b"el pedido no entra\n"));
            return;
        }
        let n = unsafe { recv(s, input[have..].as_mut_ptr(), (IN_MAX - 1 - have) as i32, 0) };
        if n <= 0 {
            return;
        }
        have += n as usize;
    }
}

// ---- argumentos y entorno ----

/// El valor que sigue a `--clave` en la línea de comandos, o vacío.
fn argument<'a>(line: &'a [u8], key: &[u8]) -> &'a [u8] {
    let mut at = 0;
    while at < line.len() {
        let (w0, w1) = word(line, at, 0);
        if w1 == w0 {
            break;
        }
        if &line[w0..w1] == key {
            let (v0, v1) = word(line, w1, 0);
            return &line[v0..v1];
        }
        at = w1;
    }
    b""
}

fn parse_port(text: &[u8]) -> u16 {
    let mut port = 0u32;
    for &c in text {
        if !c.is_ascii_digit() || port > 6553 {
            return 0;
        }
        port = port * 10 + (c - b'0') as u32;
    }
    if port > 65535 { 0 } else { port as u16 }
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    static mut WSA: [u8; 408] = [0; 408];
    unsafe {
        SetConsoleCtrlHandler(core::ptr::null(), 1);
        if WSAStartup(0x0202, addr_of_mut!(WSA) as *mut u8) != 0 {
            fail(b"httpd: sin winsock\r\n", 1);
        }
        // La línea de comandos: un texto terminado en 0 que entrega el sistema.
        let line_at = GetCommandLineA();
        let mut line_len = 0;
        while line_len < 256 && *line_at.add(line_len) != 0 {
            line_len += 1;
        }
        let line = core::slice::from_raw_parts(line_at, line_len);
        let name = argument(line, b"--name");
        let name = if name.is_empty() || name.len() > 16 { &b"planta"[..] } else { name };
        (&mut (*addr_of_mut!(NAME)))[..name.len()].copy_from_slice(name);
        (&mut (*addr_of_mut!(NAME)))[name.len()..name.len() + 5].copy_from_slice(b"</h1>");
        NAME_LEN = name.len() + 5;
        let port = match parse_port(argument(line, b"--port")) {
            0 => 8081,
            p => p,
        };
        let mut slot = [0u8; 8];
        let slot_len = (GetEnvironmentVariableA(b"SOTOS_SLOT\0".as_ptr(), slot.as_mut_ptr(), 8) as usize).min(7);
        (&mut (*addr_of_mut!(SLOT)))[..slot_len].copy_from_slice(&slot[..slot_len]);
        SLOT_LEN = slot_len;
        let mut missing = [0u8; 4];
        if GetEnvironmentVariableA(b"NO_EXISTE\0".as_ptr(), missing.as_mut_ptr(), 4) != 0 || GetLastError() != 203 {
            fail(b"httpd: el entorno contesta una variable que no existe\r\n", 2);
        }
        let mut ticks = [0i64; 2];
        QueryPerformanceCounter(&mut ticks[0]);
        QueryPerformanceCounter(&mut ticks[1]);
        if ticks[1] <= ticks[0] {
            fail(b"httpd: el contador no avanza\r\n", 2);
        }
        let input = HeapAlloc(GetProcessHeap(), 8, IN_MAX) as *mut u8;
        if input.is_null() {
            fail(b"httpd: sin memoria\r\n", GetLastError());
        }
        let listener = socket(2, 1, 6);
        let address: [u8; 16] = [2, 0, (port >> 8) as u8, port as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        if listener == INVALID || bind(listener, address.as_ptr(), 16) != 0 || listen(listener, 4) != 0 {
            fail(b"httpd: no pude escuchar\r\n", WSAGetLastError() as u32);
        }
        let mut bound = [0u8; 16];
        let mut bound_len = 16i32;
        if getsockname(listener, bound.as_mut_ptr(), &mut bound_len) != 0 {
            fail(b"httpd: getsockname fallo\r\n", WSAGetLastError() as u32);
        }
        // Una sola línea: es lo que se ve en `slot 6 status`.
        let mut banner = Out::new();
        banner.put(b"httpd.exe ");
        banner.put(name);
        banner.put(b" pidio :");
        banner.number(port as u32);
        banner.put(b" escucha :");
        banner.number(((bound[2] as u32) << 8) | bound[3] as u32);
        banner.put(b" slot=");
        banner.put(&slot[..slot_len.min(8)]);
        banner.put(b"\r\n");
        say(&banner.bytes[..banner.len]);
        let input = core::slice::from_raw_parts_mut(input, IN_MAX);
        loop {
            let s = accept(listener, null_mut(), null_mut());
            if s == INVALID {
                fail(b"httpd: accept fallo\r\n", WSAGetLastError() as u32);
            }
            serve(s, input);
            shutdown(s, 2);
            closesocket(s);
        }
    }
}
