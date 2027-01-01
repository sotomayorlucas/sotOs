/* SPDX-License-Identifier: MIT
 * dave_slot · servidor de API de Windows para un slot (sotBox). Hermano de LucAs.
 *
 * El programa confinado es un ejecutable de consola PE32+ ARM64. Corre en el PD
 * hijo, `sotbox_4`, sin capacidades propias. El cargador (pe_image.c) apunta cada
 * función que importa a un trampolín que hace una llamada que seL4 no reconoce;
 * la falta llega acá, y este PD hace lo que haría esa función o contesta un error.
 *
 * Qué es y qué no. Atiende las 20 funciones de dave_api.h, de kernel32 y de
 * ws2_32, y ninguna más: alcanza para un servicio de consola que habla por red.
 * No es Windows ni aspira a serlo: no hay hilos, archivos, registro, ventanas,
 * DLL propias, excepciones estructuradas ni TEB. Un programa que importe otra
 * cosa no se carga. Lo que dAVE hace de menos se ve ahí, y no a mitad de camino.
 *
 * La red es la de cualquier slot: `accept` entrega conexiones que Mercury ya
 * aceptó, `recv`, el contenido de cápsulas verificadas, y lo que sale por `send`
 * va crudo al gate, que decide si es una respuesta válida. `bind` no elige nada.
 *
 * Una llamada solo vale desde un trampolín. Si el programa hace un `svc` propio,
 * se lo detiene: no hay llamada al sistema de Windows que atender ahí, y un
 * número puesto por él podría ser uno de seL4. Eso último no lo impide este PD,
 * que se entera solo si seL4 no lo reconoce: es la misma situación que P-01, con
 * las mismas capacidades mínimas de un PD hijo.
 *
 * Límites: un proceso, un hilo; sockets siempre bloqueantes; `Sleep` vuelve
 * enseguida y `GetTickCount64` cuenta llamadas, porque el slot no tiene reloj;
 * `HeapFree` solo devuelve el último bloque.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ctl.h>
#include "layout.h"
#include "dave_api.h"
#include "image_intake.h"
#include "pe_image.h"
#include "slot_link.h"
#include "win_cpu.h"
#include "gate_slot4_pk.h"
#define MC_LINK_NAMED_ONLY       /* MC_LINK_PUBLIC es la del enlace con el gate, y no esta */
#include "images_pk.h"
#include "modbus_tcp_request.h"

#define CH_GATE 1
#define CH_ORCH 3
#define CHILD 0
#define NODE_NAME "sotos/slot/4"
#define PEER_NAME "sotos/pd/mercury_gate"

/* setvar_vaddr en el SDF */
uintptr_t guest_vaddr, gate_vaddr, ctl_vaddr;
extern const uint8_t guest_image[], guest_image_end[];

/* ------------------------------------------------------------------ */
/* Estado                                                              */
/* ------------------------------------------------------------------ */

typedef enum { WAIT_NONE, WAIT_ACCEPT, WAIT_RECV } wait_t;
typedef enum { HANDLE_FREE, HANDLE_SOCKET, HANDLE_LISTENER, HANDLE_CONN } handle_kind_t;
typedef struct handle {
    handle_kind_t kind;
    slot_conn_name_t conn;
} handle_t;

#define HANDLES 16u
#define SOCKET_BASE 0x100u              /* un SOCKET es SOCKET_BASE + 4 * lugar: ni 0 ni INVALID_SOCKET */
#define CONSOLE_LINE 80u

/* Códigos de error de Windows (winerror.h, winsock2.h) de lo que acá puede fallar. */
enum { ERROR_INVALID_HANDLE = 6, ERROR_NOACCESS = 998, WSAEFAULT = 10014, WSAEINVAL = 10022, WSAEMFILE = 10024,
       WSAENOTSOCK = 10038, WSAEAFNOSUPPORT = 10047, WSAENOBUFS = 10055, WSAECONNRESET = 10054 };
#define SOCKET_ERROR 0xffffffffull
#define INVALID_SOCKET (~0ull)
#define STDOUT_HANDLE 7u
#define PROCESS_HEAP 0x10u

static uint16_t state = SOT_SLOT_STOPPED;     /* SOT_SLOT_* de sot/ctl.h */
static int exit_code;
static pe_mem_t mem;
static pe_start_t image;
static image_intake_t loaded;      /* el ejecutable que se cargo desde sotDB, si hay uno (sot/image.h) */
static uint32_t image_version;     /* del que corre: 0, el que trae el sistema */
static uint64_t heap_now, last_block;
static uint32_t last_error;             /* GetLastError y WSAGetLastError son lo mismo en Windows */
static handle_t handles[HANDLES];
static wait_t waiting;
static seL4_UserContext regs;           /* los del hijo en la llamada en curso */
static slot_link_t link;
static sot_duplex_t ctl;
static uint64_t n_calls, n_ticks;
static char console[CONSOLE_LINE];      /* la última línea que escribió el programa */
static uint32_t console_len;
static char missing[PE_MISSING_MAX];
static pe_status_t load_status;
static const char *stopped_by = "";

static void control_announce(void);

/* ------------------------------------------------------------------ */
/* El hilo del programa                                                */
/* ------------------------------------------------------------------ */

#define CHILD_TCB (BASE_TCB_CAP + CHILD)
#define REG_COUNT (sizeof(seL4_UserContext) / sizeof(seL4_Word))

static void child_resume(void)
{
    seL4_TCB_WriteRegisters(CHILD_TCB, true, 0, REG_COUNT, &regs);
}

/* Todas las funciones de abajo devuelven true si terminaron (y dejaron el resultado) o false
 * si el programa queda bloqueado hasta que llegue algo de Mercury. */
static bool ret(uint64_t v)
{
    win_set_result(&regs, v);
    return true;
}

static bool fail(uint64_t v, uint32_t error)
{
    last_error = error;
    return ret(v);
}

/* ------------------------------------------------------------------ */
/* kernel32                                                            */
/* ------------------------------------------------------------------ */

static void process_ended(uint16_t how, const char *why)
{
    state = how;
    stopped_by = why;
    waiting = WAIT_NONE;
    slot_link_close_all(&link);
    control_announce();
}

/* La consola es una línea en `slot 4 status`: el slot no tiene ventana. */
static void console_write(const uint8_t *text, uint32_t len)
{
    static bool line_ended = true;
    for (uint32_t i = 0; i < len; i++) {
        if (text[i] == '\n') {
            line_ended = true;
            continue;
        }
        if (line_ended) {
            console_len = 0;
            line_ended = false;
        }
        if (text[i] >= ' ' && text[i] < 0x7f && console_len < CONSOLE_LINE) {
            console[console_len++] = (char)text[i];
        }
    }
}

static bool do_WriteFile(void)
{
    uint64_t len = win_arg(&regs, 2) & 0xffffffffu, written_at = win_arg(&regs, 3);
    const uint8_t *text = pe_ptr(&mem, win_arg(&regs, 1), len);
    uint32_t *written = pe_ptr(&mem, written_at, 4);
    if (win_arg(&regs, 0) != STDOUT_HANDLE) return fail(0, ERROR_INVALID_HANDLE);
    if (!text || (written_at && (!written || (written_at & 3)))) return fail(0, ERROR_NOACCESS);
    console_write(text, (uint32_t)len);
    if (written_at) *written = (uint32_t)len;
    return ret(1);
}

static bool do_HeapAlloc(void)
{
    uint64_t bytes = (win_arg(&regs, 2) + 15) & ~15ull;
    if (win_arg(&regs, 0) != PROCESS_HEAP || bytes < win_arg(&regs, 2) || bytes > image.heap_end - heap_now) return ret(0);
    last_block = heap_now;
    heap_now += bytes ? bytes : 16;
    memset(pe_ptr(&mem, last_block, heap_now - last_block), 0, heap_now - last_block);
    return ret(last_block);
}

static bool do_HeapFree(void)
{
    if (win_arg(&regs, 2) == last_block && last_block) {
        heap_now = last_block;
        last_block = 0;
    }
    return ret(1);
}

static bool do_GetStdHandle(void)
{
    uint32_t which = (uint32_t)win_arg(&regs, 0);
    return which == 0xfffffff5u || which == 0xfffffff4u ? ret(STDOUT_HANDLE) : fail(INVALID_SOCKET, ERROR_INVALID_HANDLE);
}

static bool do_ExitProcess(void)
{
    exit_code = (int)win_arg(&regs, 0);
    process_ended(SOT_SLOT_EXITED, "ExitProcess");
    return false;
}

static bool do_GetLastError(void) { return ret(last_error); }
static bool do_GetProcessHeap(void) { return ret(PROCESS_HEAP); }
static bool do_Sleep(void) { return ret(0); }
static bool do_GetTickCount64(void) { return ret(++n_ticks); }

/* ------------------------------------------------------------------ */
/* ws2_32                                                              */
/* ------------------------------------------------------------------ */

static handle_t *handle_of(uint64_t socket)
{
    if (socket < SOCKET_BASE || (socket & 3) || (socket - SOCKET_BASE) / 4 >= HANDLES) return NULL;
    handle_t *h = &handles[(socket - SOCKET_BASE) / 4];
    return h->kind == HANDLE_FREE ? NULL : h;
}

static uint64_t handle_new(handle_kind_t kind, slot_conn_name_t conn)
{
    for (uint32_t i = 0; i < HANDLES; i++) {
        if (handles[i].kind != HANDLE_FREE) continue;
        handles[i] = (handle_t){ kind, conn };
        return SOCKET_BASE + 4 * i;
    }
    return INVALID_SOCKET;
}

static bool do_WSAStartup(void)
{
    uint8_t *data = pe_ptr(&mem, win_arg(&regs, 1), 408);
    if (!data) return ret(WSAEFAULT);
    memset(data, 0, 408);
    data[0] = data[2] = 2;                              /* wVersion y wHighVersion: 2.2 */
    data[1] = data[3] = 2;
    return ret(0);
}

static bool do_socket(void)
{
    if (win_arg(&regs, 0) != 2 || win_arg(&regs, 1) != 1) return fail(INVALID_SOCKET, WSAEAFNOSUPPORT);     /* AF_INET, SOCK_STREAM */
    uint64_t s = handle_new(HANDLE_SOCKET, (slot_conn_name_t){ 0 });
    return s == INVALID_SOCKET ? fail(s, WSAEMFILE) : ret(s);
}

static bool do_listen(void)
{
    handle_t *h = handle_of(win_arg(&regs, 0));
    if (!h) return fail(SOCKET_ERROR, WSAENOTSOCK);
    if (h->kind == HANDLE_CONN) return fail(SOCKET_ERROR, WSAEINVAL);
    h->kind = HANDLE_LISTENER;
    return ret(0);
}

static bool do_accept(void)
{
    handle_t *h = handle_of(win_arg(&regs, 0));
    slot_conn_name_t conn;
    if (!h || h->kind != HANDLE_LISTENER) return fail(INVALID_SOCKET, h ? WSAEINVAL : WSAENOTSOCK);
    if (!slot_link_accept(&link, &conn)) {
        waiting = WAIT_ACCEPT;
        return false;
    }
    uint64_t s = handle_new(HANDLE_CONN, conn);
    if (s == INVALID_SOCKET) {
        slot_link_close(&link, conn);
        return fail(s, WSAEMFILE);
    }
    return ret(s);                                      /* la dirección del cliente no se informa: no se sabe */
}

static bool do_recv(void)
{
    handle_t *h = handle_of(win_arg(&regs, 0));
    uint32_t len = (uint32_t)win_arg(&regs, 2), got;
    uint8_t *dst = pe_ptr(&mem, win_arg(&regs, 1), len);
    if (!h || h->kind != HANDLE_CONN) return fail(SOCKET_ERROR, WSAENOTSOCK);
    if (!dst || len > 0x7fffffffu) return fail(SOCKET_ERROR, WSAEFAULT);
    if (slot_link_read(&link, h->conn, dst, len, &got) == SLOT_READ_WAIT) {
        waiting = WAIT_RECV;
        return false;
    }
    return ret(got);                                    /* 0: el otro lado cerró */
}

static bool do_send(void)
{
    handle_t *h = handle_of(win_arg(&regs, 0));
    uint32_t len = (uint32_t)win_arg(&regs, 2);
    const uint8_t *src = pe_ptr(&mem, win_arg(&regs, 1), len);
    if (!h || h->kind != HANDLE_CONN) return fail(SOCKET_ERROR, WSAENOTSOCK);
    if (!src || len > 0x7fffffffu) return fail(SOCKET_ERROR, WSAEFAULT);
    int sent = slot_link_write(&link, h->conn, src, len);
    return sent < 0 ? fail(SOCKET_ERROR, WSAECONNRESET) : sent == 0 && len ? fail(SOCKET_ERROR, WSAENOBUFS) : ret((uint64_t)sent);
}

static bool do_closesocket(void)
{
    handle_t *h = handle_of(win_arg(&regs, 0));
    if (!h) return fail(SOCKET_ERROR, WSAENOTSOCK);
    if (h->kind == HANDLE_CONN) slot_link_close(&link, h->conn);
    h->kind = HANDLE_FREE;
    return ret(0);
}

/* `bind` y `setsockopt` se aceptan y no hacen nada: el puerto lo fija el SDF. */
static bool on_socket(void)
{
    return handle_of(win_arg(&regs, 0)) ? ret(0) : fail(SOCKET_ERROR, WSAENOTSOCK);
}

static bool do_bind(void) { return on_socket(); }
static bool do_setsockopt(void) { return on_socket(); }
static bool do_WSACleanup(void) { return ret(0); }
static bool do_WSAGetLastError(void) { return ret(last_error); }

/* La tabla que lee tests/check_dave_imports.py: una entrada por función de dave_api.h, en su orden. */
typedef struct dave_call {
    const char *name;
    bool (*serve)(void);
} dave_call_t;
const dave_call_t dave_calls[DAVE_API_COUNT] = {
#define X(lib, name) { #lib "!" #name, do_##name },
    DAVE_API_LIST(X)
#undef X
};

/* ------------------------------------------------------------------ */
/* Una llamada                                                         */
/* ------------------------------------------------------------------ */

/* ¿El hilo está en el `svc` de un trampolín, o en la instrucción siguiente? De qué función,
 * lo dice el lugar: el número del registro se compara con él, no se le cree. */
static int trampoline_of_call(void)
{
    uint64_t off = win_pc(&regs) - image.trampolines;
    if (off >= DAVE_API_COUNT * PE_TRAMPOLINE_BYTES) return -1;
    uint32_t n = (uint32_t)(off / PE_TRAMPOLINE_BYTES), at = (uint32_t)(off % PE_TRAMPOLINE_BYTES);
    if ((at != 8 && at != 12) || win_call_number(&regs) != n) return -1;
    regs.pc = image.trampolines + n * PE_TRAMPOLINE_BYTES + 12;     /* al volver sigue el `ret` */
    return (int)n;
}

static void dispatch(int n)
{
    waiting = WAIT_NONE;
    if (dave_calls[n].serve()) child_resume();
}

/* Llegó algo de Mercury: si el programa estaba bloqueado, se reintenta la misma llamada. */
static void retry_blocked_call(void)
{
    if (state == SOT_SLOT_RUNNING && waiting != WAIT_NONE) dispatch((int)win_call_number(&regs));
}

/* ------------------------------------------------------------------ */
/* Ciclo de vida                                                       */
/* ------------------------------------------------------------------ */

static bool slot_start(void)
{
    slot_link_close_all(&link);
    memset(handles, 0, sizeof handles);
    waiting = WAIT_NONE;
    n_calls = n_ticks = 0;
    last_error = 0;
    console_len = 0;
    stopped_by = "";
    size_t len;
    const uint8_t *exe = image_ready(&loaded, &len, &image_version);
    if (!exe) {
        exe = guest_image;
        len = (size_t)(guest_image_end - guest_image);
        image_version = 0;
    }
    load_status = pe_load(&mem, exe, len, &image, missing);
    if (load_status != PE_OK) {
        state = SOT_SLOT_STOPPED;
        sddf_dprintf("dave: el ejecutable no se carga (motivo %d) %s\n", load_status, missing);
        return false;
    }
    heap_now = image.heap;
    last_block = 0;
    state = SOT_SLOT_RUNNING;
    win_set_entry(&regs, image.entry, image.sp);
    child_resume();
    return true;
}

static void slot_stop(void)
{
    if (state == SOT_SLOT_RUNNING) microkit_pd_stop(CHILD);
    slot_link_close_all(&link);
    waiting = WAIT_NONE;
    state = SOT_SLOT_STOPPED;
    stopped_by = "el operador";
}

/* ------------------------------------------------------------------ */
/* Plano de control (sotsh_orch)                                       */
/* ------------------------------------------------------------------ */

static sot_ctl_resp_t resp;

static void say(const char *s)
{
    while (*s && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = *s++;
    }
}

static void say_u(uint64_t v)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = digits[--n];
    }
}

static void say_status(void)
{
    static const char *const names[] = { "detenido", "corriendo", "termino", "FALTA" };
    say("slot4 [dAVE] ");
    say(names[state]);
    if (state == SOT_SLOT_EXITED) {
        say(" con codigo ");
        say_u((uint64_t)exit_code);
    }
    if (*stopped_by) {
        say(" (");
        say(stopped_by);
        say(")");
    }
    if (state == SOT_SLOT_RUNNING && waiting != WAIT_NONE) say(" (bloqueado esperando a Mercury)");
    if (load_status != PE_OK) {
        say("\nel ejecutable no se carga: motivo ");
        say_u(load_status);
        say(" ");
        say(missing);
    }
    if (image_version) {
        say("\nimagen de sotDB, version ");
        say_u(image_version);
    }
    say("\nfunciones de Windows atendidas: ");
    say_u(DAVE_API_COUNT);
    say(" (lista congelada) | llamadas ");
    say_u(n_calls);
    say("\ncapsulas verificadas ");
    say_u(link.n_ok);
    say(" | rechazadas ");
    say_u(link.n_bad);
    say(" | huerfanas ");
    say_u(link.n_orphan);
    say("\nconsola: ");
    for (uint32_t i = 0; i < console_len && resp.len < SOT_CTL_TEXT_MAX; i++) {
        resp.text[resp.len++] = console[i];
    }
}

static void control_announce(void)
{
    resp = (sot_ctl_resp_t){ .op = SOT_CTL_EVENT, .status = (uint16_t)state };
    say(state == SOT_SLOT_FAULTED ? "el programa falto" : "el programa termino");
    sot_ring_put_rec(&ctl.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
    microkit_notify(CH_ORCH);
}

static void control_start(void)
{
    if (state == SOT_SLOT_RUNNING) microkit_pd_stop(CHILD);
    if (slot_start()) {
        say("slot4 iniciado");
        return;
    }
    resp.status = SOT_CTL_EINVAL;
    say("el ejecutable no se pudo cargar");
}

/* Un trozo de una imagen, o el pedido de olvidar la que hay. Hasta que la imagen entera
 * verifica, el programa que corre no se toca. */
static void control_image(uint32_t at, uint32_t total, const uint8_t *chunk, uint32_t len)
{
    if (total == 0) {
        image_forget(&loaded);
        say("slot4 vuelve a la imagen del sistema: ");
        control_start();
        return;
    }
    image_status_t status = image_receive(&loaded, at, total, chunk, len);
    if (status == IMAGE_MORE) return;
    if (status == IMAGE_OK) {
        say("firma y SHA-256 verificados: ");
        control_start();
        say(", version ");
        say_u(image_version);
        sddf_dprintf("slot4: imagen de sotDB version %u, firma y SHA-256 verificados\n", image_version);
        return;
    }
    resp.status = SOT_CTL_EINVAL;
    say(image_why(status));
    sddf_dprintf("slot4: imagen de sotDB rechazada: %s\n", image_why(status));
}

static void control_receive(void)
{
    static struct { sot_ctl_req_t head; uint8_t extra[SOT_IMAGE_CHUNK]; } rec;
    int n;
    while ((n = sot_ring_get_rec(&ctl.rx, &rec, sizeof rec)) != 0) {
        const sot_ctl_req_t q = rec.head;
        if (n < (int)sizeof q || (n != (int)sizeof q && q.op != SOT_CTL_SLOT_IMAGE)) continue;
        resp.op = q.op;
        resp.seq = q.seq;
        resp.status = SOT_CTL_OK;
        resp.len = 0;
        switch (q.op) {
        case SOT_CTL_PING:
            say("dAVE de slot4 vivo");
            break;
        case SOT_CTL_STATUS:
            say_status();
            break;
        case SOT_CTL_SLOT_STOP:
            slot_stop();
            say("slot4 detenido");
            break;
        case SOT_CTL_SLOT_START:
            control_start();
            break;
        case SOT_CTL_SLOT_IMAGE:
            control_image(q.arg[0], q.arg[1], rec.extra, (uint32_t)n - (uint32_t)sizeof q);
            break;
        default:
            resp.status = SOT_CTL_ENOSYS;
            say("operacion no soportada por el slot");
        }
        sot_ring_put_rec(&ctl.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
        microkit_notify(CH_ORCH);
    }
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

static void flush_notifications(void)
{
    if (!link.dirty) return;
    link.dirty = false;
    microkit_notify(CH_GATE);
}

void init(void)
{
    mem = (pe_mem_t){ (uint8_t *)guest_vaddr, L_GUEST_BASE, L_SLOT4_GUEST_SIZE };
    sot_duplex_open(&ctl, (void *)ctl_vaddr, L_CTL_RING, 1);
    image_init(&loaded, 4, mc_images_public);
    slot_link_init(&link, (void *)gate_vaddr, L_STREAM_RING, NODE_NAME, PEER_NAME, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, MC_LINK_PUBLIC);
    slot_start();
    flush_notifications();
}

void notified(microkit_channel ch)
{
    if (ch == CH_GATE) {
        slot_link_receive(&link);
        retry_blocked_call();
    } else if (ch == CH_ORCH) {
        control_receive();
    }
    flush_notifications();
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply)
{
    (void)child;
    (void)reply;
    if (state != SOT_SLOT_RUNNING || seL4_TCB_ReadRegisters(CHILD_TCB, false, 0, REG_COUNT, &regs) != seL4_NoError) return seL4_False;
    int n = microkit_msginfo_get_label(msginfo) == seL4_Fault_UnknownSyscall ? trampoline_of_call() : -1;
    if (n >= 0) {
        n_calls++;
        dispatch(n);
    } else {
        sddf_dprintf("dave: falta %lu del programa, pc=0x%lx\n", (unsigned long)microkit_msginfo_get_label(msginfo), win_pc(&regs));
        process_ended(SOT_SLOT_FAULTED, "acceso invalido, instruccion ilegal o llamada directa al sistema");
    }
    flush_notifications();
    return seL4_False;      /* nunca se contesta la falta: el hilo se reanuda escribiéndole los registros */
}
