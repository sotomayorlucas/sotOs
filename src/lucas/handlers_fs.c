/*
 * sotOs · LUCAS · fs handlers · lucas_sys_write, lucas_sys_read.
 *
 * L1 only handles fd in {1, 2} for write (stdout/stderr → serial)
 * and fd == 0 for read (always returns 0 / EOF). No real fd table yet.
 *
 * NOTE: sel4utils_copy_from_vspace does not exist in this version of
 * seL4_libs. We use the manual fallback (Option B):
 *   1. vspace_get_cap(&st->client_vspace_abs, page_vaddr) → frame cap
 *   2. sel4utils_dup_and_map(vka, parent_vspace, cap, seL4_PageBits) → local ptr
 *   3. memcpy the relevant bytes
 *   4. sel4utils_unmap_dup to release the temporary mapping
 *
 * This is done one 4 KiB page at a time, spanning the exact byte range
 * [buf_vaddr, buf_vaddr + count).
 */

#include <stddef.h>   /* offsetof · the dirent64 header size the transcoder walks */
#include <persona/sentinel.h>
#include <persona/persona.h>
#include <sotos/pidrand.h>   /* sotos_pid_display · the randomized pid a guest sees */
#include <orch/sotbox.h>     /* SOTBOX_MAX_SLOTS / sotbox_get_slot · F_SETOWN's ESRCH */
#include <lucas/park.h>
#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/tty_termios.h>   /* tty por terminal · disciplina de linea */
#include <lucas/procd_view.h>    /* pgid de cada caja · ^C al grupo en primer plano */
#include <lucas/vfs.h>
#include <lucas/syscalls.h>
#include <lucas/anomaly.h>
#include <lucas/fs_trace.h>
#include <lucas/unveil.h>
#include <lucas/truth.h>
#include <lucas/symlink_table.h>
#include <lucas/reclock_table.h>
#include <lucas/persona_session.h>  /* 2nd-persona arc · persona-aware libc hide */
#include <lucas/clock.h>
#include <lucas/apk_ioc.h>         /* apk_is_db_install_path · PACKAGE_INSTALL IOC */

/* Sentinel for "this path was not handled by a helper" (symlink + proc-fd
 * fast-paths · INT64_MIN can't collide with a byte count or a -errno). */
#ifndef LUCAS_NOT_FDLINK
#define LUCAS_NOT_FDLINK INT64_MIN
#endif
#include <orch/pipe.h>
#include <orch/proto.h>
#include <orch/anomaly_log.h>
#include <orch/sotbox.h>
#include <sotos/random.h>
#include <sotos/path_matcher.h>
#include <sotos/audit_ipc.h>
#include <sotfs/wal_ipc.h>
#include <sotguard/event.h>
#include <sottrace/trace.h>    /* trace_emit_persistence · operator monitor */
#include <sotnet/bytepipe.h>   /* SSH canary shell · SHELL_IN/OUT bytepipes */
#include <orch/console_fb.h>
#include <orch/virtio_input.h>
#include <orch/virtio_mouse.h>

/* Linux open() access-mode mask · O_RDONLY=0, O_WRONLY=1, O_RDWR=2.
 * Used by the unveil gate to map open flags to UNVEIL_R/W perms. */
#define LUCAS_O_ACCMODE  0x3
#define LUCAS_EACCES_VAL 13

#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <sel4utils/process.h>   /* SEL4UTILS_PD_SLOT · round-10 anomaly raw read */
#include <vspace/vspace.h>
#include <sel4/sel4.h>
#include <orch/cap_invariants.h>   /* espejo de formal/tla/CSpaceLifecycle.tla */
#include <stdio.h>
#include <string.h>

/* OBSD- OMALLOC · bounded-array alignment asserts (defense-in-depth).
 * Verify the fd table fits the assumptions of the zero-on-release path:
 * its byte size is a multiple of 8 so memset is well-defined, and it has
 * the bounded element count we expect.  Fails the build loudly if the
 * struct layout ever changes underneath us. */
_Static_assert((sizeof(((lucas_state_t *)0)->fds) % 8) == 0,
               "OBSD-: fd table size must be 8-byte aligned");
_Static_assert((sizeof(((lucas_state_t *)0)->fds) /
                 sizeof(((lucas_state_t *)0)->fds[0])) == LUCAS_MAX_FDS,
               "OBSD-: fd table must have LUCAS_MAX_FDS slots");

/* L8: global pointer to the sotBox currently executing a VFS read.
 * Set by lucas_sys_read before calling the backend op so static_vfs
 * can attribute canary access to the correct sotBox state. */
lucas_state_t *g_current_caller_st = NULL;

void lucas_set_current_caller(lucas_state_t *st) { g_current_caller_st = st; }
lucas_state_t *lucas_get_current_caller(void)    { return g_current_caller_st; }

/* Forward declarations for helpers defined later in this file. */
int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                          const void *src_buf, size_t size);

/* Output one byte to the serial console. seL4 debug build provides
 * seL4_DebugPutChar. */
static void serial_putc(char c)
{
#ifdef CONFIG_PRINTING
    seL4_DebugPutChar(c);
#else
    (void)c;
#endif
    console_fb_putc(c);      /* mirror to the on-screen console (no-op if headless) */
}

/* Interactive console RX · poll one byte from the UART (0x3F8) via orch's
 * IO_Port cap.  Returns 0..255, or -1 if none. Mirrors sotshell serial_getchar
 * (LSR 0x3FD bit0 → data 0x3F8). LUCAS handlers run in orch's CSpace, so the
 * cap is directly usable. */
extern seL4_CPtr orch_io_cap_for_port(uint16_t port);   /* src/orch/sotbox_table.c */
static int lucas_console_getbyte(void)
{
    int kb = kbd_getbyte();
    if (kb >= 0) return kb;
    /* §5a · one cap per register. They are separate caps now precisely so that
     * holding the status register does not imply holding the data register. */
    seL4_CPtr lsr_cap  = orch_io_cap_for_port(0x3FD);
    seL4_CPtr data_cap = orch_io_cap_for_port(0x3F8);
    if (lsr_cap == 0 || data_cap == 0) return -1;
    seL4_X86_IOPort_In8_t lsr = seL4_X86_IOPort_In8(lsr_cap, 0x3FD);
    if (lsr.error || !(lsr.result & 0x01)) return -1;
    seL4_X86_IOPort_In8_t data = seL4_X86_IOPort_In8(data_cap, 0x3F8);
    return data.error ? -1 : (int)data.result;
}

/* Non-consuming readiness check: 1 if the UART has a byte waiting (LSR bit0),
 * else 0.  Used by poll/select on stdin so an interactive shell's blocking
 * poll(stdin,-1) returns once the operator types — without draining the byte
 * (the subsequent read() consumes it via lucas_console_getbyte). */
static void tty_take_signals(int ti);
int lucas_console_data_ready(void)
{
    if (kbd_ready()) {
        tty_take_signals(0);           /* un ^C no es un dato legible */
        if (kbd_ready()) return 1;
    }
    mouse_poll();   /* drain tablet events + redraw cursor; does not affect stdin */
    seL4_CPtr lsr_cap = orch_io_cap_for_port(0x3FD);
    if (lsr_cap == 0) return 0;
    seL4_X86_IOPort_In8_t lsr = seL4_X86_IOPort_In8(lsr_cap, 0x3FD);
    return (!lsr.error && (lsr.result & 0x01)) ? 1 : 0;
}

/* Copy a NUL-terminated C string from client_vaddr in the client's
 * vspace into the local `buf` (size `buf_size`).  Returns the string
 * length on success, or -1 on EFAULT.  Walks page-by-page to support
 * paths spanning page boundaries. */
int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 char *buf, size_t buf_size) {
    if (buf_size == 0) return -1;
    size_t out = 0;
    while (out < buf_size - 1) {
        uintptr_t addr = client_vaddr + out;
        uintptr_t page_base = addr & ~0xFFFUL;
        size_t   off_in_page = (size_t)(addr - page_base);
        size_t   in_page_remaining = 4096 - off_in_page;
        if (in_page_remaining > buf_size - 1 - out) {
            in_page_remaining = buf_size - 1 - out;
        }

        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame) {
            printf("[lucas] copy_cstr: no frame at 0x%lx\n",
                   (unsigned long)page_base);
            return -1;
        }
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame, seL4_PageBits);
        if (!local) return -1;
        const char *src = (const char *)local + off_in_page;
        for (size_t i = 0; i < in_page_remaining; ++i) {
            char c = src[i];
            buf[out++] = c;
            if (c == '\0') {
                sel4utils_unmap_dup(st->vka, st->parent_vspace,
                                    local, seL4_PageBits);
                return (int)(out - 1);
            }
        }
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    }
    buf[buf_size - 1] = '\0';
    return (int)(buf_size - 1);
}

/* Emit a NUL-terminated string DIRECTLY to the console (byte-by-byte via
 * serial_putc · seL4_DebugPutChar). */
static void serial_puts(const char *s) { while (*s) { serial_putc(*s); ++s; } }

/* C2 #3 (v2) · flush one complete guest stdout/stderr line with a per-sotbox
 * "│guest:<pid>│ " prefix.  CRITICAL: the ENTIRE line (prefix + content + \n)
 * is emitted via serial_putc (DIRECT), never printf.  printf in this build is
 * line-buffered (flushes on \n); mixing a no-newline printf prefix with
 * serial_putc'd content left the prefix in printf's buffer to be prepended to
 * the next [subsystem] line — exactly the mis-attribution that sank the
 * v0.39.0 attempt.  serial_putc-only keeps prefix+content ordered + atomic.
 * Non-static: lucas_sys_exit_group flushes any trailing partial line at exit. */
void lucas_guest_line_flush(lucas_state_t *st) {
    if (st == NULL || st->guest_line_len == 0) return;
    /* En la pantalla del operador la linea se recorta al ancho (con '>' al
     * borde) en vez de partirse: la salida de gtest del acto 4 ocupaba tres
     * renglones por linea.  El serial la sigue llevando entera. */
    console_fb_set_clip(1);
    serial_puts("\xe2\x94\x82guest:");          /* "│guest:" (UTF-8) */
    int v = st->synthetic_pid;
    if (v <= 0) {
        serial_putc('0');
    } else {
        char d[12]; int n = 0;
        while (v > 0 && n < 12) { d[n++] = (char)('0' + (v % 10)); v /= 10; }
        while (n > 0) serial_putc(d[--n]);
    }
    serial_puts("\xe2\x94\x82 ");                /* "│ " (UTF-8 + space) */
    for (uint16_t k = 0; k < st->guest_line_len; ++k) serial_putc(st->guest_line[k]);
    serial_putc('\n');
    console_fb_set_clip(0);
    st->guest_line_len = 0;
}

/* Serial write helper: emit bytes from local buffer to the debug console. */
/* Emit ONE stdout/stderr byte for a sotbox, honouring its console routing.
 * Factored out of write_serial so sendfile(2) (kernel-side file→stdout copy)
 * can stream bytes through the exact same path: interactive boxes emit raw
 * (SSH canary shell → SHELL_OUT ring; serial demo → UART) while non-interactive
 * boxes accumulate into the per-sotbox guest-line buffer. */
/* ONLCR · a cooked terminal maps NL → CR-NL on output (c_oflag OPOST|ONLCR).  We
 * have no kernel line discipline, so without this the guest's bare '\n' leaves the
 * SSH client / serial console staircased (each line drops down but not back to
 * column 0).  Default ON (a fresh tty is cooked) until a program clears it via
 * TCSETS (raw mode · vim, busybox lineedit) — then we leave its output untouched. */
static int lucas_onlcr_on(const lucas_state_t *st) {
    if (st->no_onlcr) return 0;                        /* non-PTY exec · raw pipe, no CRLF */
    if (!st->tty_init) return 1;                       /* default cooked tty */
    return (st->cur_termios.c_oflag & 0x1u) /*OPOST*/ &&
           (st->cur_termios.c_oflag & 0x4u) /*ONLCR*/;
}
/* A box's SSH-shell stdout reaches the WIRE (SHELL_OUT → CHANNEL_DATA) only
 * while its OWN session is still live.  It used to ask whether the box was THE
 * live conn, against a single global — correct while only one session could
 * exist, and silently dropping every other session's stdout once they could.
 * An async heavy-arena spawn (apk/apt) whose exec session already closed
 * (SHELL_EOF) is still ORPHANED and still gated: its late output must not bleed
 * into another channel (the /proc/cpuinfo leak in t3-shell-recon).
 * Forensic capture (keyed by cow_session) still records it for the debrief. */
static int lucas_ssh_out_to_wire(lucas_state_t *st) {
    extern int orch_ssh_conn_live(uint16_t conn_id);
    return orch_ssh_conn_live((uint16_t)st->cow_session);
}

/* Coalescing de SHELL_OUT · el eco dejaba de ser un paquete por caracter.
 *
 * busybox lineedit hace su propio eco en modo raw: un write(1,&c,1) por tecla.
 * Cada write empujaba 1 byte al ring, y el pump de net-synth · que pide hasta
 * 1024 · le ganaba la carrera y encontraba justo ese byte. Medido en una
 * sesion del demo, con la sonda del pump:
 *
 *     pulls=118  de-1-byte=97  bytes=1604  max=1024
 *
 * 97 de 118 pulls devolvieron UN byte. En el cable eso eran 106 paquetes de
 * exactamente 90 bytes (66 de cabeceras + 24 de un CHANNEL_DATA de 1 byte
 * cifrado): un tamano identico repetido a cadencia fija, despues de que el
 * cliente mando la linea entera de una sola vez. Ningun sshd hace eso.
 *
 * Un sshd real no tiene que coalescer porque el eco no lo hace el: lo hace la
 * linea de disciplina del tty, DENTRO del write al pty maestro, y sshd lee
 * despues todo lo que se acumulo de una. Nosotros no tenemos line discipline,
 * asi que hay que reproducir su efecto: acumular y soltar cuando el que
 * escribe se va a quedar esperando entrada.
 *
 * El disparador es SEMANTICO, no un timer: se suelta cuando el read de consola
 * no encuentra nada (lucas_console_src_getbyte devolviendo -1). Un timer seria
 * cambiar una cadencia fija por otra.
 *
 * El buffer va por RANURA DE RING, no por sotbox: el shell y los hijos que
 * lanza comparten ring, y un buffer por sotbox les intercalaria la salida.
 */
#define LUCAS_SO_PEND_MAX 1024u
static uint8_t  g_so_pend     [BYTEPIPE_SHELL_SLOTS][LUCAS_SO_PEND_MAX];
static uint32_t g_so_pend_len [BYTEPIPE_SHELL_SLOTS];

/* SONDA · por que se suelta el buffer. El arreglo no movio la aguja
 * byte. Contesto en un arranque: idle=116/97. Se queda puesta porque es la
 * chequera del arreglo · si 'park' deja de dominar, el eco volvio a
 * partirse. 0=buffer-lleno 1=park 2=focus 4=fin-de-sesion */
uint32_t g_so_fl[BYTEPIPE_SHELL_SLOTS][5];
uint32_t g_so_fl1[BYTEPIPE_SHELL_SLOTS][5];   /* de esas, las de 1 byte */
int g_so_why = 0;
void lucas_shell_out_flush(int slot) {
    if (slot >= 0 && slot < (int)BYTEPIPE_SHELL_SLOTS && g_so_pend_len[slot] > 0) {
        g_so_fl[slot][g_so_why]++;
        if (g_so_pend_len[slot] == 1) g_so_fl1[slot][g_so_why]++;
    }
    if (slot < 0 || slot >= (int)BYTEPIPE_SHELL_SLOTS) return;
    if (g_so_pend_len[slot] == 0) return;
    bytepipe_push((bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(slot),
                  g_so_pend[slot], g_so_pend_len[slot]);
    g_so_pend_len[slot]  = 0;
}

static void lucas_shell_out_push(int slot, const uint8_t *b, uint32_t n) {
    if (slot < 0 || slot >= (int)BYTEPIPE_SHELL_SLOTS) return;
    while (n > 0) {
        uint32_t room = LUCAS_SO_PEND_MAX - g_so_pend_len[slot];
        uint32_t take = n < room ? n : room;
        memcpy(g_so_pend[slot] + g_so_pend_len[slot], b, take);
        g_so_pend_len[slot] += take;
        b += take; n -= take;
        if (g_so_pend_len[slot] == LUCAS_SO_PEND_MAX) { g_so_why = 0; lucas_shell_out_flush(slot); }
    }
}

/* Version publica del append · orch tambien escribe al SHELL_OUT del
 * atacante (el error de herramienta cuando falla un spawn del pool pesado),
 * y lo hacia con bytepipe_push directo, byte por byte. Con el coalescing
 * puesto eso no solo repetia el fingerprint: podia ADELANTARSE a lo que
 * estaba acumulado y salir fuera de orden. */
void lucas_shell_out_write(int slot, const uint8_t *b, uint32_t n) {
    lucas_shell_out_push(slot, b, n);
}

/* NO hay red de seguridad en la rama ociosa del fault loop.
 *
 * La hubo, con una regla de dos visitas que parecia bastante conservadora,
 * y fue justamente la que arruino el arreglo: la rama ociosa se visita
 * muchas veces entre dos syscalls del invitado, asi que el pendiente de 1
 * byte llegaba a la segunda visita sin cambios y se soltaba. Medido con la
 * sonda de motivos: idle=116/97 de 117 flushes · el 'seguro' hacia el 99%
 * del trabajo y reproducia exactamente el fingerprint que veniamos a sacar.
 *
 * Lo que queda sin cubrir es angosto: un HIJO que escribe poco y despues
 * tarda mientras el shell espera en wait4. Esos bytes salen cuando el hijo
 * termina y el shell se estaciona. Cambiar eso pide un disparador atado a
 * que el hijo se bloquee, no al reloj del fault loop. */

static void lucas_stdio_emit_byte(lucas_state_t *st, char c) {
    if (st->console_interactive) {
        /* Interactive sotbox (bbsh): emit each byte raw + unbuffered so
         * busybox's prompt ("/ # ", no trailing \n) and per-keystroke echo
         * appear immediately.  SSH canary shell (Phase B): when the console
         * source is the SSH ring, push the byte to SHELL_OUT (net-synth
         * encrypts it as CHANNEL_DATA) instead of the UART.  NL → CR-NL per
         * ONLCR so the line-based output (apk/apt/ls) isn't staircased. */
        if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING) {
            /* Block B · forensic capture · record the shell-output byte (the OUT
             * half of the session transcript) keyed by the SSH conn_id (== cow_session)
             * BEFORE the ONLCR \r injection, so the debrief sees the logical stream.
             * Invisible to the attacker (separate store, never on the wire). */
            extern void sottrace_capture_append(uint16_t, int, const uint8_t *, uint32_t);
            sottrace_capture_append((uint16_t)st->cow_session, SOTTRACE_DIR_OUT,
                                    (const uint8_t *)&c, 1);
            if (lucas_ssh_out_to_wire(st)) {   /* drop orphaned heavy-arena output */
                if (c == '\n' && lucas_onlcr_on(st)) {
                    uint8_t cr = '\r';
                    lucas_shell_out_push(st->ssh_ring_slot, &cr, 1);
                }
                lucas_shell_out_push(st->ssh_ring_slot, (const uint8_t *)&c, 1);
            }
        } else {
            if (c == '\n' && lucas_onlcr_on(st)) serial_putc('\r');
            serial_putc(c);
        }
        /* ANSI DSR detect: busybox lineedit emits ESC[6n; queue the
         * "\x1b[1;1R" reply for the next read(fd0) (lucas_console_src_getbyte). */
        switch (st->dsr_scan) {
            case 0: st->dsr_scan = (c == 0x1b) ? 1 : 0; break;
            case 1: st->dsr_scan = (c == '[')  ? 2 : (c == 0x1b ? 1 : 0); break;
            case 2: st->dsr_scan = (c == '6')  ? 3 : (c == 0x1b ? 1 : 0); break;
            /* NO rearmar si ya hay una respuesta en vuelo: `rep[6 - dsr_emit]`
             * asume una secuencia limpia de 6 bytes, asi que un segundo ESC[6n
             * llegado a mitad de camino reinicia el indice y deja bytes sueltos
             * en la cola de entrada.  Medido en una sesion real: el atacante
             * tipeo `pwd` (builtin) y recibio `sh: <ESC>pwd: not found` — un
             * comando valido corrompido por un escape que se colo adelante.
             * Corromper el input del atacante al azar delata mas que cualquier
             * incoherencia estatica. */
            case 3: if (c == 'n' && st->dsr_emit == 0) st->dsr_emit = 6;
                    st->dsr_scan = (c == 0x1b ? 1 : 0); break;
        }
        return;
    }
    if (c == '\n') {
        lucas_guest_line_flush(st);            /* emit the complete line */
    } else {
        if (st->guest_line_len >= (uint16_t)(sizeof(st->guest_line) - 1))
            lucas_guest_line_flush(st);        /* overflow · force a break */
        st->guest_line[st->guest_line_len++] = c;
    }
}

/* TUI · per-byte ANSI DSR (ESC[6n) detector, factored out of lucas_stdio_emit_byte
 * so the batched SHELL_OUT path can push a whole write() chunk in one bytepipe_push
 * while still arming the cursor-position reply. */
static void lucas_stdio_emit_dsr_scan(lucas_state_t *st, char c) {
    switch (st->dsr_scan) {
        case 0: st->dsr_scan = (c == 0x1b) ? 1 : 0; break;
        case 1: st->dsr_scan = (c == '[')  ? 2 : (c == 0x1b ? 1 : 0); break;
        case 2: st->dsr_scan = (c == '6')  ? 3 : (c == 0x1b ? 1 : 0); break;
        /* mismo motivo que arriba: no rearmar a mitad de una respuesta */
        case 3: if (c == 'n' && st->dsr_emit == 0) st->dsr_emit = 6;
                st->dsr_scan = (c == 0x1b ? 1 : 0); break;
    }
}

/* Emit an orch-side (kernel) NUL-terminated string to a sotbox's stdout via the
 * exact routing lucas_stdio_emit_byte uses (SSH ring / UART / guest-line buffer).
 * Used by the execve pip-deception facade to stream a synthetic install
 * transcript to the attacker's terminal without a real binary. */
void lucas_console_emit_kstr(lucas_state_t *st, const char *s) {
    if (!st || !s) return;
    for (; *s; ++s) lucas_stdio_emit_byte(st, *s);
}

static int64_t write_serial(lucas_state_t *st, uint64_t buf_vaddr, uint64_t count) {
    if (count == 0) return 0;
    const size_t page_sz = (size_t)1 << seL4_PageBits;
    size_t total_written = 0;
    while (total_written < (size_t)count) {
        uintptr_t cur_vaddr  = buf_vaddr + total_written;
        uintptr_t page_base  = cur_vaddr & ~(page_sz - 1);
        size_t    page_off   = cur_vaddr - page_base;
        size_t    remaining  = (size_t)count - total_written;
        size_t    this_chunk = remaining < (page_sz - page_off)
                               ? remaining : (page_sz - page_off);
        seL4_CPtr frame_cap = vspace_get_cap(&st->client_vspace_abs,
                                              (void *)page_base);
        if (frame_cap == seL4_CapNull) {
            ZF_LOGE("[lucas] sys_write: vspace_get_cap failed for vaddr 0x%lx",
                    (unsigned long)page_base);
            return -(int64_t)LX_EFAULT;
        }
        void *mapped = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                              frame_cap, seL4_PageBits);
        if (mapped == NULL) {
            ZF_LOGE("[lucas] sys_write: sel4utils_dup_and_map failed");
            return -(int64_t)LX_EFAULT;
        }
        const char *src = (const char *)mapped + page_off;
        if (st->console_interactive && st->console_src == LUCAS_CONSOLE_SRC_SSH_RING) {
            bytepipe_ring_t *out = (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(st->ssh_ring_slot);
            /* Orphaned heavy-arena output (cow_session != the live SSH conn) is
             * dropped from the wire so it cannot bleed into the next session. */
            if (lucas_ssh_out_to_wire(st)) {
                if (lucas_onlcr_on(st)) {
                    /* NL → CR-NL: push each NL-terminated run, then a literal "\r\n". */
                    size_t start = 0;
                    for (size_t i = 0; i < this_chunk; ++i) {
                        if (src[i] == '\n') {
                            if (i > start)
                                lucas_shell_out_push(st->ssh_ring_slot,
                                                     (const uint8_t *)(src + start), (uint32_t)(i - start));
                            lucas_shell_out_push(st->ssh_ring_slot, (const uint8_t *)"\r\n", 2);
                            start = i + 1;
                        }
                    }
                    if (this_chunk > start)
                        lucas_shell_out_push(st->ssh_ring_slot,
                                             (const uint8_t *)(src + start), (uint32_t)(this_chunk - start));
                } else {
                    lucas_shell_out_push(st->ssh_ring_slot, (const uint8_t *)src, (uint32_t)this_chunk);
                }
                (void)out;   /* el ring lo toca ahora lucas_shell_out_flush */
            }
            for (size_t i = 0; i < this_chunk; ++i) lucas_stdio_emit_dsr_scan(st, src[i]); /* DSR detect only */
        } else {
            for (size_t i = 0; i < this_chunk; ++i) lucas_stdio_emit_byte(st, src[i]);
        }
        sel4utils_unmap_dup(st->vka, st->parent_vspace, mapped, seL4_PageBits);
        total_written += this_chunk;
    }
    return (int64_t)total_written;
}

/* sendfile(2) · L-sendfile · real file→fd copy (replaces the importlib stub).
 *
 * busybox `cat FILE` (and other coreutils) copy a regular file to stdout with
 * sendfile(out_fd, in_fd, NULL, count) rather than a read()/write() loop — the
 * old stub returned 0 ("nothing sent"), so over the SSH canary shell the
 * attacker saw an empty `cat /etc/passwd`.  We now stream the bytes for real:
 * read from in_fd's VFS backend into a kernel bounce, then emit to out_fd via
 * the shared stdio path (STDIO → SHELL_OUT / UART) or the VFS backend write.
 *
 * in_fd must be a VFS-backed regular file (the only sendfile source we serve);
 * any other source returns 0 so CPython's importlib falls back to read+write
 * exactly as before.  *offset semantics: if offset_vaddr is non-NULL we copy
 * from that absolute offset and write the new offset back WITHOUT advancing the
 * fd cursor (Linux contract); otherwise we read from and advance in_fd's
 * cursor. */
/* ── copy_file_range(2) ──────────────────────────────────────────────────────
 *
 * Lo pide el `cp` de GNU coreutils.  Faltaba, y devolver -ENOSYS «funciona»
 * porque glibc cae a read/write — pero un kernel que dice ser 6.x y no tiene un
 * syscall que existe desde 4.5 se delata en un strace, que es de lo primero que
 * corre alguien que sospecha.  Y sobre todo: el userland tiene que ANDAR, no
 * apoyarse en que su libc tenga un plan B.
 *
 * Se apoya en la misma maquinaria que `sendfile`, con la diferencia que marca
 * el ABI: aca HAY desplazamiento de los dos lados, y cada uno es opcional.
 * Cuando el puntero es NULL se usa —y se avanza— el cursor del fd; cuando no lo
 * es, se lee de ahi, se copia desde esa posicion y se ESCRIBE de vuelta el
 * valor nuevo, sin tocar el cursor.  Confundir los dos casos es el defecto de
 * siempre —un campo con dos significados— y aqui lo dice el ABI en voz alta. */
int64_t lucas_sys_copy_file_range(lucas_state_t *st,
                                  uint64_t fd_in,  uint64_t off_in_vaddr,
                                  uint64_t fd_out, uint64_t off_out_vaddr,
                                  uint64_t len,    uint64_t flags)
{
    if (flags != 0) return -(int64_t)LX_EINVAL;   /* Linux: ningun flag definido */
    if (fd_in >= LUCAS_MAX_FDS || fd_out >= LUCAS_MAX_FDS)
        return -(int64_t)LX_EBADF;

    lucas_fd_t *ein  = &st->fds[fd_in];
    lucas_fd_t *eout = &st->fds[fd_out];

    /* Los dos extremos tienen que ser archivos del VFS · Linux devuelve EINVAL
     * para tuberias y sockets, y ahi el llamador cae a read/write solo. */
    if (ein->kind  != LUCAS_FD_VFS || !ein->mount  || !ein->mount->ops->read)
        return -(int64_t)LX_EINVAL;
    if (eout->kind != LUCAS_FD_VFS || !eout->mount || !eout->mount->ops->write)
        return -(int64_t)LX_EINVAL;

    /* CONTENCION · el destino pasa la MISMA puerta que `write`, o esto seria
     * una via para escribir esquivando el contenedor (el mismo razonamiento
     * que tiene sendfile aca al lado). */
    if (eout->writes_denied) {
        st->cap_revoke_count++;
        printf("[tier1-revoke] pid=%d copy_file_range(fd_out=%lu) en fd bloqueado "
               "· -EACCES (cap_revokes=%u)\n",
               st->synthetic_pid, (unsigned long)fd_out, st->cap_revoke_count);
        return -(int64_t)LUCAS_EACCES_VAL;
    }

    int64_t in_pos  = *lucas_fd_cursor(st, ein);
    int64_t out_pos = *lucas_fd_cursor(st, eout);
    int have_in = (off_in_vaddr != 0), have_out = (off_out_vaddr != 0);
    if (have_in &&
        lucas_copy_from_client(st, (uintptr_t)off_in_vaddr, &in_pos, sizeof(in_pos)) != 0)
        return -(int64_t)LX_EFAULT;
    if (have_out &&
        lucas_copy_from_client(st, (uintptr_t)off_out_vaddr, &out_pos, sizeof(out_pos)) != 0)
        return -(int64_t)LX_EFAULT;
    if (in_pos < 0 || out_pos < 0) return -(int64_t)LX_EINVAL;

    lucas_set_current_caller(st);
    static uint8_t cfr_buf[4096];
    int64_t total = 0;
    while ((uint64_t)total < len) {
        size_t want = (len - (uint64_t)total) < sizeof(cfr_buf)
                      ? (size_t)(len - (uint64_t)total) : sizeof(cfr_buf);
        int64_t r = ein->mount->ops->read(ein->mount->backend_state,
                                          ein->handle, cfr_buf, want, in_pos);
        if (r <= 0) break;                        /* EOF o error · lo copiado vale */
        int64_t w = eout->mount->ops->write(eout->mount->backend_state,
                                            eout->handle, cfr_buf, (size_t)r, out_pos);
        if (w <= 0) break;
        in_pos  += w;
        out_pos += w;
        total   += w;
        if (w < r) break;                          /* escritura corta · se corta aca */
    }
    lucas_set_current_caller(NULL);

    /* EL DESPLAZAMIENTO SE DEVUELVE DONDE VINO · con puntero se escribe ahi y
     * el cursor NO se mueve; sin puntero, se mueve el cursor.  Hacer las dos
     * cosas —o ninguna— rompe al siguiente `read` del mismo fd. */
    if (have_in) {
        if (lucas_copy_to_client(st, (uintptr_t)off_in_vaddr, &in_pos, sizeof(in_pos)) != 0)
            return -(int64_t)LX_EFAULT;
    } else {
        *lucas_fd_cursor(st, ein) = in_pos;
    }
    if (have_out) {
        if (lucas_copy_to_client(st, (uintptr_t)off_out_vaddr, &out_pos, sizeof(out_pos)) != 0)
            return -(int64_t)LX_EFAULT;
    } else {
        *lucas_fd_cursor(st, eout) = out_pos;
    }
    return total;
}

int64_t lucas_sys_sendfile(lucas_state_t *st,
                            uint64_t fd_out, uint64_t fd_in,
                            uint64_t offset_vaddr, uint64_t count,
                            uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    if (fd_in >= LUCAS_MAX_FDS || fd_out >= LUCAS_MAX_FDS)
        return -(int64_t)LX_EBADF;

    lucas_fd_t *ein  = &st->fds[fd_in];
    lucas_fd_t *eout = &st->fds[fd_out];

    /* Source must be a readable VFS file.  Anything else (the tty / SSH stdin, a pipe) is EINVAL:
     * that is what Linux answers for an in_fd with no splice_read, and busybox/coreutils `cat`
     * then fall back to read()+write().  Returning 0 here meant "end of file": `cat` believed it
     * had copied everything, exited 0 and printed nothing (`printf x | ssh host cat`). */
    if (ein->kind != LUCAS_FD_VFS || !ein->mount || !ein->mount->ops->read)
        return -(int64_t)LX_EINVAL;

    /* CONTAINMENT PARITY · sendfile is a general syscall (any sotbox, incl.
     * Tier-1/Tier-2 fixtures), so the SINK must pass the SAME gates as
     * lucas_sys_write BEFORE any backend write fires — else sendfile is a
     * write-containment bypass.  These are copied verbatim from lucas_sys_write
     * (the canary-shell case is fd_out==1/2 STDIO, for which both are no-ops). */
    if (eout->writes_denied) {
        st->cap_revoke_count++;
        printf("[tier1-revoke] pid=%d sendfile(fd_out=%lu) on locked fd · -EACCES (cap_revokes=%u)\n",
               st->synthetic_pid, (unsigned long)fd_out,
               (unsigned int)st->cap_revoke_count);
        return -(int64_t)LUCAS_EACCES_VAL;
    }
    if (st->functor && st->functor->writes_silenced && fd_out >= 3) {
        st->silenced_write_count++;
        printf("[silenced] pid=%d sendfile(fd_out=%lu, file-backed, %lu bytes) · SILENT (rollback #%d)\n",
               st->synthetic_pid, (unsigned long)fd_out, (unsigned long)count,
               st->silenced_write_count);
        return (int64_t)count;   /* claim full success, write nothing */
    }

    /* Resolve the read offset + whether to write it back. */
    int64_t cursor   = *lucas_fd_cursor(st, ein);
    int     have_off = 0;
    if (offset_vaddr) {
        int64_t off = 0;
        if (lucas_copy_from_client(st, (uintptr_t)offset_vaddr, &off, sizeof(off)) != 0)
            return -(int64_t)LX_EFAULT;
        cursor   = off;
        have_off = 1;
    }

    /* Destination is stdio (canary-shell), a VFS file, or a pipe write end
     * (busybox `cat FILE | grep X` does sendfile(pipe_wr, file) after dup2). */
    int out_is_stdio = (eout->kind == LUCAS_FD_STDIO) ||
                       (eout->is_std && (fd_out == 1 || fd_out == 2));
    int out_is_vfs   = (eout->kind == LUCAS_FD_VFS && eout->mount &&
                        eout->mount->ops->write);
    int out_is_pipe  = (eout->kind == LUCAS_FD_PIPE_WRITE && eout->pipe);
    if (!out_is_stdio && !out_is_vfs && !out_is_pipe)
        return 0;   /* unsupported sink · let the caller fall back */

    /* Thread the caller so the backend read/write ops apply Tier-2 synth
     * containment + canary-read observability + unveil/persistence hints
     * exactly as lucas_sys_read / lucas_sys_write do (g_current_caller_st).
     * Cleared on EVERY path that leaves the backend-op region below. */
    lucas_set_current_caller(st);
    static uint8_t sf_buf[4096];
    int64_t total = 0;
    while ((uint64_t)total < count) {
        size_t want = (count - (uint64_t)total) < sizeof(sf_buf)
                      ? (size_t)(count - (uint64_t)total) : sizeof(sf_buf);
        int64_t r = ein->mount->ops->read(ein->mount->backend_state,
                                          ein->handle, sf_buf, want, cursor);
        if (r <= 0) break;                       /* EOF or error */

        if (out_is_stdio) {
            for (int64_t i = 0; i < r; ++i)
                lucas_stdio_emit_byte(st, (char)sf_buf[i]);
        } else if (out_is_pipe) {
            int64_t w = lucas_pipe_write_kbuf(eout->pipe, sf_buf, (size_t)r);
            if (w <= 0) break;
            if (w < r) { cursor += w; total += w; break; }
        } else {
            int64_t w = eout->mount->ops->write(eout->mount->backend_state,
                                                eout->handle, sf_buf,
                                                (size_t)r, *lucas_fd_cursor(st, eout));
            if (w <= 0) break;
            *lucas_fd_cursor(st, eout) += w;
            if (w < r) { cursor += w; total += w; break; }
        }
        cursor += r;
        total  += r;
    }
    lucas_set_current_caller(NULL);

    if (total > 0) {
        if (have_off) {
            if (lucas_copy_to_client(st, (uintptr_t)offset_vaddr,
                                     &cursor, sizeof(cursor)) != 0)
                return -(int64_t)LX_EFAULT;
        } else {
            *lucas_fd_cursor(st, ein) = cursor;
        }
        anomaly_on_write(st, fd_out, (uint64_t)total);
        {   /* inotify · lo que sendfile leyo y escribio, como lo verian read/write */
            extern int  lucas_inotify_any(void);
            extern void lucas_inotify_accessed(const char *);
            extern void lucas_inotify_modified(const char *);
            if (lucas_inotify_any()) {
                if (ein->fd_path[0]) lucas_inotify_accessed(ein->fd_path);
                if (out_is_vfs && eout->fd_path[0]) lucas_inotify_modified(eout->fd_path);
            }
        }
    }
    return total;
}

/* L12-gamma · Wayland wire transport (defined in handlers_net.c). */
int64_t lucas_wayland_forward(lucas_state_t *st, uint64_t fd,
                              uint64_t buf_vaddr, uint64_t len);
int64_t lucas_wayland_drain(lucas_state_t *st, uint64_t fd,
                            uint64_t buf_vaddr, uint64_t count);

/* N1 · -2 · connected-TCP data path (defined in handlers_net.c). */
int64_t lucas_tcp_send(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr, uint64_t len);
int64_t lucas_tcp_recv(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr, uint64_t count);
void    lucas_socket_close_conn(lucas_state_t *st, uint64_t fd);

/* Linux rejects a p{read,write} offset that is negative, or whose sum with the
 * count would overflow a signed off_t.  sotOs took it as an unsigned cursor, so
 * -1 became a seek near the top of the address space and an overflowing offset
 * silently wrapped — both answered "0 bytes, no error" instead of EINVAL.
 * (gVisor: Pread64Test.BadOffset / Overflow.) */
static inline int pio_offset_bad(uint64_t offset, uint64_t count) {
    if ((int64_t)offset < 0) return 1;
    return (uint64_t)INT64_MAX - offset < count;
}

extern int64_t lucas_eventfd_read(lucas_state_t *, lucas_fd_t *, uint64_t, uint64_t);
extern int64_t lucas_eventfd_write(lucas_state_t *, lucas_fd_t *, uint64_t, uint64_t);
extern int     lucas_eventfd_readable(const lucas_state_t *, int);

/* Un write(2) sobre un fd y un MAP_SHARED del mismo archivo son, para Linux,
 * dos vistas de la MISMA pagina.  El registro de mapeos esta en handlers_mem.c
 * y esta indexado por inodo; esto es el aviso desde el lado que escribe.  Sin
 * el, el mapeo sigue mostrando lo viejo (MMapFileTest.ReadSharedConsistent*). */
extern void lucas_fmap_invalidate(int inode, uint64_t off, uint64_t len, int skip_pid);
extern int  lucas_fmap_inode_of_fd(lucas_state_t *st, int fd);

static void fmap_wrote(lucas_state_t *st, int fd, int64_t off, int64_t len)
{
    if (len <= 0 || off < 0) return;
    int ino = lucas_fmap_inode_of_fd(st, fd);
    /* skip_pid = -1 · el que escribe NO se excluye: su propio mapeo tambien
     * tiene que ver lo que acaba de escribir. */
    if (ino >= 0) lucas_fmap_invalidate(ino, (uint64_t)off, (uint64_t)len, -1);
}

int64_t lucas_sys_write(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                        uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;

    /* An eventfd is a counter, not a byte sink: it has no deception overlay and
     * no tier semantics to apply, so it answers before any of the file-write
     * machinery below. */
    if (fd_is_opath(&st->fds[fd])) return -(int64_t)LX_EBADF;
    /* A descriptor opened O_RDONLY is not writable, and Linux says EBADF.
     * sotOs wrote through it happily, which is worse here than on a normal
     * kernel: a contained client holding a read-only handle could mutate the
     * file behind it.  Scoped to VFS fds — pipes, sockets, stdio and eventfds
     * carry their own flag conventions in this word.
     * (gVisor: ChmodTest.ChmodWritableWithOpenFD.) */
    if (fd_not_writable(&st->fds[fd])) return -(int64_t)LX_EBADF;
    if (st->fds[fd].kind == LUCAS_FD_EVENTFD)
        return lucas_eventfd_write(st, &st->fds[fd], buf_vaddr, count);
    if (st->fds[fd].kind == LUCAS_FD_TIMERFD || st->fds[fd].kind == LUCAS_FD_SIGNALFD ||
        st->fds[fd].kind == LUCAS_FD_INOTIFY || st->fds[fd].kind == LUCAS_FD_PIDFD)
        return -(int64_t)LX_EINVAL;      /* solo se leen · Linux: EINVAL */

    /* RLIMIT_FSIZE · el limite de tamaño de archivo se aplica ACA, y de dos
     * formas distintas segun donde caiga el cursor:
     *
     *   cursor  < limite  y  cursor+count > limite  →  ESCRITURA CORTA hasta
     *                        el limite, sin error y sin señal.  El programa ve
     *                        que escribio menos de lo que pidio, que es lo que
     *                        write(2) le permite ver siempre.
     *   cursor >= limite                            →  EFBIG + SIGXFSZ.
     *
     * Las dos mitades importan: si solo se devolviera EFBIG, un programa que
     * escribe un bloque grande contra un limite cercano perderia los bytes que
     * SI entraban.  (gVisor: WriteTest.WriteExceedsRLimit comprueba el corte
     * exacto en 1024 y despues el EFBIG del byte siguiente.) */
    if (st->rlim_fsize_set && st->fds[fd].kind == LUCAS_FD_VFS && count > 0) {
        const uint64_t pos = (uint64_t)*lucas_fd_cursor(st, &st->fds[fd]);
        if (pos >= st->rlim_fsize_cur) {
            extern void lucas_signals_queue_pending(lucas_state_t *, int);
            printf("[write] pid=%d offset=%lu >= RLIMIT_FSIZE %lu · EFBIG + SIGXFSZ\n",
                   st->synthetic_pid, (unsigned long)pos,
                   (unsigned long)st->rlim_fsize_cur);
            lucas_signals_queue_pending(st, 25 /*SIGXFSZ*/);
            return -(int64_t)LX_EFBIG;
        }
        if (pos + count > st->rlim_fsize_cur) {
            const uint64_t clamped = st->rlim_fsize_cur - pos;
            printf("[write] pid=%d %lu bytes recortados a %lu por RLIMIT_FSIZE\n",
                   st->synthetic_pid, (unsigned long)count,
                   (unsigned long)clamped);
            count = clamped;
        }
    }

    /* TIER1-REVOKE-GATES · if this fd was locked at the moment the sotbox
     * was promoted to Tier-1, return real -EACCES rather than the legacy
     * synthetic success.  This closes the existing-open-writable-fd
     * escape hole.  Runs BEFORE the legacy writes_silenced short-circuit so the
     * locked path is observable. */
    if (st->fds[fd].writes_denied) {
        st->cap_revoke_count++;
        printf("[tier1-revoke] pid=%d write(fd=%lu) on locked fd · -EACCES (cap_revokes=%u)\n",
               st->synthetic_pid, (unsigned long)fd,
               (unsigned int)st->cap_revoke_count);
        return -(int64_t)LUCAS_EACCES_VAL;
    }

    /* L6 Tier 1 Silenced Mode: claim success without writing for file-backed
     * fds (fd >= 3).  The binary thinks its data went out; the operator
     * console (serial) sees nothing.  Spec §4 asymmetry property: tier
     * is invisible from inside the sotBox.
     *
     * G-STDOUT · stdin (fd=0), stdout (fd=1), and stderr (fd=2) MUST
     * pass through to the real write_serial path.  Silencing those would
     * also hide the demo malware's print() output after Tier-1 promote,
     * which destroys the operator-visible asymmetric-truth narrative
     * (the operator needs to see the malware's "[+] SUCCESS" lines while
     * its file writes get dropped).  fd 0/1/2 are kernel-reserved
     * stdio in our ABI · sotBoxes never see real file content on those
     * fds, so passing them through cannot leak silenced-mode state.
     *
     * NOTE: silenced silenced writes still do NOT increment write_count;
     * the sotBox is already at tier 1 (anomaly Rule 1 only promotes
     * tier 0 → 1).  Stdio writes that pass through DO go through the
     * normal anomaly_on_write hook below, which is fine because that
     * hook is a no-op for already-tier-1 sotboxes. */
    if (st->functor && st->functor->writes_silenced && fd >= 3 &&
        st->cow_session == 0) {
        /* DETECTION-TELL FIX · only silence NON-session captured malware
         * (cow_session == 0).  An INTERACTIVE attacker (cow_session != 0)
         * promoted to Tier-1 must NOT get silent-dropped writes: `echo X > f;
         * cat f` returning stale content while write() reported success is a
         * trivial sandbox/monitor tell.  The interactive session's writes fall
         * through to the per-session COW upper (like Tier-2), so write/read stays
         * coherent and the activity is still contained + captured. */
        st->silenced_write_count++;
        printf("[silenced] pid=%d write(fd=%lu, file-backed, %lu bytes) · SILENT (rollback #%d)\n",
               st->synthetic_pid, (unsigned long)fd, (unsigned long)count,
               st->silenced_write_count);
        return (int64_t)count;   /* claim full success */
    }

    lucas_fd_t *e = &st->fds[fd];

    int64_t ret;
    switch (e->kind) {
        case LUCAS_FD_STDIO:
            ret = write_serial(st, buf_vaddr, count);
            break;
        case LUCAS_FD_PIPE_WRITE:
            /* Espejo del chequeo de O_NONBLOCK del lado de lectura (caso
             * LUCAS_FD_PIPE_READ mas arriba).  Faltaba: un write no
             * bloqueante sobre un pipe sin lugar parkeaba en vez de devolver
             * -EAGAIN.  Mismo defecto, otra direccion — y el arreglo del lado
             * de lectura no lo habia cubierto. */
            if ((e->flags & 04000) &&
                lucas_pipe_would_block_write(e->pipe, (size_t)count)) {
                ret = -(int64_t)LX_EAGAIN;
                break;
            }
            ret = lucas_pipe_write(st, e->pipe, (uintptr_t)buf_vaddr, (size_t)count);
            break;
        case LUCAS_FD_VFS:
            if (e->mount && e->mount->ops->write) {
                /* LOOP the write in 4 KiB bounce-buffer chunks until the whole
                 * `count` is written.  THE BUG (apk-network-install): the old code
                 * bounced ONE 4096-byte chunk and returned a SHORT write for any
                 * count > 4096.  Small writers (vim :w) tolerate a short write,
                 * but apk writes the APKINDEX in 128 KiB chunks and treats a short
                 * write on a regular file as ENOSPC ("No space left on device") —
                 * so a multi-MiB fetch failed to commit even though the disk had
                 * 256 MiB free.  A regular-file write() must complete the full
                 * count (or stop at a genuine backend error / short write).
                 *
                 * Phase C · thread the caller into op_write so the Tier-2 isolated
                 * branch reads st->cow_session / functor and routes the write into
                 * the per-session upper (mirrors the read path); set it ONCE around
                 * the whole loop. */
                static uint8_t wbounce[4096];
                size_t total = 0;
                lucas_set_current_caller(st);
                ret = 0;
                /* O_APPEND · every write goes to the current end of file, and
                 * the offset follows it there.  Without this the descriptor
                 * wrote wherever its cursor happened to be, so two appenders
                 * overwrote each other and a single one overwrote whatever the
                 * file already held — which is the exact guarantee O_APPEND is
                 * opened for.  The size is re-read per write() call, not
                 * cached, because another descriptor may have extended it. */
                if (e->flags & 0x400 /*O_APPEND*/) {
                    struct lx_stat asb;
                    memset(&asb, 0, sizeof(asb));
                    if (e->mount->ops->fstat &&
                        e->mount->ops->fstat(e->mount->backend_state,
                                             e->handle, &asb) >= 0)
                        *lucas_fd_cursor(st, e) = (int64_t)asb.st_size;
                }
                const int64_t wr_off0 = *lucas_fd_cursor(st, e);
                while (total < (size_t)count) {
                    size_t rem  = (size_t)count - total;
                    size_t want = (rem < sizeof(wbounce)) ? rem : sizeof(wbounce);
                    if (lucas_copy_from_client(st, (uintptr_t)buf_vaddr + total,
                                               wbounce, want) != 0) {
                        ret = (total > 0) ? (int64_t)total : -(int64_t)LX_EFAULT;
                        break;
                    }
                    int64_t w = e->mount->ops->write(e->mount->backend_state,
                                                     e->handle, wbounce, want,
                                                     *lucas_fd_cursor(st, e));
                    if (w < 0) { ret = (total > 0) ? (int64_t)total : w; break; }
                    *lucas_fd_cursor(st, e) += w;
                    total     += (size_t)w;
                    ret        = (int64_t)total;
                    if ((size_t)w < want) break;   /* genuine backend short write */
                }
                lucas_set_current_caller(NULL);
                fmap_wrote(st, (int)fd, wr_off0, (int64_t)total);
                if (total > 0 && e->fd_path[0]) {
                    extern void lucas_inotify_modified(const char *);
                    lucas_inotify_modified(e->fd_path);
                }
                break;
            }
            return -(int64_t)LX_EBADF;
        case LUCAS_FD_FB: {
            extern int64_t lucas_fb_present(lucas_state_t*, uint64_t, uint64_t);
            ret = lucas_fb_present(st, buf_vaddr, count);
            break;
        }
        case LUCAS_FD_NULL:
        case LUCAS_FD_URANDOM:
        case LUCAS_FD_ZERO:
            ret = (int64_t)count;   /* /dev/null + /dev/urandom + /dev/zero · discard */
            break;
        case LUCAS_FD_SOCKET:
            if (e->is_netlink) {             /* apt-T7 · netlink route socket write */
                extern int64_t lucas_sys_sendto(lucas_state_t *, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
                ret = lucas_sys_sendto(st, fd, buf_vaddr, count, 0, 0, 0);
                break;
            }
            if (e->wayland_connected) {
                ret = lucas_wayland_forward(st, fd, buf_vaddr, count);
                break;
            }
            if (e->unix_chan_idx1) {         /* WINE-M1 · AF_UNIX stream (wineserver) */
                extern int64_t lucas_unix_send(lucas_state_t *, uint64_t, uint64_t, uint64_t);
                ret = lucas_unix_send(st, fd, buf_vaddr, count);
                break;
            }
            if (e->tcp_conn != NULL || e->lwip_sess != NULL || e->tcp_gone) {  /*  TCP or lwIP egress (demux) */
                ret = lucas_tcp_send(st, fd, buf_vaddr, count);  /* routes to the right stack */
                break;
            }
            /* write(2) sobre un socket ES send(2) sin flags.  Devolvia EBADF, y
             * busybox (nslookup, wget) y OpenSSL escriben a sus sockets con
             * write(): con egreso real, el DNS y todo lo que va por TLS fallaba
             * con "Bad file descriptor" aunque la conexion estaba abierta. */
            {
                extern int64_t lucas_sys_sendto(lucas_state_t *, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
                ret = lucas_sys_sendto(st, fd, buf_vaddr, count, 0, 0, 0);
                if (ret == LUCAS_WAIT4_DEFERRED) return ret;
                break;
            }
        default:
            /* Legacy path: treat fd 1/2 as stdio for old-style initialised fds
             * (is_std == true but kind may still be INVALID in pre-T4 sotBoxes). */
            if (e->is_std && (fd == 1 || fd == 2)) {
                ret = write_serial(st, buf_vaddr, count);
                break;
            }
            return -(int64_t)LX_EBADF;
    }

    /* A3 anomaly: count successful writes and evaluate Rule 1.
     * Called AFTER the tier-1 silenced short-circuit above, so silenced
     * silenced writes never increment write_count. */
    if (ret > 0) {
        anomaly_on_write(st, fd, (uint64_t)ret);
    }
    return ret;
}

/* Interactive console read · fd0 STDIO. Deliver one raw byte from the serial
 * UART (no echo / no line discipline — busybox ash lineedit does that). If none
 * is buffered, PARK (mirror WAITING_FOR_RECV) and let orch_fault_loop's idle
 * pump wake us. A 1-byte short read is correct — lineedit reads byte-at-a-time.
 * Returns: 1 (byte delivered) / 0 (count==0) / -EFAULT / -EAGAIN, OR
 * LUCAS_WAIT4_DEFERRED when the caller must propagate the park up to the fault
 * loop (do NOT fall through to a Reply). */
/* SSH canary shell (Phase B) · fetch one console byte respecting console_src:
 * SSH_RING pulls from the SHELL_IN bytepipe (the consumer cursor lives on the
 * sotbox state), SERIAL reads the UART.  Returns the byte (0..255) or <0 if
 * none is available right now (caller parks). */
/* Console FOCUS · when an interactive foreground box (a `python` REPL spawned
 * from the shell) is live, ALL console input must go to it — not to the shell
 * that spawned it (busybox sits parked at its prompt).  Without this, every
 * keystroke went to the lowest parked slot (busybox), so the REPL got no input,
 * could not be Ctrl-D'd, and never exited → it held its 128 MiB heavy arena
 * forever (4 of those exhaust the pool → the OOM) AND the two readers fighting
 * over the console glitched the display.  -1 = no focus (normal single-shell). */
int g_console_focus_slot = -1;
void lucas_console_set_focus(int slot)   { g_console_focus_slot = slot; }
void lucas_console_clear_focus(int slot) { if (g_console_focus_slot == slot) g_console_focus_slot = -1; }

#define LUCAS_CONSOLE_EOF (-2)   /* getbyte(): SHELL_IN drained and the client closed stdin */

/* ── DISCIPLINA DE LINEA MINIMA ─────────────────────────────────────────────
 *
 * No habia ninguna: el byte que llegaba del teclado o del SSH iba tal cual al
 * proximo read(fd0).  ^C era un 0x03 en la cola, y el que corria en primer
 * plano (`sleep`, `ping` sin -c, `tail -f`) no lee la consola, asi que nunca se
 * enteraba: la shell quedaba tomada hasta que el comando terminara solo.  Lo
 * mismo con ^D para `cat`.  Un visitante en la mesa lo hace en el primer minuto,
 * y en un Linux de verdad funciona: tambien era una huella.
 *
 * Lo que hace un tty, reducido a lo que hace falta:
 *   · termios POR TERMINAL (la consola local, y uno por ranura de SSH), fijado
 *     por cualquier proceso de la sesion: ash apaga ISIG en el prompt (maneja ^C
 *     el mismo) y lo prende antes de lanzar un comando;
 *   · el grupo en primer plano, de TIOCSPGRP;
 *   · con ISIG, ^C/^\/^Z se sacan de la entrada CUANDO LLEGAN (lucas_tty_isig_scan,
 *     desde la rama ociosa del fault loop, que es un punto seguro: no se esta
 *     atendiendo a ninguna caja), se hace eco de "^C" y se manda la señal a
 *     cada caja de ese grupo;
 *   · con ICANON, VEOF (^D) es fin de archivo para el que lee.
 * La edicion de linea canonica (borrar, buffer por linea) sigue sin existir:
 * los lectores reciben byte a byte, como hasta ahora. */
#define LUCAS_TTY_MAX ((int)(1 + BYTEPIPE_SHELL_SLOTS))   /* 0 = consola local · 1+n = ranura SSH n */
typedef struct {
    uint8_t           init;
    uint8_t           pending_sig;   /* señal ya sacada de la entrada, por entregar */
    uint8_t           nopty;         /* `ssh host cmd`: un pipe, no un tty · sin disciplina */
    uint32_t          fg_pgid;       /* TIOCSPGRP · 0 = nadie lo fijo */
    uint32_t          fg_guest;      /* el mismo, tal cual lo paso el invitado */
    struct lx_termios t;
    lucas_tty_line_t  line;          /* la linea canonica en edicion */
} lucas_tty_t;
static lucas_tty_t g_tty[LUCAS_TTY_MAX];

static lucas_tty_t *tty_get(int ti)
{
    if (ti < 0 || ti >= LUCAS_TTY_MAX) ti = 0;
    lucas_tty_t *t = &g_tty[ti];
    if (!t->init) {
        lucas_tty_termios_default(&t->t);
        t->fg_pgid = 0; t->fg_guest = 0; t->pending_sig = 0; t->nopty = 0;
        lucas_tty_line_reset(&t->line);
        t->init = 1;
    }
    return t;
}
static int lucas_tty_index(const lucas_state_t *st)
{
    return (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING &&
            st->ssh_ring_slot < BYTEPIPE_SHELL_SLOTS) ? 1 + (int)st->ssh_ring_slot : 0;
}
void lucas_tty_note_termios(const lucas_state_t *st, const struct lx_termios *in)
{
    tty_get(lucas_tty_index(st))->t = *in;
}
void lucas_tty_note_fg(const lucas_state_t *st, uint32_t pgid)
{
    tty_get(lucas_tty_index(st))->fg_pgid = pgid;
}
void lucas_tty_note_fg_guest(const lucas_state_t *st, uint32_t pgid)
{
    tty_get(lucas_tty_index(st))->fg_guest = pgid;
}

/* ¿La caja esta en el grupo en primer plano del tty?  Las que viven en procd se
 * comparan por su pgid de procd; las que no (el shell de la ventana no se
 * anuncia) por el pgid que ellas mismas ven (getpgrp).  Sin el segundo caso, ^C
 * con el shell en primer plano (en el builtin `wait`) no le llegaba a nadie. */
static int tty_in_fg(lucas_state_t *st, const lucas_tty_t *t)
{
    if (st->procd_slot) {
        lucas_proc_view_t v;
        return t->fg_pgid && lucas_proct_load(st->procd_slot, &v) == 0 && v.valid &&
               v.pgid == t->fg_pgid;
    }
    extern int64_t lucas_sys_getpgrp(lucas_state_t *, uint64_t, uint64_t, uint64_t,
                                     uint64_t, uint64_t, uint64_t);
    int64_t g = lucas_sys_getpgrp(st, 0, 0, 0, 0, 0, 0);
    return g > 0 && t->fg_guest && (uint32_t)g == t->fg_guest;
}
/* ¿Lector en segundo plano?  En Linux un proceso que lee del tty fuera del grupo
 * en primer plano recibe SIGTTIN y se detiene; aca se queda estacionado sin
 * recibir teclas hasta que `fg` lo pase adelante.  Sin esto `nc -l -p 9999 &`
 * le robaba al shell una tecla de cada dos («cat» llegaba como «ct»).  Solo
 * cuenta si OTRA caja de ese tty esta en primer plano: un calculo de grupo que
 * falle nunca deja al terminal sin nadie que lea. */
/* python/apk/apt corren en una caja del pool y el hijo del shell espera en su
 * execve (lucas_pool_waiter_release): el grupo de trabajo es el de esa caja que
 * espera, no el de la que corre. */
static lucas_state_t *tty_job_box(lucas_state_t *st)
{
    extern lucas_state_t *sotbox_get_slot(int i);
    if (st->pool_waiter_pid != 0) {
        lucas_state_t *w = sotbox_get_slot(st->pool_waiter_slot);
        if (w && !w->exited && w->synthetic_pid == st->pool_waiter_pid) return w;
    }
    return st;
}

static int tty_bg_reader(lucas_state_t *st)
{
    extern lucas_state_t *sotbox_get_slot(int i);
    int ti = lucas_tty_index(st);
    lucas_tty_t *t = tty_get(ti);
    if (!t->fg_pgid && !t->fg_guest) return 0;
    lucas_state_t *job = tty_job_box(st);
    if (tty_in_fg(job, t)) return 0;
    for (int k = 0; k < SOTBOX_MAX_SLOTS; ++k) {
        lucas_state_t *o = sotbox_get_slot(k);
        if (!o || o == st || o == job || o->exited || lucas_tty_index(o) != ti) continue;
        if (o->pool_waiter_pid != 0) continue;   /* cuenta por su caja que espera */
        if (tty_in_fg(o, t)) {
            static uint32_t s_seen[8];   /* una vez por lector, no por tecla */
            int seen = 0;
            for (int q = 0; q < 8; ++q) if (s_seen[q] == (uint32_t)st->synthetic_pid) seen = 1;
            if (!seen) {
                static int s_i;
                s_seen[s_i++ & 7] = (uint32_t)st->synthetic_pid;
                printf("[tty] pid=%d lee fuera del primer plano (pid=%d lo tiene) · espera su fg\n",
                       st->synthetic_pid, o->synthetic_pid);
            }
            return 1;
        }
    }
    return 0;
}

/* Una sesion SSH nueva en la ranura: su tty arranca de cero, sin el termios ni
 * el grupo de la sesion anterior. */
void lucas_tty_reset(int ti)
{
    if (ti >= 0 && ti < LUCAS_TTY_MAX) g_tty[ti].init = 0;
}

static int lucas_console_src_getbyte_raw(lucas_state_t *st)
{
    /* ANSI DSR responder: if busybox just wrote ESC[6n (detected in write_serial),
     * feed back "\x1b[1;1R" before any real input so its lineedit doesn't eat the
     * next typed command as the cursor-position reply. */
    if (st->dsr_emit > 0) {
        static const char rep[6] = { 0x1b, '[', '1', ';', '1', 'R' };
        char ch = rep[6 - st->dsr_emit];
        st->dsr_emit--;
        return (unsigned char)ch;
    }
    /* Source-scoped focus gate: a non-focused box parks ONLY for a foreground box
     * within its OWN console source.  This keeps nested foreground correct (a
     * python/apt box that stole focus parks the shell it was launched from — same
     * source) while DECOUPLING the operator console (SERIAL) from the attacker
     * shell (SSH_RING): an operator-side REPL holding focus must not starve the
     * attacker's SSH stdin, and vice-versa, so the two run on separate terminals
     * at the same time.  Applies to both the direct read() and resume_parked. */
    if (g_console_focus_slot >= 0 && st->slot_index != g_console_focus_slot) {
        extern lucas_state_t *sotbox_get_slot(int i);
        lucas_state_t *fg = sotbox_get_slot(g_console_focus_slot);
        /* El foco lo toma toda caja del pool al arrancar (deferred_launch), tambien
         * la de un job en segundo plano: `python3 -m http.server &` dejaba al shell
         * sin una sola tecla.  Un job de fondo no retiene el foco. */
        if (fg && fg->console_src == st->console_src && !tty_bg_reader(fg)) {
            /* Se va a esperar · soltar lo acumulado antes de dormir. */
            if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING)
                { g_so_why = 2; lucas_shell_out_flush(st->ssh_ring_slot); }
            return -1;
        }
    }
    if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING) {
        bytepipe_ring_t *in = (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(st->ssh_ring_slot);
        uint8_t ch;
        if (bytepipe_pull(in, lucas_shell_in_rd_slot(st->ssh_ring_slot), &ch, 1) == 1) {
            lucas_shell_in_publish(st->ssh_ring_slot);
            /* Block B · forensic capture · record the attacker keystroke (the IN
             * half of the transcript) keyed by the SSH conn_id (== cow_session). */
            extern void sottrace_capture_append(uint16_t, int, const uint8_t *, uint32_t);
            sottrace_capture_append((uint16_t)st->cow_session, SOTTRACE_DIR_IN, &ch, 1);
            /* Hito 1 · the classifier's raw signal.  This is the point where a
             * person and an agent separate: a person leaves the ring empty
             * between keystrokes, an agent has the whole line already sitting in
             * it.  Shape only — the content is the capture above. */
            extern void sottrace_cadence_byte(uint16_t, uint8_t);
            sottrace_cadence_byte((uint16_t)st->cow_session, ch);
            return (int)ch;
        }
        /* stdin closed by the client (CHANNEL_EOF): once the ring is drained, read() = 0.
         * The marker is set AFTER the last data byte, so look again for a byte that raced
         * in before declaring EOF. */
        if (__atomic_load_n(&in->eof, __ATOMIC_ACQUIRE)) {
            if (bytepipe_pull(in, lucas_shell_in_rd_slot(st->ssh_ring_slot), &ch, 1) == 1) {
                lucas_shell_in_publish(st->ssh_ring_slot);
                return (int)ch;
            }
            return LUCAS_CONSOLE_EOF;
        }
        /* EL DISPARADOR · el ring de entrada esta vacio, o sea el invitado se
         * va a quedar esperando. Un tty real drena su salida antes de que el
         * lector se duerma; esto es lo mismo, y es lo que junta el eco de una
         * linea entera (con su salida y su prompt) en un solo CHANNEL_DATA. */
        g_so_why = 1; lucas_shell_out_flush(st->ssh_ring_slot);
        return -1;
    }
    return lucas_console_getbyte();   /* existing UART path */
}

/* El byte que ve el lector, despues de la disciplina de linea.  Un caracter de
 * señal no llega nunca al lector: queda pendiente para el barrido, y el lector
 * se estaciona como si la cola estuviera vacia (el barrido lo termina o lo
 * despierta con EINTR, segun su disposicion). */
/* ¿Hay algo ya juntado para este lector?  Una linea lista en canonico, o lo que
 * quedo tecleado si esta en crudo.  poll/select lo cuentan como legible. */
int lucas_tty_pending(const lucas_state_t *st)
{
    if (st->no_onlcr) return 0;
    const lucas_tty_t *t = &g_tty[lucas_tty_index(st)];
    if (!t->init || t->line.rpos >= t->line.len) return 0;
    return (t->t.c_lflag & LUCAS_TTY_ICANON) ? t->line.ready : 1;
}

static void tty_echo(int ti, const char *e, int n)
{
    if (n <= 0) return;
    if (ti == 0) { for (int i = 0; i < n; ++i) serial_putc(e[i]); }
    else lucas_shell_out_push(ti - 1, (const uint8_t *)e, (uint32_t)n);   /* sale al estacionarse */
}

static int lucas_console_src_getbyte(lucas_state_t *st)
{
    /* La respuesta al ESC[6n de lineedit es del terminal, no tecleo: no pasa por la linea. */
    if (st->dsr_emit > 0) return lucas_console_src_getbyte_raw(st);
    const int ti = lucas_tty_index(st);
    lucas_tty_t *t = tty_get(ti);
    /* `ssh host cmd` sin pty: en Linux es un pipe.  Un 0x03 o un CR dentro de lo
     * que se sube (`ssh host 'cat > f' < binario`) son datos, no ^C ni Enter. */
    if (st->no_onlcr) { t->nopty = 1; return lucas_console_src_getbyte_raw(st); }
    const int canon = (t->t.c_lflag & LUCAS_TTY_ICANON) != 0;
    for (;;) {
        /* Lo ya juntado primero: una linea lista, o lo que quedo tecleado si el
         * lector paso a modo crudo. */
        int c = lucas_tty_line_take(&t->line, canon);
        if (c >= 0) return c;
        int b = lucas_console_src_getbyte_raw(st);
        if (b == LUCAS_CONSOLE_EOF && canon && t->line.len) { t->line.ready = 1; continue; }
        if (b < 0) return b;
        int sig = lucas_tty_input_signal(&t->t, (uint8_t)b);
        if (sig) { t->pending_sig = (uint8_t)sig; lucas_tty_line_reset(&t->line); return -1; }
        uint8_t ch = lucas_tty_input_map(&t->t, (uint8_t)b);
        if (!canon) return ch;
        static char echo[3 * LUCAS_TTY_LINE_MAX];
        int n = 0;
        int r = lucas_tty_canon_feed(&t->line, &t->t, ch, echo, &n);
        tty_echo(ti, echo, n);
        if (r == 2) return LUCAS_CONSOLE_EOF;
    }
}

static int tty_match_signal(uint8_t c, const void *ctx)
{
    return lucas_tty_input_signal((const struct lx_termios *)ctx, c) != 0;
}

/* Eco de la señal y entrega a cada caja del grupo en primer plano del tty. */
static void tty_deliver(int ti, int sig)
{
    extern void lucas_tty_signal_box(lucas_state_t *target, int sig);
    lucas_tty_t *t = &g_tty[ti];
    lucas_tty_line_reset(&t->line);          /* VINTR descarta la linea a medio escribir */
    const char *e = lucas_tty_signal_echo(sig);
    if (t->t.c_lflag & LUCAS_TTY_ECHO) {
        if (ti == 0) {
            for (const char *c = e; *c; ++c) serial_putc(*c);
        } else {
            lucas_shell_out_push(ti - 1, (const uint8_t *)e, (uint32_t)strlen(e));
            g_so_why = 1; lucas_shell_out_flush(ti - 1);
        }
    }
    extern void lucas_tty_signal_box_ex(lucas_state_t *target, int sig, int running_dies);
    int hit = 0, focus_done = 0;
    /* ¿El foco es un job de fondo?  Se decide ANTES de entregar: despues de matar
     * al job en primer plano (el `sleep` del ^C) ya no queda nadie «en primer
     * plano» con quien comparar, y el `http.server &` de fondo recibia la señal. */
    int focus_is_bg = 0;
    if (g_console_focus_slot >= 0) {
        lucas_state_t *f0 = sotbox_get_slot(g_console_focus_slot);
        if (f0 && !f0->exited) focus_is_bg = tty_bg_reader(f0);
    }
    for (int slot = 0; slot < SOTBOX_MAX_SLOTS && (t->fg_pgid || t->fg_guest); ++slot) {
        lucas_state_t *st = sotbox_get_slot(slot);
        if (!st || st->exited || lucas_tty_index(st) != ti) continue;
        /* La caja del pool es parte del job de la caja que la espera: la señal le
         * llega por ella (abajo), o no le llega si ese job esta en el fondo.  Sola,
         * con su propio pgid, figuraba en primer plano y un ^C a `sleep` mataba
         * al `python3 -m http.server &` de fondo. */
        if (st->pool_waiter_pid != 0) continue;
        if (!tty_in_fg(st, t)) continue;
        /* python/apk/apt corren en una caja del pool, y el hijo del shell solo
         * ESPERA en su execve hasta que esa caja termine (lucas_pool_waiter_release).
         * La señal es para la caja que corre: al terminar, libera al que espera
         * con su codigo, y el traceback de KeyboardInterrupt sale antes del prompt. */
        lucas_state_t *runner = NULL;
        for (int k = 0; k < SOTBOX_MAX_SLOTS; ++k) {
            lucas_state_t *p = sotbox_get_slot(k);
            if (p && !p->exited && p->pool_waiter_pid == st->synthetic_pid &&
                p->pool_waiter_slot == st->slot_index) { runner = p; break; }
        }
        if (runner) {
            lucas_tty_signal_box_ex(runner, sig, 1);
            if (runner->slot_index == g_console_focus_slot) focus_done = 1;
        } else {
            lucas_tty_signal_box(st, sig);
        }
        hit++;
    }
    /* La caja con el foco (el REPL de python) aunque no figure por su grupo. */
    if (!focus_done && g_console_focus_slot >= 0) {
        lucas_state_t *f = sotbox_get_slot(g_console_focus_slot);
        lucas_proc_view_t v;
        int in_fg = f && f->procd_slot && lucas_proct_load(f->procd_slot, &v) == 0 &&
                    v.valid && v.pgid == t->fg_pgid;
        /* ...salvo que sea un job de fondo: `python3 -m http.server &` se queda
         * con el foco al arrancar, y un ^C en el prompt (o a otro comando en
         * primer plano) lo mataba.  Linux no le manda la señal del teclado a
         * nadie fuera del grupo en primer plano. */
        if (f && !f->exited && lucas_tty_index(f) == ti && !in_fg && !focus_is_bg) {
            lucas_tty_signal_box_ex(f, sig, 1);
            hit++;
        }
    }
    printf("[tty] %s tty=%d sig=%d → pgrp %u · %d proceso(s)\n", e, ti, sig,
           (unsigned)t->fg_pgid, hit);
}

/* Llamado desde la rama ociosa del fault loop. */
/* Saca de la entrada de un tty el primer caracter de señal y lo deja pendiente.
 * Se llama en el barrido Y antes de cada consulta de "hay algo para leer": un ^C
 * nunca es legible en un tty real (la disciplina lo consume al llegar), y si
 * select/poll lo contaba como dato, el REPL de python despertaba por datos en
 * vez de por EINTR y nunca veia el KeyboardInterrupt. */
static void tty_take_signals(int ti)
{
    lucas_tty_t *t = &g_tty[ti];
    if (ti == 0) {
        t = tty_get(0);
        if (!(t->t.c_lflag & LUCAS_TTY_ISIG) || t->pending_sig) return;
        int c = kbd_take_first(tty_match_signal, &t->t);
        if (c >= 0) t->pending_sig = (uint8_t)lucas_tty_input_signal(&t->t, (uint8_t)c);
        return;
    }
    /* Solo las ranuras SSH cuyo tty ya uso alguien: su SHELL_IN esta mapeado. */
    if (ti >= LUCAS_TTY_MAX || !t->init || t->nopty ||
        !(t->t.c_lflag & LUCAS_TTY_ISIG) || t->pending_sig) return;
    const unsigned n = (unsigned)(ti - 1);
    bytepipe_ring_t *in = (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(n);
    if (__atomic_load_n(&in->magic, __ATOMIC_ACQUIRE) != BYTEPIPE_MAGIC) return;
    uint32_t *rd = lucas_shell_in_rd_slot(n);
    uint32_t w = __atomic_load_n(&in->w, __ATOMIC_ACQUIRE);
    for (uint32_t p = *rd; p != w; ++p) {
        int sig = lucas_tty_input_signal(&t->t, in->data[p & (BYTEPIPE_DATA_BYTES - 1u)]);
        if (sig) {
            *rd = p + 1;                       /* VINTR vacia la cola, como Linux */
            lucas_shell_in_publish(n);
            t->pending_sig = (uint8_t)sig;
            return;
        }
    }
}

void lucas_tty_strip(const lucas_state_t *st)
{
    if (!st->no_onlcr) tty_take_signals(lucas_tty_index(st));
}

void lucas_tty_isig_scan(void)
{
    for (int ti = 0; ti < LUCAS_TTY_MAX; ++ti) tty_take_signals(ti);
    for (int ti = 0; ti < LUCAS_TTY_MAX; ++ti) {
        if (!g_tty[ti].pending_sig) continue;
        int sig = g_tty[ti].pending_sig;
        g_tty[ti].pending_sig = 0;
        tty_deliver(ti, sig);
    }
}

static int64_t lucas_console_read_or_park(lucas_state_t *st, uint64_t buf_vaddr,
                                          uint64_t count)
{
    if (count == 0) return 0;
    int b = tty_bg_reader(st) ? -1 : lucas_console_src_getbyte(st);
    /* ^D lo resuelve la disciplina de linea: en canonico es EOF (read = 0); en
     * crudo llega como el byte 0x04 y el programa decide, como en Linux.  Aca habia
     * un atajo que devolvia EOF al REPL enfocado aunque estuviera en crudo, y el
     * REPL de python (readline) no salia: espera el 0x04, no un read de 0. */
    if (b == LUCAS_CONSOLE_EOF) return 0;
    if (b >= 0) {
        uint8_t ch = (uint8_t)b;
        if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, &ch, 1) != 0)
            return -(int64_t)LX_EFAULT;
        return 1;
    }
    /* UN CSLOT POR PARK.
     *
     * Antes se reusaba un solo slot por sotBox, con este argumento: "el
     * cspace_free del arena es un no-op, y un shell interactivo parkea una vez
     * por tecla, asi que un cslot fresco por read agotaria el arena de 768
     * slots".  Las dos mitades caducaron:
     *
     *  - arena_cspace_free (src/orch/arena.c:44) SI recupera el slot: borra la
     *    cap y devuelve el offset a una free-list LIFO.  Su propio comentario
     *    dice que el no-op era la implementacion vieja.
     *  - "only one console read is ever outstanding" era falso, y el modelo
     *    formal lo encontro: dos hilos parkeados en la consola hacian
     *    SaveCaller sobre el MISMO slot, y el segundo destruia la reply cap del
     *    primero.  Ese hilo no despertaba nunca mas.
     *    formal/tla/CSpaceLifecycle.tla, ParkedThreadIsWakeable.
     *
     * Con un cslot por park los cuatro primitivos migrados comparten una sola
     * disciplina de propiedad (owns = 1), y la mezcla permanente/de-vka que el
     * campo compartido escondia deja de existir. */
    seL4_CPtr cslot;
    if (vka_cspace_alloc(st->vka, &cslot) != 0) return -(int64_t)11 /*EAGAIN*/;
    cspacepath_t cpath;
    vka_cspace_make_path(st->vka, cslot, &cpath);
    if (seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth) != seL4_NoError) {
        vka_cspace_free(st->vka, cslot);
        return -(int64_t)11;
    }
    sotos_cap_alloc(st, cslot, "console/park");
    st->waiting_reply_cap  = cslot;
    lucas_park_record(st, st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb,
                      cslot, LUCAS_PARK_CONSOLE, 1 /* cslot de vka · liberar */);
    st->waiting_parked_tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    st->console_buf_vaddr  = (uint64_t)buf_vaddr;
    st->console_wait_kind  = LUCAS_CONSOLE_WAIT_READ;
    /* EL DISPARADOR · el box se va a dormir esperando entrada, asi que
     * suelta lo acumulado primero. Un tty real drena su salida antes de que
     * el lector se bloquee; esto es lo mismo, y es lo que junta el eco de una
     * linea entera (con su salida y su prompt) en un solo CHANNEL_DATA.
     *
     * Estaba en el read que no encuentra nada, y ahi no pasa NUNCA: busybox
     * hace poll(stdin) y recien despues read, o sea que se estaciona antes de
     * llegar a un read vacio. Medido: read=0 flushes de 117. */
    if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING)
        { g_so_why = 1; lucas_shell_out_flush(st->ssh_ring_slot); }
    sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_CONSOLE);
    return LUCAS_WAIT4_DEFERRED;   /* fault loop leaves us parked (result==-2) */
}

/* Task 5 · park a blocking poll(stdin,-1).  Same machinery as the read-park
 * (reusable console_reply_cslot + SOTBOX_STATE_WAITING_FOR_CONSOLE), but the
 * resume re-runs iomux_poll_scan (writing revents) and wakes with the
 * ready-count.  Caller (lucas_sys_poll) has already verified the scan returned
 * 0, timeout<0, and the only POLLIN fd is stdin.  Returns LUCAS_WAIT4_DEFERRED
 * on success, or a negative errno / 0 (don't park → immediate scan) on failure. */
int64_t lucas_console_poll_park(lucas_state_t *st, uint64_t fds_vaddr,
                                uint32_t nfds)
{
    /* un cslot por park · ver el comentario en lucas_console_read_or_park */
    seL4_CPtr cslot;
    if (vka_cspace_alloc(st->vka, &cslot) != 0) return 0; /* fall back to scan */
    cspacepath_t cpath;
    vka_cspace_make_path(st->vka, cslot, &cpath);
    if (seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth) != seL4_NoError) {
        vka_cspace_free(st->vka, cslot);
        return 0;   /* fall back to immediate scan */
    }
    sotos_cap_alloc(st, cslot, "console/park");
    st->waiting_reply_cap       = cslot;
    lucas_park_record(st, st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb,
                      cslot, LUCAS_PARK_CONSOLE, 1 /* cslot de vka · liberar */);
    st->waiting_parked_tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    st->console_poll_fds_vaddr  = fds_vaddr;
    st->console_poll_nfds       = nfds;
    st->console_wait_kind       = LUCAS_CONSOLE_WAIT_POLL;
    /* EL DISPARADOR · el box se va a dormir esperando entrada, asi que
     * suelta lo acumulado primero. Un tty real drena su salida antes de que
     * el lector se bloquee; esto es lo mismo, y es lo que junta el eco de una
     * linea entera (con su salida y su prompt) en un solo CHANNEL_DATA.
     *
     * Estaba en el read que no encuentra nada, y ahi no pasa NUNCA: busybox
     * hace poll(stdin) y recien despues read, o sea que se estaciona antes de
     * llegar a un read vacio. Medido: read=0 flushes de 117. */
    if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING)
        { g_so_why = 1; lucas_shell_out_flush(st->ssh_ring_slot); }
    sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_CONSOLE);
    return LUCAS_WAIT4_DEFERRED;
}

/* Park a blocking select/pselect that waits on the console fd (GNU bash readline
 * blocks in pselect(fd0) for input — unlike busybox's poll(stdin,-1)).  Same park
 * machinery as poll; the resume re-runs iomux_select_scan, writing the fd_sets. */
int64_t lucas_console_select_park(lucas_state_t *st, uint32_t nfds,
                                  uint64_t rfds, uint64_t wfds, uint64_t efds)
{
    /* un cslot por park · ver el comentario en lucas_console_read_or_park */
    seL4_CPtr cslot;
    if (vka_cspace_alloc(st->vka, &cslot) != 0) return 0;
    cspacepath_t cpath;
    vka_cspace_make_path(st->vka, cslot, &cpath);
    if (seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth) != seL4_NoError) {
        vka_cspace_free(st->vka, cslot);
        return 0;
    }
    sotos_cap_alloc(st, cslot, "console/park");
    st->waiting_reply_cap       = cslot;
    lucas_park_record(st, st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb,
                      cslot, LUCAS_PARK_CONSOLE, 1 /* cslot de vka · liberar */);
    st->waiting_parked_tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    st->console_poll_fds_vaddr  = rfds;      /* reuse for rfds */
    st->console_poll_nfds       = nfds;
    st->console_sel_wfds_vaddr  = wfds;
    st->console_sel_efds_vaddr  = efds;
    st->console_wait_kind       = LUCAS_CONSOLE_WAIT_SELECT;
    /* EL DISPARADOR · el box se va a dormir esperando entrada, asi que
     * suelta lo acumulado primero. Un tty real drena su salida antes de que
     * el lector se bloquee; esto es lo mismo, y es lo que junta el eco de una
     * linea entera (con su salida y su prompt) en un solo CHANNEL_DATA.
     *
     * Estaba en el read que no encuentra nada, y ahi no pasa NUNCA: busybox
     * hace poll(stdin) y recien despues read, o sea que se estaciona antes de
     * llegar a un read vacio. Medido: read=0 flushes de 117. */
    if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING)
        { g_so_why = 1; lucas_shell_out_flush(st->ssh_ring_slot); }
    sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_CONSOLE);
    return LUCAS_WAIT4_DEFERRED;
}

int64_t lucas_sys_read(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                       uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    int64_t rc;
    if (fd >= LUCAS_MAX_FDS) { rc = -(int64_t)LX_EBADF; goto out; }
    lucas_fd_t *e = &st->fds[fd];

    if (fd_is_opath(e))    { rc = -(int64_t)LX_EBADF; goto out; }
    if (fd_not_readable(e)) { rc = -(int64_t)LX_EBADF; goto out; }
    switch (e->kind) {
        case LUCAS_FD_EVENTFD:
            rc = lucas_eventfd_read(st, e, buf_vaddr, count);
            goto out;
        case LUCAS_FD_TIMERFD: {
            extern int64_t lucas_timerfd_read(lucas_state_t *, lucas_fd_t *, int, uint64_t, uint64_t);
            rc = lucas_timerfd_read(st, e, (int)fd, buf_vaddr, count);
            if (rc == LUCAS_WAIT4_DEFERRED) return rc;
            goto out;
        }
        case LUCAS_FD_SIGNALFD: {
            extern int64_t lucas_signalfd_read(lucas_state_t *, lucas_fd_t *, int, uint64_t, uint64_t);
            rc = lucas_signalfd_read(st, e, (int)fd, buf_vaddr, count);
            if (rc == LUCAS_WAIT4_DEFERRED) return rc;
            goto out;
        }
        case LUCAS_FD_INOTIFY: {
            extern int64_t lucas_inotify_read(lucas_state_t *, lucas_fd_t *, int, uint64_t, uint64_t);
            rc = lucas_inotify_read(st, e, (int)fd, buf_vaddr, count);
            if (rc == LUCAS_WAIT4_DEFERRED) return rc;
            goto out;
        }
        case LUCAS_FD_PIDFD:
            rc = -(int64_t)LX_EINVAL;   /* un pidfd no se lee (Linux: EINVAL) */
            goto out;
        case LUCAS_FD_STDIO:
            if (fd == 0 || e->is_console_tty) {   /* fd0, or /dev/tty (bash readline) */
                rc = lucas_console_read_or_park(st, buf_vaddr, count);
                if (rc == LUCAS_WAIT4_DEFERRED) return rc;  /* propagate park */
                goto out;
            }
            /* Stdout/stderr are not readable. */
            rc = 0;
            goto out;
        case LUCAS_FD_PIPE_READ:
            /* apt arc · O_NONBLOCK (04000) pipe-read MUST return -EAGAIN on an
             * empty pipe, NOT park.  The Debian apt http method sets fd0
             * non-blocking (fcntl F_SETFL O_NONBLOCK) and drains its input pipe
             * in a read-until-EAGAIN loop to know it has the WHOLE `600 URI
             * Acquire` message before it acts.  lucas_pipe_read parks
             * unconditionally on an empty pipe (it has no fd-flag context), so
             * the method's drain loop never saw EAGAIN → it parked forever
             * without ever processing the URI / calling socket(): the apt↔method
             * worker handshake deadlocked.  A blocking read still parks (writers
             * open) or returns 0 (writers gone = EOF) via lucas_pipe_read. */
            if ((e->flags & 04000) && lucas_pipe_would_block_read(e->pipe)) {
                rc = -(int64_t)LX_EAGAIN;
                goto out;
            }
            rc = lucas_pipe_read(st, e->pipe, (uintptr_t)buf_vaddr, (size_t)count);
            goto out;
        case LUCAS_FD_DOOMKBD: {
            /* M2 · Doom raw keyboard. Drain pending events as 2-byte pairs
             * {keycode, down}; non-blocking (rc=0 → DG_GetKey reports "no key").
             * Poll fresh first so a key pressed since the last read is seen. */
            extern void kbd_poll(void);
            extern int  kbd_raw_get(uint8_t*, int*);
            kbd_poll();
            uint8_t kbuf[64]; size_t n = 0;
            size_t cap = (count < sizeof(kbuf)) ? (size_t)count : sizeof(kbuf);
            uint8_t code; int down;
            while (n + 2 <= cap && kbd_raw_get(&code, &down) == 0) {
                kbuf[n++] = code; kbuf[n++] = (uint8_t)down;
            }
            if (n == 0) { rc = 0; goto out; }
            if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, kbuf, n) != 0) {
                rc = -(int64_t)LX_EFAULT; goto out;
            }
            rc = (int64_t)n; goto out;
        }
        case LUCAS_FD_DOOMMOUSE: {
            /* M2 · Doom mouse-look · one 5-byte sample {dx(LE16),dy(LE16),btn}. */
            extern int mouse_raw_get(int*, int*, int*);
            int dx = 0, dy = 0, btn = 0;
            if (mouse_raw_get(&dx, &dy, &btn) != 0) { rc = 0; goto out; }
            if (dx > 32767) dx = 32767;
            if (dx < -32768) dx = -32768;
            if (dy > 32767) dy = 32767;
            if (dy < -32768) dy = -32768;
            uint8_t mb[5] = { (uint8_t)(dx & 0xff), (uint8_t)((dx >> 8) & 0xff),
                              (uint8_t)(dy & 0xff), (uint8_t)((dy >> 8) & 0xff),
                              (uint8_t)btn };
            size_t want = (count < 5) ? (size_t)count : 5;
            if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, mb, want) != 0) {
                rc = -(int64_t)LX_EFAULT; goto out;
            }
            rc = (int64_t)want; goto out;
        }
        case LUCAS_FD_NULL:
            rc = 0; goto out;   /* /dev/null · EOF */
        case LUCAS_FD_ZERO: {  /* /dev/zero · an endless supply of zero bytes */
            static const uint8_t zbuf[1024] = { 0 };
            size_t done = 0;
            while (done < (size_t)count) {
                size_t want = (size_t)count - done;
                if (want > sizeof(zbuf)) want = sizeof(zbuf);
                if (lucas_copy_to_client(st, buf_vaddr + done, zbuf, want)) {
                    rc = (done > 0) ? (int64_t)done : -(int64_t)LX_EFAULT;
                    goto out;
                }
                done += want;
            }
            rc = (int64_t)done; goto out;
        }
        case LUCAS_FD_URANDOM: {
            /* /dev/urandom · fill from the arc4random CSPRNG (same pool as
             * getrandom(2)).  Chunked through a stack buffer like getrandom. */
            extern void sotos_arc4random_buf(void *buf, size_t n);
            uint8_t rbuf[4096];
            size_t want = (count < sizeof(rbuf)) ? (size_t)count : sizeof(rbuf);
            if (want == 0) { rc = 0; goto out; }
            sotos_arc4random_buf(rbuf, want);
            if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, rbuf, want) != 0) {
                rc = -(int64_t)LX_EFAULT; goto out;
            }
            rc = (int64_t)want; goto out;
        }
        case LUCAS_FD_VFS:
            if (!e->mount || !e->mount->ops->read) { rc = -(int64_t)LX_EBADF; goto out; }
            {
                /* VFS read bounce buffer (file-scope g_rd_bounce so the doom
                 * anomaly probe can write a marker into the exact buffer mtio.h
                 * is read into · round-8 suspect for the arena↔orch alias). */
                extern uint8_t g_rd_bounce[4096];
                uint8_t *bounce = g_rd_bounce;
                /* WINE-M1 · Linux returns the FULL count for a regular-file
                 * read(); single-read callers depend on it.  Wine's
                 * read_nls_file() does one read(fd, buf, st_size) and FREES the
                 * buffer + returns NULL unless it gets exactly st_size — so a
                 * 4096-capped read left ntdll's casemap table NULL (→ #VMFault
                 * in ntdll_wcsicmp).  The backends (sotfs/proc) return
                 * min(want, remaining) honouring the offset, so a short backend
                 * read means EOF; loop the 4096 bounce to satisfy the request. */
                size_t total = 0;
                while (total < count) {
                    size_t want = (count - total < 4096) ? (size_t)(count - total) : 4096;
                    /* L8: thread caller state into op_read for canary tracking. */
                    lucas_set_current_caller(st);
                    int64_t got = e->mount->ops->read(e->mount->backend_state,
                                                       e->handle, bounce, want,
                                                       *lucas_fd_cursor(st, e));
                    lucas_set_current_caller(NULL);
                    if (got < 0) { rc = (total > 0) ? (int64_t)total : got; goto out; }
                    if (got == 0) break;                       /* EOF */
                    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr + total,
                                             bounce, (size_t)got) != 0) {
                        rc = -(int64_t)LX_EFAULT;
                        goto out;
                    }
                    *lucas_fd_cursor(st, e) += got;
                    total     += (size_t)got;
                    if ((size_t)got < want) break;             /* short read · EOF */
                }
                rc = (int64_t)total;
                /* inotify · IN_ACCESS.  Solo si alguien vigila algo: la pregunta es
                 * 16 bytes por read, el evento recorre las tablas. */
                if (total > 0 && e->fd_path[0]) {
                    extern int  lucas_inotify_any(void);
                    extern void lucas_inotify_accessed(const char *);
                    if (lucas_inotify_any()) lucas_inotify_accessed(e->fd_path);
                }
                goto out;
            }
        case LUCAS_FD_SOCKET:
            if (e->is_netlink) {             /* apt-T7 · netlink route socket read */
                extern int64_t lucas_sys_recvfrom(lucas_state_t *, uint64_t, uint64_t,
                                                  uint64_t, uint64_t, uint64_t, uint64_t);
                rc = lucas_sys_recvfrom(st, fd, buf_vaddr, count, 0, 0, 0);
                goto out;
            }
            if (e->wayland_connected) {
                rc = lucas_wayland_drain(st, fd, buf_vaddr, count);
                goto out;
            }
            if (e->unix_chan_idx1) {         /* WINE-M1 · AF_UNIX stream (wineserver) */
                extern int64_t lucas_unix_recv(lucas_state_t *, uint64_t, uint64_t, uint64_t);
                rc = lucas_unix_recv(st, fd, buf_vaddr, count);  /* may park (DEFERRED) */
                goto out;
            }
            if (e->tcp_conn != NULL || e->lwip_sess != NULL || e->tcp_gone) {  /*  TCP or lwIP egress (demux) */
                rc = lucas_tcp_recv(st, fd, buf_vaddr, count);  /* routes to the right stack */
                goto out;
            }
            /* read(2) sobre un socket ES recv(2) sin flags (ver el write). */
            {
                extern int64_t lucas_sys_recvfrom(lucas_state_t *, uint64_t, uint64_t,
                                                  uint64_t, uint64_t, uint64_t, uint64_t);
                rc = lucas_sys_recvfrom(st, fd, buf_vaddr, count, 0, 0, 0);
                if (rc == LUCAS_WAIT4_DEFERRED) return rc;   /* park: propagar */
                goto out;
            }
        default:
            break;
    }
    /* Legacy path for is_std fd=0 before kind was set (pre-T4 sotBoxes). */
    if (e->is_std && fd == 0) {
        rc = lucas_console_read_or_park(st, buf_vaddr, count);
        if (rc == LUCAS_WAIT4_DEFERRED) return rc;  /* propagate park */
        goto out;
    }
    rc = -(int64_t)LX_EBADF;
out:
    LUCAS_FS_TRACE("read fd=%lu count=%lu -> %ld",
                   (unsigned long)fd, (unsigned long)count, (long)rc);
    return rc;
}

extern lucas_state_t *sotbox_get_slot(int i);
#include <orch/sotbox.h>   /* SOTBOX_MAX_SLOTS: la de verdad, no una copia que se queda en 8 */

/* Called from orch_fault_loop's idle branch. If a sotbox is parked in
 * WAITING_FOR_CONSOLE and a UART byte is ready, deliver it and unblock the
 * read(fd0). Single foreground shell → at most one parked reader in practice.
 * Wake is best-effort: it fires only in the idle branch (no sotbox faulting);
 * with one interactive busybox that is always true. No deadlock — faults are
 * finite — but with concurrent sotboxes a parked read may wait for a fault to
 * clear (acceptable: this arc runs one foreground shell). */
void lucas_console_resume_parked(void)
{
    extern int64_t iomux_poll_scan(lucas_state_t *st, uintptr_t fds_vaddr,
                                   unsigned int nfds);
    for (int slot = 0; slot < SOTBOX_MAX_SLOTS; ++slot) {
        lucas_state_t *st = sotbox_get_slot(slot);
        if (!st || st->exited) continue;   /* terminada por ^C: su teardown la barre */
        if (lucas_park_find(st, LUCAS_PARK_CONSOLE) < 0) continue;
        /* Focus: don't wake a non-focused box (the shell parked behind a REPL). */
        if (g_console_focus_slot >= 0 && slot != g_console_focus_slot) {
            extern lucas_state_t *sotbox_get_slot(int i);
            lucas_state_t *fh = sotbox_get_slot(g_console_focus_slot);
            if (!fh || fh->exited || !tty_bg_reader(fh)) continue;   /* foco de un job de fondo: no cuenta */
        }
        if (tty_bg_reader(st)) continue;   /* job en segundo plano: espera su `fg` */

        int64_t r;
        if (st->console_wait_kind == LUCAS_CONSOLE_WAIT_POLL) {
            /* poll(stdin,-1): only wake once a byte is ready (do NOT consume
             * it — the client's follow-up read(fd0) drains it). Re-run the scan
             * so revents is written back; wake with the ready-count.  SSH canary
             * shell (Phase B): an SSH_RING box's readiness is the SHELL_IN ring,
             * not the UART. */
            lucas_tty_strip(st);
            if (lucas_tty_pending(st)) {
                /* una linea ya juntada · legible aunque la cola cruda este vacia */
            } else if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING) {
                bytepipe_ring_t *in = (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(st->ssh_ring_slot);
                if (__atomic_load_n(&in->w, __ATOMIC_ACQUIRE) == *lucas_shell_in_rd_slot(st->ssh_ring_slot) &&
                    !__atomic_load_n(&in->eof, __ATOMIC_ACQUIRE))
                    continue;   /* no SSH byte yet (and stdin still open) · stay parked */
            } else if (!lucas_console_data_ready()) {
                continue;
            }
            r = iomux_poll_scan(st, (uintptr_t)st->console_poll_fds_vaddr,
                                (unsigned int)st->console_poll_nfds);
            if (r == 0) continue;   /* still nothing the client asked for · stay parked */
        } else if (st->console_wait_kind == LUCAS_CONSOLE_WAIT_SELECT) {
            /* blocking select/pselect on the console (bash readline): wake once a
             * console byte is ready.  The initial scan already wrote the result
             * sets EMPTY; the wait is on fd0, so report fd0 readable directly
             * (set bit 0 of rfds; wfds/efds stay empty) + return 1. */
            lucas_tty_strip(st);
            if (lucas_tty_pending(st)) {
                /* una linea ya juntada · legible aunque la cola cruda este vacia */
            } else if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING) {
                bytepipe_ring_t *in = (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(st->ssh_ring_slot);
                if (st->dsr_emit == 0 &&
                    __atomic_load_n(&in->w, __ATOMIC_ACQUIRE) == *lucas_shell_in_rd_slot(st->ssh_ring_slot) &&
                    !__atomic_load_n(&in->eof, __ATOMIC_ACQUIRE))
                    continue;   /* no SSH byte yet (and stdin still open) · stay parked */
            } else if (st->dsr_emit == 0 && !lucas_console_data_ready()) {
                continue;
            }
            uint8_t fd0bit = 0x01;
            if (!st->console_poll_fds_vaddr ||
                lucas_copy_to_client(st, st->console_poll_fds_vaddr, &fd0bit, 1) != 0)
                continue;   /* can't report · stay parked */
            r = 1;
        } else {
            /* read(fd0): deliver exactly one byte (UART or SHELL_IN per console_src). */
            int b = lucas_console_src_getbyte(st);
            if (b < 0 && b != LUCAS_CONSOLE_EOF) continue;
            if (b == LUCAS_CONSOLE_EOF) {
                r = 0;   /* the client closed stdin and the ring is drained: read() = 0 */
            } else {
                uint8_t ch = (uint8_t)b;
                r = (lucas_copy_to_client(st, st->console_buf_vaddr, &ch, 1) == 0)
                        ? 1 : -(int64_t)LX_EFAULT;
            }
        }

        {
            int pidx = lucas_park_find(st, LUCAS_PARK_CONSOLE);
            seL4_CPtr rcap = (pidx >= 0) ? st->parks[pidx].reply_cap
                                         : st->waiting_reply_cap;
            /* El HILO que parkeo, no el principal: lucas_park_resume escribe el
             * retorno en SUS registros. */
            seL4_CPtr rtcb = (pidx >= 0) ? st->parks[pidx].tcb
                           : (st->waiting_parked_tcb ? st->waiting_parked_tcb
                                                     : st->client_tcb);
            SOTOS_ASSERT_CAP_LIVE(st, rcap, "console/resume Send");
            lucas_park_resume(rtcb, rcap, r);
            /* owns_cslot = 0 · park_clear NO libera el slot permanente */
            if (pidx >= 0) lucas_park_clear(st, pidx);
        }
        /* El cslot lo libera lucas_park_clear (owns = 1), DESPUES del Send:
         * seL4 consume la reply cap al enviar, asi que liberar antes seria
         * invocar una cap muerta.  Aca solo se baja el marcador compartido. */
        st->waiting_reply_cap      = 0;
        st->waiting_parked_tcb     = 0;
        st->console_buf_vaddr      = 0;
        st->console_poll_fds_vaddr = 0;
        st->console_poll_nfds      = 0;
        st->console_sel_wfds_vaddr = 0;
        st->console_sel_efds_vaddr = 0;
        st->console_wait_kind      = LUCAS_CONSOLE_WAIT_READ;
        sotbox_set_state(st, SOTBOX_STATE_RUNNING);
    }
}

/* TUI · deliver an async signal to a sotbox parked in read(fd0): reply to its
 * saved caller with -EINTR so the read returns, the pending signal is delivered
 * on the return path (lucas_signals_try_deliver), and the guest's handler runs.
 * Returns true if it woke a parked reader, false if the sotbox wasn't parked.
 *
 * Mirrors lucas_console_resume_parked's reply path EXACTLY (register-inject +
 * seL4_Send on the SaveCaller'd console_reply_cslot), but instead of delivering
 * a byte it returns -EINTR (Linux errno 4 → the syscall returns -4) and does NOT
 * consume any input.  Because that resume path bypasses the fault loop's own
 * post-syscall try_deliver (fault_loop.c:501-504), we MUST call try_deliver here
 * after staging the -EINTR return: try_deliver saves the just-staged regs (rax=-4,
 * rip past the syscall) into a sigframe and redirects rip to the SIGWINCH handler.
 * After the handler's rt_sigreturn the guest resumes at the post-read instruction
 * with rax=-4 — exactly Linux's "handler ran, the interrupted read() returns
 * EINTR" semantics.  Only ever called for the WAIT_READ park (SHELL_WINCH); the
 * normal keystroke read-park/resume path is untouched. */
static bool console_wake_eintr(lucas_state_t *st, bool any_wait);
bool lucas_console_wake_parked_eintr(lucas_state_t *st)
{
    return console_wake_eintr(st, false);
}
/* Para una señal del teclado (^C al REPL de python, que espera en poll/select):
 * en Linux un poll/select interrumpido por un handler tambien vuelve con EINTR. */
bool lucas_console_wake_any_eintr(lucas_state_t *st)
{
    return console_wake_eintr(st, true);
}
static bool console_wake_eintr(lucas_state_t *st, bool any_wait)
{
    extern int lucas_signals_try_deliver(lucas_state_t *st,
                                          seL4_UserContext *regs);
    if (!st || lucas_park_find(st, LUCAS_PARK_CONSOLE) < 0) return false;
    /* Only EINTR a plain read(fd0) park.  A poll-park's contract is a ready-count,
     * not -EINTR; leave it parked (the SIGWINCH still delivers on the next syscall
     * return through the fault loop).  `any_wait` (señales del tty) despierta
     * tambien poll/select. */
    if (!any_wait && st->console_wait_kind != LUCAS_CONSOLE_WAIT_READ) return false;
    if (st->waiting_reply_cap == 0) return false;

    /* The thread that parked on the read, not the box's main thread.  This
     * path cannot use lucas_park_resume because lucas_signals_try_deliver
     * rewrites `regs` in place between the fixup and the write. */
    int epidx = lucas_park_find(st, LUCAS_PARK_CONSOLE);
    seL4_CPtr etcb = (epidx >= 0) ? st->parks[epidx].tcb
                   : (st->waiting_parked_tcb ? st->waiting_parked_tcb
                                             : st->client_tcb);
    seL4_UserContext regs;
    if (seL4_TCB_ReadRegisters(etcb, false, 0, 18, &regs) == 0) {
        regs.rax = (uint64_t)(int64_t)(-4);  /* -EINTR · the interrupted read */
        regs.rip += 2;                       /* advance past the syscall instruction */
        regs.rcx  = regs.rip;
        regs.r11  = regs.rflags;
        /* Deliver the pending signal NOW (this wake path bypasses the fault
         * loop's post-syscall try_deliver).  If a deliverable signal is queued,
         * try_deliver rewrites regs in-place to enter the user handler with the
         * staged -EINTR saved in the sigframe. */
        if (st->n_pending > 0) {
            (void)lucas_signals_try_deliver(st, &regs);
        }
        seL4_TCB_WriteRegisters(etcb, false, 0, 18, &regs);
    }
    {
        int pidx = lucas_park_find(st, LUCAS_PARK_CONSOLE);
        seL4_CPtr rcap = (pidx >= 0) ? st->parks[pidx].reply_cap
                                     : st->waiting_reply_cap;
        SOTOS_ASSERT_CAP_LIVE(st, rcap, "console/eintr Send");
        seL4_Send(rcap, seL4_MessageInfo_new(0, 0, 0, 0));
        if (pidx >= 0) lucas_park_clear(st, pidx);
    }
    /* El cslot lo libera lucas_park_clear (owns = 1) · igual que en el resume. */
    st->waiting_reply_cap      = 0;
    st->waiting_parked_tcb     = 0;
    st->console_buf_vaddr      = 0;
    st->console_poll_fds_vaddr = 0;
    st->console_poll_nfds      = 0;
    st->console_sel_wfds_vaddr = 0;
    st->console_sel_efds_vaddr = 0;
    st->console_wait_kind      = LUCAS_CONSOLE_WAIT_READ;
    sotbox_set_state(st, SOTBOX_STATE_RUNNING);
    return true;
}

/* TUI · F1 · deliver a winsize change to the SSH-session FOREGROUND reader.
 * vim/nano run as a forked CHILD sotbox parked in read(fd0); the parent busybox
 * is parked in wait4.  Scan for the box belonging to `session` that is parked on
 * the SSH-ring console (the foreground reader — the child if one is forked, else
 * the busybox itself), update ITS ws, queue SIGWINCH on IT, and EINTR-wake IT so
 * its handler runs and it re-queries TIOCGWINSZ → redraw.  Returns the count
 * woken (0 if none parked — the size still updates so the next read sees it). */
int lucas_console_winch_foreground(uint32_t session, uint16_t cols, uint16_t rows)
{
    extern void lucas_signals_queue_pending(lucas_state_t *st, int sig);
    int woke = 0;
    for (int slot = 0; slot < SOTBOX_MAX_SLOTS; ++slot) {
        lucas_state_t *st = sotbox_get_slot(slot);
        if (!st) continue;
        if (st->console_src != LUCAS_CONSOLE_SRC_SSH_RING) continue;
        if (st->cow_session == 0 || st->cow_session != session) continue;
        /* Update ws on EVERY box in the session (parent + any children) so a
         * subsequent TIOCGWINSZ from any of them is current. */
        if (cols && rows) { st->ws.ws_col = cols; st->ws.ws_row = rows; }
        /* SIGWINCH + EINTR-wake the one that is parked reading the console (the
         * foreground editor; lucas_console_wake_parked_eintr no-ops if not parked). */
        if (lucas_park_find(st, LUCAS_PARK_CONSOLE) >= 0) {
            lucas_signals_queue_pending(st, 28 /*SIGWINCH*/);
            if (lucas_console_wake_parked_eintr(st)) woke++;
        } else {
            /* Not parked (running, or parked in wait4): still queue SIGWINCH so it
             * delivers on the next syscall return through the fault loop. */
            lucas_signals_queue_pending(st, 28 /*SIGWINCH*/);
        }
    }
    printf("[tty] winch-fg woke=%d cols=%u rows=%u\n", woke, cols, rows);
    return woke;
}

/* EL DESCRIPTOR LIBRE MAS BAJO · POSIX lo GARANTIZA.
 *
 * Esto elegia un slot AL AZAR, con este argumento: "OBSD- RANDOM-FD · defeats
 * emulator-fingerprinting via sequential fd pattern".  El argumento esta dado
 * vuelta, y de las dos maneras:
 *
 *   · Linux entrega SIEMPRE el descriptor libre mas bajo, y eso no es un
 *     detalle de implementacion sino una garantia de open(2) sobre la que hay
 *     software escrito.  `close(0); open(...)` para poner un archivo en la
 *     entrada estandar es el idioma clasico; la redireccion del shell es lo
 *     mismo.  Con numeros al azar eso deja de funcionar en silencio.
 *   · Y como huella, es al reves de lo que dice el comentario: el sistema que
 *     devuelve descriptores salteados es el raro.  Abrir dos archivos y mirar
 *     si los numeros son consecutivos es una linea de codigo.
 *
 * Medido: gVisor DupTest.Rlimit comprueba que cada dup() devuelve un numero
 * MAYOR que el anterior — con el azar, un open temprano se llevaba el 104 y el
 * dup siguiente contestaba 3.
 *
 * Y el mas bajo INCLUYE 0, 1 y 2.  Esto empezaba en 3 ("stdio 0/1/2 sigue reservado"), con lo que el idioma de
 * arriba no andaba nunca: tras `close(0)` el open devolvia 3.  ash, en un shell NO interactivo, lanza cada trabajo
 * en segundo plano con `close(0); if (open("/dev/null", O_RDONLY) != 0) error`, asi que todo `cmd &` de un script
 * o de un `sh -c` moria con «sh: can't open '/dev/null': No error information» (el errno era 0: el open no habia
 * fallado, solo devolvio otro numero).  Lo encontro la sonda (orphan-survives-owner).  Lo unico que sigue sin
 * darse es una entrada vieja con is_std y sin kind: esa es la consola, no un hueco.  Los otros asignadores de fds
 * (socket, eventfd, signalfd, timerfd, inotify, pidfd, memfd, SCM_RIGHTS) tenian el mismo 3 y lo mismo. */
static int alloc_fd(lucas_state_t *st) {
    const int limit = lucas_fd_limit(st);
    for (int i = 0; i < limit; ++i)
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) return i;
    return -1;
}

/* L13 · memfd_create(name, flags) → allocate a fresh fd flagged as a wl_shm
 * pool backing.  The fd is sized + pool-allocated by a later ftruncate (the
 * orch shm-pool from A2), then mapped into the guest by mmap (Task B2).  The
 * name/flags are advisory and ignored. */
int64_t lucas_sys_memfd_create(lucas_state_t *st,
                               uint64_t name_ptr, uint64_t flags,
                               uint64_t _a2, uint64_t _a3,
                               uint64_t _a4, uint64_t _a5)
{
    (void)name_ptr; (void)flags; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    int fd = alloc_fd(st);
    if (fd < 0) return -24;                 /* -EMFILE */
    /* Mark the slot in-use so alloc_fd won't hand it out again before mmap.
     * VFS kind with no mount/handle is inert until ftruncate/mmap wire it. */
    st->fds[fd].kind            = LUCAS_FD_VFS;
    st->fds[fd].is_memfd        = 1;
    st->fds[fd].shm_pool_id     = -1;
    st->fds[fd].shm_pool_size   = 0;
    st->fds[fd].shm_guest_vaddr = 0;
    printf("[l13-memfd] fd=%d\n", fd);
    return fd;
}

/* Resolve a client pathname against the sotbox cwd into an absolute, normalized
 * path (collapses "//", ".", ".."). Relative inputs are prefixed with cwd
 * (empty cwd == "/"). Output always starts with '/'. Fidelity: lets the canary
 * shell's `cd`/`ls .`/relative paths behave like a real FS; absolute-path
 * callers are unaffected (an already-absolute, already-normal path round-trips). */
void lucas_resolve_path(lucas_state_t *st, const char *in, char *out, size_t outsz) {
    if (outsz == 0) return;
    char tmp[LUCAS_PATH_MAX * 2];
    const char *cwd = (st && st->cwd[0]) ? st->cwd : "/";
    size_t ti = 0;
    if (in[0] != '/') {                          /* relative → prefix cwd + '/' */
        for (size_t i = 0; cwd[i] && ti < sizeof(tmp) - 2; ++i) tmp[ti++] = cwd[i];
        if (ti == 0 || tmp[ti - 1] != '/') tmp[ti++] = '/';
    }
    for (size_t i = 0; in[i] && ti < sizeof(tmp) - 1; ++i) tmp[ti++] = in[i];
    tmp[ti] = '\0';

    /* Segment-wise normalize: skip empty + ".", pop on "..". */
    const char *segs[64]; size_t seglen[64]; int n = 0;
    size_t i = 0;
    while (tmp[i] && n < 64) {
        while (tmp[i] == '/') i++;
        if (!tmp[i]) break;
        size_t j = i;
        while (tmp[j] && tmp[j] != '/') j++;
        size_t len = j - i;
        if (len == 1 && tmp[i] == '.') {
            /* current dir · skip */
        } else if (len == 2 && tmp[i] == '.' && tmp[i + 1] == '.') {
            if (n > 0) n--;                       /* parent · pop (clamps at root) */
        } else {
            segs[n] = tmp + i; seglen[n] = len; n++;
        }
        i = j;
    }

    size_t oi = 0;
    if (n == 0) { if (outsz >= 2) { out[0] = '/'; out[1] = '\0'; } else out[0] = '\0'; return; }
    for (int s = 0; s < n; ++s) {
        if (oi < outsz - 1) out[oi++] = '/';
        for (size_t k = 0; k < seglen[s] && oi < outsz - 1; ++k) out[oi++] = segs[s][k];
    }
    out[oi] = '\0';
}

/* ── symlink following ───────────────────────────────────────────────────
 *
 * Symlinks were recorded but never followed.  readlink and lstat surfaced them,
 * and everything else treated the link as a file that was not there.  The
 * original rationale was containment ("no open-follow → no escape surface"),
 * and it does not survive contact with what the VFS actually is: there is no
 * host filesystem behind any mount, so a symlink can only name something the
 * same guest could already name directly.  Following adds reach to nothing.
 *
 * What it does add is honesty.  A kernel where `readlink` shows a target but
 * `cat` reports ENOENT does not exist, and a program that notices is one probe
 * away from knowing what it is running on — which is the opposite of the point.
 * Two containment properties are kept deliberately:
 *   · the table is still keyed by session, so one attacker's links stay theirs;
 *   · following happens BEFORE the credential-sensitive path check in open(),
 *     so a link cannot be used to launder an access to /etc/shadow past the
 *     anomaly signal.
 *
 * Linux gives up after 40 link traversals; so do we, with the same ELOOP. */
#define LUCAS_SYMLINK_MAX 40

/* Is `path` itself a symlink (not following it)? */
int lucas_path_is_symlink(lucas_state_t *st, const char *path) {
    return lucas_symlink_get(st->cow_session, path) != NULL;
}

/* Expand the FIRST symlink found scanning `path` left to right.  Returns 1 if
 * something was expanded (the caller re-scans), 0 if nothing was, or a negative
 * errno.  `follow_final` == 0 leaves the last component alone — what lstat,
 * readlink, unlink, rename and O_NOFOLLOW need, since they act on the link. */
static int symlink_expand_once(lucas_state_t *st, char *path, size_t cap,
                               int follow_final) {
    size_t n = strlen(path);
    for (size_t i = 1; i <= n; ++i) {
        if (path[i] != '/' && path[i] != '\0') continue;
        if (path[i] == '\0' && !follow_final) break;

        /* Los buffers de trabajo van por la CAPACIDAD DEL LLAMADOR, no por
         * LUCAS_PATH_MAX.  Estaban en 256 y eso truncaba el camino DENTRO del
         * expansor: con un buffer de 8 KiB, la primera expansion devolvia un
         * camino de 256 caracteres, las siguientes ya no encontraban enlaces y
         * la funcion contestaba "no hay nada que expandir" en vez de llegar al
         * tope de saltos.  Un bucle de enlaces se veia como un camino corto.
         *
         * Estaticos porque orch corre en un solo hilo y 24 KiB de marco no
         * entran en sus 64 KiB de pila; no hay reentrada (lucas_follow_symlinks
         * llama a esto en un bucle, no anidado). */
        static char prefix[8192];
        if (i >= sizeof(prefix)) return -(int)LX_ENAMETOOLONG;
        memcpy(prefix, path, i);
        prefix[i] = '\0';
        const char *tgt = lucas_symlink_get(st->cow_session, prefix);
        if (!tgt) continue;

        /* Rebuild as <target, resolved against the link's directory> + <rest>. */
        static char joined[16384];
        size_t ji = 0;
        if (tgt[0] == '/') {
            for (size_t k = 0; tgt[k] && ji < sizeof(joined) - 1; ++k) joined[ji++] = tgt[k];
        } else {
            size_t dir = i;                       /* strip the link's own leaf */
            while (dir > 0 && prefix[dir - 1] != '/') dir--;
            for (size_t k = 0; k < dir && ji < sizeof(joined) - 1; ++k) joined[ji++] = prefix[k];
            for (size_t k = 0; tgt[k] && ji < sizeof(joined) - 1; ++k) joined[ji++] = tgt[k];
        }
        for (size_t k = i; path[k] && ji < sizeof(joined) - 1; ++k) joined[ji++] = path[k];
        joined[ji] = '\0';
        if (ji >= sizeof(joined) - 1) return -(int)LX_ENAMETOOLONG;

        static char out[8192];
        lucas_resolve_path(st, joined, out, sizeof(out));
        if (strlen(out) >= cap) return -(int)LX_ENAMETOOLONG;
        memcpy(path, out, strlen(out) + 1);
        return 1;
    }
    return 0;
}

/* Follow every symlink in `path` in place.  0, or -ELOOP / -ENAMETOOLONG. */
int lucas_follow_symlinks(lucas_state_t *st, char *path, size_t cap,
                          int follow_final) {
    for (int hop = 0; hop < LUCAS_SYMLINK_MAX; ++hop) {
        int r = symlink_expand_once(st, path, cap, follow_final);
        if (r < 0) {
            /* UN CAMINO QUE CRECE AL EXPANDIRSE ES UN BUCLE, NO UN CAMINO LARGO.
             *
             * Si ya seguimos AL MENOS UN enlace y la expansion siguiente no
             * entra, lo que hay es un enlace que se nombra a si mismo — el
             * clasico `X -> X/child`, donde cada salto agrega "/child" y el
             * camino no converge nunca.  Linux contesta ELOOP ahi porque NO
             * expande textualmente: resuelve componente a componente contando
             * enlaces, y llega a 40 antes de quedarse sin lugar.
             *
             * Si el desborde pasa en el PRIMER salto, el camino ya venia
             * demasiado largo de entrada y ENAMETOOLONG es la respuesta
             * correcta.
             *
             * Esto lo encontro una regresion propia: al dejar de truncar por
             * dentro (que era el bug anterior), la expansion empezo a
             * desbordar de verdad y dos ParamSymlinkTest que pasaban por
             * ACCIDENTE —el truncamiento los hacia dar la vuelta hasta los 40
             * saltos— pasaron a contestar ENAMETOOLONG. */
            if (r == -(int)LX_ENAMETOOLONG && hop > 0) return -(int)LX_ELOOP;
            return r;
        }
        if (r == 0) return 0;
    }
    return -(int)LX_ELOOP;
}

/* Did the caller write a trailing slash?  It is not cosmetic: "x/" asserts that
 * x is a directory.  Linux follows a final symlink when the path ends in one
 * (the slash refers to the directory the link names, not to the link), and
 * answers ENOTDIR when what it finds is not a directory.  lucas_resolve_path
 * normalises the slash away, so the question has to be asked of the RAW string
 * before resolution — which is also why "PathNotCleaned" is a test name. */
int lucas_path_trailing_slash(const char *raw) {
    if (!raw) return 0;
    size_t n = strlen(raw);
    return n > 1 && raw[n - 1] == '/';
}

/* Walk a path the way the kernel does: component by component, checking each
 * one as it goes.
 *
 * lucas_resolve_path collapses ".." TEXTUALLY, so "/does_not_exist/../tmp/f"
 * becomes "/tmp/f" and succeeds.  Linux never cleans a path before resolving
 * it: the walk reaches "/does_not_exist", finds nothing, and stops with ENOENT.
 * The difference is visible to any program with two stat calls and no
 * privileges, which makes it a fingerprint as much as a compatibility gap.
 * (gVisor: StatTest.PathNotCleaned.)
 *
 * The same walk answers a second question correctly.  A component in the MIDDLE
 * of a path that exists but is not a directory is ENOTDIR, not ENOENT — the
 * complaint is that the walk cannot continue, not that the leaf is absent.
 * (gVisor: StatTest.ChildOfNonDir.)
 *
 * Returns 0 if every intermediate component resolves to a directory, or a
 * negative errno for the first one that does not.  The FINAL component is not
 * checked: whether it must exist is the caller's business. */
static int access_mode_allows_ex(const lucas_state_t *st, unsigned amode,
                                 unsigned st_mode, int use_permitted);
int lucas_dir_permission(lucas_state_t *st, const char *dir, unsigned want);
void lucas_parent_dir(const char *path, char *out, size_t cap);

int lucas_path_walk_check(lucas_state_t *st, const char *raw)
{
    if (!raw || !raw[0]) return 0;

    char acc[LUCAS_PATH_MAX];
    size_t ai = 0;
    if (raw[0] == '/') { acc[ai++] = '/'; }
    else {
        const char *cwd = (st->cwd[0]) ? st->cwd : "/";
        for (size_t i = 0; cwd[i] && ai < sizeof(acc) - 2; ++i) acc[ai++] = cwd[i];
        if (ai == 0 || acc[ai - 1] != '/') acc[ai++] = '/';
    }
    acc[ai] = '\0';

    const char *p = raw;
    while (*p == '/') p++;
    while (*p) {
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t seglen = (size_t)(p - seg);
        while (*p == '/') p++;
        if (*p == '\0') break;                 /* this was the final component */
        if (seglen == 1 && seg[0] == '.') continue;

        if (seglen == 2 && seg[0] == '.' && seg[1] == '.') {
            /* Applied to what the walk has actually reached, and only AFTER the
             * directory so far has been confirmed to exist — which is the whole
             * difference from collapsing it textually. */
            size_t n = strlen(acc);
            while (n > 1 && acc[n - 1] == '/') n--;
            while (n > 1 && acc[n - 1] != '/') n--;
            if (n < 1) n = 1;
            acc[n] = '\0';
            continue;
        }
        size_t n = strlen(acc);
        if (n + seglen + 2 >= sizeof(acc)) return -(int)LX_ENAMETOOLONG;
        if (n == 0 || acc[n - 1] != '/') acc[n++] = '/';
        memcpy(acc + n, seg, seglen);
        acc[n + seglen] = '\0';

        if (lucas_follow_symlinks(st, acc, sizeof(acc), 1) < 0) return -(int)LX_ELOOP;

        const char *sfx = NULL;
        const vfs_mount_t *m = vfs_resolve(st, acc, &sfx);
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        if (!m || !m->ops->stat || m->ops->stat(m->backend_state, sfx, &sb) < 0)
            return -(int)LX_ENOENT;
        if ((sb.st_mode & LX_S_IFMT) != LX_S_IFDIR) return -(int)LX_ENOTDIR;
        /* Every intermediate directory has to be SEARCHABLE, which is what
         * may_lookup() enforces on each step of link_path_walk.  Without it a
         * caller that cannot enter a directory still learns whether a name
         * inside it exists — the errno leaks exactly what the mode denies.
         * (gVisor: UnlinkTest.ParentDegradedPermissions expects EACCES from
         * stat, for a name that is there AND for one that is not.) */
        if (!access_mode_allows_ex(st, 1 /*X_OK*/, (unsigned)sb.st_mode,
                                   /*use_permitted=*/0))
            return -(int)LX_EACCES;
    }
    return 0;
}

/* lucas_resolve_path + symlink following, the form most callers want. */
int lucas_resolve_path_follow(lucas_state_t *st, const char *in, char *out,
                              size_t outsz, int follow_final) {
    lucas_resolve_path(st, in, out, outsz);
    return lucas_follow_symlinks(st, out, outsz, follow_final);
}

/* WINE-M1 · create an empty VFS node at `path` (resolved against the caller's
 * cwd) so a later lstat/stat sees it exist.  Used by AF_UNIX bind() to
 * materialize the wineserver "socket" file: the wine launcher polls
 * lstat("socket") in a retry loop and only proceeds to connect() once the file
 * appears — our rendezvous registered the listener but created no filesystem
 * node, so wine spun and bailed.  Returns 0 on success / already-exists, <0 on
 * error.  (op_stat reports it S_IFREG, not S_IFSOCK — wine's poll only needs
 * existence; the actual connect rides the AF_UNIX rendezvous, not the file.) */
int lucas_vfs_create_node(lucas_state_t *st, const char *path) {
    char resolved[LUCAS_PATH_MAX];
    lucas_resolve_path(st, path, resolved, sizeof(resolved));
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, resolved, &suffix);
    if (!m || !m->ops->open) return -1;
    void *handle = NULL;
    /* O_CREAT(0x40)|O_WRONLY(0x1) · mode S_IFSOCK|0600 so op_stat/op_fstat
     * report S_ISSOCK (wine rejects a non-socket: "'…/socket' is not a socket"). */
    int rc = m->ops->open(m->backend_state, suffix, 0x40 | 0x1,
                          LX_S_IFSOCK | 0600, &handle);
    if (rc < 0) return rc;
    if (handle && m->ops->close) m->ops->close(m->backend_state, handle);
    printf("[unix] bind · materialized socket node '%s' (S_IFSOCK)\n", resolved);
    return 0;
}

int64_t lucas_chdir_resolve(lucas_state_t *st, const char *in) {
    char resolved[LUCAS_PATH_MAX];
    lucas_resolve_path(st, in, resolved, sizeof(resolved));
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, resolved, &suffix);
    if (!m || !m->ops->stat) return -(int64_t)2;             /* -ENOENT */
    struct lx_stat sb;
    if (m->ops->stat(m->backend_state, suffix, &sb) < 0) return -(int64_t)2;
    if ((sb.st_mode & LX_S_IFMT) != LX_S_IFDIR) return -(int64_t)20;  /* -ENOTDIR */
    size_t i = 0;
    for (; resolved[i] && i < sizeof(st->cwd) - 1; ++i) st->cwd[i] = resolved[i];
    st->cwd[i] = '\0';
    return 0;
}

/* One-shot absolute-path override · openat sets this to a dir-fd-resolved path so
 * lucas_sys_open opens THAT instead of cwd-resolving path_vaddr.  Single-threaded
 * orch · consumed (cleared) on the next lucas_sys_open entry. */
/* persona-coherence · in a Tier-2 honey SSH session (cow_session != 0) the
 * persona is Alpine/musl, which has NO glibc multiarch dir.  Hide any path under
 * /lib/x86_64-linux-gnu (or /usr/lib/x86_64-linux-gnu) so stat/open/getdents
 * report it absent — the one Debian/Ubuntu tell in the otherwise-Alpine session.
 * Safe now that the SSH login shell is musl alpine-bash (it loads its libs from
 * /usr/lib, not the glibc multiarch dir).  Operator (cow_session == 0) sees the
 * real tree (the glibcdyn / TUI fixtures still need it for their guests). */
bool lucas_persona_hides(const lucas_state_t *st, const char *path) {
    if (!st || st->cow_session == 0 || !path) return false;
    /* sotctl · the operator's native CLI — a real distro has no such binary, so it
     * is invisible to EVERY attacker session (stat/open/getdents → ENOENT); the
     * operator's trusted shell (cow_session == 0) still sees + runs it. */
    if (strstr(path, "sotctl") != NULL) return true;
    /* LO QUE SE OCULTA LO DECIDE LA LIBC, NO UN «¿es Debian?».
     *
     * Esto preguntaba `profile == DEBIAN` y, si la respuesta era no, ocultaba el
     * directorio multiarch de glibc — el tell de glibc EN ALPINE.  Con la
     * tercera persona eso contesta al reves: Fedora es glibc, caia en el `else`
     * de Alpine, y el sistema le escondia sus PROPIAS bibliotecas.  El sintoma
     * fue exacto y se midio:
     *
     *   bash: error while loading shared libraries: libtinfo.so.6:
     *         cannot open shared object file
     *
     * es decir, la sesion Fedora no llegaba a abrir un shell.  Un booleano de
     * dos valores decidiendo sobre un hecho de tres no contesta «no se»:
     * contesta lo del otro lado, y con toda confianza.
     *
     * La pregunta correcta es con que libc esta hecha la distro: una musl no
     * puede mostrar el multiarch de glibc, y una glibc no puede mostrar el
     * cargador de musl ni /lib/apk. */
    {
        extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
        lucas_persona_t pc;
        if (!lucas_persona_session_get(st->cow_session, &pc))
            return strstr(path, "x86_64-linux-gnu") != NULL;  /* sin ctx · Alpine */
        /* EL GESTOR DE PAQUETES DE OTRA FAMILIA ES UN TELL TAN BUENO COMO LA
         * LIBC · un `command -v apk apt dnf rpm dpkg` es de los primeros
         * comandos de cualquier recon, y hoy `dpkg` contestaba en TODAS las
         * sesiones porque esta en el PATH del sysroot.  Un box que dice ser
         * Fedora y tiene dpkg no necesita mas analisis.
         *
         * Se compara el NOMBRE del archivo entero, no una subcadena: con
         * `strstr(path, "apt")` se ocultarian `/usr/bin/adapter` y cualquier
         * ruta que lleve esas tres letras. */
        {
            /* EL CATALOGO DICE QUE GESTOR ES DE QUIEN · aqui habia tres listas
             * escritas a mano (M_APK/M_APT/M_DNF) y un if que las elegia por
             * el nombre del gestor.  Una persona nueva con `zypper` no calzaba
             * en ninguna, `mine` quedaba NULL, y el box mostraba apk, apt,
             * dpkg y rpm a la vez — un caso que el codigo no reconoce y
             * contesta que si.
             *
             * Ahora cada fila trae SUS binarios (pkg_bins) y la regla se lee
             * sola: se oculta lo que pertenece a OTRA persona del catalogo y no
             * a la mia.  Agregar una distro con un gestor nuevo no toca esto. */
            const char *b = path;
            for (const char *q = path; *q; ++q) if (*q == '/') b = q + 1;
            if (!lucas_persona_pkg_owns(&pc, b)) {
                for (int i = 0; i < lucas_persona_count(); ++i) {
                    const lucas_persona_t *o = lucas_persona_at(i);
                    if (o && lucas_persona_pkg_owns(o, b)) return true;
                }
            }
        }

        /* Y LA DISPOSICION DEL SISTEMA DE ARCHIVOS, POR EL MISMO MOTIVO ─────
         *
         * El binario del gestor era la mitad del tell; la otra mitad es donde
         * la distro pone las cosas.  El tier 2 sirve UNA tabla —con forma de
         * Alpine— a las cuatro personas, asi que la caja «Fedora Linux 42»
         * mostraba /etc/alpine-release, /etc/apk/repositories, /lib/apk/db/ y
         * /etc/crontabs/root.  Un `ls /etc` lo descubre; no hace falta mirar el
         * kernel, que es lo unico que la propuesta acepta que sea fachada.
         *
         * Misma regla, misma forma: lo que es de OTRA persona del catalogo y
         * no mio, no existe.  Ver el campo `layout`. */
        if (!lucas_persona_layout_owns(&pc, path)) {
            for (int i = 0; i < lucas_persona_count(); ++i) {
                const lucas_persona_t *o = lucas_persona_at(i);
                if (o && lucas_persona_layout_owns(o, path)) return true;
            }
        }

        if (strcmp(pc.libc, "glibc") == 0)
            return strstr(path, "ld-musl") != NULL ||
                   strstr(path, "/lib/apk") != NULL;   /* tells de musl/apk */
        return strstr(path, "x86_64-linux-gnu") != NULL; /* tell de glibc en musl */
    }
}

/* ── /lib64 · DONDE LA FAMILIA RHEL BUSCA SUS BIBLIOTECAS ────────────────────
 *
 * Todo el closure de glibc se instala en el multiarch de Debian
 * (`/usr/lib/x86_64-linux-gnu/`, ver src/CMakeLists.txt).  Debian lo busca ahi
 * y Fedora en `/lib64`, asi que en una sesion Fedora un
 * `ls /lib64/ld-linux-x86-64.so.2` —de los primeros comandos de cualquier recon
 * sobre un binario dinamico— no contestaba nada.  Esto reescribe esas rutas al
 * sitio real: la sesion ve el camino que su distro tiene y abre el archivo que
 * hay.
 *
 * LO QUE NO SE HACE, Y POR QUE.  Lo coherente del todo seria ademas OCULTAR
 * `/lib/x86_64-linux-gnu` a Fedora, porque una Fedora no tiene ese directorio.
 * No se puede todavia: el cargador que corre la sesion es el `ld-linux` de
 * Debian, con SU ruta de busqueda compilada adentro, y esconderle el multiarch
 * le saca las bibliotecas al propio shell — que es exactamente el fallo que
 * este arco acaba de arreglar por el otro lado.  Se cierra el dia que haya un
 * `ld-linux` de Fedora en el binstore, y queda escrito para que no se lea como
 * un olvido.
 *
 * Devuelve 1 si reescribio.  Se aplica DESPUES de lucas_persona_hides, que
 * tiene que ver la ruta tal como la pidio el programa. */
static int lucas_persona_rewrite(const lucas_state_t *st, char *path, size_t cap)
{
    if (!st || st->cow_session == 0 || !path) return 0;
    const char *rest;
    if      (strncmp(path, "/lib64/", 7) == 0)      rest = path + 7;
    else if (strncmp(path, "/usr/lib64/", 11) == 0) rest = path + 11;
    else return 0;
    if (!*rest) return 0;

    extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
    lucas_persona_t pc;
    if (!lucas_persona_session_get(st->cow_session, &pc)) return 0;
    /* TODA persona glibc, no solo la familia RHEL.
     *
     * Estaba acotado a `pkg == dnf` porque el sintoma se vio midiendo Fedora.
     * Medir Debian despues mostro lo mismo: en una Debian de verdad
     * `/lib64/ld-linux-x86-64.so.2` EXISTE —es el enlace que todo binario
     * dinamico lleva en su PT_INTERP— y aqui no contestaba.  Un box que dice
     * ser Debian donde no esta el cargador que sus propios binarios nombran es
     * un tell de un `ls`.
     *
     * Alpine queda fuera sola: es musl, no tiene /lib64 en absoluto. */
    if (strcmp(pc.libc, "glibc") != 0) return 0;

    char tmp[LUCAS_PATH_MAX];
    int n = snprintf(tmp, sizeof tmp, "/usr/lib/x86_64-linux-gnu/%s", rest);
    if (n <= 0 || (size_t)n >= sizeof tmp || (size_t)n >= cap) return 0;
    memcpy(path, tmp, (size_t)n + 1);
    return 1;
}

/* ── LA BIBLIOTECA DE SU DISTRO, SI LA HAY ───────────────────────────────────
 *
 * La caja tiene UN sysroot, asi que `libcrypto.so.3` es un archivo y solo puede
 * ser uno.  Mientras las diferencias entre distros fueron cosmeticas eso
 * alcanzo; dejo de alcanzar apenas entraron binarios enlazados a OpenSSL:
 *
 *   openssl: /lib/…/libssl.so.3: version `OPENSSL_3.4.0' not found
 *   curl: undefined symbol: curl_easy_ssls_import, version CURL_OPENSSL_4
 *
 * Debian pide simbolos de 3.4 y la compartida era la 3.2.6 de Fedora.  No es un
 * bug: era el techo de la arquitectura.
 *
 * Esto lo levanta sin duplicar el cierre entero —no entra en la imagen— :
 * las bibliotecas que CHOCAN se guardan en `/usr/lib/<os_id>/x86_64-linux-gnu/`
 * y esta funcion las busca AHI PRIMERO.  Las que no chocan, que son la mayoria,
 * siguen siendo una sola copia compartida.
 *
 * Se paga un `stat` extra por cada apertura de biblioteca.  Es el precio de que
 * dos distros con la misma soname y distintos simbolos convivan, y solo se paga
 * en los caminos que empiezan por /lib o /usr/lib. */
static int lucas_persona_lib_private(const lucas_state_t *st, char *path, size_t cap)
{
    if (!st || st->cow_session == 0 || !path) return 0;
    /* solo rutas de biblioteca · ni /etc ni /tmp ni nada mas */
    const char *base = NULL;
    if      (!strncmp(path, "/lib/x86_64-linux-gnu/", 22))     base = path + 22;
    else if (!strncmp(path, "/usr/lib/x86_64-linux-gnu/", 26)) base = path + 26;
    else return 0;
    if (!*base || strchr(base, '/')) return 0;   /* un nombre suelto, no un arbol */

    extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
    lucas_persona_t pc;
    if (!lucas_persona_session_get(st->cow_session, &pc) || !pc.os_id[0]) return 0;

    char cand[LUCAS_PATH_MAX];
    int n = snprintf(cand, sizeof cand, "/usr/lib/%s/x86_64-linux-gnu/%s", pc.os_id, base);
    if (n <= 0 || (size_t)n >= sizeof cand || (size_t)n >= cap) return 0;

    const char *sfx = NULL;
    const vfs_mount_t *m = vfs_resolve((lucas_state_t *)st, cand, &sfx);
    if (!m || !m->ops->stat) return 0;
    struct lx_stat sb;
    memset(&sb, 0, sizeof sb);
    if (m->ops->stat(m->backend_state, sfx, &sb) < 0) return 0;   /* esta distro no la tiene */
    if ((sb.st_mode & LX_S_IFMT) != LX_S_IFREG) return 0;

    memcpy(path, cand, (size_t)n + 1);
    return 1;
}

static const char *g_open_path_override = NULL;

/* El aviso de instalacion de persistencia, compartido: lo da el openat que
 * abre un camino de persistencia para escribir, y tambien el rename que deja
 * un archivo en uno (`sed -i ~/.profile` escribe un temporal y lo renombra:
 * nunca abre el destino, y la instalacion pasaba sin aviso). */
void lucas_persistence_install_emit(lucas_state_t *st, const char *path,
                                    const char *via)
{
    printf("[lucas] persistence install · path=%s · slot=%d (%s)\n",
           path, st->slot_index, via);
    sotos_audit_emit(SOTGUARD_KIND_PERSISTENCE_INSTALL,
                     (uint32_t)st->slot_index, /*arg0=*/0);
    /* Y AL STREAM DE ANOMALIAS, que es donde no estaba.
     *
     * Este sitio emitia el printf, el AUDIT y el sottrace de abajo, y
     * ninguno de los tres es el stream que consume el proceso de
     * anomalias. Medido sobre una sesion de atacante real, el stream
     * completo era 2x tcp-open, 7x write (todas de .ash_history) y 5x
     * exec: el unico IOC de la sesion no figuraba, y la sesion se leia
     * como ruido de shell.
     *
     * Va despues del AUDIT a proposito: si el forward falla (no hay EP
     * de anomalias, o el pid no es de un sotbox) el registro forense ya
     * quedo hecho. Ver docs/known-gaps.md 9q. */
    (void)anomaly_forward_sync(st, ANOMALY_EV_PERSISTENCE_INSTALL,
                               (uint64_t)st->slot_index);
    /* Surface the persistence attempt as a distinct event so the
     * operator `watch` monitor flags it (⛔ PERSIST) instead of letting
     * it read as a generic CYAN "RECON open". */
    trace_emit_persistence(st->slot_index,
                           (uint32_t)st->synthetic_pid, path);
}

int64_t lucas_sys_open(lucas_state_t *st, uint64_t path_vaddr,
                       uint64_t flags, uint64_t mode,
                       uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    char rawpath[LUCAS_PATH_MAX];
    int slen = lucas_copy_cstr_from_client(st, path_vaddr, rawpath, sizeof(rawpath));
    if (slen < 0) return -(int64_t)LX_EFAULT;
    char path[LUCAS_PATH_MAX];
    int created_hint = 0, isdir_hint = 0;                  /* inotify · IN_CREATE / IN_ISDIR */
    if (g_open_path_override) {                            /* openat dir-fd path */
        strncpy(path, g_open_path_override, sizeof(path) - 1);
        path[sizeof(path) - 1] = '\0';
        g_open_path_override = NULL;                       /* one-shot · consumed */
    } else {
        lucas_resolve_path(st, rawpath, path, sizeof(path));   /* cwd + "."/".." → absolute */
    }

    /* O_TMPFILE (__O_TMPFILE 0x400000 | O_DIRECTORY 0x10000 == 0x410000) ·
     * `open(dir, O_TMPFILE|O_RDWR)` asks the kernel to create an ANONYMOUS
     * regular file in directory `dir`.  Our VFS has no anonymous-inode support,
     * and without this guard the open silently succeeds with a handle to the
     * DIRECTORY inode → the caller's first write returns EISDIR.  apt's FileFd
     * (and most O_TMPFILE users) fall back to a named mkstemp + rename when the
     * O_TMPFILE open returns an error — a path our session-upper VFS handles
     * (partial/<name> creates + rename are proven).  Return EOPNOTSUPP so the
     * caller takes that fallback instead of writing into a directory. */
    if ((flags & 0x410000) == 0x410000) {
        printf("[fs] open · O_TMPFILE on '%s' → -EOPNOTSUPP (caller falls back to named temp)\n",
               path);
        return -(int64_t)95;  /* -EOPNOTSUPP */
    }

    /* Follow symlinks, every component and any depth — the one-level,
     * session-only substitution this replaces covered apk's flat soname links
     * and nothing else (see lucas_follow_symlinks for why following is not an
     * escape surface here).
     *
     * O_NOFOLLOW asks for the link itself: Linux answers ELOOP unless O_PATH is
     * also set, in which case the caller gets a handle on the link.  The
     * intermediate components are followed either way — O_NOFOLLOW has only
     * ever applied to the final one. */
    const int opath = (flags & 0x200000) != 0;   /* O_PATH · ver mas abajo */
    /* Con O_PATH sobreviven TRES banderas y ninguna mas: O_CLOEXEC, O_DIRECTORY
     * y O_NOFOLLOW.  El resto —O_RDWR, O_DIRECT, O_SYNC, O_NONBLOCK, O_APPEND—
     * describe una forma de usar el archivo que este descriptor no tiene, y
     * Linux las descarta en vez de guardarlas.  Guardarlas hacia que F_GETFL
     * contestara con banderas que no significan nada aca.
     * (gVisor: FcntlTest.GetOpathFlag compara F_GETFL contra exactamente esos
     *  tres.) */
    if (opath) flags &= (0x200000 /*O_PATH*/ | 0x80000 /*O_CLOEXEC*/ |
                         0x10000 /*O_DIRECTORY*/ | 0x20000 /*O_NOFOLLOW*/);
    {
        int nofollow  = (flags & 0x20000) != 0;    /* O_NOFOLLOW */
        /* O_CREAT|O_EXCL never follows the final component either — that is the
         * whole point of the combination, and a kernel that followed it would
         * hand the caller exactly the race it asked to be protected from.  An
         * existing link is EEXIST even when it dangles. */
        int excl = (flags & 0x40) && (flags & 0x80);   /* O_CREAT | O_EXCL */
        int final_is_link = lucas_path_is_symlink(st, path);
        int frc = lucas_follow_symlinks(st, path, LUCAS_PATH_MAX,
                                        /*follow_final=*/!nofollow && !excl);
        if (frc < 0) return (int64_t)frc;
        if (excl && final_is_link) return -(int64_t)LX_EEXIST;
        if (nofollow && final_is_link && !opath) return -(int64_t)LX_ELOOP;
    }

    /* The refusals Linux makes on the flags and the path's own type, before it
     * opens anything.  Each of these used to succeed and hand back a usable
     * descriptor, which is worse than a wrong errno: the caller proceeds.
     *
     *   ""                  ENOENT        · an empty path names nothing
     *   over-long path      ENAMETOOLONG  · truncating it opens a DIFFERENT file
     *   dir + O_WRONLY/RDWR EISDIR        · a directory is not writable
     *   dir + O_CREAT       EISDIR
     *   dir + O_DIRECT      EINVAL
     *   non-dir + O_DIRECTORY ENOTDIR     · including with O_PATH
     *   trailing slash on a non-directory ENOTDIR, or EISDIR under O_CREAT
     */
    {
        /* Empty in open(2) and in openat(2) alike: neither supports
         * AT_EMPTY_PATH, so there is no form where "" names something. */
        if (rawpath[0] == '\0') return -(int64_t)LX_ENOENT;
        if (slen >= (int)sizeof(rawpath) - 1)
            return -(int64_t)LX_ENAMETOOLONG;

        /* O_PATH IGNORA EL MODO DE ACCESO.
         *
         * Con O_PATH el descriptor no sirve para leer ni escribir: nombra un
         * lugar del arbol, nada mas.  Por eso Linux ignora todos los bits
         * salvo O_CLOEXEC, O_DIRECTORY y O_NOFOLLOW — y en particular NO
         * rechaza O_RDWR sobre un directorio, que es lo que sotOs hacia.
         * (gVisor: FcntlTest.GetOpathFlag abre un DIRECTORIO con
         *  O_RDWR|O_DIRECT|O_SYNC|O_NONBLOCK|O_APPEND|O_PATH y espera que
         *  salga bien y que F_GETFL devuelva solo los tres que sobreviven.) */
        int acc        = opath ? 0 : (int)(flags & 3);
        int wants_write = (acc == 1 || acc == 2);
        int o_creat    = (flags & 0x40) != 0;
        int o_direct   = (flags & 0x4000) != 0;
        int o_dir      = (flags & 0x10000) != 0;
        int slash      = lucas_path_trailing_slash(rawpath);

        const char *sfx = NULL;
        const vfs_mount_t *vm = vfs_resolve(st, path, &sfx);
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        int have = (vm && vm->ops->stat &&
                    vm->ops->stat(vm->backend_state, sfx, &sb) >= 0);
        int isdir = have && (sb.st_mode & LX_S_IFMT) == LX_S_IFDIR;
        created_hint = (o_creat && !have);
        isdir_hint   = isdir;

        /* O_CREAT|O_EXCL on ANYTHING that already exists is EEXIST, and that
         * is decided before the directory rules: the caller asked to create
         * something new, and the complaint is that the name is taken, not what
         * kind of thing took it.  (gVisor: OpenTest.MustCreateExisting checks
         * both an existing directory and an existing file.) */
        if (o_creat && (flags & 0x80 /*O_EXCL*/) && have)
            return -(int64_t)LX_EEXIST;

        if (isdir) {
            if (wants_write || o_creat) return -(int64_t)LX_EISDIR;
            /* O_TRUNC asks to discard contents, which a directory does not have
             * in any sense truncate(2) can act on — EISDIR even for a read-only
             * open.  (gVisor: OpenTest.OTruncAndReadOnlyDir; the FILE form of
             * the same call must still succeed.) */
            if (flags & 0x200 /*O_TRUNC*/) return -(int64_t)LX_EISDIR;
            if (o_direct && !opath)     return -(int64_t)LX_EINVAL;
        } else if (slash) {
            /* "x/" says x is a directory.  If it exists and is not one that is
             * ENOTDIR; if it does not exist, O_CREAT cannot create a directory,
             * so Linux answers EISDIR rather than making a file named "x/". */
            if (have)    return -(int64_t)LX_ENOTDIR;
            if (o_creat) return -(int64_t)LX_EISDIR;
        }
        if (o_dir && have && !isdir) return -(int64_t)LX_ENOTDIR;

        /* Creating a file needs WRITE on the directory that will hold it.
         * Without this, O_CREAT succeeded in a directory the caller cannot
         * write — which is a containment gap, not only a wrong errno.
         * Only for a name that does not exist yet: opening an EXISTING file
         * is governed by that file's own mode, not the directory's.
         * (gVisor: MkdirTest.FailsOnDirWithoutWritePerms checks mkdir AND
         * open(O_CREAT) against the same 0555 parent.) */
        if (o_creat && !have && !opath) {
            char pdir[LUCAS_PATH_MAX];
            lucas_parent_dir(path, pdir, sizeof(pdir));
            int pr = lucas_dir_permission(st, pdir, 2 /*W_OK*/);
            if (pr < 0) return (int64_t)pr;
        }
    }

    /* persona-coherence · hide the glibc multiarch dir from the Alpine honey
     * session (musl persona has no /lib/x86_64-linux-gnu).  ENOENT on open. */
    if (lucas_persona_hides(st, path)) return -(int64_t)2;

    /* ── ¿ALGUIEN TOCO UN SEÑUELO? ────────────────────────────────────────
     *
     * Un señuelo existe PARA SER ENCONTRADO, asi que lo unico que importa es
     * cuando alguien lo abre, quien, y que creyo estar abriendo.  Se sirve
     * como cualquier otro archivo: una respuesta distinta seria el rastro que
     * lo delata.  La comparacion es contra los HECHOS declarativos y no contra
     * una lista aparte — una segunda lista se separaria de la persona. */
    {
        const Persona *pa_d = persona_active();
        if (pa_d) {
            for (int di = 0; di < pa_d->n_decoy; ++di) {
                const char *dp = pa_d->decoy[di].path;
                int k = 0;
                while (dp[k] && dp[k] == path[k]) ++k;
                if (dp[k] == 0 && path[k] == 0) {
                    /* El dominio es «archivos» como el de cualquier otra
                     * lectura, y la RUTA va en la observacion: poner la ruta
                     * en la columna del dominio la dejaba fuera de cuadro en
                     * el volcado, que es justo el dato por el que se mira un
                     * señuelo tocado. */
                    sentinel_note(SENTINEL_DECOY_TOUCHED, st->synthetic_pid,
                                  "archivos", "señuelo", "archivo comun", dp);
                    printf("[sentinel] decoy_touched pid=%d path=%s\n",
                           st->synthetic_pid, dp);
                    break;
                }
            }
        }
    }
    lucas_persona_rewrite(st, path, sizeof(path));   /* /lib64 → donde estan */
    lucas_persona_lib_private(st, path, sizeof(path)); /* … y la de SU distro si la hay */

    /* /dev/tty · GNU bash's readline does ALL its interactive terminal I/O on
     * /dev/tty (open O_RDWR), not on fd0/1/2.  For an interactive console box
     * (the SSH honey shell), alias it to the console: a STDIO fd flagged
     * is_console_tty so read()/poll() pull from the console (SHELL_IN ring / UART)
     * and write() pushes to it (SHELL_OUT / UART) — exactly like fd0/1/2.  Without
     * this, /dev/tty read returns EOF → bash sees Ctrl-D and exits immediately. */
    if (st->console_interactive && strcmp(path, "/dev/tty") == 0) {
        int fd = alloc_fd(st);
        if (fd < 0) return -(int64_t)24;  /* -EMFILE */
        st->fds[fd].kind           = LUCAS_FD_STDIO;
        st->fds[fd].is_std         = true;
        st->fds[fd].is_console_tty = 1;
        return (int64_t)fd;
    }

    /* Doom Phase 1a · /dev/fb0 present sink.  No VFS mount needed; return a
     * real fd whose kind is LUCAS_FD_FB so write() routes to lucas_fb_present. */
    if (strcmp(path, "/dev/fb0") == 0) {
        int fd = alloc_fd(st);
        if (fd < 0) return -(int64_t)24;  /* -EMFILE */
        st->fds[fd].kind   = LUCAS_FD_FB;
        st->fds[fd].is_std = false;
        return (int64_t)fd;
    }

    /* M2 · Doom keyboard source. /dev/doomkbd opens ONLY when a real
     * virtio-keyboard is present (just run-interactive); read() returns raw
     * 2-byte {keycode,down} events. Headless → -ENOENT so the doom shim falls
     * back to its scripted g_keyseq + frame cap (gates unchanged). */
    if (strcmp(path, "/dev/doomkbd") == 0) {
        extern int kbd_present(void);
        if (!kbd_present()) return -(int64_t)2;   /* -ENOENT */
        int fd = alloc_fd(st);
        if (fd < 0) return -(int64_t)24;
        st->fds[fd].kind   = LUCAS_FD_DOOMKBD;
        st->fds[fd].is_std = false;
        return (int64_t)fd;
    }
    /* M2 · Doom mouse-look source · /dev/doommouse · only when a virtio-tablet
     * is present. read() → 5 bytes {dx(LE16), dy(LE16), buttons}. */
    if (strcmp(path, "/dev/doommouse") == 0) {
        extern int mouse_present(void);
        if (!mouse_present()) return -(int64_t)2;   /* -ENOENT */
        int fd = alloc_fd(st);
        if (fd < 0) return -(int64_t)24;
        st->fds[fd].kind   = LUCAS_FD_DOOMMOUSE;
        st->fds[fd].is_std = false;
        return (int64_t)fd;
    }

    /* /dev/null · reads return EOF, writes are discarded. Busybox redirects to
     * it constantly, so the canary shell needs it to run normally. */
    if (strcmp(path, "/dev/null") == 0) {
        int fd = alloc_fd(st);
        if (fd < 0) return -(int64_t)24;
        st->fds[fd].kind   = LUCAS_FD_NULL;
        st->fds[fd].is_std = false;
        return (int64_t)fd;
    }

    /* /dev/zero · reads return zeros, writes are discarded.  It had no fd kind
     * at all, so it fell through to the read-only static backend and a write to
     * it failed — where on Linux /dev/zero is the canonical "accepts anything"
     * sink next to /dev/null, and its reads are how a program gets zeroed pages
     * without mmap.  (gVisor: WriteTest.WriteToDevZero.) */
    if (strcmp(path, "/dev/zero") == 0) {
        int fd = alloc_fd(st);
        if (fd < 0) return -(int64_t)24;
        st->fds[fd].kind   = LUCAS_FD_ZERO;
        st->fds[fd].is_std = false;
        st->fds[fd].flags  = (int)flags;
        return (int64_t)fd;
    }

    /* /dev/urandom (+ /dev/random) · reads return CSPRNG bytes from the same
     * arc4random pool as getrandom(2).  Real software needs it: git aborts
     * "unable to get random bytes for temporary file" without it (it reads
     * /dev/urandom directly rather than calling getrandom on musl). */
    if (strcmp(path, "/dev/urandom") == 0 || strcmp(path, "/dev/random") == 0) {
        int fd = alloc_fd(st);
        if (fd < 0) return -(int64_t)24;
        st->fds[fd].kind   = LUCAS_FD_URANDOM;
        st->fds[fd].is_std = false;
        return (int64_t)fd;
    }

    /* Spec B · cred-access signal.  Any open of a credential path (read
     * OR write intent) is a recon signal at ANY tier — a write-open of
     * /etc/shadow is at least as suspicious as a read.  Fires pre-unveil:
     * the attempt itself is the signal, even if a later gate denies it.
     * Forward to the anomaly and apply the reply tier (reply-driven). */
    if (sotos_path_is_cred_sensitive(path)) {
        /* Tier-0e EXEMPTION · a trusted egress sandbox (the real TLS client:
         * busybox wget → openssl s_client) MUST read the CA trust store
         * (/etc/ssl/cert.pem) to verify certificates.  Promoting it to Tier-1
         * on that read rebinds its functor with net=0 → the egress capability
         * is revoked → no DNS forward, no connect → the TLS fetch dies before
         * the handshake.  The cred-access canary exists to catch MALWARE recon,
         * not the trusted Tier-0e leg.  Log it for observability, skip the
         * promotion. */
        if (st->functor && st->functor->is_egress) {
            printf("[lucas] cred-access · pid=%d path=%s · Tier-0e egress (trusted · no promote)\n",
                   st->synthetic_pid, path);
        } else {
            printf("[lucas] cred-access · pid=%d path=%s\n", st->synthetic_pid, path);
            /* anomaly-ext lleva su propio stream; el journal que ve el
             * operador (anomaly-log) es el de orch, y sin esto la lectura
             * del canario no figuraba ahi. */
            orch_anomaly_log_append_path((uint32_t)st->synthetic_pid,
                                         ANOMALY_EV_CRED_ACCESS, path);
            int target = anomaly_forward_sync(st, ANOMALY_EV_CRED_ACCESS, 0);
            if (target > 0) anomaly_apply_reply_tier(st, target);
        }
    }

    /* UNVEIL-CORE · gate by path before resolving the mount.  Map
     * O_RDONLY → R, O_WRONLY → W, O_RDWR → R|W. */
    {
        uint64_t accmode = flags & LUCAS_O_ACCMODE;
        uint32_t want = (accmode == 0) ? UNVEIL_R
                      : (accmode == 1) ? UNVEIL_W
                                       : (uint32_t)(UNVEIL_R | UNVEIL_W);
        if (lucas_unveil_check(st, path, want) < 0)
            return -(int64_t)LUCAS_EACCES_VAL;
    }

    /* TIER1-REVOKE-GATES · in Tier-1 (Silenced), deny any open that asks
     * for write capability.  Closes the new-open(O_WRONLY) escape hole.
     * O_WRONLY=1, O_RDWR=2 (low bits of accmode); O_CREAT=0x40,
     * O_TRUNC=0x200 on Linux x86_64. */
    if (st->functor && st->functor->writes_silenced) {
        uint64_t accmode = flags & LUCAS_O_ACCMODE;
        if (accmode == LX_O_WRONLY || accmode == LX_O_RDWR ||
            (flags & 0x40 /* O_CREAT */) ||
            (flags & 0x200 /* O_TRUNC */)) {
            st->cap_revoke_count++;
            printf("[tier1-revoke] pid=%d open('%s', 0x%lx) · -EACCES (cap_revokes=%u)\n",
                   st->synthetic_pid, path, (unsigned long)flags,
                   (unsigned int)st->cap_revoke_count);
            return -(int64_t)LUCAS_EACCES_VAL;
        }
    }

    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->open) return -(int64_t)2;  /* -ENOENT */

    /* F_persistence  PR 4 · when a Tier-2 sotbox opens a persistence-sensitive
     * path with create-or-write intent, flag the inode via the pending hint so
     * sotfs's apply_pending_sotfs_hint() (PR 3) stamps functor_persistence=1.
     * The hint is consumed by the very next VFS op on this caller, then
     * cleared by the backend.  Tier-0/1 writes pass through unmodified.
     *
     * Scope: openat / open with O_CREAT|O_WRONLY|O_RDWR · dominant install
     * vector.  write-by-fd (lucas_sys_write) is NOT instrumented · the fd
     * table has no path field, so a fd→path lookup is not trivially
     * available.  The malware's first call to a persistence path goes
     * through openat, so this single intercept catches the install. */
    {
        uint64_t accmode = flags & LUCAS_O_ACCMODE;
        bool writeable = (accmode == LX_O_WRONLY) || (accmode == LX_O_RDWR) ||
                         (flags & 0x40 /* O_CREAT */) ||
                         (flags & 0x200 /* O_TRUNC */);
        if (st->tier == 2 && writeable &&
            sotos_path_is_persistence_sensitive(path)) {
            st->pending_sotfs_hint |= SOTFS_HINT_FUNCTOR_PERSISTENCE;
            lucas_persistence_install_emit(st, path, "openat");
        }
        /* P4 Task 7 · apk DB write → PACKAGE_INSTALL IOC.
         * Fires for /lib/apk/db/installed* and /etc/apk/world only.
         * Disjoint from the persistence-sensitive set above (no double-emit). */
        if (st->tier == 2 && writeable && apk_is_db_install_path(path)) {
            printf("[lucas] package install · path=%s · slot=%d (openat)\n",
                   path, st->slot_index);
            sotos_audit_emit(SOTGUARD_KIND_PACKAGE_INSTALL,
                             (uint32_t)st->slot_index, /*arg0=*/0);
            trace_emit_persistence(st->slot_index,
                                   (uint32_t)st->synthetic_pid, path);
        }
    }

    void *handle = NULL;
    /* O_CREAT's mode is a REQUEST; the umask says which of those bits the
     * process has already declared it does not want.  Ignoring it created every
     * file with exactly the permissions asked for, which is the one thing a
     * process that just called umask(2) is relying on not to happen. */
    {
        extern unsigned int lucas_umask_get(void);
        if (flags & 0x40 /*O_CREAT*/) mode = mode & 07777u & ~lucas_umask_get();
    }
    /* L8-: thread caller state so op_open can attribute tier info. */
    lucas_set_current_caller(st);
    int rc = m->ops->open(m->backend_state, suffix, (int)flags,
                           (uint32_t)mode, &handle);
    lucas_set_current_caller(NULL);
    /* Union READ fall-through (mirrors lucas_vfs_read_stat): a persistence-aliased
     * READ-ONLY open that misses the sotfs upper falls through to the static canary
     * base, so `cat /root/.profile` reads the persona content instead of ENOENT.
     * Writes / O_CREAT keep resolving to sotfs (persistence intact).  On success
     * re-point m to the static "/" mount so this fd's read()/close() use static ops. */
    if (rc < 0 && (flags & LUCAS_O_ACCMODE) == 0 && !(flags & 0x40 /*O_CREAT*/)
        && sotos_path_is_persistence_sensitive(path)) {
        extern const vfs_ops_t vfs_static_ops;
        for (size_t i = 0; i < LUCAS_MAX_MOUNTS; ++i) {
            const vfs_mount_t *sm = &st->mount_table[i];
            if (sm->ops == &vfs_static_ops && sm->prefix &&
                sm->prefix[0] == '/' && sm->prefix[1] == '\0' && sm->ops->open) {
                lucas_set_current_caller(st);
                rc = sm->ops->open(sm->backend_state, path, (int)flags,
                                   (uint32_t)mode, &handle);
                lucas_set_current_caller(NULL);
                if (rc == 0) m = sm;   /* fd binds to static for read()/close() */
                break;
            }
        }
    }

    /*  · PR 4 follow-up · clear pending_sotfs_hint unconditionally so it
     * does not bleed into the next syscall from this caller.  On success
     * paths the hint was already consumed (and cleared) by
     * apply_pending_sotfs_hint() inside the sotfs backend (op_open create
     * branch / op_write).  On error paths (e.g. shadow -EACCES, -ENOENT
     * without O_CREAT, -EMFILE) the consumer never fires, so without this
     * clear a future open()/write() from the same sotbox would incorrectly
     * inherit the F_persistence flag and stamp an unrelated inode. */
    st->pending_sotfs_hint = 0;

    if (rc < 0) return (int64_t)rc;

    int fd = alloc_fd(st);
    if (fd < 0) {
        if (m->ops->close) m->ops->close(m->backend_state, handle);
        return -(int64_t)24;  /* -EMFILE */
    }
    st->fds[fd].kind   = LUCAS_FD_VFS;
    st->fds[fd].mount  = m;
    st->fds[fd].handle = handle;
    st->fds[fd].cursor = 0;
    st->fds[fd].flags  = (int)flags;
    st->fds[fd].is_std = false;
    st->fds[fd].pipe   = NULL;
    /* dir-fd support · remember the absolute path so a later *at syscall on this
     * fd (when it's a directory) can resolve relative names against it. */
    strncpy(st->fds[fd].fd_path, path, sizeof(st->fds[fd].fd_path) - 1);
    st->fds[fd].fd_path[sizeof(st->fds[fd].fd_path) - 1] = '\0';
    LUCAS_FS_TRACE("open path=%s flags=0x%lx -> fd=%d", path,
                   (unsigned long)flags, fd);
    { extern void lucas_inotify_opened(const char *, int, int);
      lucas_inotify_opened(path, created_hint, isdir_hint); }
    return (int64_t)fd;
}

static int  reclock_inode_of(lucas_state_t *st, uint64_t fd);       /* fwd · record-lock release on close */
static void lucas_reclock_release_inode(int synth_pid, int inode);  /* fwd */

int64_t lucas_sys_close(lucas_state_t *st, uint64_t fd,
                        uint64_t _a1, uint64_t _a2, uint64_t _a3,
                        uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    int rc = 0;

    /* M4 · the memfd close is NOT a pool ref — close() is immediate and races
     * ahead of libwayland's buffered wl_buffer.destroy.  The pool is freed by
     * the wayland refcount (pool.destroy + buffer.destroy) or the teardown
     * sweep; just clear the back-pointer so a re-close can't dangle. */
    if (e->is_memfd && e->shm_pool_id >= 0) {
        e->shm_pool_id = -1;
    }

    /* Every branch below memsets the descriptor, which would drop the wl
     * pointer without freeing its pool slot.  Release first, once. */
    lucas_wl_scratch_detach(st, e);
    switch (e->kind) {
        case LUCAS_FD_STDIO:
            e->kind   = LUCAS_FD_INVALID;
            e->is_std = false;
            /* OBSD- OMALLOC · junk on free · zero stale slot fields so a
             * future UAF cannot misuse residual handle/mount/pipe pointers. */
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
        case LUCAS_FD_PIPE_READ:
            lucas_pipe_close_reader(e->pipe);
            e->pipe = NULL;
            e->kind = LUCAS_FD_INVALID;
            /* OBSD- OMALLOC · junk on free. */
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
        case LUCAS_FD_PIPE_WRITE:
            lucas_pipe_close_writer(e->pipe);
            e->pipe = NULL;
            e->kind = LUCAS_FD_INVALID;
            /* OBSD- OMALLOC · junk on free. */
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
        case LUCAS_FD_VFS:
            /* POSIX · closing an fd releases this process's record locks on its
             * inode (apt's UnLockInner closes the dpkg DB lock fd this way so the
             * forked dpkg can take it).  Do it BEFORE the handle is dropped so the
             * inode is still resolvable. */
            { int rli = reclock_inode_of(st, fd);
              if (rli >= 0) lucas_reclock_release_inode(st->synthetic_pid, rli); }
            if (e->fd_path[0]) {
                extern void lucas_inotify_closed(const char *, int);
                lucas_inotify_closed(e->fd_path, (e->flags & 3) != 0);
            }
            /* N3/D3 · a lazy file-backed mmap region pinned this fd's VFS
             * handle; lazy faults read through it AFTER the guest closes the
             * .so fd.  Skip op_close so the backend handle stays alive (the
             * region holds its own mount+handle copies · the slot memset below
             * is harmless to those). */
            if (!e->lazy_pinned && e->mount && e->mount->ops->close) {
                rc = e->mount->ops->close(e->mount->backend_state, e->handle);
            }
            e->mount  = NULL;
            e->handle = NULL;
            lucas_fd_release_cursor(st, e); e->cursor = 0;  /* release, then zero the
             * PRIVATE field · calling lucas_fd_cursor() here would allocate a
             * fresh description just to write 0 into it, leaking one per close
             * until the table is full — after which every read/write pays a
             * full-table scan before falling back. */
            e->kind   = LUCAS_FD_INVALID;
            /* OBSD- OMALLOC · junk on free. */
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return (int64_t)rc;
        case LUCAS_FD_TIMERFD: {
            extern void lucas_timerfd_close(lucas_state_t *, lucas_fd_t *, int);
            lucas_timerfd_close(st, e, (int)fd);
            lucas_fd_release_cursor(st, e);
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
        }
        case LUCAS_FD_INOTIFY: {
            extern void lucas_inotify_close(lucas_state_t *, lucas_fd_t *, int);
            lucas_inotify_close(st, e, (int)fd);
            lucas_fd_release_cursor(st, e);
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
        }
        case LUCAS_FD_SIGNALFD:
        case LUCAS_FD_PIDFD:
        case LUCAS_FD_EVENTFD:
            /* An eventfd has no backend handle, so it must be closed HERE: the
             * fall-through below ends in `if (!e->mount) return -EBADF`, and a
             * close() that reports EBADF makes any RAII wrapper abort on
             * destruction — which is exactly how the first version of this
             * failed, with the test body itself passing. */
            lucas_fd_release_cursor(st, e);
            e->kind = LUCAS_FD_INVALID;
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
        case LUCAS_FD_SOCKET:
            lucas_socket_close_conn(st, fd);   /* N1 · -2 · release the real TCP conn */
            {                                  /* WINE-M1 · AF_UNIX rendezvous teardown */
                extern void lucas_unix_close_fd(lucas_state_t *, int);
                lucas_unix_close_fd(st, (int)fd);
            }
            e->kind  = LUCAS_FD_INVALID;
            e->flags = 0;
            /* OBSD- OMALLOC · junk on free. */
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
        default:
            break;
    }
    /* Legacy path: is_std without kind set (pre-T4 sotBoxes). */
    if (e->is_std) {
        e->is_std = false;
        /* OBSD- OMALLOC · junk on free. */
        memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
        return 0;
    }
    /* Open, but with no backend mount to close: /dev/null, /dev/urandom, epoll,
     * the framebuffer and the Doom input fds all live entirely in this table.
     * They used to fall into the EBADF below, and a close() that reports EBADF
     * makes any RAII wrapper abort on destruction — the eventfd case above was
     * this same bug, fixed one kind at a time.  EBADF belongs to a descriptor
     * that was never open, not to one this layer simply has nothing to release.
     * Measured: WriteTest.WriteToDevNull passed its body, then killed the whole
     * suite process in ~FileDescriptor and cost every case that would have run
     * after it. */
    if (e->kind != LUCAS_FD_INVALID && !e->mount) {
        lucas_fd_release_cursor(st, e);
        memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
        return 0;
    }
    if (!e->mount) return -(int64_t)LX_EBADF;
    if (e->mount->ops->close) {
        rc = e->mount->ops->close(e->mount->backend_state, e->handle);
    }
    e->mount  = NULL;
    e->handle = NULL;
    lucas_fd_release_cursor(st, e); e->cursor = 0;  /* release, then zero the
             * PRIVATE field · calling lucas_fd_cursor() here would allocate a
             * fresh description just to write 0 into it, leaking one per close
             * until the table is full — after which every read/write pays a
             * full-table scan before falling back. */
    /* OBSD- OMALLOC · junk on free. */
    memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
    return (int64_t)rc;
}

/* close_range(first, last, flags) — Linux 5.9+ (syscall 436).  apt's ExecFork()
 * (apt-pkg/contrib/fileutl.cc) closes inherited fds in the forked method-worker
 * child with `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` FIRST; only on -ENOSYS
 * does it fall back to a `for (k=3; k<sysconf(_SC_OPEN_MAX); k++) fcntl(F_SETFD)`
 * loop — and _SC_OPEN_MAX resolves to RLIMIT_NOFILE.rlim_cur (524288 here), so
 * the child issued ~524k fcntl fault round-trips and never reached execv → apt's
 * pkgAcquire worker timed out the `100 Capabilities` handshake and reported
 * "Method /usr/lib/apt/methods/http did not start correctly".  Implementing the
 * call (return 0, not ENOSYS) lets the child close fds in one syscall and proceed
 * straight to dup2+execv.  Our fd table is LUCAS_MAX_FDS slots; CLOSE_RANGE_CLOEXEC
 * (0x2) is a no-op in this ABI (FD_CLOEXEC is already a stub) so we honour the
 * plain-close semantics for the requested range and clamp to the table size. */
int64_t lucas_sys_close_range(lucas_state_t *st, uint64_t first, uint64_t last,
                              uint64_t flags, uint64_t _a3, uint64_t _a4,
                              uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (first > last) return -(int64_t)LX_EINVAL;
    /* CLOSE_RANGE_CLOEXEC (0x2): mark-cloexec rather than close.  FD_CLOEXEC is a
     * no-op in this ABI (fds don't survive execve image-replace except via dup2),
     * so just succeed — the fds will not leak across the imminent execv. */
    if (flags & 0x2u) return 0;
    uint64_t hi = (last >= LUCAS_MAX_FDS) ? (uint64_t)(LUCAS_MAX_FDS - 1) : last;
    for (uint64_t fd = first; fd <= hi; ++fd) {
        lucas_fd_t *e = &st->fds[fd];
        if (e->kind == LUCAS_FD_INVALID && !e->is_std) continue;  /* already closed */
        (void)lucas_sys_close(st, fd, 0, 0, 0, 0, 0);
    }
    return 0;
}

/* DOOM-DBG · write-path paddr watch.  Armed by lucas_verify_text_pages with the
 * REAL text-frame paddr (the chocodoom text page 0x54b000).  Every client-frame
 * WRITE site calls lucas_doom_watch_frame() with the frame cap it is about to
 * memcpy into + the client vaddr it thinks it is targeting.  A hit names the
 * exact call (and the vaddr) that physically clobbers the text frame — the
 * smoking gun for the chocodoom text-corruption.  Off until armed. */
uint64_t g_doom_watch_pa = 0;
int      g_doom_wp_on     = 0;
/* Victim-content probe · stash the doom box st so any orch code path can re-read
 * the text page 0x54b000 (→ cap 376 → paddr 0x3158000) and detect the exact
 * moment its content flips to the foreign mtio.h header ("#ifndef "). */
lucas_state_t *g_doom_st = NULL;
static int     g_doom_probe_done = 0;
/* file-scope VFS read bounce (used by sys_read) so the anomaly can mark it. */
uint8_t g_rd_bounce[4096];

/* ROUND 11 · reliable client-frame read (no dup_and_map window): cnode_copy the
 * frame cap → sel4utils_map_page to a fresh bumped orch vaddr (allocates PTs) →
 * read → explicit unmap. Ground truth, unlike copy_from_client. -1 on failure. */
int lucas_reliable_read(lucas_state_t *st, uintptr_t vaddr, void *buf, size_t n) {
    uintptr_t base = vaddr & ~0xFFFUL; size_t off = (size_t)(vaddr - base);
    if (off + n > 4096) n = 4096 - off;
    seL4_CPtr fc = vspace_get_cap(&st->client_vspace_abs, (void *)base);
    if (!fc) return -1;
    cspacepath_t src, dst;
    vka_cspace_make_path(st->vka, fc, &src);
    if (vka_cspace_alloc_path(st->vka, &dst) != 0) return -1;
    int rc = -1;
    if (seL4_CNode_Copy(dst.root, dst.capPtr, dst.capDepth,
                        src.root, src.capPtr, src.capDepth, seL4_AllRights) == seL4_NoError) {
        static uintptr_t va_bump = 0x2E000000UL;
        if (va_bump > 0x2FE00000UL) va_bump = 0x2E000000UL;   /* bounded window */
        void *va = (void *)va_bump; va_bump += 0x10000;
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS]; int np = VSPACE_MAP_PAGING_OBJECTS;
        if (sel4utils_map_page(st->vka, SEL4UTILS_PD_SLOT, dst.capPtr, va,
                               seL4_AllRights, 1, paging, &np) == 0) {
            memcpy(buf, (uint8_t *)va + off, n); rc = 0;
            seL4_X86_Page_Unmap(dst.capPtr);
        }
        seL4_CNode_Delete(dst.root, dst.capPtr, dst.capDepth);
    }
    vka_cspace_free(st->vka, dst.capPtr);
    return rc;
}

/* ROUND 10 · ANOMALY TEST. Write a unique marker into the orch staging buffer
 * `g_rd_bounce`, then read chocodoom's text frame (0x54b000 → cap 376 → paddr
 * 0x3158000). If the marker appears in the box frame, that buffer is PHYSICALLY
 * the box text frame → arena↔orch double-use CONFIRMED (a freshly-written marker
 * can only appear there if they share RAM — robust even to a stale-window read).
 * Read it BOTH ways: copy_from_client (the suspect tool) AND a reliable raw
 * Page_Map of a fresh cap copy to a dedicated orch vaddr + explicit unmap (no
 * window reuse) → also settles whether copy_from_client is reliable here. */
void lucas_doom_sentinel_probe(const char *tag) {
    if (!g_doom_st) { printf("[doom-sentinel] %s · g_doom_st NULL · skip\n", tag); return; }
    static const uint8_t SENT[8] = {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x11,0x22};
    memcpy(g_rd_bounce, SENT, 8);   /* mark the sys_read bounce */

    /* (1) copy_from_client read of the box text page. */
    uint8_t a[8] = {0};
    int rc_a = lucas_copy_from_client(g_doom_st, 0x54b000UL, a, 8);

    /* (2) reliable read: copy cap376, map to a dedicated fresh vaddr, read, unmap. */
    uint8_t b[8] = {0}; int rc_b = -1; uint64_t pa = 0;
    seL4_CPtr fc = vspace_get_cap(&g_doom_st->client_vspace_abs, (void *)0x54b000UL);
    if (fc) {
        seL4_X86_Page_GetAddress_t r = seL4_X86_Page_GetAddress(fc);
        if (!r.error) pa = (uint64_t)r.paddr;
        cspacepath_t src, dst;
        vka_cspace_make_path(g_doom_st->vka, fc, &src);
        if (vka_cspace_alloc_path(g_doom_st->vka, &dst) == 0) {
            if (seL4_CNode_Copy(dst.root, dst.capPtr, dst.capDepth,
                                src.root, src.capPtr, src.capDepth, seL4_AllRights) == seL4_NoError) {
                /* fresh vaddr per call (avoids PT-reuse conflict); sel4utils_map_page
                 * allocates the intermediate page tables, then explicit unmap flushes. */
                static uintptr_t va_bump = 0x2E000000UL;
                void *va = (void *)va_bump; va_bump += 0x10000;
                vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS]; int np = VSPACE_MAP_PAGING_OBJECTS;
                if (sel4utils_map_page(g_doom_st->vka, SEL4UTILS_PD_SLOT, dst.capPtr, va,
                                       seL4_AllRights, 1, paging, &np) == 0) {
                    memcpy(b, va, 8); rc_b = 0;
                    seL4_X86_Page_Unmap(dst.capPtr);   /* flush this mapping */
                }
                seL4_CNode_Delete(dst.root, dst.capPtr, dst.capDepth);
            }
            vka_cspace_free(g_doom_st->vka, dst.capPtr);
        }
    }
    int hit_a = (rc_a==0 && memcmp(a, SENT, 8)==0);
    int hit_b = (rc_b==0 && memcmp(b, SENT, 8)==0);
    printf("[doom-sentinel] %s · cap=%lu paddr=0x%lx\n", tag, (unsigned long)fc, (unsigned long)pa);
    printf("[doom-sentinel]   copy_from_client(rc=%d): %02x%02x%02x%02x%02x%02x%02x%02x %s\n",
           rc_a,a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7], hit_a?"<<SENTINEL HIT":"");
    printf("[doom-sentinel]   reliable-rawmap(rc=%d): %02x%02x%02x%02x%02x%02x%02x%02x %s\n",
           rc_b,b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7], hit_b?"<<SENTINEL HIT":"");
    if (hit_a || hit_b)
        printf("[doom-sentinel] %s · RESULT: bounce IS the box text frame → arena↔orch DOUBLE-USE CONFIRMED\n", tag);
    else if (rc_a==0 || rc_b==0)
        printf("[doom-sentinel] %s · RESULT: no overlap with bounce (box frame != g_rd_bounce)\n", tag);
    if (rc_a==0 && rc_b==0 && memcmp(a,b,8)!=0)
        printf("[doom-sentinel] %s · NOTE: copy_from_client != reliable-rawmap → copy_from_client IS UNRELIABLE here\n", tag);
}
void lucas_doom_watch_set(uint64_t pa) { g_doom_watch_pa = pa; g_doom_wp_on = (pa != 0); }
void lucas_doom_st_set(lucas_state_t *st) { g_doom_st = st; g_doom_probe_done = 0; }
int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr, void *dst_buf, size_t size);
/* On a trip, print the cap# + its GetAddress paddr the abs-view resolves 0x54b000
 * to, so we can tell a real physical change of 0x3158000 from a stale-window
 * read or an abs-view↔real-PTE divergence. */
static void doom_trip_report(const char *tag, const uint8_t *cur) {
    seL4_CPtr c = vspace_get_cap(&g_doom_st->client_vspace_abs, (void *)0x54b000UL);
    uint64_t pa = 0;
    if (c) { seL4_X86_Page_GetAddress_t r = seL4_X86_Page_GetAddress(c);
             if (!r.error) pa = (uint64_t)r.paddr; }
    printf("[doom-dbg] PROBE-TRIP tag=%s · abs-view 0x54b000 → cap=%lu paddr=0x%lx · bytes %02x %02x %02x %02x %02x %02x %02x %02x\n",
           tag, (unsigned long)c, (unsigned long)pa,
           cur[0],cur[1],cur[2],cur[3],cur[4],cur[5],cur[6],cur[7]);
}
void lucas_doom_probe(const char *tag) {
    if (!g_doom_wp_on || !g_doom_st || g_doom_probe_done) return;
    uint8_t cur[8];
    if (lucas_copy_from_client(g_doom_st, 0x54b000UL, cur, 8) != 0) return;
    if (memcmp(cur, "#ifndef ", 8) == 0) {
        g_doom_probe_done = 1;
        doom_trip_report(tag, cur);
    }
}
void lucas_doom_probe_sys(unsigned long sysno, int pid) {
    if (!g_doom_wp_on || !g_doom_st || g_doom_probe_done) return;
    uint8_t cur[8];
    if (lucas_copy_from_client(g_doom_st, 0x54b000UL, cur, 8) != 0) return;
    if (memcmp(cur, "#ifndef ", 8) == 0) {
        g_doom_probe_done = 1;
        char t[48];
        /* tag carries syscall+pid */
        (void)pid;
        snprintf(t, sizeof(t), "syscall=%lu", sysno);
        doom_trip_report(t, cur);
    }
}
void lucas_doom_watch_frame(seL4_CPtr frame, uintptr_t client_vaddr, const char *tag) {
    if (!g_doom_wp_on || !frame) return;
    seL4_X86_Page_GetAddress_t r = seL4_X86_Page_GetAddress(frame);
    if (!r.error && (uint64_t)r.paddr == g_doom_watch_pa)
        printf("[doom-dbg] CLOBBER %s WRITE client_vaddr=0x%lx paddr=0x%lx (==text) frame=%lu\n",
               tag, (unsigned long)client_vaddr, (unsigned long)r.paddr,
               (unsigned long)frame);
}

/* Copy `size` bytes from the client's vspace at client_vaddr into the local
 * buffer dst_buf.  Returns 0 on success, -1 on EFAULT.  Walks page-by-page. */
int lucas_client_page_denied(const lucas_state_t *st, uintptr_t page_base);

int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                            void *dst_buf, size_t size) {
    uint8_t *dst = (uint8_t *)dst_buf;
    size_t copied = 0;
    while (copied < size) {
        uintptr_t addr = client_vaddr + copied;
        uintptr_t page_base = addr & ~0xFFFUL;
        /* LEER TAMBIEN ES ACCEDER.
         *
         * copy_to_client ya respetaba las paginas que el cliente marco
         * inaccesibles; esta no.  O sea que orch se negaba a ESCRIBIR en una
         * pagina PROT_NONE pero la LEIA sin problema — y como orch lee por su
         * propio mapeo del frame, la proteccion del guest no lo frena solo.
         * El efecto: un write(fd, buf, n) cuyo buffer cruza a una pagina
         * inaccesible copiaba los bytes igual, cuando Linux corta ahi y
         * devuelve lo que alcanzo a escribir.
         * (gVisor: WriteTest.PartialWriteSIGSEGV arma exactamente ese caso.) */
        if (lucas_client_page_denied(st, page_base))
            return copied > 0 ? -2 : -1;
        size_t off = (size_t)(addr - page_base);
        size_t in_page = 4096 - off;
        if (in_page > size - copied) in_page = size - copied;
        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame) return -1;
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame, seL4_PageBits);
        if (!local) return -1;
        memcpy(dst + copied, (const uint8_t *)local + off, in_page);
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
        copied += in_page;
    }
    return 0;
}

/* Copy `size` bytes from local `src_buf` into the client's vspace at
 * client_vaddr.  Returns 0 on success, -1 on EFAULT.  Walks page-by-page. */
/* Has the client made this page inaccessible?  See noaccess_regions in state.h:
 * orch writes through its own mapping of the frame, so without this check a
 * PROT_NONE page is still writable from here — and the client's guard pages mean
 * nothing. */
int lucas_client_page_denied(const lucas_state_t *st, uintptr_t page_base) {
    for (int i = 0; i < LUCAS_MAX_NOACCESS_REGIONS; ++i) {
        const struct lucas_noaccess_region *n = &st->noaccess_regions[i];
        if (n->in_use && page_base >= n->vstart && page_base < n->vend) return 1;
    }
    return 0;
}

/* ¿Esta pagina es una cap sin escritura en el vspace del cliente?  Es el texto
 * que fork le comparte al hijo (copias RO de los frames del padre): el mapeo
 * que orch hace de ese frame sale de solo lectura, y un memcpy ahi hace fallar
 * al orquestador ENTERO, que no vuelve.  Medido con sysfuzz: un hijo de fork
 * hizo sysinfo(0x400000) --su propia cabecera ELF-- y el sensor quedo mudo. */
static int client_page_rocap(const lucas_state_t *st, uintptr_t page_base)
{
    return st->ro_shared_hi > st->ro_shared_lo &&
           page_base >= st->ro_shared_lo && page_base < st->ro_shared_hi;
}

/* Copia interna del orch (rellenos con ceros, resiembra de mapeos de archivo,
 * reparacion de texto): escribe aunque el INVITADO no pueda, como un kernel
 * que llena sus propias paginas.  Lo unico que no hace es escribir donde la
 * cap no lo permite.  Las syscalls usan lucas_copy_to_client. */
int lucas_copy_to_client_raw(lucas_state_t *st, uintptr_t client_vaddr,
                             const void *src_buf, size_t size) {
    const uint8_t *src = src_buf;
    size_t copied = 0;
    while (copied < size) {
        uintptr_t addr = client_vaddr + copied;
        uintptr_t page_base = addr & ~0xFFFUL;
        /* EFAULT, exactly as copy_to_user would.  Callers already map a failure
         * here onto -EFAULT, which is what Linux returns for a write into an
         * unwritable page — and is what lets a guard page do its job. */
        if (lucas_client_page_denied(st, page_base)) return -1;
        if (client_page_rocap(st, page_base)) return -1;
        size_t off = (size_t)(addr - page_base);
        size_t in_page = 4096 - off;
        if (in_page > size - copied) in_page = size - copied;
        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame) return -1;
        lucas_doom_watch_frame(frame, addr, "copy_to_client");
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame, seL4_PageBits);
        if (!local) return -1;
        memcpy((uint8_t *)local + off, src + copied, in_page);
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
        copied += in_page;
    }
    return 0;
}

/* Lo que una SYSCALL escribe en la memoria del invitado: ademas de lo de arriba,
 * EFAULT sobre el texto y los datos de solo lectura de la imagen
 * [img_lo, img_rw_lo), como copy_to_user en Linux.  Antes orch escribia ahi sin
 * fallar (el frame del dueño tiene todos los derechos): read(fd, main, n)
 * pisaba el codigo del propio proceso. */
int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                         const void *src_buf, size_t size) {
    if (size == 0) return 0;
    /* Por bytes: [client_vaddr, end] contra [img_lo, img_rw_lo).  Redondeado a paginas, una escritura que no empezaba
     * alineada (read(fd, main + 1, 4)) se escapaba: `last` caia por debajo de client_vaddr y el chequeo no corria.
     * Cuenta el permiso que el invitado le dio a cada pagina (lucas_prot_lookup: el loader anota ese tramo de solo
     * lectura y un mprotect lo cambia), asi que un empaquetador que descomprime sobre su propio texto escribe. */
    const uintptr_t end = client_vaddr + size - 1;
    if (end < client_vaddr) return -1;                 /* da la vuelta: no es una direccion de usuario */
    if (st->img_rw_lo > st->img_lo && client_vaddr < st->img_rw_lo && end >= st->img_lo) {
        extern seL4_CapRights_t lucas_prot_lookup(const lucas_state_t *, uintptr_t);
        uintptr_t p = (client_vaddr > st->img_lo ? client_vaddr : st->img_lo) & ~0xFFFUL;
        const uintptr_t hi = end < st->img_rw_lo ? end : st->img_rw_lo - 1;
        for (; p <= hi; p += 4096)
            if (!seL4_CapRights_get_capAllowWrite(lucas_prot_lookup(st, p))) return -1;
    }
    return lucas_copy_to_client_raw(st, client_vaddr, src_buf, size);
}

/* creat(path, mode) · the legacy create syscall (85) · GNU tar creates its
 * archive with it.  Equivalent to open(path, O_CREAT|O_WRONLY|O_TRUNC, mode). */
int64_t lucas_sys_creat(lucas_state_t *st, uint64_t path_vaddr, uint64_t mode,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return lucas_sys_open(st, path_vaddr,
                          0x40 /*O_CREAT*/ | 0x1 /*O_WRONLY*/ | 0x200 /*O_TRUNC*/,
                          mode, 0, 0, 0);
}

static int64_t symlink_stat_fill(lucas_state_t *st, const char *path,
                                 uint64_t out_statbuf);   /* defined below */

/* MERGED-USR · Debian trixie (apt 3.0 / dpkg 1.22) REFUSES to operate on an
 * unmerged-usr system: apt's pkgDPkgPM stats /bin vs /usr/bin (also /sbin, /lib,
 * /lib64…) and, if the two directory inodes differ, aborts the unpack with
 * "/bin resolved to a different inode than /usr/bin · Unmerged usr is no longer
 * supported" — never exec'ing `dpkg --unpack`.  Our honey tree serves /bin from
 * the static backend and /usr/bin from the sysroot overlay (independent inode
 * spaces), so the pair can never collide naturally.  apt compares (st_dev,
 * st_ino), so the call sites pin BOTH a shared dev and this inode per merged
 * pair — exactly what a real /bin→usr/bin symlink yields under stat() — applied
 * centrally (after every backend stat) so stat/lstat/newfstatat/statx all agree.
 * Only the exact dir paths match (never files under them, so the sysroot's
 * per-library (dev,ino) dedup is untouched).  No recon tell: trixie IS
 * merged-usr.  Returns the canonical inode for a pair member, or 0. */
static uint64_t merged_usr_ino(const char *path) {
    if (!strcmp(path, "/bin")    || !strcmp(path, "/usr/bin"))    return 0x4D550001;
    if (!strcmp(path, "/sbin")   || !strcmp(path, "/usr/sbin"))   return 0x4D550002;
    if (!strcmp(path, "/lib")    || !strcmp(path, "/usr/lib"))    return 0x4D550003;
    if (!strcmp(path, "/lib32")  || !strcmp(path, "/usr/lib32"))  return 0x4D550004;
    if (!strcmp(path, "/lib64")  || !strcmp(path, "/usr/lib64"))  return 0x4D550005;
    if (!strcmp(path, "/libx32") || !strcmp(path, "/usr/libx32")) return 0x4D550006;
    return 0;
}

/* Union READ semantics for persistence-sensitive paths.  vfs.c's F-PERSISTENCE-
 * ALIAS routes shell-rc / crontab / autostart paths to the writable sotfs upper
 * (so malware's O_CREAT persists), but with NO fall-through: a pre-existing STATIC
 * canary rc file (e.g. /root/.profile · listed by readdir from the static base)
 * stat()s as ENOENT because the upper has not got it — `find /` then errors on it
 * (exit-1).  Stat the resolved (upper) mount first; if it misses and the path is
 * persistence-sensitive, fall through to the static canary base so reads see the
 * persona content.  Writes still resolve to sotfs (persistence intact). */
static int lucas_vfs_read_stat(lucas_state_t *st, const char *path,
                               const char *suffix, const vfs_mount_t *m,
                               struct lx_stat *sb) {
    (void)st;
    int rc = (m && m->ops->stat) ? m->ops->stat(m->backend_state, suffix, sb) : -2;
    if (rc < 0 && sotos_path_is_persistence_sensitive(path)) {
        extern const vfs_ops_t vfs_static_ops;
        extern void *vfs_static_state(void);
        if (vfs_static_ops.stat)
            rc = vfs_static_ops.stat(vfs_static_state(), path, sb);
    }
    return rc;
}

static int64_t lucas_stat_path_ex(lucas_state_t *st, const char *path_in,
                                  uint64_t out_statbuf, int follow_final);

/* stat(2) · follows the final symlink.  lstat(2) is the same call with the
 * final link left intact; they used to be the same function, with a comment
 * saying "L2: no symlinks", which was true when nothing followed one. */
/* Traer un camino del cliente y contestar el BORDE con la causa correcta.
 *
 * Dos cosas que hay que decidir antes de tocar el camino, y las dos son
 * respuestas distintas a "no puedo con esto":
 *
 *  · UN CAMINO TRUNCADO NOMBRA OTRO ARCHIVO.  lucas_copy_cstr_from_client
 *    corta en silencio, asi que un camino mas largo que el buffer se convertia
 *    en un PREFIJO suyo y la llamada tenia EXITO sobre un archivo que no es el
 *    que se pidio.  Eso es peor que cualquier errno.
 *
 *  · UN CAMINO DE 4 KB HECHO DE ENLACES CIRCULARES NO ES LARGO, ES CIRCULAR.
 *    Linux cuenta ENLACES SEGUIDOS, no bytes, y llega a 40 mucho antes que a
 *    PATH_MAX: contesta ELOOP.  ENAMETOOLONG ahi no es conservador, es una
 *    causa equivocada — y un programa que distingue las dos (acortar el camino
 *    vs. dejar de seguir enlaces) decide mal.
 *
 * El buffer de comprobacion es de 8 KiB y ESTATICO: grande porque cada
 * expansion de "subdir" -> "../subdir" ALARGA el camino y con 4096 justos se
 * quedaria sin lugar antes del tope de saltos; estatico porque orch corre en
 * un solo hilo con 64 KiB de pila.
 *
 * Devuelve 0 si `buf` quedo con el camino completo, o un errno negativo.
 *
 * VIVE ACA Y NO EN stat_common PORQUE stat_common NO ES EL CAMINO REAL: musl y
 * glibc implementan lstat() sobre newfstatat(AT_FDCWD, …, AT_SYMLINK_NOFOLLOW),
 * asi que un chequeo puesto solo en el de stat(2) es CODIGO MUERTO.  Este
 * archivo ya lo tenia anotado unas lineas mas abajo y aun asi lo repeti. */
static int64_t path_in_or_error(lucas_state_t *st, uint64_t path_vaddr,
                                char *buf, size_t cap, int follow_final)
{
    int slen = lucas_copy_cstr_from_client(st, path_vaddr, buf, cap);
    if (slen < 0) return -(int64_t)LX_EFAULT;
    if (slen < (int)cap - 1) return 0;              /* entro entero */

    static char loopchk[8192];
    int llen = lucas_copy_cstr_from_client(st, path_vaddr, loopchk,
                                           sizeof(loopchk));
    if (llen > 0 && llen < (int)sizeof(loopchk) - 1) {
        int lrc = lucas_follow_symlinks(st, loopchk, sizeof(loopchk),
                                        follow_final);
        if (lrc == -(int)LX_ELOOP) return -(int64_t)LX_ELOOP;
    }
    /* Largo de verdad · el hueco de LUCAS_PATH_MAX (256) contra el PATH_MAX de
     * Linux (4096) sigue abierto, y esta anotado en state.h.  Lo que SI esta
     * cerrado es el borde: se contesta un error en vez de truncar. */
    return -(int64_t)LX_ENAMETOOLONG;
}

static int64_t stat_common(lucas_state_t *st, uint64_t path_vaddr,
                           uint64_t out_statbuf, int follow_final) {
    char rawpath[LUCAS_PATH_MAX];
    {
        int slen = lucas_copy_cstr_from_client(st, path_vaddr, rawpath,
                                               sizeof(rawpath));
        if (slen < 0) return -(int64_t)LX_EFAULT;
        /* UN CAMINO TRUNCADO NOMBRA OTRO ARCHIVO.
         *
         * lucas_copy_cstr_from_client corta en silencio y devuelve el largo
         * del buffer, asi que un camino mas largo que LUCAS_PATH_MAX se
         * convertia en un PREFIJO suyo — y el stat contestaba sobre lo que
         * hubiera ahi.  Eso es peor que cualquier errno: la llamada tiene
         * exito sobre un archivo que no es el que se pidio.
         *
         * LUCAS_PATH_MAX son 256 y el de Linux son 4096.  Ese hueco esta
         * nombrado en state.h y no se cierra con una constante: fd_path vive
         * DENTRO de lucas_fd_t, asi que subirlo multiplica el BSS por cada
         * descriptor de cada caja.  Hasta que eso se reestructure, la
         * respuesta correcta al borde es ENAMETOOLONG. */
        if (slen >= (int)sizeof(rawpath) - 1) {
            int64_t e = path_in_or_error(st, path_vaddr, rawpath,
                                         sizeof(rawpath), follow_final);
            if (e < 0) return e;
        }
    }
    /* Check the walk itself before trusting a result computed from a textually
     * cleaned path.  Only when the path has something the cleaning could hide:
     * a ".." component (which may be skipping over a directory that is not
     * there) or an intermediate component at all (which may not be a
     * directory).  A single-component path has neither. */
    { int wrc = lucas_path_walk_check(st, rawpath);
      if (wrc < 0) return (int64_t)wrc; }
    int slash = lucas_path_trailing_slash(rawpath);
    char path[LUCAS_PATH_MAX];
    lucas_resolve_path(st, rawpath, path, sizeof(path));   /* cwd + "."/".." → absolute */
    /* A trailing slash makes even lstat follow the final link. */
    int64_t r = lucas_stat_path_ex(st, path, out_statbuf,
                                   slash ? 1 : follow_final);
    if (r == 0 && slash) {
        /* …and demands a directory at the end of it. */
        struct lx_stat probe;
        memset(&probe, 0, sizeof(probe));
        char p2[LUCAS_PATH_MAX];
        snprintf(p2, sizeof(p2), "%s", path);
        if (lucas_follow_symlinks(st, p2, sizeof(p2), 1) == 0) {
            const char *sfx = NULL;
            const vfs_mount_t *m = vfs_resolve(st, p2, &sfx);
            if (m && m->ops->stat && m->ops->stat(m->backend_state, sfx, &probe) >= 0 &&
                (probe.st_mode & LX_S_IFMT) != LX_S_IFDIR)
                return -(int64_t)LX_ENOTDIR;
        }
    }
    return r;
}

int64_t lucas_sys_stat(lucas_state_t *st, uint64_t path_vaddr,
                       uint64_t out_statbuf, uint64_t _a2, uint64_t _a3,
                       uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return stat_common(st, path_vaddr, out_statbuf, /*follow_final=*/1);
}

int64_t lucas_sys_lstat(lucas_state_t *st, uint64_t path_vaddr,
                        uint64_t out_statbuf, uint64_t _a2, uint64_t _a3,
                        uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return stat_common(st, path_vaddr, out_statbuf, /*follow_final=*/0);
}

/* Linux-ABI · statx(dirfd, path, flags, mask, statxbuf).  Modern glibc/musl
 * coreutils (ls/stat/find) use statx; without it they fall back to fstatat,
 * and the strace shows `statx = -1 ENOSYS` — a honeypot tell.  Implement the
 * path-based AT_FDCWD case (the dominant one) by reusing the VFS stat and
 * translating lx_stat → struct statx.  The fd/AT_EMPTY_PATH case returns
 * ENOSYS so glibc cleanly falls back to fstat (which is handled). */
struct lx_statx_ts { int64_t tv_sec; uint32_t tv_nsec; int32_t __res; };
struct lx_statx {
    uint32_t stx_mask, stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink, stx_uid, stx_gid;
    uint16_t stx_mode; uint16_t __spare0[1];
    uint64_t stx_ino, stx_size, stx_blocks, stx_attributes_mask;
    struct lx_statx_ts stx_atime, stx_btime, stx_ctime, stx_mtime;
    uint32_t stx_rdev_major, stx_rdev_minor, stx_dev_major, stx_dev_minor;
    uint64_t stx_mnt_id;
    uint64_t __spare2[13];
};
#ifndef LX_AT_FDCWD
#define LX_AT_FDCWD ((int64_t)-100)
#endif
#define LX_AT_EMPTY_PATH 0x1000
#define LX_STATX_BASIC_STATS 0x000007ffU
#define LX_STATX_MNT_ID      0x00001000U   /* el id del punto de montaje */

int64_t u7_resolve_at(lucas_state_t *st, int64_t dirfd, const char *pathname,
                      char *out, size_t outsz);
int64_t lucas_fstat_fill(lucas_state_t *st, uint64_t fd, struct lx_stat *out);

/* statx(dirfd, path, flags, mask, buf).
 *
 * This used to serve only the AT_FDCWD + non-empty-path case and answer ENOSYS
 * for everything else, on the reasoning that glibc would fall back to fstat.
 * It does — but a caller that invokes the syscall directly gets told a syscall
 * from 2017 does not exist, which is both a compatibility gap and a tell.  It
 * now handles the dirfd forms, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, and the two
 * flag/mask validations that Linux performs before it touches the path. */
int64_t lucas_sys_statx(lucas_state_t *st, uint64_t dirfd, uint64_t path_vaddr,
                        uint64_t flags, uint64_t mask, uint64_t statxbuf,
                        uint64_t _a5) {
    (void)_a5;
    /* STATX__RESERVED is rejected; every other mask bit is accepted and simply
     * not reported back in stx_mask (fs/stat.c does exactly this). */
    if ((uint32_t)mask & 0x80000000u) return -(int64_t)LX_EINVAL;
    {
        const unsigned known = 0x100u  /* AT_SYMLINK_NOFOLLOW */
                             | 0x1000u /* AT_EMPTY_PATH */
                             | 0x800u  /* AT_NO_AUTOMOUNT */
                             | 0x2000u /* AT_STATX_FORCE_SYNC */
                             | 0x4000u /* AT_STATX_DONT_SYNC */;
        unsigned f = (unsigned)flags;
        if (f & ~known) return -(int64_t)LX_EINVAL;
        /* The two sync flags are mutually exclusive. */
        if ((f & 0x2000u) && (f & 0x4000u)) return -(int64_t)LX_EINVAL;
    }

    char rawpath[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, rawpath, sizeof(rawpath)) < 0)
        return -(int64_t)LX_EFAULT;

    struct lx_stat sb;
    memset(&sb, 0, sizeof(sb));
    char path[LUCAS_PATH_MAX];
    path[0] = '\0';

    if ((flags & LX_AT_EMPTY_PATH) && rawpath[0] == '\0') {
        /* The fd itself.  Route through fstat so every descriptor kind answers
         * the same way it does there — an eventfd, a pipe and a stdio fd all
         * have a stat on Linux, and handling only the VFS kind here would give
         * them EBADF while fstat(2) on the same fd succeeded. */
        int64_t frc = lucas_fstat_fill(st, dirfd, &sb);
        if (frc < 0) return frc;
    } else {
        { int wrc = lucas_path_walk_check(st, rawpath);
          if (wrc < 0) return (int64_t)wrc; }
        int64_t rrc = u7_resolve_at(st, (int64_t)(int32_t)dirfd, rawpath,
                                    path, sizeof(path));
        if (rrc < 0) return rrc;
        int frc = lucas_follow_symlinks(st, path, sizeof(path),
                                        /*follow_final=*/(flags & 0x100) == 0);
        if (frc < 0) return (int64_t)frc;
        /* LA COHERENCIA DE PERSONA TAMBIEN VIVE AQUI.
         *
         * El ocultamiento y la reescritura de /lib64 estaban solo en open(2) y
         * en el stat(2) clasico.  Los coreutils de glibc usan `statx`, asi que
         * un `ls /lib/ld-musl-x86_64.so.1 /lib64/ld-linux-x86-64.so.2` en una
         * sesion Debian o Fedora mostraba el cargador de MUSL y no el suyo —
         * las dos mitades del tell al mismo tiempo, y por el camino que un
         * atacante usa de verdad.
         *
         * Una regla que vive en dos de las tres puertas no es una regla: es una
         * puerta abierta con dos carteles al lado. */
        if (lucas_persona_hides(st, path)) return -(int64_t)LX_ENOENT;
        lucas_persona_rewrite(st, path, sizeof(path));
        lucas_persona_lib_private(st, path, sizeof(path));
        if (lucas_unveil_check(st, path, UNVEIL_R) < 0)
            return -(int64_t)LUCAS_EACCES_VAL;
        if ((flags & 0x100) && lucas_path_is_symlink(st, path)) {
            const char *tgt = lucas_symlink_get(st->cow_session, path);
            size_t tl = 0; while (tgt && tgt[tl]) tl++;
            sb.st_mode = LX_S_IFLNK | 0777;
            sb.st_size = (int64_t)tl;
            sb.st_nlink = 1;
            sb.st_blksize = 4096;
        } else {
            const char *suffix;
            const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
            if (!m || !m->ops->stat) return -(int64_t)2;   /* -ENOENT */
            int rc = lucas_vfs_read_stat(st, path, suffix, m, &sb);
            if (rc < 0) return (int64_t)rc;
            { uint64_t mu = merged_usr_ino(path); if (mu) { sb.st_ino = mu; sb.st_dev = 0x4D55; } }
        }
    }

    struct lx_statx sx;
    memset(&sx, 0, sizeof(sx));
    /* STATX_MNT_ID · de que MONTAJE sale este archivo.
     *
     * Se anunciaba solo BASIC_STATS, asi que un programa que pregunta por el
     * montaje recibia un stx_mask sin ese bit — la respuesta correcta para un
     * kernel que no lo sabe, pero sotOs SI lo sabe: st_dev ya identifica el
     * montaje y es lo que hace que dos archivos del mismo /tmp compartan
     * numero.  Derivarlo de ahi mantiene UN solo hecho con dos nombres en vez
     * de inventar una segunda numeracion.  +1 porque 0 significa "no hay".
     * (gVisor: StatTest.StatxMntId.) */
    sx.stx_mask    = LX_STATX_BASIC_STATS | LX_STATX_MNT_ID;
    sx.stx_mnt_id  = (uint64_t)sb.st_dev + 1;
    sx.stx_dev_major = (uint32_t)((sb.st_dev >> 8) & 0xfff);
    sx.stx_dev_minor = (uint32_t)((sb.st_dev & 0xff) | ((sb.st_dev >> 12) & ~0xffU));
    sx.stx_blksize = (uint32_t)sb.st_blksize;
    sx.stx_nlink   = (uint32_t)sb.st_nlink;
    sx.stx_uid     = sb.st_uid;
    sx.stx_gid     = sb.st_gid;
    sx.stx_mode    = (uint16_t)sb.st_mode;
    sx.stx_ino     = sb.st_ino;
    sx.stx_size    = (uint64_t)sb.st_size;
    sx.stx_blocks  = (uint64_t)sb.st_blocks;
    sx.stx_atime.tv_sec = (int64_t)sb.st_atime; sx.stx_atime.tv_nsec = (uint32_t)sb.st_atime_nsec;
    sx.stx_mtime.tv_sec = (int64_t)sb.st_mtime; sx.stx_mtime.tv_nsec = (uint32_t)sb.st_mtime_nsec;
    sx.stx_ctime.tv_sec = (int64_t)sb.st_ctime; sx.stx_ctime.tv_nsec = (uint32_t)sb.st_ctime_nsec;
    sx.stx_btime   = sx.stx_mtime;
    return lucas_copy_to_client(st, statxbuf, &sx, sizeof(sx))
            ? -(int64_t)LX_EFAULT : 0;
}

/* fstat's per-descriptor-kind table, filling a stat this side of the copy.
 * Split out so statx(AT_EMPTY_PATH) answers for every fd kind exactly as
 * fstat(2) does, instead of handling only the VFS one and giving an eventfd or
 * a pipe EBADF where fstat on the same fd succeeds. */
int64_t lucas_fstat_fill(lucas_state_t *st, uint64_t fd, struct lx_stat *out) {
    int64_t rc;
    struct lx_stat sb;
    memset(&sb, 0, sizeof(sb));
    if (fd >= LUCAS_MAX_FDS) { rc = -(int64_t)LX_EBADF; goto out; }
    lucas_fd_t *e = &st->fds[fd];
    switch (e->kind) {
        case LUCAS_FD_TIMERFD:
        case LUCAS_FD_SIGNALFD:
        case LUCAS_FD_INOTIFY:
        case LUCAS_FD_PIDFD:
        case LUCAS_FD_EVENTFD:
            /* Linux backs an eventfd with an anonymous inode, and fstat on it
             * SUCCEEDS — that is half of what makes O_PATH and eventfd usable
             * at all.  Falling through to `default` returned EBADF, which is
             * how DupTest.DupClearsCloExec failed: the cloexec half was right,
             * the test never got past CheckSameFile().
             *
             * st_ino is keyed on the shared open file description, so two fds
             * dup'ed from one eventfd report the SAME dev/ino — which is
             * precisely the identity CheckSameFile compares. */
            sb.st_mode    = LX_S_IFREG | 0600;
            sb.st_dev     = 0x0E; /* anon-inode device · stable, not a real fs */
            sb.st_ino     = 0xE7000000ULL + (e->ofd1 ? e->ofd1 : (uint16_t)(fd + 1));
            sb.st_nlink   = 1;
            sb.st_size    = 0;
            sb.st_blksize = 4096;
            break;
        case LUCAS_FD_NULL:
        case LUCAS_FD_ZERO:
        case LUCAS_FD_URANDOM: {
            /* ── LOS DISPOSITIVOS TIENEN stat ────────────────────────────
             *
             * /dev/null, /dev/zero y /dev/urandom tienen tipo de fd propio y
             * NINGUNO estaba en este switch: caian al `default` y fstat
             * contestaba EBADF.  GNU cat hace fstat(1) antes de copiar, asi
             * que el patron mas comun que hay fallaba entero:
             *
             *     $ cat archivo > /dev/null
             *     cat: standard output: Bad file descriptor
             *
             * Se le pregunta al backend estatico por la ruta canonica — el
             * mismo major:minor e inodo que ya contesta `stat /dev/null` —,
             * asi fstat sobre el fd y stat sobre la ruta no pueden decir cosas
             * distintas.  /dev/random comparte tipo con /dev/urandom: si el fd
             * guardo su ruta, se usa esa. */
            extern const vfs_ops_t vfs_static_ops;
            extern void *vfs_static_state(void);
            const char *dp = (e->kind == LUCAS_FD_NULL) ? "/dev/null"
                           : (e->kind == LUCAS_FD_ZERO) ? "/dev/zero" : "/dev/urandom";
            if (strncmp(e->fd_path, "/dev/", 5) == 0) dp = e->fd_path;
            if (vfs_static_ops.stat(vfs_static_state(), dp, &sb) < 0) {
                sb.st_mode    = LX_S_IFCHR | 0666;   /* sin entrada: al menos el tipo */
                sb.st_blksize = 4096;
                sb.st_nlink   = 1;
            }
            break;
        }
        case LUCAS_FD_STDIO:
            sb.st_mode    = LX_S_IFCHR | 0666;
            sb.st_rdev    = 0x500 + fd;
            sb.st_blksize = 4096;
            sb.st_nlink   = 1;
            break;
        case LUCAS_FD_PIPE_READ:
        case LUCAS_FD_PIPE_WRITE:
            /* Appear as a FIFO to the client (not a tty). */
            sb.st_mode    = LX_S_IFIFO | 0666;
            sb.st_blksize = 4096;
            sb.st_nlink   = 1;
            break;
        case LUCAS_FD_SOCKET:
            /* Un socket TIENE stat · caia al `default` y contestaba EBADF, o
             * sea que el descriptor existia para leer y escribir pero no para
             * preguntarle que era.  Dos sockets distintos son dos inodos
             * distintos en el dispositivo anonimo, que es lo unico que el
             * llamador puede comprobar sin exponer nada de adentro.
             * (gVisor: SimpleStatTest.AnonDeviceAllocatesUniqueInodesAcross-
             *  SaveRestore abre dos AF_UNIX y compara sus st_ino.) */
            sb.st_mode    = LX_S_IFSOCK | 0777;
            sb.st_blksize = 4096;
            sb.st_nlink   = 1;
            sb.st_dev     = 8;                    /* dispositivo anonimo */
            sb.st_ino     = 30000ULL + (uint64_t)fd;
            break;
        case LUCAS_FD_VFS:
            if (e->mount && e->mount->ops->fstat) {
                int r = e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb);
                if (r < 0) { rc = (int64_t)r; goto out; }
            } else {
                rc = -(int64_t)LX_EBADF;
                goto out;
            }
            break;
        default:
            /* Legacy is_std path. */
            if (e->is_std) {
                sb.st_mode    = LX_S_IFCHR | 0666;
                sb.st_rdev    = 0x500 + fd;
                sb.st_blksize = 4096;
                sb.st_nlink   = 1;
            } else if (e->mount && e->mount->ops->fstat) {
                int r = e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb);
                if (r < 0) { rc = (int64_t)r; goto out; }
            } else {
                rc = -(int64_t)LX_EBADF;
                goto out;
            }
            break;
    }
    rc = 0;
out:
    LUCAS_FS_TRACE("fstat fd=%lu -> rc=%ld size=%ld",
                   (unsigned long)fd, (long)rc, (long)sb.st_size);
    if (rc == 0) *out = sb;
    return rc;
}

int64_t lucas_sys_fstat(lucas_state_t *st, uint64_t fd, uint64_t out_statbuf,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    struct lx_stat sb;
    int64_t rc = lucas_fstat_fill(st, fd, &sb);
    if (rc < 0) return rc;
    return lucas_copy_to_client(st, out_statbuf, &sb, sizeof(sb))
            ? -(int64_t)LX_EFAULT : 0;
}

/* U7 · dirfd resolution helper.
 *
 * Validates dirfd against the spec for openat / newfstatat / etc.:
 *   - AT_FDCWD (-100) → cwd-relative (cwd is "/" in LUCAS) · returns 0
 *   - absolute path  → dirfd is ignored by POSIX · returns 0
 *   - fd is an open VFS handle on a directory → returns 0 (best-effort:
 *     we lack a per-fd path field so relative-path concat falls back to
 *     root, which matches LUCAS's flat namespace · still log it).
 *   - anything else → returns -LX_EBADF
 *
 * `pathname` may be NULL when only the dirfd is being validated
 * (e.g. future fchdir).  When non-NULL we use it only to detect the
 * absolute/relative case so callers can short-circuit.
 */
#ifndef LX_AT_FDCWD
#define LX_AT_FDCWD ((int64_t)-100)
#endif

static int64_t u7_validate_dirfd(lucas_state_t *st, int64_t dirfd,
                                  const char *pathname) {
    (void)st;
    /* ── UN dirfd ES UN int · LOS 32 BITS ALTOS NO EXISTEN ───────────────
     *
     * La glibc moderna (2.36+: la 2.38 de Leap, la 2.41 de Debian) extiende
     * con CEROS los argumentos int de las syscalls, asi que AT_FDCWD llega
     * como 0x00000000FFFFFF9C.  Linux lo trata como int y descarta los bits
     * altos (do_sys_open(int dfd, …)); aca solo se aceptaba asi para ".",
     * ".." y "", y cualquier otra ruta relativa daba EBADF.
     *
     * Eso rompia TODA operacion relativa al directorio actual:
     *
     *     root@suse-ci-01:/tmp> echo a > archivo
     *     bash: 1: Bad file descriptor
     *
     * que es de lo primero que alguien escribe despues de un `cd`.  Nadie lo
     * habia visto porque la bateria usa rutas absolutas en todo — un
     * instrumento que no cubria el caso.
     *
     * La restriccion se habia puesto porque «resolver desde el cwd rompio los
     * sondeos de vim».  Se midio antes de sacarla: el gate de TUI ya fallaba
     * con ella puesta, asi que no estaba protegiendo nada. */
    if ((int32_t)dirfd == LX_AT_FDCWD) return 0;
    if (pathname && pathname[0] == '/') return 0;  /* absolute · dirfd ignored */
    /* Invalid fd range → -EBADF (POSIX). */
    if (dirfd < 0 || dirfd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[dirfd];
    if (e->kind == LUCAS_FD_INVALID && !e->is_std) return -(int64_t)LX_EBADF;
    /* Open fd that is NOT a directory → -ENOTDIR (POSIX).  STDIO/pipes are
     * never directories; VFS fds need an fstat probe. */
    if (e->kind != LUCAS_FD_VFS || !e->mount) return -(int64_t)20; /* -ENOTDIR */
    if (e->mount->ops->fstat) {
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        int rc = e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb);
        if (rc < 0) return -(int64_t)LX_EBADF;
        if ((sb.st_mode & LX_S_IFMT) != LX_S_IFDIR) return -(int64_t)20; /* -ENOTDIR */
    }
    /* Valid directory fd · resolution against its stored path is done by
     * u7_resolve_at (below) for callers that need the actual path. */
    return 0;
}

/* dir-fd path resolution · resolve `pathname` relative to `dirfd` into an
 * absolute, normalized path in `out`.  This is what makes os.scandir / os.walk
 * (and the in-process wheel build) work: a real directory fd + a relative name
 * resolves against the fd's stored path, NOT against "/".  Returns 0 on success,
 * a negative -errno for a bad / non-directory dirfd. */
/* Defined just below · forward-declared so the existence helpers can use it. */
int64_t u7_resolve_at(lucas_state_t *st, int64_t dirfd,
                      const char *pathname, char *out, size_t outsz);

/* Does this client path exist?  0 if it does, -ENOENT/-EFAULT if not.
 *
 * Written for the handlers that answer a question ABOUT a path without ever
 * looking at it.  statfs, utimensat and the xattr trio each returned a fixed
 * answer for any string at all, so `stat("/does/not/exist")` said -ENOENT and
 * the next syscall on the same string behaved as though the file were there.
 * Two syscalls disagreeing about whether a path exists is a discrepancy a
 * visitor reaches with two lines of C and no tooling.
 *
 * Deliberately the same shape as lucas_sys_access: resolve, find the mount, ask
 * it to stat.  A backend with no stat op is treated as absent, which is what
 * access does. */
int64_t lucas_path_exists_at(lucas_state_t *st, int64_t dirfd, uint64_t path_vaddr)
{
    char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, raw, sizeof(raw)) < 0)
        return -(int64_t)LX_EFAULT;
    if (raw[0] == '\0') return -(int64_t)LX_ENOENT;
    int64_t rc = u7_resolve_at(st, dirfd, raw, path, sizeof(path));
    if (rc < 0) return rc;
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops || !m->ops->stat) return -(int64_t)LX_ENOENT;
    struct lx_stat sb;
    int r = lucas_vfs_read_stat(st, path, suffix, m, &sb);
    return (r < 0) ? (int64_t)r : 0;
}

/* Same, for the handlers that take a plain path (resolved against the cwd). */
int64_t lucas_path_exists(lucas_state_t *st, uint64_t path_vaddr)
{
    char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, raw, sizeof(raw)) < 0)
        return -(int64_t)LX_EFAULT;
    if (raw[0] == '\0') return -(int64_t)LX_ENOENT;
    lucas_resolve_path(st, raw, path, sizeof(path));
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops || !m->ops->stat) return -(int64_t)LX_ENOENT;
    struct lx_stat sb;
    int r = lucas_vfs_read_stat(st, path, suffix, m, &sb);
    return (r < 0) ? (int64_t)r : 0;
}

int64_t u7_resolve_at(lucas_state_t *st, int64_t dirfd,
                      const char *pathname, char *out, size_t outsz) {
    if (pathname && pathname[0] == '/') {            /* absolute · dirfd ignored */
        lucas_resolve_path(st, pathname, out, outsz);
        return 0;
    }
    if (dirfd == LX_AT_FDCWD || (int32_t)dirfd == LX_AT_FDCWD) {   /* cwd-relative */
        lucas_resolve_path(st, (pathname && pathname[0]) ? pathname : ".", out, outsz);
        return 0;
    }
    if (dirfd < 0 || dirfd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[dirfd];
    if (e->kind != LUCAS_FD_VFS || !e->mount) return -(int64_t)20; /* -ENOTDIR */
    if (e->mount->ops->fstat) {
        struct lx_stat sb; memset(&sb, 0, sizeof(sb));
        if (e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb) < 0)
            return -(int64_t)LX_EBADF;
        if ((sb.st_mode & LX_S_IFMT) != LX_S_IFDIR) return -(int64_t)20;
    }
    if (e->fd_path[0] == '\0') return -(int64_t)LX_EBADF;
    char joined[LUCAS_PATH_MAX * 2];
    if (!pathname || pathname[0] == '\0')
        snprintf(joined, sizeof(joined), "%s", e->fd_path);
    else
        snprintf(joined, sizeof(joined), "%s/%s", e->fd_path, pathname);
    lucas_resolve_path(st, joined, out, outsz);
    return 0;
}

/* stat an already-resolved absolute path (shared by lucas_sys_stat and the
 * dir-fd-aware *at handlers). */
/* Sentinel for "this path was not handled here" (shared by the symlink + proc-fd
 * helpers · INT64_MIN can't collide with a byte count or a -errno). */
#ifndef LUCAS_NOT_FDLINK
#define LUCAS_NOT_FDLINK INT64_MIN
#endif

/* If `path` names a contained per-session symlink, write an S_IFLNK stat
 * (size = target length, like real Linux) to the client and return 0/-EFAULT;
 * return LUCAS_NOT_FDLINK when it is not a symlink (caller stats normally).
 * Surfacing S_IFLNK is what makes `ls -l <link>` show "lrwxrwxrwx … -> tgt"
 * (busybox ls lstats then readlinks).  No following → no escape surface. */
static int64_t symlink_stat_fill(lucas_state_t *st, const char *path,
                                 uint64_t out_statbuf) {
    const char *tgt = lucas_symlink_get(st->cow_session, path);
    if (!tgt) return LUCAS_NOT_FDLINK;
    size_t tl = 0; while (tgt[tl]) tl++;
    struct lx_stat sb;
    memset(&sb, 0, sizeof(sb));
    sb.st_mode    = LX_S_IFLNK | 0777;
    sb.st_size    = (int64_t)tl;
    sb.st_nlink   = 1;
    sb.st_blksize = 4096;
    { int64_t s, n; lucas_now_realtime(&s, &n); (void)n;
      sb.st_mtime = (uint64_t)s; sb.st_atime = (uint64_t)s; sb.st_ctime = (uint64_t)s; }
    return lucas_copy_to_client(st, out_statbuf, &sb, sizeof(sb))
            ? -(int64_t)LX_EFAULT : 0;
}

/* stat a path, following symlinks or not.
 *
 * `follow_final` == 0 is lstat: the intermediate components are still followed
 * (they always are), but the last one is described as the link it is — an
 * S_IFLNK whose size is the target's length, which is what `ls -l` reads.
 * `follow_final` == 1 is stat: the link is walked through and the caller is
 * told about the target, or ENOENT if it is dangling. */
static int64_t lucas_stat_path_ex(lucas_state_t *st, const char *path_in,
                                  uint64_t out_statbuf, int follow_final) {
    char path[LUCAS_PATH_MAX];
    snprintf(path, sizeof(path), "%s", path_in);
    int frc = lucas_follow_symlinks(st, path, sizeof(path), follow_final);
    if (frc < 0) return (int64_t)frc;

    /* persona-coherence · glibc multiarch dir is hidden in the Alpine honey
     * session (musl persona).  ENOENT before any backend stat. */
    if (lucas_persona_hides(st, path)) return -(int64_t)2;
    lucas_persona_rewrite(st, path, sizeof(path));   /* /lib64 → donde estan */
    lucas_persona_lib_private(st, path, sizeof(path)); /* … y la de SU distro si la hay */
    if (!follow_final) {
        int64_t sl = symlink_stat_fill(st, path, out_statbuf);
        if (sl != LUCAS_NOT_FDLINK) return sl;
        /* UN ENLACE QUE EL BACKEND SABE LEER ES UN ENLACE PARA lstat.
         *
         * La tabla de symlinks cubre los que creo el guest, pero hay enlaces
         * que un backend sintetiza —/proc/self es el arquetipo— y para esos
         * lstat contestaba lo mismo que stat: el TIPO del destino.  Un
         * programa que distingue "esto es un enlace" de "esto es el directorio
         * al que apunta" recibia la respuesta equivocada, y esa distincion es
         * justamente para lo que sirve AT_SYMLINK_NOFOLLOW.
         *
         * La regla es general, no un caso especial de /proc/self: si el
         * backend sabe leer el enlace, el enlace existe.
         * (gVisor: StatTest.FstatatSymlink hace fstatat de /proc/self con y
         *  sin AT_SYMLINK_NOFOLLOW y exige respuestas distintas.) */
        {
            const char *sfx = NULL;
            const vfs_mount_t *lm = vfs_resolve(st, path, &sfx);
            char tgt[LUCAS_PATH_MAX];
            if (lm && lm->ops->readlink &&
                lm->ops->readlink(lm->backend_state, sfx, tgt, sizeof(tgt)) > 0) {
                struct lx_stat lsb;
                memset(&lsb, 0, sizeof(lsb));
                lsb.st_mode    = LX_S_IFLNK | 0777;
                lsb.st_nlink   = 1;
                lsb.st_size    = (int64_t)strlen(tgt);
                lsb.st_blksize = 4096;
                return lucas_copy_to_client(st, out_statbuf, &lsb, sizeof(lsb))
                        ? -(int64_t)LX_EFAULT : 0;
            }
        }
    }
    if (lucas_unveil_check(st, path, UNVEIL_R) < 0)
        return -(int64_t)LUCAS_EACCES_VAL;
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->stat) return -(int64_t)2;  /* -ENOENT */
    struct lx_stat sb;
    int rc = lucas_vfs_read_stat(st, path, suffix, m, &sb);
    if (rc < 0) return (int64_t)rc;
    { uint64_t mu = merged_usr_ino(path); if (mu) { sb.st_ino = mu; sb.st_dev = 0x4D55; } }
    return lucas_copy_to_client(st, out_statbuf, &sb, sizeof(sb))
            ? -(int64_t)LX_EFAULT : 0;
}

/* Legacy entry · the follow-the-link form (stat/fstatat without NOFOLLOW). */
__attribute__((unused)) static int64_t lucas_stat_path(lucas_state_t *st, const char *path,
                               uint64_t out_statbuf) {
    return lucas_stat_path_ex(st, path, out_statbuf, /*follow_final=*/1);
}

/* newfstatat(dirfd, path, statbuf, flags).  dir-fd-aware:
 * - AT_EMPTY_PATH + empty path → fstat the dirfd itself.
 * - else resolve `path` against dirfd (AT_FDCWD/absolute/real-dir-fd) and stat
 *   the RESOLVED path · this is what os.scandir/os.walk's per-entry stat needs. */
int64_t lucas_sys_newfstatat(lucas_state_t *st, uint64_t dirfd, uint64_t path_vaddr,
                              uint64_t statbuf, uint64_t flags,
                              uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    char rawpath[LUCAS_PATH_MAX];
    /* El borde se contesta ACA, que es donde la libc entra de verdad · ver
     * path_in_or_error.  Antes este camino no miraba el largo en absoluto:
     * truncaba en silencio y hacia stat sobre OTRO archivo, devolviendo 0. */
    {
        int64_t e = path_in_or_error(st, path_vaddr, rawpath, sizeof(rawpath),
                                     (flags & 0x100) == 0 /*follow_final*/);
        if (e < 0) return e;
    }
    if ((flags & LX_AT_EMPTY_PATH) && rawpath[0] == '\0')
        return lucas_sys_fstat(st, dirfd, statbuf, 0, 0, 0, 0);
    /* The walk check belongs HERE as much as in stat(2).  Modern glibc
     * implements lstat() as newfstatat(AT_FDCWD, …, AT_SYMLINK_NOFOLLOW), so
     * the legacy lstat syscall is never issued and a check placed only on that
     * path is dead code — measured: zero walk entries across a whole StatTest
     * run.  Any check that guards "what lstat does" has to sit on the call the
     * libc actually makes. */
    { int wrc = lucas_path_walk_check(st, rawpath);
      if (wrc < 0) return (int64_t)wrc; }
    char resolved[LUCAS_PATH_MAX];
    int64_t rc = u7_resolve_at(st, (int64_t)dirfd, rawpath, resolved, sizeof(resolved));
    if (rc < 0) return rc;
    /* AT_SYMLINK_NOFOLLOW (0x100) makes this lstat — unless the caller wrote a
     * trailing slash, which asks about the directory either way. */
    int slash = lucas_path_trailing_slash(rawpath);
    int64_t sr = lucas_stat_path_ex(st, resolved, statbuf,
                                    slash ? 1 : (flags & 0x100) == 0);
    if (sr == 0 && slash) {
        char p2[LUCAS_PATH_MAX];
        snprintf(p2, sizeof(p2), "%s", resolved);
        if (lucas_follow_symlinks(st, p2, sizeof(p2), 1) == 0) {
            const char *sfx = NULL;
            const vfs_mount_t *m = vfs_resolve(st, p2, &sfx);
            struct lx_stat probe;
            memset(&probe, 0, sizeof(probe));
            if (m && m->ops->stat && m->ops->stat(m->backend_state, sfx, &probe) >= 0 &&
                (probe.st_mode & LX_S_IFMT) != LX_S_IFDIR)
                return -(int64_t)LX_ENOTDIR;
        }
    }
    return sr;
}

int64_t lucas_sys_lseek(lucas_state_t *st, uint64_t fd, uint64_t offset,
                        uint64_t whence, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (e->kind == LUCAS_FD_INVALID && !e->mount && !e->is_std)
        return -(int64_t)LX_EBADF;
    if (e->kind == LUCAS_FD_STDIO   || e->is_std)     return -(int64_t)29; /* -ESPIPE */
    if (e->kind == LUCAS_FD_EVENTFD || e->kind == LUCAS_FD_TIMERFD || e->kind == LUCAS_FD_SIGNALFD ||
        e->kind == LUCAS_FD_INOTIFY || e->kind == LUCAS_FD_PIDFD) return -(int64_t)LX_ESPIPE;
    if (e->kind == LUCAS_FD_PIPE_READ || e->kind == LUCAS_FD_PIPE_WRITE)
        return -(int64_t)29;  /* -ESPIPE */
    int64_t new_cursor;
    switch (whence) {
        case 0:  new_cursor = (int64_t)offset; break;             /* SEEK_SET */
        case 1:  new_cursor = *lucas_fd_cursor(st, e) + (int64_t)offset; break;  /* SEEK_CUR */
        case 2: {                                                  /* SEEK_END */
            if (!e->mount || !e->mount->ops || !e->mount->ops->fstat)
                return -(int64_t)LX_EINVAL;
            struct lx_stat sb;
            memset(&sb, 0, sizeof(sb));
            int rc = e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb);
            if (rc < 0) return (int64_t)rc;

            /* SEEK_END is not "size + offset" for everything, and answering it
             * that way gave plausible-looking wrong numbers rather than errors —
             * the worst kind of ABI divergence, because callers believe them.
             * gVisor pins three distinct behaviours:
             *
             *  DIRECTORY (/proc/self, /sys/devices, the cwd) · must SUCCEED.
             *    Linux filesystems answer either MAX_LFS_FILESIZE or EINVAL;
             *    ext4 returns the former and the tests accept it everywhere,
             *    so that is the answer with the widest agreement.
             *    (LseekTest.ProcDir / SysDir / SeekCurrentDir — sotOs said 0.)
             *
             *  GENERATED FILE under /proc or /sys · must fail with EINVAL.
             *    Their contents are produced at read time and have no end to
             *    seek to.  sotOs reported a byte count, so the very common
             *    "seek to the end to learn the size" idiom got a number that
             *    looks right and is not.
             *    (LseekTest.ProcFile / ProcStatTwice — sotOs said 1223 / 193.)
             *
             *  Everything else · size + offset, as before. */
            if ((sb.st_mode & LX_S_IFMT) == LX_S_IFDIR) {
                *lucas_fd_cursor(st, e) = LX_MAX_LFS_FILESIZE;
                return LX_MAX_LFS_FILESIZE;
            }
            if (e->mount->prefix &&
                (strcmp(e->mount->prefix, "/proc") == 0 ||
                 strcmp(e->mount->prefix, "/sys")  == 0))
                return -(int64_t)LX_EINVAL;

            new_cursor = (int64_t)sb.st_size + (int64_t)offset;
            break;
        }
        default: return -(int64_t)22;                              /* -EINVAL */
    }
    if (new_cursor < 0) return -(int64_t)22;
    *lucas_fd_cursor(st, e) = new_cursor;
    return new_cursor;
}

/* The checks getdents makes on the descriptor before reading anything.
 * Returns 0 to proceed or a negative errno. */
static int64_t getdents_check(lucas_state_t *st, uint64_t fd, uint64_t count)
{
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    /* An O_PATH descriptor is a reference to a name, not an open file: it
     * cannot be read from, and getdents is a read. */
    if (fd_is_opath(e)) return -(int64_t)LX_EBADF;
    if (e->kind == LUCAS_FD_INVALID && !e->is_std) return -(int64_t)LX_EBADF;
    /* A buffer with no room for even one entry is EINVAL, not a short read. */
    if (count == 0) return -(int64_t)LX_EINVAL;
    /* The count argument is an unsigned int, but Linux rejects anything above
     * INT_MAX: past that the kernel's own signed arithmetic on the remaining
     * space would overflow, so it refuses rather than computing a negative
     * amount of room.  (gVisor: GetdentsTest.TooLargeSize passes INT32_MAX+1
     * and 0xFFFFFFFF.) */
    if (count > 0x7FFFFFFFu) return -(int64_t)LX_EINVAL;
    if (!e->mount || !e->mount->ops->getdents) {
        /* A descriptor that IS open but on something that is not a directory
         * gets ENOTDIR — which is the answer the caller can act on.  EBADF says
         * "this is not a descriptor", and it is. */
        if (e->kind != LUCAS_FD_INVALID) return -(int64_t)LX_ENOTDIR;
        return -(int64_t)LX_EBADF;
    }
    if (e->mount->ops->fstat) {
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        if (e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb) >= 0 &&
            (sb.st_mode & LX_S_IFMT) != LX_S_IFDIR)
            return -(int64_t)LX_ENOTDIR;
    }
    return 0;
}

/* How many WHOLE dirent64 records from `buf` can be written at `dst` before the
 * first page the client has made inaccessible?
 *
 * The kernel fills a getdents buffer incrementally and stops when the next
 * record would fault, returning what it already wrote.  sotOs packs records
 * into a local buffer first and copies the lot, so a caller that under-reports
 * its usable space — which GetdentsTest.PartialBuffer does deliberately, with a
 * PROT_NONE guard page 256 bytes in — lost the whole call to EFAULT instead of
 * receiving the entries that did fit.  Returning fewer bytes than asked for is
 * normal for getdents; failing outright is not.
 *
 * Truncating to a RECORD boundary matters as much as the page boundary: half a
 * dirent is not a short read, it is a malformed one, and the caller walks
 * d_reclen straight off the end. */
static size_t getdents_fit_before_denied(lucas_state_t *st, uint64_t dst,
                                         const uint8_t *buf, size_t len)
{
    size_t fit = 0;
    while (fit < len) {
        uint16_t reclen;
        memcpy(&reclen, buf + fit + 16, 2);      /* d_reclen */
        if (reclen < offsetof(struct lx_dirent64, d_name) || fit + reclen > len) break;
        /* Every page this record would touch has to be writable. */
        uintptr_t first = (uintptr_t)(dst + fit) & ~0xFFFUL;
        uintptr_t last  = (uintptr_t)(dst + fit + reclen - 1) & ~0xFFFUL;
        int denied = 0;
        for (uintptr_t p = first; p <= last; p += 4096)
            if (lucas_client_page_denied(st, p)) { denied = 1; break; }
        if (denied) break;
        fit += reclen;
    }
    return fit;
}

/* La posicion de directorio que sigue al ULTIMO registro de `buf`.
 *
 * No se calcula: se LEE.  El cursor de un directorio NO es un contador de
 * registros — en sotfs la posicion 2+i nombra la RANURA de arista i, y el
 * backend salta ranuras libres, nombres ocultos de la raiz y hijos de otra
 * sesion.  Entre dos registros consecutivos la posicion puede saltar de 5 a 9.
 * Por eso cada registro trae su propia posicion-siguiente en d_off, y rebobinar
 * restando "registros no entregados" contaba una cosa por otra: el defecto de
 * siempre — un hecho de un nivel guardado en el campo de otro.
 *
 * El sintoma fue GetdentsTest.PartialBuffer: el rebobinado se quedaba CORTO,
 * el cursor se iba de punta antes de tiempo y un directorio de 102 entradas se
 * leia entero en 30.  No fallaba: mentia.
 *
 * Devuelve 0 si `len` no cubre ni un registro completo. */
static int64_t dirents_next_off(const uint8_t *buf, size_t len)
{
    int64_t off = 0;
    size_t walked = 0;
    while (walked + offsetof(struct lx_dirent64, d_name) <= len) {
        uint16_t rl;
        memcpy(&rl, buf + walked + 16, 2);
        if (rl == 0 || walked + rl > len) break;
        memcpy(&off, buf + walked + 8, 8);          /* d_off · la que sigue */
        walked += rl;
    }
    return off;
}

/* ── UN MONTAJE APARECE EN EL DIRECTORIO QUE LO CONTIENE ──────────────────
 *
 * Varios archivos se sirven como MONTAJES en rutas exactas —los bundles de CA
 * (/etc/ssl/cert.pem, /var/lib/ca-certificates/ca-bundle.pem, …), la stdlib
 * de python— y el listado de un directorio lo arma SOLO el backend que lo
 * sirve, que no sabe nada de los montajes que tiene adentro:
 *
 *     root@suse-ci-01:/> ls /var/lib/ca-certificates/
 *     openssl
 *
 * con ca-bundle.pem abrible ahi mismo.  Abrir y listar contestando distinto
 * sobre la misma ruta es de las incoherencias mas baratas de notar.
 *
 * Esto antes se arreglo SOLO en el backend estatico, y cada backend (sotfs,
 * el union de /usr y /etc) enumera por su cuenta: el mismo arreglo habria
 * tenido que repetirse tres veces.  Va aca, una vez, en la capa VFS: cuando el
 * backend termina, se agregan los montajes que son hijos DIRECTOS del
 * directorio.  Para no duplicar, la regla es una sola: si el backend del
 * directorio ya puede stat-ear ese nombre, ya lo listo.
 *
 * EL CURSOR DE ESTA FASE NO CUESTA MEMORIA.  Cuando el backend termina, su
 * cursor pasa a codificar el indice de montaje como NEGATIVO (-1 - idx):
 * ningun backend usa cursores negativos, asi que no se confunde, y
 * `rewinddir` (lseek a 0) vuelve a la fase del backend sin tocar nada mas.
 * La primera version agregaba un campo al fd, que son ~70 KB repartidos en 34
 * cajas estaticas — y el arranque no tiene ese margen. */
static size_t emit_mount_children(lucas_state_t *st, lucas_fd_t *e,
                                  uint8_t *out, size_t cap, int64_t *cur)
{
    uint16_t idx = (uint16_t)(*cur < 0 ? -(*cur) - 1 : 0);
    const char *dir = e->fd_path;
    if (!dir || !dir[0]) return 0;
    size_t dlen = strlen(dir);
    while (dlen > 1 && dir[dlen - 1] == '/') --dlen;   /* "/tmp/" == "/tmp" */
    size_t w = 0;
    while (idx < LUCAS_MAX_MOUNTS) {
        const vfs_mount_t *mp = &st->mount_table[idx];
        const char *pf = mp->prefix;
        /* hijo DIRECTO de `dir`: "<dir>/<nombre>" sin otra barra */
        const char *nm = NULL;
        if (pf && pf[0] == '/' && pf[1]) {
            if (dlen == 1) { if (!strchr(pf + 1, '/')) nm = pf + 1; }
            else if (strncmp(pf, dir, dlen) == 0 && pf[dlen] == '/' &&
                     pf[dlen + 1] && !strchr(pf + dlen + 1, '/'))
                nm = pf + dlen + 1;
        }
        if (!nm || mp == e->mount) { ++idx; continue; }
        /* ¿el backend del directorio ya lo tiene?  Entonces ya lo listo. */
        {
            char sfx[LUCAS_PATH_MAX];
            const char *mpfx = e->mount->prefix;
            size_t ml = strlen(mpfx);
            const char *rest = (ml == 1) ? pf : pf + ml;
            snprintf(sfx, sizeof(sfx), "%s", rest[0] ? rest : "/");
            struct lx_stat sb;
            if (e->mount->ops->stat &&
                e->mount->ops->stat(e->mount->backend_state, sfx, &sb) >= 0) {
                ++idx; continue;
            }
        }
        /* tipo: el que declara el propio montaje sobre su raiz.  Un montaje cuya raiz NO se puede
         * stat-ear es un PREFIJO de ruteo, no un nombre (el de las pty, "/dev/p", cubre /dev/ptmx y
         * /dev/pts/N): no se lista.  Se listaba, y `ls /dev` decia "ls: /dev/p: No such file" (medido). */
        uint8_t dt = LX_DT_REG;
        {
            struct lx_stat sb;
            memset(&sb, 0, sizeof(sb));
            if (!mp->ops || !mp->ops->stat || mp->ops->stat(mp->backend_state, "/", &sb) < 0) { ++idx; continue; }
            if ((sb.st_mode & LX_S_IFMT) == LX_S_IFDIR) dt = LX_DT_DIR;
        }
        size_t nlen = strlen(nm);
        size_t reclen = (19 + nlen + 1 + 7) & ~(size_t)7;
        if (w + reclen > cap) break;          /* lo que no entra va en la proxima */
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + w);
        memset(de, 0, reclen);
        de->d_ino    = 0x4D4E540000ULL + idx;
        de->d_off    = (int64_t)(w + reclen);
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = dt;
        memcpy(de->d_name, nm, nlen + 1);
        w += reclen;
        ++idx;
    }
    *cur = -1 - (int64_t)idx;   /* la fase de montajes, codificada · ver arriba */
    return w;
}

int64_t lucas_sys_getdents64(lucas_state_t *st, uint64_t fd, uint64_t dirp_vaddr,
                              uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    { int64_t c = getdents_check(st, fd, count); if (c < 0) return c; }
    lucas_fd_t *e = &st->fds[fd];

    /* Allocate a local bounded buffer · 2 KiB is enough for most dir
     * snapshots; client may need multiple syscalls if the dir is huge. */
    static uint8_t local[2048];
    size_t local_count = count < sizeof(local) ? count : sizeof(local);

    int64_t *cur  = lucas_fd_cursor(st, e);
    int64_t  cur0 = cur ? *cur : 0;

    /* Cursor negativo = ya se esta en la fase de montajes: el backend
     * termino antes y no se lo vuelve a llamar. */
    int64_t got = (cur && *cur < 0) ? 0
                : e->mount->ops->getdents(e->mount->backend_state,
                                           e->handle, local,
                                           local_count, cur);
    if (got < 0) return got;
    if (got == 0 && cur) {
        /* El backend termino · ahora los montajes que cuelgan de aca. */
        size_t m = emit_mount_children(st, e, local, local_count, cur);
        if (m == 0) return 0;
        if (lucas_copy_to_client(st, dirp_vaddr, local, m)) return -(int64_t)LX_EFAULT;
        return (int64_t)m;
    }
    if (got == 0) return 0;   /* sin cursor no hay fase de montajes: fin */

    size_t fit = getdents_fit_before_denied(st, dirp_vaddr, local, (size_t)got);
    /* Ni un registro entra: el directorio no avanzo.  Devolver EFAULT DEJANDO
     * el cursor adelantado perderia las entradas que el backend ya leyo. */
    if (fit == 0) { if (cur) *cur = cur0; return -(int64_t)LX_EFAULT; }
    if (fit < (size_t)got && cur) {
        /* Entregamos solo lo que entra y volvemos a la posicion que declara el
         * ultimo registro entregado · ver dirents_next_off. */
        int64_t off = dirents_next_off(local, fit);
        if (off > 0) *cur = off;
    }
    if (lucas_copy_to_client(st, dirp_vaddr, local, fit)) {
        if (cur) *cur = cur0;
        return -(int64_t)LX_EFAULT;
    }
    return (int64_t)fit;
}

/* getdents(2) · syscall 78, the pre-64 layout.  It was not dispatched at all,
 * so every caller that uses it — and the whole GetdentsTest/0 parameterisation —
 * got ENOSYS.
 *
 * The two structs differ in more than width.  linux_dirent64 carries d_type in
 * a named field right after d_reclen; linux_dirent has no such field and puts
 * the type in the LAST BYTE of the record, after the NUL-terminated name and
 * whatever padding the alignment needs.  Anything that reads d_type from the
 * wrong place gets a byte of a filename. */
int64_t lucas_sys_getdents(lucas_state_t *st, uint64_t fd, uint64_t dirp_vaddr,
                           uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    { int64_t c = getdents_check(st, fd, count); if (c < 0) return c; }
    lucas_fd_t *e = &st->fds[fd];

    static uint8_t src[2048];
    static uint8_t dst[2048];
    size_t src_count = count < sizeof(src) ? count : sizeof(src);

    int64_t *cur  = lucas_fd_cursor(st, e);
    int64_t  cur0 = cur ? *cur : 0;

    int64_t got = e->mount->ops->getdents(e->mount->backend_state,
                                          e->handle, src, src_count,
                                          cur);
    if (got < 0) return got;
    if (got == 0) return 0;

    const size_t hdr64 = offsetof(struct lx_dirent64, d_name);   /* 19 */
    size_t si = 0, di = 0;
    while (si + hdr64 <= (size_t)got) {
        uint64_t d_ino, d_off;
        uint16_t d_reclen;
        uint8_t  d_type;
        memcpy(&d_ino,    src + si,      8);
        memcpy(&d_off,    src + si + 8,  8);
        memcpy(&d_reclen, src + si + 16, 2);
        d_type = src[si + 18];
        if (d_reclen < hdr64 || si + d_reclen > (size_t)got) break;

        const char *name = (const char *)(src + si + hdr64);
        size_t nlen = 0;
        while (nlen < (size_t)d_reclen - hdr64 && name[nlen]) nlen++;

        /* d_ino(8) + d_off(8) + d_reclen(2) + name + NUL + pad + d_type(1) */
        size_t need = (8 + 8 + 2 + nlen + 1 + 1 + 7) & ~(size_t)7;
        if (di + need > (size_t)count || di + need > sizeof(dst)) break;

        memset(dst + di, 0, need);
        memcpy(dst + di,     &d_ino, 8);
        memcpy(dst + di + 8, &d_off, 8);
        uint16_t out_reclen = (uint16_t)need;
        memcpy(dst + di + 16, &out_reclen, 2);
        memcpy(dst + di + 18, name, nlen);
        dst[di + 18 + nlen] = '\0';
        dst[di + need - 1]  = d_type;      /* the last byte, where it belongs */

        di += need;
        si += d_reclen;
    }
    if (di == 0) { if (cur) *cur = cur0; return -(int64_t)LX_EINVAL; }

    /* Esta forma tambien tiene que respetar una pagina negada a media entrega:
     * count es lo que el llamador DECLARA, no lo que puede escribir, y
     * GetdentsTest/0.PartialBuffer miente a proposito (dice 4096 sobre 256
     * utiles).  La conversion ademas puede cortarse antes de consumir todo lo
     * que trajo el backend (un registro de 32 bits es mas ancho), asi que hay
     * dos motivos independientes para rebobinar y un solo lugar donde hacerlo. */
    size_t fit = getdents_fit_before_denied(st, dirp_vaddr, dst, di);
    if (fit == 0) { if (cur) *cur = cur0; return -(int64_t)LX_EFAULT; }
    if ((fit < di || si < (size_t)got) && cur) {
        int64_t off = dirents_next_off(dst, fit);
        if (off > 0) *cur = off;
    }
    if (lucas_copy_to_client(st, dirp_vaddr, dst, fit)) {
        if (cur) *cur = cur0;
        return -(int64_t)LX_EFAULT;
    }
    return (int64_t)fit;
}

/* Does the caller's mode allow `amode` (R_OK|W_OK|X_OK) on a file of st_mode?
 *
 * access(2) consults the PERMITTED capability set, not the effective one — the
 * oracle's AccessTest.NoPerms drops CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH
 * from PERMITTED precisely to check that, and says so in a comment.  The two
 * capabilities are not interchangeable (fs/namei.c generic_permission):
 *
 *   CAP_DAC_OVERRIDE    everything on a directory; on anything else, read and
 *                       write unconditionally but execute only when SOME execute
 *                       bit is already set — the kernel will not invent one.
 *   CAP_DAC_READ_SEARCH read, plus search on a directory.  Never write.
 *
 * A sotbox that has never touched capabilities is root-like, matching
 * sotfs_dac_check's rule, so nothing that ran before this existed changes. */
static int access_mode_allows_ex(const lucas_state_t *st, unsigned amode,
                                 unsigned st_mode, int use_permitted)
{
    /* WHICH capability set decides is not a detail — access(2) is the odd one
     * out.  fs/open.c consults the PERMITTED set for access/faccessat, and says
     * so; every other permission check in the kernel goes through capable(),
     * which reads the EFFECTIVE set.
     *
     * Reusing the access(2) rule for mkdir/unlink/rename made those checks
     * blind to the common way a program drops a privilege: gVisor's
     * AutoCapability lowers the EFFECTIVE bit and leaves PERMITTED alone, so a
     * directory at mode 0 was still reported writable.  Measured:
     *   [dirperm] '/tmp/…' mode=00 want=3 caps_init=1 → allow            */
    uint64_t caps = use_permitted ? st->cap_permitted : st->cap_effective;
    int have_override = !st->caps_init ||
                        (caps & (1ULL << LX_CAP_DAC_OVERRIDE)) != 0;
    int have_search   = !st->caps_init ||
                        (caps & (1ULL << LX_CAP_DAC_READ_SEARCH)) != 0;
    int isdir = (st_mode & LX_S_IFMT) == LX_S_IFDIR;

    if ((amode & 4) && !(st_mode & 0400) && !have_override && !have_search)
        return 0;
    if ((amode & 2) && !(st_mode & 0200) && !have_override)
        return 0;
    if ((amode & 1) && !(st_mode & 0100) &&
        !(have_override && (isdir || (st_mode & 0111))) &&
        !(have_search && isdir))
        return 0;
    return 1;
}

/* access(2)'s form · PERMITTED, per fs/open.c. */
static int access_mode_allows(const lucas_state_t *st, unsigned amode,
                              unsigned st_mode)
{
    return access_mode_allows_ex(st, amode, st_mode, /*use_permitted=*/1);
}

/* May the caller act inside `dir` with `want` (4=read, 2=write, 1=search)?
 *
 * Linux gates a whole family of operations on the CONTAINING directory rather
 * than on the object named: creating a name in it needs write+search, removing
 * one needs write+search, and merely looking one up needs search.  The rule is
 * the same one access(2) applies, so it comes from the same function — which
 * also means dropping CAP_DAC_OVERRIDE actually changes the answer.
 *
 * Returns 0 to allow, or a negative errno.  A directory this layer cannot stat
 * at all is allowed through: the caller's own resolution will report whatever
 * is really wrong with it, and refusing here would turn "not found" into
 * "permission denied". */
int lucas_dir_permission(lucas_state_t *st, const char *dir, unsigned want) {
    const char *sfx = NULL;
    const vfs_mount_t *m = vfs_resolve(st, dir, &sfx);
    if (!m || !m->ops->stat) return 0;
    struct lx_stat sb;
    memset(&sb, 0, sizeof(sb));
    if (m->ops->stat(m->backend_state, sfx, &sb) < 0) return 0;
    if ((sb.st_mode & LX_S_IFMT) != LX_S_IFDIR) return -(int)LX_ENOTDIR;
    /* EFFECTIVE, not permitted · this is a capable() check, not access(2). */
    if (!access_mode_allows_ex(st, want, (unsigned)sb.st_mode, /*use_permitted=*/0))
        return -(int)LX_EACCES;
    return 0;
}

/* The directory containing `path`, written into `out`.  "/x" gives "/". */
void lucas_parent_dir(const char *path, char *out, size_t cap) {
    snprintf(out, cap, "%s", path);
    char *slash = strrchr(out, '/');
    if (!slash) { snprintf(out, cap, "/"); return; }
    if (slash == out) { out[1] = '\0'; return; }
    *slash = '\0';
}

/* access(2) · the shared core, also reached through faccessat/faccessat2.
 *
 * What an existence check was missing, in the order Linux applies it:
 *   · a mode carrying bits outside R_OK|W_OK|X_OK is EINVAL, decided BEFORE the
 *     path is even looked at;
 *   · the file's own mode bits decide — a 0400 file is not writable;
 *   · capabilities can override that, from the permitted set (above).
 *
 * Answering "permitted" to everything is a sandbox tell as much as a
 * compatibility bug: checking whether the kernel enforces the mode bits it just
 * reported is a cheap and unambiguous probe. */
static int64_t access_at(lucas_state_t *st, int64_t dirfd, uint64_t path_vaddr,
                         uint64_t mode, int follow_final)
{
    unsigned amode = (unsigned)mode;
    if (amode & ~7u) return -(int64_t)LX_EINVAL;

    char rawpath[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, rawpath, sizeof(rawpath)) < 0)
        return -(int64_t)LX_EFAULT;
    char path[LUCAS_PATH_MAX];
    int64_t rrc = u7_resolve_at(st, dirfd, rawpath, path, sizeof(path));
    if (rrc < 0) return rrc;

    /* LO OCULTO TAMBIEN TIENE QUE ESTAR OCULTO PARA `access` ──────────────
     *
     * lucas_persona_hides se aplicaba SOLO en open, stat y statx.  Pero
     * `test -e /etc/apk`, `[ -d /lib/apk ]` y `command -v` no abren ni hacen
     * stat: llaman a access(2).  Asi que una caja Fedora contestaba que no
     * tiene /etc/apk cuando la mirabas con `ls`, y que si lo tiene cuando la
     * mirabas con `test -e` — dos puertas al mismo hecho, contestando distinto.
     *
     * Peor todavia porque `test -e` es mas comun en un script de recon que un
     * `ls`, y la contradiccion no delata la distro: delata que hay una CAPA
     * que esconde cosas, que es mucho mas caro. */
    if (lucas_persona_hides(st, path)) return -(int64_t)LX_ENOENT;

    int frc = lucas_follow_symlinks(st, path, sizeof(path), follow_final);
    if (frc < 0) return (int64_t)frc;

    /* A symlink the caller asked NOT to follow: Linux reports the LINK's mode,
     * which is 0777 and grants everything. */
    if (!follow_final && lucas_path_is_symlink(st, path)) return 0;

    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->stat) return -(int64_t)2;
    struct lx_stat sb;
    int rc = lucas_vfs_read_stat(st, path, suffix, m, &sb);
    if (rc < 0) return (int64_t)rc;

    if (amode == 0) return 0;                       /* F_OK · it exists */
    if (!access_mode_allows(st, amode, (unsigned)sb.st_mode))
        return -(int64_t)LX_EACCES;
    return 0;
}

int64_t lucas_sys_access(lucas_state_t *st, uint64_t path_vaddr,
                         uint64_t mode, uint64_t _a2, uint64_t _a3,
                         uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return access_at(st, LX_AT_FDCWD, path_vaddr, mode, /*follow_final=*/1);
}

/* faccessat(dirfd, path, mode) · three arguments in the kernel; the flags a
 * caller passes to the libc wrapper are that wrapper's business. */
int64_t lucas_sys_faccessat_core(lucas_state_t *st, uint64_t dirfd,
                                 uint64_t path_vaddr, uint64_t mode) {
    return access_at(st, (int64_t)(int32_t)dirfd, path_vaddr, mode, /*follow_final=*/1);
}

/* faccessat2(dirfd, path, mode, flags) · the flags argument is real here, and
 * an unknown bit is EINVAL.  AT_EACCESS is a no-op while the effective and real
 * ids are the same, which they are for every sotbox. */
int64_t lucas_sys_faccessat2(lucas_state_t *st, uint64_t dirfd,
                             uint64_t path_vaddr, uint64_t mode,
                             uint64_t flags, uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    const unsigned known = 0x100u /* AT_SYMLINK_NOFOLLOW */
                         | 0x200u /* AT_EACCESS */
                         | 0x1000u /* AT_EMPTY_PATH */;
    if ((unsigned)flags & ~known) return -(int64_t)LX_EINVAL;
    return access_at(st, (int64_t)(int32_t)dirfd, path_vaddr, mode,
                     /*follow_final=*/((unsigned)flags & 0x100u) == 0);
}

/* Resolve a /proc/self/fd/<n> (or /proc/<pid>/fd/<n>) magic link to the path the
 * fd was opened with.  musl's realpath() opens the target O_PATH then readlinks
 * that fd link to canonicalize it — so without this, `realpath`/coreutils -e and
 * anything using realpath(3) on a regular file fail with EINVAL.  Returns the
 * resolved length copied to the client (>=0), a negative -errno, or the sentinel
 * LUCAS_NOT_FDLINK when `path` is not an fd link (caller continues normally). */
static int64_t readlink_proc_fd(lucas_state_t *st, const char *path,
                                uint64_t buf_vaddr, uint64_t bufsiz) {
    /* ONLY the caller's own magic fd dir — musl realpath uses /proc/self/fd/N.
     * A /proc/<other-pid>/fd/N (the synthetic process table's socket links) must
     * fall through to the proc backend, NOT be resolved against this guest's fds. */
    if (strncmp(path, "/proc/self/fd/", 14) != 0 &&
        strncmp(path, "/proc/thread-self/fd/", 21) != 0) return LUCAS_NOT_FDLINK;
    const char *fdmark = strstr(path, "/fd/");
    if (!fdmark) return LUCAS_NOT_FDLINK;
    const char *digits = fdmark + 4;   /* past "/fd/" */
    if (!*digits) return -(int64_t)LX_EINVAL;
    int n = 0;
    for (const char *c = digits; *c; ++c) {
        if (*c < '0' || *c > '9') return -(int64_t)LX_EINVAL;
        n = n * 10 + (*c - '0');
    }
    char target[LUCAS_PATH_MAX];
    int tn = truth_proc_fd_target(st, n, target, sizeof(target));
    if (tn < 0) return -(int64_t)LX_ENOENT;
    size_t fl = (size_t)tn;
    size_t out = (bufsiz < fl) ? (size_t)bufsiz : fl;
    if (out && lucas_copy_to_client(st, buf_vaddr, target, out) != 0)
        return -(int64_t)LX_EFAULT;
    return (int64_t)out;
}

int64_t lucas_sys_readlink(lucas_state_t *st, uint64_t path_vaddr,
                           uint64_t buf_vaddr, uint64_t size,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    char rawpath[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, rawpath, sizeof(rawpath)) < 0)
        return -(int64_t)LX_EFAULT;
    /* Canonicalize "."/".." (lexically · the final component, a potential link, is
     * NOT followed) BEFORE resolving — like open does.  musl's realpath readlinks
     * every accumulated prefix INCLUDING ones with ".." (e.g. "/usr/bin/..") and
     * needs EINVAL ("a dir, not a link"); without collapsing, the sysroot find()
     * sees "bin/.." → ENOENT and realpath aborts (Wine ntdll's self-path is
     * /usr/bin/../lib/wine/...). */
    char path[LUCAS_PATH_MAX];
    lucas_resolve_path(st, rawpath, path, sizeof(path));
    /* La misma ocultacion por persona que open/stat/access · una ruta que no
     * existe para esta sesion tampoco se puede leer.  Ver lucas_persona_hides. */
    if (lucas_persona_hides(st, path)) return -(int64_t)LX_ENOENT;
    int64_t fdr = readlink_proc_fd(st, path, buf_vaddr, size);
    if (fdr != LUCAS_NOT_FDLINK) return fdr;
    /* Contained per-session symlinks (attacker `ln -s` in /tmp) · return the
     * stored target verbatim so `readlink`/`ls -l` behave like real Linux. */
    const char *sl_tgt = lucas_symlink_get(st->cow_session, path);
    if (sl_tgt) {
        size_t tl = 0; while (sl_tgt[tl]) tl++;
        size_t out = (size < tl) ? (size_t)size : tl;
        if (out && lucas_copy_to_client(st, buf_vaddr, sl_tgt, out))
            return -(int64_t)LX_EFAULT;
        return (int64_t)out;
    }
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->readlink) return -(int64_t)22;
    char local[256];
    int got = m->ops->readlink(m->backend_state, suffix, local,
                                (size < sizeof(local) ? size : sizeof(local)));
    if (got < 0) return (int64_t)got;
    if (lucas_copy_to_client(st, buf_vaddr, local, (size_t)got))
        return -(int64_t)LX_EFAULT;
    return got;
}

/* L11--4 · readlinkat(2), dirfd-aware.
 * Alpine/Linux behavior used here:
 * - readlinkat(AT_FDCWD, "link", ...) matches readlink("link", ...).
 * - readlinkat(dirfd, "link", ...) resolves the relative path under dirfd.
 * - a non-symlink returns -EINVAL.
 *
 * The FINAL component is never followed — returning its target is the whole
 * job.  The ones before it are, like every other path-taking call. */
int64_t lucas_sys_readlinkat(lucas_state_t *st,
                              uint64_t dirfd, uint64_t path_vaddr,
                              uint64_t buf_vaddr, uint64_t bufsiz,
                              uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    char rawpath[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, rawpath, sizeof(rawpath)) < 0)
        return -(int64_t)LX_EFAULT;

    char path[LUCAS_PATH_MAX];
    int64_t rrc = u7_resolve_at(st, (int64_t)dirfd, rawpath, path, sizeof(path));
    if (rrc >= 0 && lucas_persona_hides(st, path)) return -(int64_t)LX_ENOENT;
    if (rrc < 0) return rrc;
    { int frc = lucas_follow_symlinks(st, path, sizeof(path), /*follow_final=*/0);
      if (frc < 0) return (int64_t)frc; }
    /* Looking a name up needs search permission on the directory holding it. */
    { char parent[LUCAS_PATH_MAX];
      lucas_parent_dir(path, parent, sizeof(parent));
      int pr = lucas_dir_permission(st, parent, 1 /*X_OK*/);
      if (pr < 0) return (int64_t)pr; }

    size_t plen = 0; while (plen < sizeof(path) && path[plen]) plen++;

    /* /proc/self/fd/<n> (or /proc/<pid>/fd/<n>) · musl's realpath() opens the
     * target with O_PATH and readlinks the magic fd link to canonicalize it. */
    int64_t fdr = readlink_proc_fd(st, path, buf_vaddr, bufsiz);
    if (fdr != LUCAS_NOT_FDLINK) return fdr;

    const char *sl_tgt = lucas_symlink_get(st->cow_session, path);
    if (sl_tgt) {
        size_t tl = 0; while (sl_tgt[tl]) tl++;
        size_t out = (bufsiz < tl) ? (size_t)bufsiz : tl;
        if (out && lucas_copy_to_client(st, buf_vaddr, sl_tgt, out))
            return -(int64_t)LX_EFAULT;
        return (int64_t)out;
    }

    int is_proc_exe = (strstr(path, "/proc/self/exe") != NULL) ||
                      (plen >= 4 && strcmp(path + plen - 4, "/exe") == 0);

    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (m && m->ops && m->ops->readlink) {
        char local[256];
        int got = m->ops->readlink(m->backend_state, suffix, local,
                                   (bufsiz < sizeof(local) ? bufsiz : sizeof(local)));
        if (got >= 0) {
            if (lucas_copy_to_client(st, buf_vaddr, local, (size_t)got) != 0)
                return -(int64_t)LX_EFAULT;
            printf("[lucas] readlinkat(\"%s\") → \"%.*s\" (%d)\n", path, got, local, got);
            return (int64_t)got;
        }
        if (!is_proc_exe) return (int64_t)got;
    }
    if (!is_proc_exe) return -(int64_t)LX_EINVAL;

    /* Wine M1 · /proc/self/exe MUST route through the proc backend's op_readlink
     * (the per-sotbox exe_path for a TRUSTED compat guest — e.g. the wine loader
     * needs /usr/bin/wine to derive its dll dir — else the /bin/busybox deception
     * default).  Keep the /sotbox/python synthetic as a fallback only when the
     * backend can't answer (preserves CPython). */
    static const char synth[] = "/sotbox/python";   /* fallback · CPython sys.executable */
    const size_t synth_len = sizeof(synth) - 1;
    size_t out_len = (bufsiz < synth_len) ? (size_t)bufsiz : synth_len;
    if (out_len == 0) return 0;
    if (lucas_copy_to_client(st, buf_vaddr, synth, out_len) != 0)
        return -(int64_t)LX_EFAULT;
    printf("[lucas] readlinkat(\"%s\") → \"%.*s\" (%zu · fallback)\n",
           path, (int)out_len, synth, out_len);
    return (int64_t)out_len;
}

/* === L10: openat · open with dirfd ======================================== */

/* openat(dirfd, path, flags, mode): vi uses this to open its edit file.
 *
 * U7 · dirfd-aware:
 *  - dirfd == AT_FDCWD (-100): existing behavior · forward to open().
 *  - pathname is absolute ("/..."): POSIX says dirfd is ignored · forward.
 *  - dirfd is an open VFS directory fd: validate, then forward.  LUCAS
 *    has no per-fd path slot so the path is resolved from "/" (same as
 *    AT_FDCWD); a [openat] log line marks the case for the operator.
 *  - dirfd is not a directory or is invalid: -EBADF.
 */
int64_t lucas_sys_openat(lucas_state_t *st, uint64_t dirfd, uint64_t path_vaddr,
                          uint64_t flags, uint64_t mode,
                          uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path)) < 0) {
        LUCAS_FS_TRACE("openat dirfd=%ld path=<EFAULT> -> %ld",
                       (long)(int64_t)dirfd, (long)-(int64_t)LX_EFAULT);
        return -(int64_t)LX_EFAULT;
    }
    /* UNVEIL-CORE · gate openat by path/flags before any dirfd validation.
     * lucas_sys_open repeats the check after the path is re-copied; both
     * paths converge on the same result via the same backing entries. */
    {
        uint64_t accmode = flags & LUCAS_O_ACCMODE;
        uint32_t want = (accmode == 0) ? UNVEIL_R
                      : (accmode == 1) ? UNVEIL_W
                                       : (uint32_t)(UNVEIL_R | UNVEIL_W);
        if (lucas_unveil_check(st, path, want) < 0) {
            LUCAS_FS_TRACE("openat dirfd=%ld path=%s -> -EACCES (unveil)",
                           (long)(int64_t)dirfd, path);
            return -(int64_t)LUCAS_EACCES_VAL;
        }
    }
    /* dir-fd-aware · for a real directory fd + relative name, resolve against the
     * fd's path and hand the absolute result to lucas_sys_open via the one-shot
     * override.  AT_FDCWD / absolute paths fall through to the normal cwd resolve.
     * os.scandir(name, dir_fd=…) / os.walk / shutil.rmtree need this. */
    int64_t rc;
    bool real_dirfd = ((int32_t)(int64_t)dirfd != LX_AT_FDCWD) &&
                      !(path[0] == '/') && (int64_t)dirfd != LX_AT_FDCWD;
    if (real_dirfd) {
        static char g_openat_resolved[LUCAS_PATH_MAX];
        int64_t r = u7_resolve_at(st, (int64_t)dirfd, path, g_openat_resolved,
                                  sizeof(g_openat_resolved));
        if (r < 0) {
            LUCAS_FS_TRACE("openat dirfd=%ld path=%s -> %ld", (long)(int64_t)dirfd, path, (long)r);
            return r;
        }
        g_open_path_override = g_openat_resolved;
    } else {
        int64_t vrc = u7_validate_dirfd(st, (int64_t)dirfd, path);
        if (vrc < 0) {
            LUCAS_FS_TRACE("openat dirfd=%ld path=%s -> %ld", (long)(int64_t)dirfd, path, (long)vrc);
            return vrc;
        }
    }
    rc = lucas_sys_open(st, path_vaddr, flags, mode, 0, 0, 0);
    LUCAS_FS_TRACE("openat dirfd=%ld path=%s -> %ld",
                   (long)(int64_t)dirfd, path, (long)rc);
    return rc;
}

/* === Spec A · unlink(87) · delete a file by path ========================== */

extern int lucas_sotfs_unlink(const char *path);

/* unlink(path): copy the path from the client vspace and route to the sotfs
 * backend, which WAL-logs the deletion by parent_id+name (replay-stable like
 * create_file) so the removal survives simreboot.  The [vfs] log line makes
 * the /tmp→root path-namespace mapping explicit. */
int64_t lucas_unlink_family_check(lucas_state_t *st, const char *raw,
                                  const char *path, int removedir);

int64_t lucas_sys_unlink(lucas_state_t *st, uint64_t path_vaddr,
                         uint64_t _a1, uint64_t _a2, uint64_t _a3,
                         uint64_t _a4, uint64_t _a5)
{
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
    int rawlen = lucas_copy_cstr_from_client(st, (uintptr_t)path_vaddr,
                                             raw, sizeof(raw));
    if (rawlen < 0) return -(int64_t)LX_EFAULT;
    if (rawlen >= (int)sizeof(raw) - 1) return -(int64_t)LX_ENAMETOOLONG;
    /* unlink("") is ENOENT too — same rule, stated where it belongs. */
    if (raw[0] == '\0') return -(int64_t)LX_ENOENT;
    /* Resolve relative + "."/".." against the process cwd, exactly like
     * open/mkdir/rename do.  unlink was the lone op taking the raw client
     * string, so a relative unlink (git's `.git/AUTO_MERGE` pseudo-ref cleanup)
     * reached the backend unresolved → split_path failed → -EINVAL.  git
     * tolerates it but it's a real fidelity bug for any relative-path unlink. */
    lucas_resolve_path(st, raw, path, sizeof(path));
    /* Ocultacion por persona · una ruta que no existe para esta sesion no se
     * puede borrar.  Ver lucas_persona_hides. */
    if (lucas_persona_hides(st, path)) return -(int64_t)LX_ENOENT;
    /* The intermediate components are followed; the final one is not.  unlink on
     * a symlink removes the LINK — following it here would delete the target and
     * leave the link behind, which is the wrong file in both directions. */
    { int frc = lucas_follow_symlinks(st, path, sizeof(path), /*follow_final=*/0);
      if (frc < 0) return (int64_t)frc; }
    { int64_t vrc = lucas_unlink_family_check(st, raw, path, /*removedir=*/0);
      if (vrc < 0) return vrc; }
    if (lucas_symlink_del(st->cow_session, path) == 0) {
        printf("[vfs] unlink %s · symlink removed\n", path);
        return 0;
    }
    printf("[vfs] unlink %s\n", path);
    /* Route through the VFS: resolve the mount + suffix (like open), then call
     * the mount's unlink op.  A NULL op == read-only mount → -EROFS.  /tmp's
     * sotfs op preserves the prior hardcoded behavior exactly. */
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m) return -(int64_t)2;            /* -ENOENT */
    if (!m->ops->unlink) return -(int64_t)LX_EROFS;
    lucas_set_current_caller(st);
    int rc = m->ops->unlink(m->backend_state, suffix);
    lucas_set_current_caller(NULL);
    if (rc != 0) return (int64_t)rc;
    { extern void lucas_inotify_deleted(const char *, int); lucas_inotify_deleted(path, 0); }
    /* Spec B · unlink suspicion.  Forward EV_UNLINK with bit0 set when
     * the deleted path is credential/canary (weighs higher · mass-delete
     * of decoys is a strong ransomware tell).  Burst escalation is
     * computed anomaly-side. */
    {
        uint64_t flag = sotos_path_is_cred_sensitive(path) ? 1u : 0u;
        int target = anomaly_forward_sync(st, ANOMALY_EV_UNLINK, flag);
        if (target > 0) anomaly_apply_reply_tier(st, target);
    }
    return 0;
}

extern int lucas_sotfs_rmdir(const char *path);

/* unlinkat(dirfd, path, flags): the *at variant of unlink.  sotOs has a single
 * /tmp-rooted namespace, so only AT_FDCWD (cwd-relative · cwd is "/") is
 * meaningful; any other dirfd returns -EBADF (dirfd-relative paths are a future
 * extension).  Routed through the VFS like lucas_sys_unlink: AT_REMOVEDIR ->
 * m->ops->rmdir (directory removal), otherwise -> m->ops->unlink (file
 * removal), so non-/tmp writable mounts (dpkg's /usr,/var) reach the right
 * backend.  LX_AT_FDCWD is already defined above for the openat/newfstatat
 * dirfd validators. */
#ifndef LX_AT_REMOVEDIR
#define LX_AT_REMOVEDIR 0x200
#endif

/* The refusals shared by unlink(2), rmdir(2) and unlinkat(2), on the RAW name
 * (before normalisation eats the evidence) and then on the resolved path.
 *
 * "." and ".." are the interesting ones.  Removing them would detach a
 * directory from itself or from its parent, so Linux refuses by name, not by
 * what they resolve to: unlink gives EISDIR, rmdir gives EINVAL for "." and
 * ENOTEMPTY for "..".  Normalising first loses the distinction entirely — ".."
 * simply becomes the parent, and the call would remove the wrong directory. */
int64_t lucas_unlink_family_check(lucas_state_t *st, const char *raw,
                                  const char *path, int removedir)
{
    if (raw[0] == '\0') return -(int64_t)LX_ENOENT;

    /* The trailing component, ignoring trailing slashes: "a/." and "a/./" name
     * the same thing, and both have to be caught. */
    size_t rl = strlen(raw);
    while (rl > 1 && raw[rl - 1] == '/') rl--;
    const char *leaf = raw;
    for (size_t i = 0; i < rl; ++i) if (raw[i] == '/') leaf = raw + i + 1;
    size_t ll = (size_t)(raw + rl - leaf);
    /* The errnos here are not symmetric and not guessable — measured against
     * Linux via UnlinkTest.CannotRemoveDots:
     *   unlink("d/.")  ENOTDIR    rmdir("d/.")   EINVAL
     *   unlink("d/..") ENOTDIR    rmdir("d/..")  ENOTEMPTY
     * I had EISDIR for both unlink cases, which is the intuitive answer and the
     * wrong one: unlink's complaint is that the final component is not a name it
     * can remove, not that it names a directory. */
    if (ll == 1 && leaf[0] == '.')
        return removedir ? -(int64_t)LX_EINVAL : -(int64_t)LX_ENOTDIR;
    if (ll == 2 && leaf[0] == '.' && leaf[1] == '.')
        return removedir ? -(int64_t)LX_ENOTEMPTY : -(int64_t)LX_ENOTDIR;

    if (strcmp(path, "/") == 0)
        return removedir ? -(int64_t)16 /*EBUSY*/ : -(int64_t)LX_EISDIR;

    /* Removing a name needs write+search on the directory that holds it. */
    { char parent[LUCAS_PATH_MAX];
      lucas_parent_dir(path, parent, sizeof(parent));
      int pr = lucas_dir_permission(st, parent, 2 /*W_OK*/ | 1 /*X_OK*/);
      if (pr < 0) return (int64_t)pr; }

    /* Each call is for exactly one kind of name, and says so differently:
     * unlink of a directory is EISDIR, rmdir of anything else is ENOTDIR.
     * A trailing slash asserts "directory", so it is ENOTDIR on a file whether
     * or not AT_REMOVEDIR was passed. */
    {
        const char *sfx = NULL;
        const vfs_mount_t *m = vfs_resolve(st, path, &sfx);
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        int have = m && m->ops->stat &&
                   m->ops->stat(m->backend_state, sfx, &sb) >= 0;
        int isdir = have && (sb.st_mode & LX_S_IFMT) == LX_S_IFDIR;
        if (have && !isdir && lucas_path_trailing_slash(raw)) return -(int64_t)LX_ENOTDIR;
        if (!removedir && isdir)  return -(int64_t)LX_EISDIR;
        if (removedir && have && !isdir) return -(int64_t)LX_ENOTDIR;
    }
    return 0;
}

int64_t lucas_sys_unlinkat(lucas_state_t *st, uint64_t dirfd, uint64_t path_vaddr,
                           uint64_t flags, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    /* AT_REMOVEDIR is the only flag unlinkat takes; anything else is EINVAL. */
    if (flags & ~(uint64_t)LX_AT_REMOVEDIR) return -(int64_t)LX_EINVAL;
    char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
    int rawlen = lucas_copy_cstr_from_client(st, (uintptr_t)path_vaddr,
                                             raw, sizeof(raw));
    if (rawlen < 0) return -(int64_t)LX_EFAULT;
    if (rawlen >= (int)sizeof(raw) - 1) return -(int64_t)LX_ENAMETOOLONG;
    /* An empty path is ENOENT, decided BEFORE the dirfd is validated:
     * unlinkat(file_fd, "", 0) is ENOENT, not the ENOTDIR that resolving
     * against a non-directory descriptor would produce.
     *
     * This check was written once already and landed in lucas_sys_unlink
     * instead — the two functions share the surrounding lines, and a
     * replace-first-occurrence edit put it in the one that comes earlier in the
     * file.  It read as correct in review and did nothing in the measurement.
     * (gVisor: UnlinkTest.UnlinkAtEmptyPath.) */
    if (raw[0] == '\0') return -(int64_t)LX_ENOENT;
    /* dir-fd-aware · resolve `raw` against AT_FDCWD / absolute / a real directory
     * fd (the in-process wheel build removes staging files via unlinkat(dirfd,…)).
     * dpkg/git route unlink+rmdir through unlinkat too. */
    int64_t rrc = u7_resolve_at(st, (int64_t)dirfd, raw, path, sizeof(path));
    if (rrc < 0) return rrc;
    if (rrc >= 0 && lucas_persona_hides(st, path)) return -(int64_t)LX_ENOENT;
    { int frc = lucas_follow_symlinks(st, path, sizeof(path), /*follow_final=*/0);
      if (frc < 0) return (int64_t)frc; }
    { int64_t vrc = lucas_unlink_family_check(st, raw, path,
                                        (flags & LX_AT_REMOVEDIR) != 0);
      if (vrc < 0) return vrc; }
    if (!(flags & LX_AT_REMOVEDIR) &&
        lucas_symlink_del(st->cow_session, path) == 0) {
        printf("[vfs] unlinkat %s · symlink removed\n", path);
        return 0;
    }
    /* Route through the VFS the same way lucas_sys_unlink does: resolve the
     * mount + suffix, then call the mount's op.  AT_REMOVEDIR dispatches to
     * ->rmdir (dir removal · NOTEMPTY-aware), the file case to ->unlink.  A
     * NULL op == read-only mount → -EROFS; no mount → -ENOENT.  /tmp's sotfs
     * ops preserve the prior hardcoded behavior exactly (incl. the Tier-2
     * isolated-write deception guard inside lucas_sotfs_{unlink,rmdir}). */
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m) return -(int64_t)2;            /* -ENOENT */
    if (flags & LX_AT_REMOVEDIR) {
        printf("[vfs] unlinkat(rmdir) %s\n", path);
        if (!m->ops->rmdir) return -(int64_t)LX_EROFS;
        lucas_set_current_caller(st);
        int rc = m->ops->rmdir(m->backend_state, suffix);
        lucas_set_current_caller(NULL);
        if (rc == 0) { extern void lucas_inotify_deleted(const char *, int); lucas_inotify_deleted(path, 1); }
        return (rc == 0) ? 0 : (int64_t)rc;
    }
    printf("[vfs] unlinkat %s\n", path);
    if (!m->ops->unlink) return -(int64_t)LX_EROFS;
    lucas_set_current_caller(st);
    int rc = m->ops->unlink(m->backend_state, suffix);
    lucas_set_current_caller(NULL);
    if (rc != 0) return (int64_t)rc;
    { extern void lucas_inotify_deleted(const char *, int); lucas_inotify_deleted(path, 0); }
    /* Spec B · unlink suspicion.  Forward EV_UNLINK with bit0 set when
     * the deleted path is credential/canary (weighs higher · mass-delete
     * of decoys is a strong ransomware tell).  Burst escalation is
     * computed anomaly-side. */
    {
        uint64_t flag = sotos_path_is_cred_sensitive(path) ? 1u : 0u;
        int target = anomaly_forward_sync(st, ANOMALY_EV_UNLINK, flag);
        if (target > 0) anomaly_apply_reply_tier(st, target);
    }
    return 0;
}

/* === L10: pread64 · positional read ======================================= */

/* pread64(fd, buf, count, offset): vi reads file content at a specific offset.
 * We implement by saving/restoring the cursor around a regular read. */
int64_t lucas_sys_pread64(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                           uint64_t count, uint64_t offset,
                           uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    /* Save, seek, read, restore. */
    /* An eventfd has no offset to position at.  Linux answers ESPIPE, and so
     * must this — silently succeeding would mean reading the counter at a
     * "position" that does not exist.  (gVisor: IllegalPread / IllegalPwrite.) */
    if (fd_is_opath(e))              return -(int64_t)LX_EBADF;
    /* Nothing that lacks a seekable offset can be pread.  An eventfd, a pipe, a
     * socket and stdio all answer ESPIPE on Linux, and this has to be decided
     * BEFORE the read is attempted: routing a socket here fell through to a
     * blocking recv, which parked forever on a socketpair with nothing in it.
     * That one call hung the whole suite — Pread64TestNoTempFile.CantReadSocketPair
     * is 387 cases in, and everything after it never ran. */
    if (e->kind == LUCAS_FD_EVENTFD    || e->kind == LUCAS_FD_TIMERFD || e->kind == LUCAS_FD_SIGNALFD ||
        e->kind == LUCAS_FD_INOTIFY    || e->kind == LUCAS_FD_PIDFD   ||
        e->kind == LUCAS_FD_SOCKET     ||
        e->kind == LUCAS_FD_PIPE_READ  ||
        e->kind == LUCAS_FD_PIPE_WRITE ||
        e->kind == LUCAS_FD_STDIO      || e->is_std)
        return -(int64_t)LX_ESPIPE;
    if (fd_not_readable(e))          return -(int64_t)LX_EBADF;
    if (pio_offset_bad(offset, count)) return -(int64_t)LX_EINVAL;
    int64_t *curp = lucas_fd_cursor(st, e);
    int64_t saved = *curp;
    *curp = (int64_t)offset;
    int64_t n = lucas_sys_read(st, fd, buf_vaddr, count, 0, 0, 0);
    /* pread NO mueve el offset del descriptor (POSIX), ni en exito ni en error.
     * Lo dejaba avanzado al tener exito, asi que un readv posterior leia desde
     * donde el pread termino: medido contra Linux con abi_probe (preadv2-sync,
     * r_cursor=0 donde Linux da 5). */
    *curp = saved;
    return n;
}

/* pwrite64(fd, buf, count, offset) · sysno 18.  WINE-M1: wineserver extends its
 * shared-memory temp file (tmpmap-*) by pwrite'ing at offset size-1, then mmaps
 * it; without this the write hit ENOSYS → "file_set_error: Function not
 * implemented" → NULL deref.  POSIX: pwrite does NOT move the file offset, so we
 * save/seek/write/restore unconditionally (unlike pread64's model). */
int64_t lucas_sys_pwrite64(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                            uint64_t count, uint64_t offset,
                            uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    /* An eventfd has no offset to position at.  Linux answers ESPIPE, and so
     * must this — silently succeeding would mean reading the counter at a
     * "position" that does not exist.  (gVisor: IllegalPread / IllegalPwrite.) */
    if (fd_is_opath(e))              return -(int64_t)LX_EBADF;
    /* Same rule as pread: no seekable offset, no positional I/O.
     * (gVisor: WriteTest.PwriteToPipe.) */
    if (e->kind == LUCAS_FD_EVENTFD    || e->kind == LUCAS_FD_TIMERFD || e->kind == LUCAS_FD_SIGNALFD ||
        e->kind == LUCAS_FD_INOTIFY    || e->kind == LUCAS_FD_PIDFD   ||
        e->kind == LUCAS_FD_SOCKET     ||
        e->kind == LUCAS_FD_PIPE_READ  ||
        e->kind == LUCAS_FD_PIPE_WRITE ||
        e->kind == LUCAS_FD_STDIO      || e->is_std)
        return -(int64_t)LX_ESPIPE;
    if (fd_not_writable(e))          return -(int64_t)LX_EBADF;
    if (pio_offset_bad(offset, count)) return -(int64_t)LX_EINVAL;
    int64_t *curp = lucas_fd_cursor(st, e);
    int64_t saved = *curp;
    *curp = (int64_t)offset;
    int64_t n = lucas_sys_write(st, fd, buf_vaddr, count, 0, 0, 0);
    *curp = saved;   /* pwrite leaves the file offset unchanged */
    return n;
}

/* === WINE-M1 · fcntl advisory record locks (F_SETLK/F_GETLK) ============ */
/*
 * wine's per-prefix server election uses an fcntl write lock on the "lock"
 * file as its liveness token: the running wineserver holds F_WRLCK on it for
 * its whole life; a launching wine F_GETLK's to see if a server owns the
 * prefix (holder present → connect to it; free → the server it started failed).
 * The old no-op stub (always-grant F_SETLK, F_GETLK leaving *arg garbage) made
 * wine see a phantom holder with a bogus pid and bail.  This is a minimal but
 * REAL cross-process arbiter: all sotbox syscalls run in orch's address space,
 * so one process-global table suffices.  Keyed by the sotfs INODE of the lock
 * file (the single shared graph → wine and wineserver opening the same path
 * resolve to the same inode), so it is stable across address spaces.
 *
 * El TIPO y el RANGO de cada lock viven en lucas/reclock_table.h — una tabla
 * aparte y en tipos planos, probada en el host (src/test/reclock_unit/).  Aca
 * quedo solo la traduccion: de un fd a un inodo, de un struct flock a un
 * rango, y del resultado a un errno. */
static reclock_table_t g_reclocks;

/* Identidad global de una descripcion de archivo abierta.
 *
 * Monotono y process-global (todos los sotboxes corren en el espacio de orch),
 * asi que dos open() distintos — del mismo proceso o de otro — nunca comparten
 * numero, y un fork lo copia junto con el resto del estado, que es exactamente
 * lo que Linux hace: padre e hijo siguen mirando LA MISMA descripcion.
 * Arranca en 1 para que 0 pueda seguir significando "ninguna". */
uint64_t lucas_ofd_next_id(void)
{
    static uint64_t seq;
    return ++seq;
}

/* El dueño de un lock OFD, en el espacio de dueños de la tabla.
 *
 * Los locks POSIX y los OFD comparten tabla porque compiten por los mismos
 * bytes: un lock OFD de un proceso tiene que frenar el F_SETLK POSIX de otro
 * (gVisor: TestOFDLocksHoldAfterExec).  Lo que NO pueden compartir es la
 * identidad del dueño — una es el proceso y la otra la descripcion.  Los
 * separo por signo: pid positivo, descripcion negativa.  Nunca colisionan y
 * el signo dice cual es cual, que es lo que F_GETLK necesita para contestar
 * l_pid = -1 ante un dueño OFD. */
static int64_t reclock_owner_ofd(uint64_t ofd_id) { return -(int64_t)ofd_id; }

void lucas_reclock_release_ofd(uint64_t ofd_id)
{
    if (ofd_id) reclock_release_owner(&g_reclocks, reclock_owner_ofd(ofd_id));
}

/* sotfs inode of a VFS-backed fd (cross-process key), or -1 if the fd is not a
 * real lockable VFS file (stdio/pipe/socket → caller keeps the benign stub). */
static int reclock_inode_of(lucas_state_t *st, uint64_t fd) {
    if (fd >= LUCAS_MAX_FDS) return -1;
    lucas_fd_t *e = &st->fds[fd];
    if (e->kind != LUCAS_FD_VFS || !e->mount || !e->mount->ops ||
        !e->mount->ops->fstat || !e->handle)
        return -1;
    struct lx_stat sb;
    if (e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb) != 0) return -1;
    return (int)sb.st_ino;
}

/* Drop every record lock held by `synth_pid` (called on close of a locked fd
 * and on process exit — the wineserver-liveness release: server dies → its
 * F_WRLCK frees → next wine becomes the starter). */
void lucas_reclock_release_owner(int synth_pid) {
    reclock_release_owner(&g_reclocks, (int64_t)synth_pid);
}

/* POSIX · closing ANY fd referring to a file releases ALL record locks the
 * process holds on that file.  apt's pkgDPkgPM::Go releases the dpkg DB lock
 * this way (UnLockInner → close(lock_fd), no explicit F_UNLCK) right before it
 * forks dpkg, so dpkg can acquire /var/lib/dpkg/lock; without releasing on
 * close, apt's stale lock made dpkg fail "dpkg database lock was locked by
 * <unknown> process". */
static void lucas_reclock_release_inode(int synth_pid, int inode) {
    if (inode < 0) return;
    reclock_release_owner_inode(&g_reclocks, (int64_t)synth_pid, inode);
}

/* El rango que pide un struct flock, resuelto a bytes absolutos.
 *
 * x86-64: l_type@0 (short), l_whence@2, l_start@8, l_len@16, l_pid@24.
 * l_len = 0 significa "hasta el final del archivo, crezca lo que crezca"; un
 * l_len NEGATIVO nombra el rango que TERMINA en l_start (Linux lo acepta).
 * Devuelve 0, o -EINVAL si el rango arranca antes del byte 0 o se desborda. */
static int reclock_range_of(lucas_state_t *st, uint64_t fd, const uint8_t *fl,
                            int64_t *out_start, int64_t *out_end)
{
    int64_t l_start, l_len;
    int16_t whence;
    memcpy(&whence,  fl + 2,  sizeof(whence));
    memcpy(&l_start, fl + 8,  sizeof(l_start));
    memcpy(&l_len,   fl + 16, sizeof(l_len));

    int64_t base = 0;
    if (whence == 1 /*SEEK_CUR*/) {
        base = *lucas_fd_cursor(st, &st->fds[fd]);
    } else if (whence == 2 /*SEEK_END*/) {
        lucas_fd_t *e = &st->fds[fd];
        struct lx_stat sb;
        if (e->mount && e->mount->ops && e->mount->ops->fstat && e->handle &&
            e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb) == 0)
            base = (int64_t)sb.st_size;
    } else if (whence != 0 /*SEEK_SET*/) {
        return -(int)LX_EINVAL;
    }

    int64_t s = base + l_start, e2;
    if (l_len == 0)      e2 = RECLOCK_EOF;
    else if (l_len > 0)  e2 = (s > RECLOCK_EOF - l_len) ? RECLOCK_EOF : s + l_len;
    else                 { e2 = s; s = s + l_len; }
    if (s < 0) return -(int)LX_EINVAL;
    *out_start = s; *out_end = e2;
    return 0;
}

/* === L2 fcntl stub ====================================================== */

/* Does `pid` name something alive from this guest's point of view?
 *
 * F_SETOWN reports ESRCH for a pid that does not exist, and the oracle checks it
 * with an obviously-absent 12345678.  The lookup mirrors kill(2)'s: the caller's
 * own randomized display_pid first, then any live sotbox's, then the internal
 * synthetic_pid — so the answer agrees with what kill(2) would do rather than
 * inventing a second notion of "alive". */
int lucas_pid_exists(lucas_state_t *st, int32_t pid)
{
    if (pid <= 0) return 0;
    if (st->display_pid == 0)
        st->display_pid = sotos_pid_display((uint32_t)st->synthetic_pid);
    if ((int32_t)st->display_pid == pid || st->synthetic_pid == pid) return 1;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *cand = sotbox_get_slot(i);
        if (!cand) continue;
        if ((int32_t)cand->display_pid == pid || cand->synthetic_pid == pid) return 1;
    }
    return 0;
}

int64_t lucas_sys_fcntl(lucas_state_t *st, uint64_t fd, uint64_t cmd,
                        uint64_t arg, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (e->kind == LUCAS_FD_INVALID && !e->mount && !e->is_std) return -(int64_t)LX_EBADF;
    #ifndef LX_O_CLOEXEC
    #define LX_O_CLOEXEC 02000000   /* O_CLOEXEC · x86_64 Linux */
    #endif
    #define LX_FD_CLOEXEC 1
    switch (cmd) {
        case 1:  /* F_GETFD · report FD_CLOEXEC from the tracked O_CLOEXEC bit */
            return (e->flags & LX_O_CLOEXEC) ? LX_FD_CLOEXEC : 0;
        case 2:  /* F_SETFD · honor FD_CLOEXEC (so execve closes this fd).  apt's
                  * http/dpkg method fork relies on this: without it the method
                  * inherits apt's cache/lists/status fds and ld.so EMFILEs (24)
                  * loading its lib closure (libsystemd.so.0 et al). */
            if (arg & LX_FD_CLOEXEC) e->flags |= LX_O_CLOEXEC;
            else                     e->flags &= ~LX_O_CLOEXEC;
            return 0;
        case 3:  /* F_GETFL · FILE STATUS flags only */
            /* O_CLOEXEC is a DESCRIPTOR flag, reported by F_GETFD, and Linux
             * never includes it here.  sotOs tracks it inside the same `flags`
             * word for convenience, so it has to be masked out on the way out —
             * otherwise F_GETFL on an O_PATH fd answered 0x280000 instead of
             * 0x200000 and any caller comparing the result to a known flag set
             * saw a descriptor it did not recognise.
             * (gVisor: DupTest.Dup3WithOpath.) */
            {
                int f = e->flags & ~LX_O_CLOEXEC;
                /* O_PATH names a location, not an open file: Linux keeps only
                 * O_PATH, O_NOFOLLOW and O_DIRECTORY and discards the rest,
                 * because none of the others mean anything without a file to
                 * apply them to.  (gVisor: FcntlTest.GetOpathFlag.) */
                if (f & LX_O_PATH) return f & (LX_O_PATH | 0x20000 /*O_NOFOLLOW*/
                                                          | 0x10000 /*O_DIRECTORY*/);
                /* Every 64-bit Linux forces O_LARGEFILE on, so F_GETFL reports
                 * it whether or not the caller asked.  Its absence is a cheap
                 * way to notice you are not on a 64-bit Linux, which is the
                 * kind of tell this whole exercise exists to remove.
                 * (gVisor: FcntlTest.GetAllFlags / SetFlags.) */
                return f | 0x8000 /*O_LARGEFILE*/;
            }
        case 4:  /* F_SETFL · STATUS flags only */
            /* An O_PATH descriptor has no file status to change. */
            if (fd_is_opath(e)) return -(int64_t)LX_EBADF;
            /* Linux changes only O_APPEND, O_ASYNC, O_DIRECT, O_NOATIME and
             * O_NONBLOCK here.  The access mode, the creation flags and O_PATH
             * are fixed when the descriptor is opened, and O_CLOEXEC is a
             * descriptor flag that belongs to F_SETFD.  Assigning the whole word
             * erased all of them: an O_WRONLY fd came back reading as O_RDONLY
             * (so fd_not_writable refused its own writes), and an O_PATH fd
             * stopped being one. */
            {
                const int settable = 0x400   /* O_APPEND   */
                                   | 0x2000  /* O_ASYNC    */
                                   | 0x4000  /* O_DIRECT   */
                                   | 0x40000 /* O_NOATIME  */
                                   | 0x800;  /* O_NONBLOCK */
                const int was_async = (e->flags & 0x2000) != 0;
                e->flags = (e->flags & ~settable) | ((int)arg & settable);
                const int is_async  = (e->flags & 0x2000) != 0;
                /* O_ASYNC es el momento en que Linux crea o destruye el
                 * fasync_struct del archivo (fs/fcntl.c setfl ->
                 * filp->f_op->fasync).  El registro guarda el numero de fd de
                 * AHORA y sobrevive a un dup o al cierre de este fd — ver
                 * src/lucas/fasync.c para el test que lo obliga. */
                extern void lucas_fasync_register(lucas_state_t *, int);
                extern void lucas_fasync_unregister(lucas_state_t *, int);
                if (!was_async && is_async)      lucas_fasync_register(st, (int)fd);
                else if (was_async && !is_async) lucas_fasync_unregister(st, (int)fd);
            }
            return 0;
        case 0:    /* F_DUPFD          · arg = min fd */
        case 1030: /* F_DUPFD_CLOEXEC  · arg = min fd, set CLOEXEC */
        {
            int min_fd = (int)arg;
            /* EINVAL only for an argument that is genuinely invalid against the
             * limit this box ADVERTISES (getrlimit reports RLIMIT_NOFILE =
             * 524288, matching Alpine).  Running out of room in our own smaller
             * table is EMFILE -- "no free descriptor at or above arg" -- which
             * is both what POSIX says and what a real box would answer.
             *
             * The distinction is not pedantry, it is the bug: musl's
             * F_DUPFD_CLOEXEC treats EINVAL as "this kernel is too old to know
             * the command" and silently RETRIES with arg 0.  We would then hand
             * back fd 3.  busybox ash asks for a high descriptor precisely to
             * stay clear of the script's own, gets a low one, and dies with
             * exit 1 -- no message, no fork, nothing in the log to explain it.
             * That was ~2-3% of every `ssh host cmd` session into the honey. */
            if (min_fd < 0 || min_fd >= 524288) return -(int64_t)LX_EINVAL;
            if (min_fd >= LUCAS_MAX_FDS) return -(int64_t)24;   /* -EMFILE */
            int newfd = -1;
            for (int i = min_fd; i < LUCAS_MAX_FDS; ++i) {
                if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) {
                    newfd = i;
                    break;
                }
            }
            if (newfd < 0) return -(int64_t)24;  /* -EMFILE */
            /* Re-fetch source pointer (st->fds may have been written above). */
            lucas_fd_t *src = &st->fds[fd];
            lucas_fd_t *dst = &st->fds[newfd];
            *dst = *src;
            /* Bump pipe refcount so a future close on dst is symmetric. */
            if (src->kind == LUCAS_FD_PIPE_READ && src->pipe) {
                lucas_pipe_add_reader(src->pipe);
            } else if (src->kind == LUCAS_FD_PIPE_WRITE && src->pipe) {
                lucas_pipe_add_writer(src->pipe);
            } else if (src->kind == LUCAS_FD_SOCKET) {
                extern void lucas_socket_addref(lucas_fd_t *);
                lucas_socket_addref(dst);            /* el socket se cuenta como un pipe (ver dup2) */
            } else if (src->kind == LUCAS_FD_VFS && src->mount &&
                       src->mount->ops->dup_handle && src->handle) {
                /* Give the dup its OWN backend handle (same open file) so closing
                 * one fd doesn't dangle the other — see lucas_sys_dup2. */
                void *nh = src->mount->ops->dup_handle(src->mount->backend_state, src->handle);
                if (nh) dst->handle = nh;
            }
            /* F_DUPFD sets CLOEXEC OFF on the dup (POSIX); F_DUPFD_CLOEXEC sets
             * it ON.  Now that execve honors O_CLOEXEC, track it on the new fd. */
            if (cmd == 1030) dst->flags |= LX_O_CLOEXEC;
            else             dst->flags &= ~LX_O_CLOEXEC;
            printf("[fcntl] F_DUPFD%s fd=%lu min=%d → newfd=%d\n",
                   (cmd == 1030) ? "_CLOEXEC" : "",
                   (unsigned long)fd, min_fd, newfd);
            return (int64_t)newfd;
        }
        case 36:   /* F_OFD_GETLK · lo mismo, con la descripcion como dueño */
        case 5: {  /* F_GETLK · advisory lock query · report the real holder */
            /* struct flock x86-64: l_type@0 (short), l_whence@2, l_start@8,
             * l_len@16, l_pid@24 (int); 32 bytes.  The old stub returned 0
             * WITHOUT writing *arg → wine read garbage l_type (phantom holder)
             * + garbage l_pid (0x404A0000) and bailed.  Now report the real
             * record-lock state so wine's server-liveness check is coherent:
             * another owner holds it → l_type=F_WRLCK + l_pid=holder display_pid
             * ("server running, connect to it"); free → l_type=F_UNLCK. */
            uint8_t fl[32];
            if (!arg || lucas_copy_from_client(st, (uintptr_t)arg, fl, sizeof(fl)) != 0)
                return 0;  /* unreadable flock · benign (matches old stub) */
            /* F_GETLK pregunta "si pidiera ESTE lock, ¿que me lo impediria?".
             * El tipo que trae el flock es parte de la pregunta: un F_GETLK de
             * lectura contra un lock de lectura ajeno contesta F_UNLCK, porque
             * ese lock no impide nada.  Antes se contestaba F_WRLCK ante
             * cualquier dueño ajeno — una respuesta inventada. */
            const int ofd_q = (cmd == 36);
            int ino = reclock_inode_of(st, fd);
            short qtype = (short)((uint16_t)fl[0] | ((uint16_t)fl[1] << 8));
            int64_t qs = 0, qe = RECLOCK_EOF;
            int64_t me = ofd_q ? reclock_owner_ofd(lucas_fd_ofd_id(st, &st->fds[fd]))
                               : (int64_t)st->synthetic_pid;
            reclock_entry_t h; int found = 0;
            if (ino >= 0 && reclock_range_of(st, fd, fl, &qs, &qe) == 0)
                found = reclock_conflict(&g_reclocks, ino, me,
                                         qtype == 1 /*F_WRLCK*/, qs, qe, &h);
            if (found) {
                uint16_t t = h.is_write ? 1 : 0;       /* F_WRLCK : F_RDLCK */
                fl[0] = (uint8_t)(t & 0xff); fl[1] = (uint8_t)(t >> 8);
                memcpy(fl + 8,  &h.start, sizeof(int64_t));
                int64_t len = (h.end == RECLOCK_EOF) ? 0 : (h.end - h.start);
                memcpy(fl + 16, &len, sizeof(int64_t));
                /* Un lock OFD no tiene proceso dueño: Linux contesta l_pid=-1
                 * y no un pid inventado.  El signo del dueño lo dice. */
                int32_t p = (h.owner < 0) ? -1 : (int32_t)h.display_pid;
                memcpy(fl + 24, &p, sizeof(p));
            } else {
                fl[0] = 2; fl[1] = 0;                  /* l_type = F_UNLCK */
                fl[24] = fl[25] = fl[26] = fl[27] = 0;
            }
            (void)lucas_copy_to_client(st, (uintptr_t)arg, fl, sizeof(fl));
            printf("[fcntl] %s fd=%lu ino=%d [%lld,%lld) -> %s\n",
                   ofd_q ? "F_OFD_GETLK" : "F_GETLK",
                   (unsigned long)fd, ino, (long long)qs, (long long)qe,
                   found ? (h.is_write ? "WRLCK ajeno" : "RDLCK ajeno") : "UNLCK");
            return 0;
        }
        case 37:   /* F_OFD_SETLK  · dueño = la descripcion, no el proceso */
        case 38:   /* F_OFD_SETLKW · idem, variante bloqueante */
        case 6:    /* F_SETLK  · acquire/release advisory record lock */
        case 7: {  /* F_SETLKW · blocking variant · treated non-blocking here */
            /* VALIDACION · Linux rechaza con EBADF antes de mirar el lock.
             *
             * El stub anterior CONCEDIA todo lo que no fuera un fd de VFS —
             * pipes, O_PATH, y ademas no miraba si el modo de apertura permite
             * el tipo de lock pedido.  Conceder un lock que no se puede
             * conceder es la clase de mentira que un programa que coordina por
             * locks descubre tarde y mal.
             *
             * Las reglas salen de los tests, que las fijan entre los cuatro:
             *   SetLockPipe          · F_WRLCK en el extremo de lectura -> EBADF
             *                        · y F_RDLCK en ese mismo extremo CONCEDE
             *   SetLockWithOpath     · sobre un fd O_PATH           -> EBADF
             *   SetLockBadOpenFlagsRead  · F_RDLCK sobre O_WRONLY   -> EBADF
             *   SetLockBadOpenFlagsWrite · F_WRLCK sobre O_RDONLY   -> EBADF
             *
             * (fs/locks.c: F_RDLCK exige el fd abierto para lectura, F_WRLCK
             *  para escritura, y los locks de registro son solo para archivos
             *  regulares.) */
            uint8_t fl[32];
            if (!arg || lucas_copy_from_client(st, (uintptr_t)arg, fl, sizeof(fl)) != 0)
                return 0;
            short ltype = (short)((uint16_t)fl[0] | ((uint16_t)fl[1] << 8));
            {
                const lucas_fd_t *le = &st->fds[fd];
                if (ltype == 0 /*F_RDLCK*/ && !fd_dir_readable(le))
                    return -(int64_t)LX_EBADF;
                if (ltype == 1 /*F_WRLCK*/ && !fd_dir_writable(le))
                    return -(int64_t)LX_EBADF;
                /* F_UNLCK no mira la direccion: soltar siempre se puede. */
            }

            int ino = reclock_inode_of(st, fd);
            if (ino < 0) {   /* fd de VFS sin inodo · conceder como antes */
                printf("[fcntl] F_SETLK%s fd=%lu · stub OK (non-VFS)\n",
                       (cmd == 7) ? "W" : "", (unsigned long)fd);
                return 0;
            }
            int64_t ls = 0, le = RECLOCK_EOF;
            { int rr = reclock_range_of(st, fd, fl, &ls, &le);
              if (rr != 0) return (int64_t)rr; }
            const int ofd_lk = (cmd == 37 || cmd == 38);
            /* Un lock OFD no lo pide "un proceso", asi que l_pid no significa
             * nada y Linux exige que venga en cero antes que aceptar un campo
             * que despues va a ignorar. */
            if (ofd_lk) {
                int32_t lpid; memcpy(&lpid, fl + 24, sizeof(lpid));
                if (lpid != 0) return -(int64_t)LX_EINVAL;
            }
            const int64_t owner =
                ofd_lk ? reclock_owner_ofd(lucas_fd_ofd_id(st, &st->fds[fd]))
                       : (int64_t)st->synthetic_pid;

            if (ltype == 2 /*F_UNLCK*/) {
                reclock_unlock(&g_reclocks, ino, owner, ls, le);
                printf("[fcntl] F_SETLK UNLCK fd=%lu ino=%d [%lld,%lld) · released\n",
                       (unsigned long)fd, ino, (long long)ls, (long long)le);
                return 0;
            }
            if (ltype != 0 && ltype != 1) return -(int64_t)LX_EINVAL;

            reclock_entry_t h;
            if (reclock_conflict(&g_reclocks, ino, owner, ltype == 1, ls, le, &h)) {
                printf("[fcntl] F_SETLK%s fd=%lu ino=%d [%lld,%lld) · lo tiene pid=%lld"
                       " (%s) · -EAGAIN\n", (cmd == 7) ? "W" : "", (unsigned long)fd, ino,
                       (long long)ls, (long long)le, (long long)h.owner,
                       h.is_write ? "WRLCK" : "RDLCK");
                return -(int64_t)11;  /* -EAGAIN */
            }
            if (reclock_set(&g_reclocks, ino, owner, st->display_pid,
                            ltype == 1, ls, le) != 0) {
                printf("[fcntl] F_SETLK fd=%lu ino=%d · TABLA LLENA (%d) · -ENOLCK\n",
                       (unsigned long)fd, ino, reclock_count(&g_reclocks));
                return -(int64_t)37;  /* -ENOLCK · decirlo es mejor que mentir */
            }
            printf("[fcntl] %sSETLK%s fd=%lu ino=%d [%lld,%lld) %s · GRANTED dueño=%lld\n",
                   ofd_lk ? "F_OFD_" : "F_", (cmd == 7 || cmd == 38) ? "W" : "",
                   (unsigned long)fd, ino,
                   (long long)ls, (long long)le, ltype ? "WRLCK" : "RDLCK",
                   (long long)owner);
            return 0;
        }
        /* ── async-I/O ownership and signal ───────────────────────────────
         *
         * sotOs does not deliver SIGIO yet, so nothing consumes these at signal
         * time.  They were stubs returning 0 — which is worse than unimplemented:
         * fcntl is a GETTER as well as a setter, so a descriptor accepted an
         * owner and then reported a different one back, and no caller can detect
         * that.  Storing the value makes get and set agree, which is the entire
         * observable contract until async I/O exists.  When it does, the state
         * it needs is already here and already correct.
         *
         * F_SETOWN takes a pid, or a NEGATIVE value naming a process group.
         * F_SETOWN_EX takes a struct { int type; pid_t pid; } and is the only
         * way to read a process-group owner back unambiguously — F_GETOWN
         * cannot, because the negative return is indistinguishable from an
         * error, which is exactly why F_SETOWN_EX exists. */
        case 8: {  /* F_SETOWN */
            if (fd_is_opath(e)) return -(int64_t)LX_EBADF;
            int32_t v = (int32_t)(int64_t)arg;
            /* INT_MIN has no positive counterpart, so it can name no group. */
            if (v == INT32_MIN) return -(int64_t)LX_EINVAL;
            if (v != 0) {
                int32_t want = (v < 0) ? -v : v;
                if (!lucas_pid_exists(st, want)) return -(int64_t)3;   /* -ESRCH */
            }
            e->owner_pid  = (v < 0) ? -v : v;
            e->owner_type = (v < 0) ? 2 /*F_OWNER_PGRP*/ : 1 /*F_OWNER_PID*/;
            e->owner_set  = 1;
            if (v == 0) { e->owner_pid = 0; e->owner_type = 0; e->owner_set = 0; }
            { extern void lucas_fasync_refresh(lucas_state_t *, int);
              lucas_fasync_refresh(st, (int)fd); }
            return 0;
        }
        case 9: {  /* F_GETOWN · a process-group owner reads back NEGATIVE */
            if (fd_is_opath(e)) return -(int64_t)LX_EBADF;
            if (!e->owner_set) return 0;
            return (e->owner_type == 2) ? -(int64_t)e->owner_pid
                                        :  (int64_t)e->owner_pid;
        }
        case 15: {  /* F_SETOWN_EX · arg is a struct f_owner_ex * */
            if (fd_is_opath(e)) return -(int64_t)LX_EBADF;
            struct { int32_t type; int32_t pid; } ow;
            if (lucas_copy_from_client(st, (uintptr_t)arg, &ow, sizeof(ow)) != 0)
                return -(int64_t)LX_EFAULT;
            if (ow.type < 0 || ow.type > 2) return -(int64_t)LX_EINVAL;
            /* A NEGATIVE pid here is ESRCH, not EINVAL — it is a well-formed
             * request naming something that does not exist, which is a
             * different complaint from a malformed one.  (F_SETOWN's negative
             * argument means "process group"; F_SETOWN_EX carries the type in
             * its own field, so a negative pid has no second reading.)
             * Measured against all three of SetOwnExInvalid{Pid,Tid,Pgrp}. */
            if (ow.pid < 0) return -(int64_t)3;                               /* -ESRCH */
            if (ow.pid != 0 && !lucas_pid_exists(st, ow.pid)) return -(int64_t)3; /* -ESRCH */
            e->owner_type = (uint8_t)ow.type;
            e->owner_pid  = ow.pid;
            e->owner_set  = (ow.pid != 0);
            { extern void lucas_fasync_refresh(lucas_state_t *, int);
              lucas_fasync_refresh(st, (int)fd); }
            return 0;
        }
        case 16: {  /* F_GETOWN_EX */
            if (fd_is_opath(e)) return -(int64_t)LX_EBADF;
            struct { int32_t type; int32_t pid; } ow;
            ow.type = e->owner_set ? (int32_t)e->owner_type : 0;
            ow.pid  = e->owner_set ? e->owner_pid : 0;
            if (lucas_copy_to_client(st, (uintptr_t)arg, &ow, sizeof(ow)))
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case 10:   /* F_SETSIG · which signal replaces SIGIO.  0 = the default. */
            /* Si el fd ya esta en O_ASYNC, el registro del archivo tiene una
             * copia de io_signal y hay que actualizarla.  El test
             * SetSigUnregisterStillGetsSigio hace F_SETSIG(SIGUSR1) y despues
             * F_SETSIG(0) con O_ASYNC ya puesto, y espera SIGIO. */
            if (fd_is_opath(e)) return -(int64_t)LX_EBADF;
            /* An out-of-range signal is EINVAL and must leave the previous
             * choice alone — a rejected set that silently cleared the old value
             * would be a second, unreported change.
             * (gVisor: SetSigInvalidDoesNotResetPreviousChoice.) */
            if ((int64_t)arg < 0 || (int64_t)arg > 64) return -(int64_t)LX_EINVAL;
            e->io_signal = (int32_t)(int64_t)arg;
            { extern void lucas_fasync_refresh(lucas_state_t *, int);
              lucas_fasync_refresh(st, (int)fd); }
            return 0;
        case 11:   /* F_GETSIG */
            if (fd_is_opath(e)) return -(int64_t)LX_EBADF;
            return (int64_t)e->io_signal;
        default:
            return 0;  /* unknown cmd · permissive */
    }
}

/* === Spec A · readv(19) / writev(20): scatter-gather IO =================== */

/* Bounded iovcnt · Linux IOV_MAX is 1024.  An iovcnt outside [0, IOV_MAX]
 * is -EINVAL. */
#define LX_IOV_MAX 1024

/* ¿El rango [base, base+len) de un iovec cae fuera de lo que un proceso puede
 * direccionar?  Es el access_ok() de Linux, y vale incluso con len = 0: lo que
 * se comprueba es la DIRECCION, no la transferencia.
 *
 * La primera pagina nunca esta mapeada en un proceso de Linux, asi que una
 * base nula con largo > 0 es EFAULT aunque el numero pase el rango. */
static inline int lucas_iov_range_bad(uint64_t base, uint64_t len)
{
    const uint64_t USER_TOP = (uint64_t)1 << 47;
    if (base > USER_TOP || len > USER_TOP || base + len > USER_TOP) return 1;
    if (len > 0 && base < 4096) return 1;
    return 0;
}

/* x86_64 struct iovec · 16 bytes (void *iov_base; size_t iov_len). */
struct lx_iovec { uint64_t iov_base; uint64_t iov_len; };

/* Vectored write.  Iterate the iovec array, copying each 16-byte entry from
 * the client vspace and delegating the segment to the existing per-fd
 * lucas_sys_write (which validates the fd and the per-iov data pointer via
 * its own lucas_copy_*, and applies the console/FS anomaly boundary).
 * Partial-return: stop at the first short/error and return bytes so far;
 * return the error only when nothing has been written yet.  iovcnt bounded
 * to [0, IOV_MAX] → -EINVAL. */
int64_t lucas_sys_writev(lucas_state_t *st, uint64_t fd, uint64_t iov_vaddr,
                         uint64_t iovcnt, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if ((int64_t)iovcnt < 0 || iovcnt > LX_IOV_MAX) return -(int64_t)LX_EINVAL;
    int64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; ++i) {
        struct lx_iovec iov;
        if (lucas_copy_from_client(st, (uintptr_t)(iov_vaddr + i * sizeof(iov)),
                                   &iov, sizeof(iov)) != 0)
            return (total > 0) ? total : -(int64_t)LX_EFAULT;
        if (iov.iov_len == 0) continue;
        /* Igual que readv: con bytes ya escritos, un iovec que se estacionaria
         * (canal lleno) devuelve EAGAIN y writev entrega lo que ya escribio. */
        int64_t n;
        if (total > 0 && fd < LUCAS_MAX_FDS && !(st->fds[fd].flags & 0x800)) {
            st->fds[fd].flags |= 0x800;
            n = lucas_sys_write(st, fd, iov.iov_base, iov.iov_len, 0, 0, 0);
            st->fds[fd].flags &= ~0x800;
        } else {
            n = lucas_sys_write(st, fd, iov.iov_base, iov.iov_len, 0, 0, 0);
        }
        if (n < 0) return (total > 0) ? total : n;   /* partial → return so far */
        total += n;
        if ((uint64_t)n < iov.iov_len) break;          /* short write · stop */
    }
    return total;
}

/* Vectored read · mirror of writev over lucas_sys_read. */
int64_t lucas_sys_readv(lucas_state_t *st, uint64_t fd, uint64_t iov_vaddr,
                        uint64_t iovcnt, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if ((int64_t)iovcnt < 0 || iovcnt > LX_IOV_MAX) return -(int64_t)LX_EINVAL;
    /* EL ARREGLO ENTERO SE VALIDA ANTES DE MOVER UN SOLO BYTE.
     *
     * Linux hace access_ok() sobre cada iovec en import_iovec, antes de tocar
     * el archivo.  Validar sobre la marcha no es lo mismo: readv sobre un pipe
     * CONSUME los datos, y si el tercer iovec es invalido despues de haber
     * leido dos, esos bytes ya no estan en ningun lado.  El test lo mide con
     * un iovec de LARGO CERO y base ~0 — cero bytes que mover y aun asi EFAULT,
     * porque lo que falla es el rango, no la copia.
     * (gVisor: ReadvTest.BadIovecBase_{File,Pipe} y
     *  IovecOutsideTaskAddressRangeInNonemptyArray.) */
    for (uint64_t i = 0; i < iovcnt; ++i) {
        struct lx_iovec pv;
        if (lucas_copy_from_client(st, (uintptr_t)(iov_vaddr + i * sizeof(pv)),
                                   &pv, sizeof(pv)) != 0)
            return -(int64_t)LX_EFAULT;
        if (lucas_iov_range_bad((uint64_t)pv.iov_base, pv.iov_len))
            return -(int64_t)LX_EFAULT;
    }
    int64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; ++i) {
        struct lx_iovec iov;
        if (lucas_copy_from_client(st, (uintptr_t)(iov_vaddr + i * sizeof(iov)),
                                   &iov, sizeof(iov)) != 0)
            return (total > 0) ? total : -(int64_t)LX_EFAULT;
        if (iov.iov_len == 0) continue;
        /* Con datos ya leidos, los iovecs siguientes NO pueden estacionarse:
         * un read que se estaciona guarda el reply y la respuesta de este readv
         * (con `total`) ya no llega a nadie; mas tarde la reanudacion contesta
         * con la cuenta de un solo iovec.  Linux devuelve lo que ya habia: se
         * leen como no bloqueantes y un EAGAIN corta el bucle. */
        int64_t n;
        if (total > 0 && fd < LUCAS_MAX_FDS && !(st->fds[fd].flags & 0x800)) {
            st->fds[fd].flags |= 0x800;
            n = lucas_sys_read(st, fd, iov.iov_base, iov.iov_len, 0, 0, 0);
            st->fds[fd].flags &= ~0x800;
        } else {
            n = lucas_sys_read(st, fd, iov.iov_base, iov.iov_len, 0, 0, 0);
        }
        if (n < 0) return (total > 0) ? total : n;
        total += n;
        if ((uint64_t)n < iov.iov_len) break;          /* short read (EOF) · stop */
    }
    return total;
}

/* preadv / pwritev · lo mismo que readv/writev pero con posicion explicita.
 *
 * No estaban: contestaban ENOSYS, y no son exoticas — es como escribe un
 * programa que arma un registro en varios buffers y lo pone en un offset sin
 * mover el cursor (bases de datos, formatos con cabecera + cuerpo).
 *
 * LA ESCRITURA PARCIAL ES PARTE DEL CONTRATO.  Si un iovec entra a medias
 * porque su segunda mitad cae en memoria inaccesible, write(2) devuelve lo que
 * SI escribio y no un error: el que llama tiene que poder reintentar desde
 * ahi.  Por eso el bucle va de a paginas y corta en la primera que falla, en
 * vez de pasarle el iovec entero a pwrite y perder lo que habia entrado.
 * (gVisor: WriteTest.PartialWriteSIGSEGV arma el caso a proposito — un iovec
 *  de dos paginas con la segunda en PROT_NONE — y espera exactamente 2
 *  paginas escritas entre los dos iovecs.) */
static int64_t lucas_pv_rw(lucas_state_t *st, uint64_t fd, uint64_t iov_vaddr,
                           uint64_t iovcnt, uint64_t offset, int is_write)
{
    if ((int64_t)iovcnt < 0 || iovcnt > LX_IOV_MAX) return -(int64_t)LX_EINVAL;
    if ((int64_t)offset < 0) return -(int64_t)LX_EINVAL;
    for (uint64_t i = 0; i < iovcnt; ++i) {
        struct lx_iovec pv;
        if (lucas_copy_from_client(st, (uintptr_t)(iov_vaddr + i * sizeof(pv)),
                                   &pv, sizeof(pv)) != 0)
            return -(int64_t)LX_EFAULT;
        if (lucas_iov_range_bad((uint64_t)pv.iov_base, pv.iov_len))
            return -(int64_t)LX_EFAULT;
    }
    int64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; ++i) {
        struct lx_iovec iov;
        if (lucas_copy_from_client(st, (uintptr_t)(iov_vaddr + i * sizeof(iov)),
                                   &iov, sizeof(iov)) != 0)
            return total > 0 ? total : -(int64_t)LX_EFAULT;
        uint64_t done = 0;
        while (done < iov.iov_len) {
            uint64_t chunk = iov.iov_len - done;
            if (chunk > 4096) chunk = 4096;
            const uint64_t va  = (uint64_t)iov.iov_base + done;
            const uint64_t off = offset + (uint64_t)total;
            int64_t n = is_write
                ? lucas_sys_pwrite64(st, fd, va, chunk, off, 0, 0)
                : lucas_sys_pread64 (st, fd, va, chunk, off, 0, 0);
            if (n <= 0) {
                if (total > 0) return total;   /* parcial · el contrato */
                return n;
            }
            total += n; done += (uint64_t)n;
            if ((uint64_t)n < chunk) return total;   /* corto · fin de archivo */
        }
    }
    return total;
}

int64_t lucas_sys_preadv(lucas_state_t *st, uint64_t fd, uint64_t iov_vaddr,
                         uint64_t iovcnt, uint64_t offset,
                         uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    return lucas_pv_rw(st, fd, iov_vaddr, iovcnt, offset, 0);
}

int64_t lucas_sys_pwritev(lucas_state_t *st, uint64_t fd, uint64_t iov_vaddr,
                          uint64_t iovcnt, uint64_t offset,
                          uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    return lucas_pv_rw(st, fd, iov_vaddr, iovcnt, offset, 1);
}

/* === L3b-T4 · pipe() / pipe2() =========================================== */

/* pipe() y pipe2() comparten cuerpo · `flags` es 0 para pipe(). */
static int64_t pipe_create(lucas_state_t *st, uint64_t fds_vaddr, uint64_t flags)
{
    struct lucas_pipe *p = lucas_pipe_alloc();
    if (!p) return -(int64_t)24;  /* -EMFILE */

    /* Allocate two free fds (rfd first, then wfd). */
    int rfd = -1, wfd = -1;
    for (int i = 0; i < LUCAS_MAX_FDS && (rfd < 0 || wfd < 0); ++i) {
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) {
            if (rfd < 0) rfd = i;
            else          wfd = i;
        }
    }
    if (rfd < 0 || wfd < 0) return -(int64_t)24;

    st->fds[rfd].kind  = LUCAS_FD_PIPE_READ;
    st->fds[rfd].pipe  = p;
    st->fds[rfd].mount = NULL;
    st->fds[rfd].handle= NULL;
    st->fds[rfd].flags = (uint32_t)flags;
    st->fds[wfd].kind  = LUCAS_FD_PIPE_WRITE;
    st->fds[wfd].pipe  = p;
    st->fds[wfd].mount = NULL;
    st->fds[wfd].handle= NULL;
    st->fds[wfd].flags = (uint32_t)flags;

    int32_t pair[2] = { rfd, wfd };
    if (lucas_copy_to_client(st, (uintptr_t)fds_vaddr, pair, sizeof(pair)) != 0)
        return -(int64_t)14;  /* -EFAULT */
    printf("[pipe] pipe() rfd=%d wfd=%d flags=0%lo\n", rfd, wfd,
           (unsigned long)flags);
    return 0;
}

int64_t lucas_sys_pipe(lucas_state_t *st, uint64_t fds_vaddr,
                        uint64_t _1, uint64_t _2, uint64_t _3,
                        uint64_t _4, uint64_t _5) {
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    return pipe_create(st, fds_vaddr, 0);
}

int64_t lucas_sys_pipe2(lucas_state_t *st, uint64_t fds_vaddr,
                         uint64_t flags, uint64_t _2, uint64_t _3,
                         uint64_t _4, uint64_t _5) {
    (void)_2; (void)_3; (void)_4; (void)_5;
    /* Antes esto decia "O_NONBLOCK / O_CLOEXEC flags are ignored for now" y
     * los descartaba con (void)flags.  Un flag ACEPTADO Y DESCARTADO es la
     * peor de las tres opciones: el cliente cree que tiene un pipe no
     * bloqueante y recibe uno bloqueante, y el bucle
     * read-hasta-EWOULDBLOCK —que es como se drena un pipe no bloqueante—
     * parkea para siempre.
     *
     * Eso es el muro del caso 579 de la suite gVisor: todo el fixture
     * FcntlSignalTest pide pipe2(fds, O_NONBLOCK) y su FlushAndCloseFD lee
     * hasta EWOULDBLOCK antes de cerrar.  El guest se detenia ahi y los ~138
     * casos siguientes no se median.
     *
     * O_DIRECT sobre pipe2 existe en Linux (modo paquete) y NO esta
     * implementado, asi que se RECHAZA con EINVAL en vez de aceptarse y
     * descartarse.  Un flag rechazado es visible; uno ignorado es una trampa,
     * que es justo el bug que esta linea arregla. */
    const uint64_t supported = (uint64_t)04000 /*O_NONBLOCK*/
                             | (uint64_t)LX_O_CLOEXEC;
    if (flags & ~supported) return -(int64_t)22;  /* -EINVAL */
    return pipe_create(st, fds_vaddr, flags);
}

/* Close fd entry · helper for dup2 (which must close newfd if open). */
static void close_fd_entry(lucas_state_t *st, lucas_fd_t *e) {
    if (e->kind == LUCAS_FD_TIMERFD) {        /* el objeto global se suelta si nadie mas lo nombra · ANTES de soltar el cursor que lo nombra */
        extern void lucas_timerfd_close(lucas_state_t *, lucas_fd_t *, int);
        lucas_timerfd_close(st, e, (int)(e - st->fds));
    }
    /* Release the open file description BEFORE the memset below: that memset
     * clears ofd1, so without this the reference is leaked and the description
     * table fills up over a long-running process. */
    lucas_fd_release_cursor(st, e);
    switch (e->kind) {
        case LUCAS_FD_PIPE_READ:
            if (e->pipe) lucas_pipe_close_reader(e->pipe);
            break;
        case LUCAS_FD_PIPE_WRITE:
            if (e->pipe) lucas_pipe_close_writer(e->pipe);
            break;
        case LUCAS_FD_VFS:
            if (e->mount && e->mount->ops->close) {
                e->mount->ops->close(e->mount->backend_state, e->handle);
            }
            break;
        case LUCAS_FD_SOCKET: {
            /* Lo mismo que close(): un proceso que termina sin cerrar sus sockets
             * (exit, return de main) dejaba la conexion TCP abierta, el listener
             * de loopback ocupado y al par esperando un EOF que no llegaba —
             * openssl, hijo de `wget https://`, salia y wget quedaba colgado. */
            extern void lucas_socket_close_conn(lucas_state_t *, uint64_t);
            extern void lucas_unix_close_fd(lucas_state_t *, int);
            int fdi = (int)(e - st->fds);
            lucas_socket_close_conn(st, (uint64_t)fdi);
            lucas_unix_close_fd(st, fdi);
            break;
        }
        default:
            break;
    }
    /* OBSD- OMALLOC · junk on free · zero whole slot so future bugs that
     * race a UAF can't misuse stale handle/mount/pipe pointers. */
    memset(e, 0, sizeof(*e));
}

/* Close all open file descriptors in the state.  Called on process exit to
 * release pipe refcounts (which unblocks any reader/writer waiting for EOF). */
void lucas_close_all_fds(lucas_state_t *st) {
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        if (st->fds[i].kind != LUCAS_FD_INVALID)
            close_fd_entry(st, &st->fds[i]);
    }
}

int64_t lucas_sys_dup2(lucas_state_t *st, uint64_t oldfd, uint64_t newfd,
                       uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)_2; (void)_3; (void)_4; (void)_5;
    if (oldfd >= LUCAS_MAX_FDS || newfd >= LUCAS_MAX_FDS)
        return -(int64_t)LX_EBADF;
    lucas_fd_t *src = &st->fds[oldfd];
    if (src->kind == LUCAS_FD_INVALID && !src->is_std)
        return -(int64_t)LX_EBADF;
    if (oldfd == newfd) return (int64_t)newfd;
    /* dup2/dup3 CREAN un descriptor, asi que el limite que el proceso se puso
     * a si mismo manda: por encima de RLIMIT_NOFILE la respuesta es EBADF.  Se
     * miraba solo el techo de la tabla, con lo cual un setrlimit que baja el
     * limite quedaba sin efecto para el unico camino que puede saltarselo — se
     * elige el numero de fd a mano.  Los descriptores que ya estaban abiertos
     * por encima del limite nuevo siguen validos, como en Linux.
     * (gVisor: DupTest.Rlimit baja el limite a 101 y espera que dup3 al 101
     *  falle, despues de haber dup2-eado al 201 con el limite alto.) */
    if ((int)newfd >= lucas_fd_limit(st)) return -(int64_t)LX_EBADF;

    lucas_fd_t *dst = &st->fds[newfd];
    if (dst->kind != LUCAS_FD_INVALID || dst->is_std) {
        close_fd_entry(st, dst);
    }

    /* Copy the entry. */
    *dst = *src;
    /* ...but the OFFSET is shared, not copied.  The struct copy above brought
     * `cursor` and the description index across; lucas_fd_share_cursor turns
     * that into a real second reference so a seek on either fd moves both, and
     * so the description survives until the LAST of them closes. */
    lucas_fd_share_cursor(st, src, dst);
    /* Bump pipe refcount so the close_fd_entry(dst) on a future close
     * symmetrically decrements. */
    if (src->kind == LUCAS_FD_PIPE_READ && src->pipe) {
        lucas_pipe_add_reader(src->pipe);
    } else if (src->kind == LUCAS_FD_PIPE_WRITE && src->pipe) {
        lucas_pipe_add_writer(src->pipe);
    } else if (src->kind == LUCAS_FD_SOCKET) {
        /* Un socket se cuenta como un pipe: el canal AF_UNIX (busybox wget por
         * https hace dup2(sp,0)→dup2(0,1) y cierra el original), el listener y la
         * conexion TCP (`nc -e` hace dup2(sock, 0/1/2) y close(sock) antes del
         * exec).  Sin la cuenta, el close del original cerraba lo que el nuevo fd
         * todavia nombra (handlers_net.c, lucas_socket_addref). */
        extern void lucas_socket_addref(lucas_fd_t *);
        lucas_socket_addref(dst);
    } else if (src->kind == LUCAS_FD_VFS && src->mount &&
               src->mount->ops->dup_handle && src->handle) {
        /* A VFS fd carries a backend handle whose lifetime is the fd's.  A plain
         * struct-copy ALIASES it → when the caller closes oldfd (the very common
         * shell redirect `cmd > file`: open→dup2(fd,1)→close(fd)), close_fd_entry
         * frees the shared handle and newfd is left dangling → write/read EBADF.
         * Give newfd its OWN handle (same open file), exactly as SCM_RIGHTS does. */
        void *nh = src->mount->ops->dup_handle(src->mount->backend_state, src->handle);
        if (nh) dst->handle = nh;
        /* dup_handle NULL (pool full / unsupported) → keep the alias (best effort,
         * the pre-existing behaviour); the close-dangles-newfd risk remains only
         * in that exhausted-pool corner. */
    }
    /* FD_CLOEXEC is a property of the DESCRIPTOR, not of the open file, and
     * dup() never carries it over — that is the one flag a dup is defined to
     * drop.  The struct copy above brought it across, so a descriptor dup'd
     * from a cloexec one would vanish across execve and take the redirection
     * with it.  dup3() re-sets it below when asked.  (gVisor:
     * DupTest.DupClearsCloExec.) */
    #ifndef LX_O_CLOEXEC
    #define LX_O_CLOEXEC 02000000
    #endif
    dst->flags &= ~LX_O_CLOEXEC;

    printf("[lucas] dup2(oldfd=%lu, newfd=%lu) · kind=%d\n",
           (unsigned long)oldfd, (unsigned long)newfd, (int)dst->kind);
    return (int64_t)newfd;
}

int64_t lucas_sys_dup3(lucas_state_t *st, uint64_t oldfd, uint64_t newfd,
                       uint64_t flags, uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)_3; (void)_4; (void)_5;
    /* dup3 differs from dup2 in exactly two ways, and `flags` was being
     * discarded, so BOTH were wrong: it rejects oldfd == newfd (below), and
     * O_CLOEXEC is the only flag it accepts — anything else is EINVAL, not
     * ignored.  (gVisor: DupTest.Dup3.) */
    if (oldfd == newfd) return -(int64_t)LX_EINVAL;
    if (flags & ~(uint64_t)LX_O_CLOEXEC) return -(int64_t)LX_EINVAL;

    int64_t rc = lucas_sys_dup2(st, oldfd, newfd, 0, 0, 0, 0);
    if (rc < 0) return rc;
    if (flags & LX_O_CLOEXEC) st->fds[newfd].flags |= LX_O_CLOEXEC;
    return rc;
}

/* === U1 · MS-M1 · tar-metadata syscalls ===================================
 *
 * busybox tar (and any POSIX archiver) calls these after each file extraction
 * to restore permissions, ownership, and timestamps. sotFS does NOT track any
 * of those, so the honest implementation is: log the call so the operator can
 * see what tar tried to do, then return 0 ("done") for fchmod/fchown/utimensat
 * so the extractor keeps walking. mknod/mknodat refuse with -EPERM because
 * device-special files have no sotFS analogue and silently lying about them
 * would mask a real bug (tar archives containing /dev nodes).
 */

/* fchmod(fd, mode) · syscall 91.
 *
 * Was a no-op that returned 0 with the comment "sotFS doesn't track perms".
 * It does now (see sotfs_dac_check / lucas_sotfs_chmod), so this has to act,
 * and it has to REFUSE the cases Linux refuses — gVisor checks both:
 *   FchmodBadF                 fchmod(-1)          → EBADF
 *   FchmodFileSucceeds         fchmod then reopen  → EACCES on the reopen
 *   FchmodFileToNoPermissions  fchmod(fd, 0)       → mode 0 really sticks
 * Returning 0 for a bad descriptor is worse than not implementing it: the
 * caller believes a permission change happened that never did. */
int64_t lucas_sys_fchmod(lucas_state_t *st, uint64_t a0, uint64_t a1,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    int fd = (int)a0;
    unsigned int mode = (unsigned int)a1;

    /* LUCAS_FD_INVALID (0) is the "this slot is not an open fd" sentinel. */
    if (fd < 0 || fd >= LUCAS_MAX_FDS || st->fds[fd].kind == LUCAS_FD_INVALID) {
        printf("[lucas] fchmod fd=%d → EBADF\n", fd);
        return -(int64_t)LX_EBADF;
    }
    /* No path recorded means the descriptor is not a filesystem object we can
     * name (dev node, socket, pipe).  Linux gives those their own errors; the
     * honest answer here is EBADF rather than a silent success. */
    if (st->fds[fd].fd_path[0] == '\0') {
        printf("[lucas] fchmod fd=%d (no path · not a named file) → EBADF\n", fd);
        return -(int64_t)LX_EBADF;
    }
    /* O_PATH names a location, not an open file · metadata changes need a real
     * open.  Linux is explicit that fchmod on such a descriptor is EBADF, and
     * bionic works around it by falling back to chmod() — which is exactly the
     * behaviour gVisor's FchmodFileWithOpath calls syscall() directly to test. */
    if (fd_is_opath(&st->fds[fd])) {
        printf("[lucas] fchmod fd=%d (O_PATH) → EBADF\n", fd);
        return -(int64_t)LX_EBADF;
    }
    { extern int lucas_chmod_persist(lucas_state_t *st, const char *path, uint32_t mode);
      int rc = lucas_chmod_persist(st, st->fds[fd].fd_path, (uint32_t)mode);
      printf("[lucas] fchmod fd=%d %s mode=0%o rc=%d\n",
             fd, st->fds[fd].fd_path, mode, rc);
      /* A path outside the sotfs graph (persona/read-only layers) stays a
       * deception no-op, exactly as before this became real. */
      (void)rc;
    }
    return 0;
}

int64_t lucas_sys_fchown(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    int fd = (int)a0;
    unsigned int uid = (unsigned int)a1;
    unsigned int gid = (unsigned int)a2;
    if (fd < 0 || fd >= LUCAS_MAX_FDS || (st->fds[fd].kind == LUCAS_FD_INVALID && !st->fds[fd].is_std))
        return -(int64_t)LX_EBADF;
    printf("[lucas] fchown fd=%d uid=%u gid=%u (no-op · sotFS doesn't track owners)\n",
           fd, uid, gid);
    /* inotify · IN_ATTRIB: el dueño no se guarda, pero el aviso de que alguien lo toco si sale */
    if (st->fds[fd].fd_path[0]) { extern void lucas_inotify_attrib(const char *); lucas_inotify_attrib(st->fds[fd].fd_path); }
    return 0;  /* accept silently · let tar proceed */
}

int64_t lucas_sys_utimensat(lucas_state_t *st, uint64_t a0, uint64_t a1,
                             uint64_t a2, uint64_t a3,
                             uint64_t _a4, uint64_t _a5) {
    (void)a2; (void)_a4; (void)_a5;
    int dirfd = (int)a0;
    /* A NULL path means dirfd itself is the target -- nothing to resolve.  A
     * non-NULL one has to exist: this returned 0 for every string including
     * ones that were never there, so stat said -ENOENT and utimensat said fine
     * about the same path.  sotFS still does not track timestamps and the call
     * is still a no-op; it is the ERRNO that was wrong. */
    char ipath[LUCAS_PATH_MAX]; ipath[0] = '\0';            /* inotify · IN_ATTRIB sobre la ruta tocada */
    if (a1) {
        int64_t ex = lucas_path_exists_at(st, (int64_t)dirfd, a1);
        if (ex < 0) return ex;
        extern int64_t u7_resolve_at(lucas_state_t *, int64_t, const char *, char *, size_t);
        char raw[LUCAS_PATH_MAX];
        if (lucas_copy_cstr_from_client(st, (uintptr_t)a1, raw, sizeof raw) >= 0 && raw[0] &&
            u7_resolve_at(st, (int64_t)dirfd, raw, ipath, sizeof ipath) < 0) ipath[0] = '\0';
    } else if (dirfd >= 0 && dirfd < LUCAS_MAX_FDS && st->fds[dirfd].fd_path[0]) {
        snprintf(ipath, sizeof ipath, "%s", st->fds[dirfd].fd_path);
    }
    printf("[lucas] utimensat dirfd=%d path_vaddr=0x%lx flags=0x%lx (no-op · sotFS doesn't track timestamps)\n",
           dirfd, (unsigned long)a1, (unsigned long)a3);
    if (ipath[0]) { extern void lucas_inotify_attrib(const char *); lucas_inotify_attrib(ipath); }
    return 0;  /* accept · let tar proceed */
}

int64_t lucas_sys_mknod(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                         uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)a0; (void)_a3; (void)_a4; (void)_a5;
    unsigned int mode = (unsigned int)a1;
    unsigned long dev = (unsigned long)a2;
    printf("[lucas] mknod mode=0%o dev=0x%lx · -EPERM (device files not supported)\n",
           mode, dev);
    return -(int64_t)1;  /* EPERM */
}

int64_t lucas_sys_mknodat(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)a1; (void)_a4; (void)_a5;
    int dirfd = (int)a0;
    unsigned int mode = (unsigned int)a2;
    unsigned long dev = (unsigned long)a3;
    printf("[lucas] mknodat dirfd=%d mode=0%o dev=0x%lx · -EPERM (device files not supported)\n",
           dirfd, mode, dev);
    return -(int64_t)1;  /* EPERM */
}

/* One SHELL_IN read cursor per SSH session (ring slot), shared by all its processes: they read
 * one tty input queue, like on a real host.  After every read the cursor is published in the
 * SHELL_OUT ring header (orch owns that ring, net-synth reads it) so the SSH server can refuse
 * to overwrite input the shell has not consumed (bytepipe_room_via). */
static uint32_t g_shell_in_rd[BYTEPIPE_SHELL_SLOTS];

uint32_t *lucas_shell_in_rd_slot(unsigned slot)
{
    return &g_shell_in_rd[slot < BYTEPIPE_SHELL_SLOTS ? slot : 0];
}

void lucas_shell_in_publish(unsigned slot)
{
    if (slot >= BYTEPIPE_SHELL_SLOTS) slot = 0;
    bytepipe_publish_peer_rd((bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(slot), g_shell_in_rd[slot]);
}


/* Modo (st_mode) de una ruta absoluta, por el VFS · inotify_add_watch lo usa para
 * exigir que la ruta exista y para IN_ONLYDIR.  0 si existe, -1 si no. */
int lucas_path_stat_mode(lucas_state_t *st, const char *path, uint32_t *mode_out)
{
    const char *sfx = NULL;
    const vfs_mount_t *vm = vfs_resolve(st, path, &sfx);
    struct lx_stat sb;
    memset(&sb, 0, sizeof(sb));
    if (!vm || !vm->ops->stat || vm->ops->stat(vm->backend_state, sfx, &sb) < 0) return -1;
    if (mode_out) *mode_out = (uint32_t)sb.st_mode;
    return 0;
}
