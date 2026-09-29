/* sotOs · auxiliary userspace UARTs (COM2 / COM3) for the multi-pane I/O split.
 *
 * orch holds the FULL-RANGE x86 IOPort cap (root delegates 0x0000-0xFFFF), so
 * extra 16550s are drivable here with no kernel change and no new cap.  Each port
 * is PRESENCE-DETECTED via the 16550 scratch-register probe, so a single-serial
 * `just run` / a gate is untouched: if QEMU does not back the port the probe
 * fails, the channel stays inactive, and trace + the orch firehose remain on COM1
 * (the default) — exactly what the gates grep.
 *
 *   COM2 (0x2F8) · the sottrace LIVE audit stream  (com2_trace_sink)
 *   COM3 (0x3E8) · the orch debug firehose         (com3_stdio_write · orch stdout)
 *
 * Each putc is port I/O (a VM-exit), so the KVM host-CPU yield that COM1 writes
 * gave the inbound-DMA path is preserved on these channels too. */
#include <sel4/sel4.h>
#include <stddef.h>
#include <stdint.h>

extern seL4_CPtr orch_io_cap_for_port(uint16_t port);   /* src/orch/sotbox_table.c */

/* §5a · the cap covering an aux UART's whole 8-register window.
 *
 * The port space is cut at 0x3F8 and 0x3FD now, so a base of 0x3F8 would
 * straddle FOUR fragments and one lookup would silently address the wrong cap
 * for five of the eight registers. COM2 (0x2F8) and COM3 (0x3E8) sit entirely
 * below the cut; a base that does not is refused rather than half-served. */
static seL4_CPtr aux_uart_cap(uint16_t base) {
    seL4_CPtr c = orch_io_cap_for_port(base);
    if (c == 0 || orch_io_cap_for_port((uint16_t)(base + 7)) != c) return 0;
    return c;
}

#define UART_DLL 0u   /* data / divisor-latch low */
#define UART_IER 1u   /* interrupt enable / divisor-latch high */
#define UART_FCR 2u   /* FIFO control */
#define UART_LCR 3u   /* line control (DLAB) */
#define UART_MCR 4u   /* modem control */
#define UART_LSR 5u   /* line status (bit5 = THR empty) */
#define UART_SCR 7u   /* scratch register (16450+ · 16550A in QEMU has it) */
#define LSR_THRE 0x20u

/* 16550 scratch-register probe: write/read-back two patterns.  A real,
 * QEMU-backed UART round-trips them; an absent ISA port reads back 0xFF. */
static int uart_present(uint16_t base) {
    seL4_CPtr io = aux_uart_cap(base);
    if (io == 0) return 0;
    seL4_X86_IOPort_Out8(io, base + UART_SCR, 0xAE);
    seL4_X86_IOPort_In8_t a = seL4_X86_IOPort_In8(io, base + UART_SCR);
    if (a.error || a.result != 0xAE) return 0;
    seL4_X86_IOPort_Out8(io, base + UART_SCR, 0x55);
    seL4_X86_IOPort_In8_t b = seL4_X86_IOPort_In8(io, base + UART_SCR);
    return (!b.error && b.result == 0x55);
}

static void uart_init(uint16_t base) {
    seL4_CPtr io = aux_uart_cap(base);
    if (io == 0) return;
    seL4_X86_IOPort_Out8(io, base + UART_IER, 0x00);   /* poll-only · no interrupts */
    seL4_X86_IOPort_Out8(io, base + UART_LCR, 0x80);   /* DLAB on */
    seL4_X86_IOPort_Out8(io, base + UART_DLL, 0x01);   /* divisor = 1 (QEMU ignores rate) */
    seL4_X86_IOPort_Out8(io, base + UART_IER, 0x00);   /* divisor latch high */
    seL4_X86_IOPort_Out8(io, base + UART_LCR, 0x03);   /* 8N1, DLAB off */
    seL4_X86_IOPort_Out8(io, base + UART_FCR, 0xC7);   /* FIFO enable + clear, 14-byte trigger */
    seL4_X86_IOPort_Out8(io, base + UART_MCR, 0x0B);   /* DTR | RTS | OUT2 */
}

/* At the divisor we program (115200 8N1) a 16550 empties THR in ~87us, so a few
 * hundred polls is already generous.  The bound used to be 100000 PER BYTE, and
 * every poll is an IOPort read = a VM-exit: once a backend stopped draining,
 * each byte cost ~100k exits and starved the entire system.  Measured symptom:
 * with COM2 active the boot crawled (910 serial lines in 75s instead of 15k)
 * while the VM itself stayed healthy — the honey-SSH still completed a KEX —
 * and the audit channel delivered ONE line a minute.  Bound it tightly and let
 * the caller latch the channel off rather than pay this on every byte forever. */
#define UART_THRE_SPINS 512

/* Returns 1 if THR was empty and the byte was handed to the UART, 0 if the port
 * never drained (the byte is still written, to stay closest to the old
 * behaviour when LSR itself is unreliable — but the caller is told). */
static int uart_putc(uint16_t base, char c) {
    seL4_CPtr io = aux_uart_cap(base);
    if (io == 0) return 0;
    for (int i = 0; i < UART_THRE_SPINS; ++i) {
        seL4_X86_IOPort_In8_t lsr = seL4_X86_IOPort_In8(io, base + UART_LSR);
        if (lsr.error) return 0;
        if (lsr.result & LSR_THRE) {
            seL4_X86_IOPort_Out8(io, base, (uint8_t)c);
            return 1;
        }
    }
    seL4_X86_IOPort_Out8(io, base, (uint8_t)c);
    return 0;
}

/* ---- COM2 · the sottrace audit channel ---- */
#define COM2_BASE 0x2F8u
static int g_com2 = 0;
void com2_init(void)    { if ((g_com2 = uart_present(COM2_BASE))) uart_init(COM2_BASE); }
int  com2_present(void) { return g_com2; }

/* A channel that stops draining must not be allowed to starve the system one
 * byte at a time.  After this many consecutive non-draining lines we give the
 * port up, hand the drain back to COM1, and say so once. */
#define COM2_STALL_GIVEUP 3
static int g_com2_stalls = 0;
extern void sottrace_set_text_sink(void (*fn)(const char *line));
extern int printf(const char *, ...);

/* sottrace text-line sink: one formatted audit line → COM2, CRLF-terminated so a
 * raw terminal (socat/screen) renders it cleanly. */
void com2_trace_sink(const char *line) {
    if (!g_com2 || !line) return;
    int drained = 1;
    for (const char *p = line; *p; ++p)
        if (!uart_putc(COM2_BASE, *p)) { drained = 0; break; }
    if (drained) {
        drained &= uart_putc(COM2_BASE, '\r');
        drained &= uart_putc(COM2_BASE, '\n');
    }
    if (drained) { g_com2_stalls = 0; return; }
    if (++g_com2_stalls < COM2_STALL_GIVEUP) return;
    /* give up: back to COM1 so the audit stream is degraded, never silent */
    g_com2 = 0;
    sottrace_set_text_sink(0);
    printf("[serial] COM2 is not draining (THR never emptied in %d polls x %d lines) · "
           "audit stream falls back to COM1. A structured export sharing COM1 can be "
           "corrupted by other processes' output.\n", UART_THRE_SPINS, COM2_STALL_GIVEUP);
}

/* ---- COM3 · the orch debug firehose channel ---- */
#define COM3_BASE 0x3E8u
static int g_com3 = 0;
void com3_init(void)    { if ((g_com3 = uart_present(COM3_BASE))) uart_init(COM3_BASE); }
int  com3_present(void) { return g_com3; }

/* muslc stdio write_buf_fn: orch's printf/writev → COM3, byte for byte, when COM3
 * is present.  Registered via sel4muslcsys_register_stdio_write_fn so the whole
 * orch debug firehose leaves COM1, freeing the operator console.  Returns count
 * so writev reports every byte consumed (the bytes still go out a UART → the
 * VM-exit yield the firehose provided for inbound DMA is preserved). */
size_t com3_stdio_write(void *data, size_t count) {
    if (g_com3 && data) {
        const char *p = (const char *)data;
        for (size_t i = 0; i < count; ++i) {
            if (p[i] == '\n') uart_putc(COM3_BASE, '\r');   /* ONLCR · terminals need CRLF */
            uart_putc(COM3_BASE, p[i]);
        }
    }
    return count;
}

/* ---- fw_cfg · deployment config handed in by the host --------------------
 *
 * QEMU's standard host->guest config channel:
 *
 *     -fw_cfg name=opt/sotos/egress,string=on
 *
 * The selector is a 16-bit write to 0x510, the data is byte reads from 0x511.
 * orch already holds the full-range IOPort cap it uses for COM2/COM3, so this
 * needs no kernel change and no new capability.
 *
 * WHY THIS EXISTS.  The attacker egress mode used to be settable only through
 * `sotctl policy net`, which needs an operator logged in at the console — so an
 * unattended sensor could change it only by editing the tree's default.  That is
 * the wrong place for the decision: containment belongs OUTSIDE the sensor
 * (host firewall, VLAN, egress rules of the network it is deployed on), and a
 * deployer has to be able to say "real wire" or "guarded" in the deploy command,
 * visibly, per engagement — not by rebuilding the image.
 *
 * Absence is a normal state: without -fw_cfg nothing here changes anything, and
 * the tree's default stands.  Presence is PROBED (the "QEMU" signature), the same
 * discipline as the UART scratch-register probe: an absent port reads back 0xFF.
 */
#define FWCFG_SEL          0x510u
#define FWCFG_DATA         0x511u
#define FWCFG_SIGNATURE    0x0000u
#define FWCFG_FILE_DIR     0x0019u
#define FWCFG_NAME_MAX     56
#define FWCFG_DIR_MAX      512     /* sanity bound on the file count */

static int fwcfg_sel(seL4_CPtr io, uint16_t sel) {
    return seL4_X86_IOPort_Out16(io, FWCFG_SEL, sel) == 0 ? 0 : -1;
}
static int fwcfg_u8(seL4_CPtr io, uint8_t *out) {
    seL4_X86_IOPort_In8_t r = seL4_X86_IOPort_In8(io, FWCFG_DATA);
    if (r.error) return -1;
    *out = (uint8_t)r.result;
    return 0;
}
/* big-endian, which is how fw_cfg encodes every integer in its directory */
static int fwcfg_be(seL4_CPtr io, int nbytes, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < nbytes; ++i) {
        uint8_t b;
        if (fwcfg_u8(io, &b) != 0) return -1;
        v = (v << 8) | b;
    }
    *out = v;
    return 0;
}

/* Read fw_cfg file `name` into buf (NUL-terminated, at most cap-1 bytes).
 *   returns the byte count stored, or
 *   -1  fw_cfg is not present (the normal case for a plain boot),
 *   -2  fw_cfg is present but has no such file. */
int fwcfg_read_file(const char *name, char *buf, unsigned long cap) {
    seL4_CPtr io = orch_io_cap_for_port(FWCFG_SEL);
    if (io == 0 || !name || !buf || cap == 0) return -1;
    buf[0] = '\0';

    if (fwcfg_sel(io, FWCFG_SIGNATURE) != 0) return -1;
    const char sig[4] = { 'Q', 'E', 'M', 'U' };
    for (int i = 0; i < 4; ++i) {
        uint8_t b;
        if (fwcfg_u8(io, &b) != 0 || b != (uint8_t)sig[i]) return -1;
    }

    if (fwcfg_sel(io, FWCFG_FILE_DIR) != 0) return -1;
    uint32_t count;
    if (fwcfg_be(io, 4, &count) != 0) return -1;
    if (count > FWCFG_DIR_MAX) count = FWCFG_DIR_MAX;

    for (uint32_t i = 0; i < count; ++i) {
        uint32_t size, select, reserved;
        char fname[FWCFG_NAME_MAX + 1];
        if (fwcfg_be(io, 4, &size) != 0 || fwcfg_be(io, 2, &select) != 0 ||
            fwcfg_be(io, 2, &reserved) != 0) return -1;
        for (int k = 0; k < FWCFG_NAME_MAX; ++k) {
            uint8_t b;
            if (fwcfg_u8(io, &b) != 0) return -1;
            fname[k] = (char)b;
        }
        fname[FWCFG_NAME_MAX] = '\0';

        int same = 1;
        for (int k = 0; name[k] || fname[k]; ++k)
            if (name[k] != fname[k]) { same = 0; break; }
        if (!same) continue;

        /* found: the directory read is sequential, so re-select the FILE itself */
        if (fwcfg_sel(io, (uint16_t)select) != 0) return -1;
        unsigned long n = size < cap - 1 ? size : cap - 1;
        for (unsigned long k = 0; k < n; ++k) {
            uint8_t b;
            if (fwcfg_u8(io, &b) != 0) { buf[k] = '\0'; return -1; }
            buf[k] = (char)b;
        }
        buf[n] = '\0';
        return (int)n;
    }
    return -2;
}
