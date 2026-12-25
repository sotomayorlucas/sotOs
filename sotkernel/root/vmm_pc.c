/*
 * vmm_pc.c -- the rest of a PC's motherboard, as much as a BIOS and an OS probe for: PCI configuration space (an i440FX host
 * bridge, a PIIX3 ISA bridge, a PIIX3 IDE function), the CMOS memory registers, the keyboard controller, port 0x92, the PIT's
 * channel 2 behind port 0x61, the BIOS debug port, and fw_cfg (the firmware's window to the VM's configuration).
 *
 * Every probe that finds nothing reads as all ones.  Config space is plain bytes with a few read-only ranges and BARs that size the
 * way real ones do (write ones, read back the mask).
 */
#include "vmm.h"
#include "vmm_rtc.h"
#include "vmm_net.h"
#include "vmm_pm.h"
#include "vmm_gpa.h"

extern void vmm_console_putc(char c);
extern uint64_t guest_ram_bytes;
extern int guest_done, guest_off;

/* ---- PCI configuration mechanism #1 ---- */
struct pcidev {
	uint8_t cfg[256];
	uint32_t bar_size[6];						/* 0 = no BAR; sized in bytes */
	uint8_t bar_mem;						/* bit n: BAR n is a memory BAR (the others are I/O) */
	int present;
};
static struct pcidev pdev[6];						/* 0: host bridge, 1: ISA bridge, 2: IDE, 3: PIIX4 power management */
static uint32_t cf8;

static void
put16(uint8_t *c, unsigned o, uint16_t v)
{
	c[o] = (uint8_t)v;
	c[o + 1] = (uint8_t)(v >> 8);
}

static void
pci_init(void)
{
	struct pcidev *h = &pdev[0], *i = &pdev[1], *d = &pdev[2];

	h->present = 1;
	put16(h->cfg, 0, 0x8086); put16(h->cfg, 2, 0x1237);			/* i440FX */
	h->cfg[8] = 2; h->cfg[0xB] = 6;						/* host bridge */
	h->cfg[0x72] = 0x02;							/* SMRAM: closed */
	i->present = 1;
	put16(i->cfg, 0, 0x8086); put16(i->cfg, 2, 0x7000);			/* PIIX3 ISA */
	i->cfg[0xA] = 1; i->cfg[0xB] = 6; i->cfg[0xE] = 0x80;			/* ISA bridge, multi-function */
	i->cfg[0x60] = i->cfg[0x61] = i->cfg[0x62] = i->cfg[0x63] = 0x80;	/* PIRQ routing: disabled */
	d->present = 1;
	put16(d->cfg, 0, 0x8086); put16(d->cfg, 2, 0x7010);			/* PIIX3 IDE */
	d->cfg[9] = 0x80; d->cfg[0xA] = 1; d->cfg[0xB] = 1;			/* IDE, legacy ports, bus master */
	d->cfg[0x20] = 1;							/* BAR4: I/O */
	d->bar_size[4] = 16;
	d->cfg[0x3D] = 1;
	pdev[3].present = 1;
	put16(pdev[3].cfg, 0, 0x8086); put16(pdev[3].cfg, 2, 0x7113);		/* PIIX4 ACPI: the firmware (OVMF's timer library) finds the PM block through this */
	pdev[3].cfg[8] = 3; pdev[3].cfg[0xA] = 0x80; pdev[3].cfg[0xB] = 6;	/* bridge, other */
	pdev[3].cfg[0xE] = 0;
#ifdef VMM_AHCI
	{								/* an ICH9 AHCI at 00:02.0: BAR5 is its registers; MSI, because no ACPI routing table is needed for it */
		struct pcidev *q = &pdev[4];

		q->present = 1;
		put16(q->cfg, 0, 0x8086); put16(q->cfg, 2, 0x2922);
		q->cfg[8] = 2; q->cfg[9] = 0x01; q->cfg[0xA] = 0x06; q->cfg[0xB] = 0x01;	/* SATA, AHCI 1.0 */
		put16(q->cfg, 0x2C, 0x1AF4); put16(q->cfg, 0x2E, 0x1100);
		q->bar_size[5] = 0x1000;
		q->bar_mem = 1u << 5;
		q->cfg[6] = 0x10;							/* status: capabilities list */
		q->cfg[0x34] = 0x80;
		q->cfg[0x3C] = 10; q->cfg[0x3D] = 0;				/* MSI only: INTA would need an ACPI _PRT */
		q->cfg[0x80] = 0x05;							/* MSI: 64-bit capable, no masking */
		q->cfg[0x82] = 0x80;
		ahci_init();
	}
#endif
#ifdef VMM_NET
	{								/* an Intel 82574L at 00:03.0 (vmm_net.c): BAR0 its registers, BAR1 its flash (not modelled: open bus), MSI */
		static const uint8_t mac[6] = { 0x68, 0x05, 0xCA, 0x3B, 0x71, 0x0E };
		struct pcidev *q = &pdev[5];

		q->present = 1;
		put16(q->cfg, 0, 0x8086); put16(q->cfg, 2, 0x10D3);
		q->cfg[0xA] = 0x00; q->cfg[0xB] = 0x02;				/* network, Ethernet */
		put16(q->cfg, 0x2C, 0x8086); put16(q->cfg, 0x2E, 0xA01F);		/* Gigabit CT Desktop Adapter */
		q->bar_size[0] = NET_BAR_BYTES; q->bar_size[1] = 0x20000; q->bar_size[2] = 0x20; q->bar_size[3] = 0x4000;
		q->bar_mem = 1u << 0 | 1u << 1 | 1u << 3;
		q->cfg[0x18] = 1;
		q->cfg[6] = 0x10;
		q->cfg[0x34] = 0xC8;
		q->cfg[0x3C] = 11; q->cfg[0x3D] = 1;
		q->cfg[0xC8] = 0x01; q->cfg[0xC9] = 0xD0; put16(q->cfg, 0xCA, 0xC822); put16(q->cfg, 0xCC, 0x0008);	/* power management */
		q->cfg[0xD0] = 0x05; q->cfg[0xD1] = 0xE0; q->cfg[0xD2] = 0x80;	/* MSI, 64-bit capable */
		q->cfg[0xE0] = 0x10; q->cfg[0xE1] = 0x00; put16(q->cfg, 0xE2, 0x0001);	/* PCI Express endpoint, a 2.5 GT/s x1 link that is up */
		q->cfg[0xE4] = 0xC1; q->cfg[0xE5] = 0x8C; put16(q->cfg, 0xE8, 0x2000);
		q->cfg[0xEC] = 0x11; q->cfg[0xED] = 0xAC; q->cfg[0xEE] = 0x01; put16(q->cfg, 0xF2, 0x1011);
		net_init(mac);
	}
#endif
}

uint64_t pio_rip;
uint32_t win_cfg_r[32], win_cfg_w[32], win_cfg_log[16], win_cfg_n;
uint32_t ahci_pci_hits, dev_hits[5], ide_pci_hits, ide_off_r[64], ide_off_w[64];
uint32_t ide_pci_cmd(void) { return pdev[2].cfg[4] | pdev[2].cfg[5] << 8; }

static struct pcidev *
pci_find(uint32_t addr)
{
	unsigned bus = (addr >> 16) & 0xFF, devfn = (addr >> 8) & 0xFF;

	if (!(addr & 0x80000000u) || bus != 0)
		return NULL;
	if (devfn == 0x00) {
		dev_hits[0]++;
		return &pdev[0];
	}
	if (devfn == 0x08) {
		dev_hits[1]++;
		return &pdev[1];
	}
	if (devfn == 0x09) {
#ifdef VMM_AHCI_ONLY
		return NULL;							/* the AHCI is the only storage controller the guest sees */
#endif
		ide_pci_hits++;
		return &pdev[2];
	}
	if (devfn == 0x10 && pdev[4].present) {
		ahci_pci_hits++;
		return &pdev[4];
	}
	if (devfn == 0x18 && pdev[5].present)
		return &pdev[5];
	if (devfn == 0x0B) {
		dev_hits[3]++;
		return &pdev[3];
	}
	dev_hits[4]++;
	return NULL;
}

#ifdef VMM_HOOKBIOS
/* the last PCI configuration accesses, for the park report: cf8, size, write?, value */
struct pcitr { uint32_t cf8, val; uint8_t size, wr; } pci_trace[512];
unsigned pci_trace_n;

static void
pci_log(uint32_t addr, unsigned size, int wr, uint32_t val)
{
	struct pcitr *t;

	if (((addr >> 16) & 0xFF) != 0 && pci_trace_n > 400)
		return;						/* the sweep over the other buses: not worth the room */
	t = &pci_trace[pci_trace_n++ & 511];

	t->cf8 = addr; t->val = val; t->size = (uint8_t)size; t->wr = (uint8_t)wr;
}
#endif

static uint32_t
pci_cfg_read(unsigned size)
{
	struct pcidev *p = pci_find(cf8);
	unsigned reg = cf8 & 0xFC, sub = 0;
	uint32_t v = 0;

	if (p == NULL)
		return size == 1 ? 0xFF : size == 2 ? 0xFFFF : 0xFFFFFFFFu;
	(void)sub;
	if (p == &pdev[2]) ide_off_r[(reg >> 2) & 63]++;
	for (unsigned k = 0; k < 4; k++)
		v |= (uint32_t)p->cfg[reg + k] << (8 * k);
	return v;
}

static void
pci_cfg_write(unsigned off, unsigned size, uint32_t v)
{
	struct pcidev *p = pci_find(cf8);
	unsigned base = cf8 & 0xFC, reg = base + off;

	if (p == NULL)
		return;
	if (p == &pdev[2]) ide_off_w[(base >> 2) & 63]++;
	if (size == 4 && off == 0 && base >= 0x10 && base < 0x28) {		/* a BAR, written whole: it sizes the way a real one does */
		unsigned n = (base - 0x10) / 4;

		if (p->bar_size[n]) {
			if (p->bar_mem & (1u << n))
				v = v & (~(p->bar_size[n] - 1) & 0xFFFFFFF0u);			/* a 32-bit memory BAR */
			else
				v = (v & (~(p->bar_size[n] - 1) & 0xFFFFFFFCu)) | 1;
			for (unsigned k = 0; k < 4; k++)
				p->cfg[base + k] = (uint8_t)(v >> (8 * k));
		}
		return;
	}
	for (unsigned k = 0; k < size; k++) {
		unsigned r = reg + k;

		if (r < 4 || (r >= 6 && r < 0x10) || (r >= 0x10 && r < 0x28) || (r >= 0x30 && r < 0x34) || r == 0x3D)
			continue;						/* ids, status, class, header, BARs, the expansion ROM BAR (none here), interrupt pin */
		p->cfg[r] = (uint8_t)(v >> (8 * k));
	}
	if (p == &pdev[4]) {
		p->cfg[0x82] = (uint8_t)((p->cfg[0x82] & 1) | 0x80);			/* MSI control: enable is writable, 64-bit capable is not */
		p->cfg[0x83] = 0;
	}
	if (p == &pdev[5]) {
		p->cfg[0xD2] = (uint8_t)((p->cfg[0xD2] & 1) | 0x80);
		p->cfg[0xD3] = 0;
	}
}

/* the network card's registers, when the guest has placed and enabled them */
uint64_t pci_net_bar(void) { return (pdev[5].cfg[0x10] | pdev[5].cfg[0x11] << 8 | pdev[5].cfg[0x12] << 16 | (uint32_t)pdev[5].cfg[0x13] << 24) & ~0xFULL; }

int
net_owns(uint64_t gpa)
{
	uint64_t b = pci_net_bar();

	return pdev[5].present && (pdev[5].cfg[4] & 2) && b && gpa >= b && gpa < b + NET_BAR_BYTES;
}

void
net_irq(void)
{
	if (pdev[5].cfg[0xD2] & 1) {
		apic_msi(pdev[5].cfg[0xDC]);
	} else {
		ioapic_irq(11, 1);
		ioapic_irq(11, 0);
	}
}
uint32_t pci_net_cmd(void) { return pdev[5].cfg[4] | pdev[5].cfg[5] << 8 | (pdev[5].cfg[0xD2] & 1) << 16; }

uint32_t pci_bar4(void) { return (pdev[2].cfg[0x20] | pdev[2].cfg[0x21] << 8) & 0xFFFC; }

/* ---- CMOS ---- */
static uint8_t cmos_idx;
static uint8_t cmos_wr[128], cmos_set[128];			/* what the guest wrote: status registers A and B, and the NVRAM */

static uint32_t
cmos_read(void)
{
	uint64_t mib = guest_ram_bytes >> 20;
	uint64_t ext = mib > 1 ? (mib - 1) * 1024 : 0;			/* KiB above 1 MiB */
	uint64_t above16 = mib > 16 ? (mib - 16) * 16 : 0;		/* 64 KiB units above 16 MiB */

	if (ext > 0xFFFF)
		ext = 0xFFFF;
	if (above16 > 0xFFFF)
		above16 = 0xFFFF;
#ifdef VMM_EPOCH
	/* A clock that runs: the second the monitor was BUILT (build_vmm.sh, EPOCH=) plus what the TSC says has passed since the first read.
	 * A monitor built just before it runs (tools/run_linux.sh) gives the guest today's date; without EPOCH the date is the fixed one
	 * below, which is what the automated stages want: the same boot every time. */
	{
		static uint64_t rtc_t0;
		unsigned i = cmos_idx & 0x7F;

		if (i <= 9 || i == 0x32) {
			struct rtc_time r;

			if (!rtc_t0)
				rtc_t0 = rdtsc();
			r = rtc_from_epoch((uint64_t)VMM_EPOCH + (rdtsc() - rtc_t0) / tsc_hz);
			switch (i) {
			case 0: return r.sec;
			case 2: return r.min;
			case 4: return r.hour;
			case 6: return r.wday;
			case 7: return r.mday;
			case 8: return r.mon;
			case 9: return r.year;
			case 0x32: return r.century;
			}
		}
	}
#endif
	switch (cmos_idx & 0x7F) {
	case 0: case 2: return 0x00;
	case 4: return 0x12;
	case 6: return 0x05;
	case 7: return 0x29;
	case 8: return 0x10;
	case 9: return 0x26;
	case 0x0A: return cmos_set[0x0A] ? (uint32_t)(cmos_wr[0x0A] & 0x7F) : 0x26;			/* update-in-progress stays clear */
	case 0x0B: return cmos_set[0x0B] ? cmos_wr[0x0B] : 0x02;
	case 0x0C: return 0;						/* no interrupt flags pending */
	case 0x0D: return 0x80;
	case 0x14: return 0x06;						/* equipment: FPU, no floppy */
	case 0x15: return 0x80;						/* base memory 640 KiB */
	case 0x16: return 0x02;
	case 0x17: case 0x30: return (uint32_t)ext & 0xFF;
	case 0x18: case 0x31: return (uint32_t)(ext >> 8) & 0xFF;
	case 0x34: return (uint32_t)above16 & 0xFF;
	case 0x35: return (uint32_t)(above16 >> 8) & 0xFF;
	case 0x32: return 0x20;
	}
	if ((cmos_idx & 0x7F) >= 0x0E && cmos_set[cmos_idx & 0x7F])
		return cmos_wr[cmos_idx & 0x7F];
	return 0;
}

/* ---- the keyboard controller (i8042) and its keyboard ---- */
uint16_t kb_log[256]; uint32_t kb_nlog;
uint32_t kb_rd, kb_wr, kb_irq1, kb_cmd, kb_dat, kb_keys;
static uint16_t kq[64];								/* bit 8: the byte comes from the mouse (the auxiliary port) */
static uint8_t kq_head, kq_tail, kcfg = 0x45, kexpect, kto_aux, mstream;
static int32_t mdx, mdy;
static uint8_t mbtn, mbtn_sent;

static void
kline(int aux, int level)
{
	if (aux)
		ioapic_irq(12, level);
	else
		kbd_irq(level);
}

static void
kpush2(uint8_t b, int aux)
{
	if ((uint8_t)(kq_tail - kq_head) >= sizeof(kq))
		return;
	kq[kq_tail++ & 63] = (uint16_t)(b | (aux ? 0x100 : 0));
	if (kcfg & (aux ? 2 : 1)) {						/* an edge per byte, on IRQ1 or IRQ12 */
		kb_irq1++;
		kline(aux, 0);
		kline(aux, 1);
	}
}

static void kpush(uint8_t b) { kpush2(b, 0); }

/* the mouse: movement in screen pixels (down is positive) and the button state pile up here, and go out as 3-byte packets once the guest
 * has enabled streaming (the controller's queue is short, so one packet at a time and only into an almost empty queue) */
static uint64_t next_pkt;

uint64_t
mouse_deadline(void)						/* when the next packet is due, 0 if the mouse has nothing to say */
{
	return mstream && (mdx || mdy || mbtn != mbtn_sent) ? next_pkt : 0;
}

void mouse_move(int dx, int dy) { mdx += dx; mdy += dy; }
void mouse_button(int b) { mbtn = (uint8_t)(b & 7); }

void
mouse_pump(void)
{
	int32_t dx, dy;
	uint8_t st;

	if (!mstream || (uint8_t)(kq_tail - kq_head) > 8 || (!mdx && !mdy && mbtn == mbtn_sent) || rdtsc() < next_pkt)
		return;
	next_pkt = rdtsc() + tsc_hz / 125;						/* 125 packets a second, at most 4 counts each: slow enough that the pointer's acceleration stays out of it */
	dx = mdx > 4 ? 4 : mdx < -4 ? -4 : mdx;
	dy = mdy > 4 ? 4 : mdy < -4 ? -4 : mdy;
	mdx -= dx;
	mdy -= dy;
	dy = -dy;									/* PS/2: up is positive */
	mbtn_sent = mbtn;
	st = (uint8_t)(0x08 | mbtn | (dx < 0 ? 0x10 : 0) | (dy < 0 ? 0x20 : 0));
	kpush2(st, 1);
	kpush2((uint8_t)dx, 1);
	kpush2((uint8_t)dy, 1);
}

/* a host key (ASCII from the serial line) as set-1 scancodes: make, then break; capitals and shifted symbols wrap it in left shift */
void
kbd_ascii(uint8_t c)
{
	static const char lo[] = "abcdefghijklmnopqrstuvwxyz";
	static const uint8_t lsc[] = { 0x1e,0x30,0x2e,0x20,0x12,0x21,0x22,0x23,0x17,0x24,0x25,0x26,0x32,0x31,0x18,0x19,0x10,0x13,0x1f,0x14,0x16,0x2f,0x11,0x2d,0x15,0x2c };
	static const char dg[] = "1234567890";
	static const char sh[] = "!@#$%^&*()";
	uint8_t sc = 0;
	int shift = 0;

	if (c >= 'a' && c <= 'z') sc = lsc[c - 'a'];
	else if (c >= 'A' && c <= 'Z') { sc = lsc[c - 'A']; shift = 1; }
	else if (c >= '0' && c <= '9') sc = (uint8_t)(0x02 + (c == '0' ? 9 : c - '1'));
	else {
		for (int i = 0; i < 10; i++)
			if (c == (uint8_t)sh[i]) { sc = (uint8_t)(0x02 + i); shift = 1; }
		(void)dg; (void)lo;
		switch (c) {
		case ' ': sc = 0x39; break;
		case '\r': case '\n': sc = 0x1c; break;
		case '\t': sc = 0x0f; break;
		case 0x7f: case 0x08: sc = 0x0e; break;
		case 0x1b: sc = 0x01; break;
		case '-': sc = 0x0c; break;
		case '_': sc = 0x0c; shift = 1; break;
		case '=': sc = 0x0d; break;
		case '+': sc = 0x0d; shift = 1; break;
		case '.': sc = 0x34; break;
		case ',': sc = 0x33; break;
		case '/': sc = 0x35; break;
		case ';': sc = 0x27; break;
		case ':': sc = 0x27; shift = 1; break;
		case '\'': sc = 0x28; break;
		case '\\': sc = 0x2b; break;
		}
	}
	if (!sc || (uint8_t)(kq_tail - kq_head) > sizeof(kq) - 6)
		return;
	kb_keys++;
	if (shift) kpush(0x2A);
	kpush(sc);
	kpush(sc | 0x80);
	if (shift) kpush(0xAA);
}

static uint32_t
i8042_read(uint32_t port)
{
	kb_rd++;
	if (port == 0x64)
		return (kq_head != kq_tail ? 1u | ((kq[kq_head & 63] & 0x100) ? 0x20u : 0u) : 0u) | 4u;	/* output buffer full (and from the mouse), system flag */
	{
		uint16_t e = kq_head != kq_tail ? kq[kq_head++ & 63] : 0;
		uint8_t b = (uint8_t)e;

		kb_dat++;
		kb_log[kb_nlog++ & 255] = (uint16_t)(0x200 | b);

		kline(e & 0x100, 0);
		if (kq_head != kq_tail) {
			int aux = (kq[kq_head & 63] & 0x100) != 0;

			if (kcfg & (aux ? 2 : 1)) {
				kline(aux, 0);
				kline(aux, 1);					/* more waiting: the next edge */
			}
		}
		return b;
	}
}

static void
i8042_write(uint32_t port, uint8_t v)
{
	kb_wr++;
	kb_log[kb_nlog++ & 255] = (uint16_t)((port == 0x64 ? 0x100 : 0) | v);
	if (port == 0x64) kb_cmd = v;
	if (port == 0x64) {
		switch (v) {
		case 0xAA: kpush(0x55); break;				/* self-test */
		case 0x20: kpush(kcfg); break;
		case 0x60: kexpect = 0x60; break;
		case 0xAB: kpush(0x00); break;				/* port 1 test */
		case 0xD1: kexpect = 0xD1; break;
		case 0xD0: kpush(0x03); break;
		case 0xD4: kto_aux = 1; break;				/* the next byte goes to the mouse */
		case 0xA9: kpush(0x00); break;				/* aux port test */
		case 0xC0: kpush(0x00); break;
		case 0xFE: guest_done = 1; break;			/* CPU reset pulse */
		}
		return;
	}
	if (kexpect == 0x60) {
		kcfg = v;
		kexpect = 0;
	} else if (kexpect == 0xD1) {
		kexpect = 0;
		if (!(v & 1))
			guest_done = 1;
	} else if (kto_aux) {							/* a mouse: acknowledges everything, answers a reset and an id request */
		kto_aux = 0;
		kpush2(0xFA, 1);
		if (v == 0xF4) mstream = 1;
		else if (v == 0xF5) mstream = 0;
		if (v == 0xFF) { mstream = 0; kpush2(0xAA, 1); kpush2(0x00, 1); }
		else if (v == 0xF2) kpush2(0x00, 1);
	} else if (kexpect == 0xED || kexpect == 0xF3) {
		kexpect = 0;
		kpush(0xFA);
	} else {
		switch (v) {
		case 0xFF: kpush(0xFA); kpush(0xAA); break;		/* reset */
		case 0xF2: kpush(0xFA); kpush(0xAB); kpush(0x83); break;
		case 0xED: case 0xF3: kexpect = v; kpush(0xFA); break;
		case 0xEE: kpush(0xEE); break;
		default: kpush(0xFA);
		}
	}
}

/* ---- the PIT's channel 2 and port 0x61 ----
 * The counter a system reads to time its own clock: Linux's quick_pit_calibrate reads it two bytes at a time, its slow calibration
 * and SeaBIOS's watch the output through port 0x61.  Nothing is counted here: `ran` is how many ticks the count had gone through when
 * the gate last came up or the count was written, `start` is when that was, and every read works the rest out from the TSC. */
#define PIT_HZ	1193182ULL
static struct {
	int mode, access, hi_next, gate, loaded, rd_hi, latched;
	uint32_t count;
	uint8_t lo;
	uint16_t latch;
	uint64_t start, ran;
} p2;
static uint8_t port61;

/* the ticks of the PIT's clock the count has gone through; none while the gate is down */
static uint64_t
p2_ticks(void)
{
	uint64_t el;

#ifndef MUT_PIT2_GATE_IGNORED
	if (!p2.gate)
		return p2.ran;
#endif
	el = rdtsc() - p2.start;
#ifdef MUT_PIT2_TICKS_OVERFLOW
	return p2.ran + el * PIT_HZ / tsc_hz;
#else
	return p2.ran + el / tsc_hz * PIT_HZ + el % tsc_hz * PIT_HZ / tsc_hz;	/* not el * PIT_HZ: that leaves 64 bits after an hour or two */
#endif
}

/* the counter's 16 bits */
static uint32_t
p2_count(void)
{
	uint32_t n = p2.count;
	uint64_t t;

	if (!p2.loaded)
		return 0;
	t = p2_ticks();
	if (p2.mode == 2)							/* from the count down to 1, and from the count again */
		return (n - (uint32_t)(t % n)) & 0xFFFF;
	if (p2.mode == 3)							/* the square wave: by twos, twice a period (an odd count is not told from the even one below it) */
		return (n - 2 * (uint32_t)(t % (n / 2 ? n / 2 : 1))) & 0xFFFF;
	return (uint32_t)(n - t) & 0xFFFF;					/* mode 0 and the triggered ones: through 0 and round from 0xFFFF */
}

/* the output pin (port 0x61, bit 5): in mode 0 up from the end of the count on; in the periodic modes up for the first half of each period, and while stopped */
static int
out2(void)
{
	uint64_t t;

	if (!p2.loaded)
		return p2.mode == 0 ? 0 : 1;
	t = p2_ticks();
	if (p2.mode == 2 || p2.mode == 3)
		return !p2.gate || t % p2.count < (p2.count + 1) / 2;
	return t >= p2.count;
}

/* bit 0 of port 0x61.  Down, the count stops where it is; up again it goes on from there, but in the two periodic modes, which start their period afresh */
static void
pit2_gate(int on)
{
	if (p2.gate && !on) {
		p2.ran = p2_ticks();
		p2.start = rdtsc();
	}
	if (!p2.gate && on) {
		if (p2.mode == 2 || p2.mode == 3)
			p2.ran = 0;
		p2.start = rdtsc();
	}
	p2.gate = on;
}

/* the control word (port 0x43), when it names channel 2 */
void
pit2_ctl(uint8_t v)
{
#ifndef MUT_PIT2_LATCH_REPROGRAMS
	if (((v >> 4) & 3) == 0) {						/* access 0 is not a mode: it is the latch command, and it leaves the programming alone */
		if (!p2.latched) {						/* a second latch before the first is read changes nothing */
			p2.latch = (uint16_t)p2_count();
			p2.latched = 1;
		}
		return;
	}
#endif
	p2.access = (v >> 4) & 3;
	p2.mode = (v >> 1) & 7;
	if (p2.mode >= 6)
		p2.mode -= 4;
	p2.hi_next = 0;
	p2.rd_hi = 0;
	p2.latched = 0;
	p2.loaded = 0;
}

void
pit2_write(uint8_t v)
{
	uint32_t c = p2.count;

	if (p2.access == 1) {
		c = v;
	} else if (p2.access == 2) {
		c = (uint32_t)v << 8;
	} else if (!p2.hi_next) {
		p2.lo = v;
		p2.hi_next = 1;
		return;
	} else {
		c = p2.lo | ((uint32_t)v << 8);
		p2.hi_next = 0;
	}
	p2.count = c ? c : 65536;
	p2.loaded = 1;
	p2.ran = 0;
	p2.start = rdtsc();
}

/* port 0x42 read: the count in the bytes the control word asked for.  Without a latch each byte is the counter's as it is read, as on
 * the chip: the two halves of a low-then-high read can belong to different counts, which is what the latch command is for */
uint32_t
pit2_read(void)
{
	uint32_t c = p2.latched ? p2.latch : p2_count();

#ifdef MUT_PIT2_READ_LOW_ONLY
	p2.latched = 0;
	return c & 0xFF;
#else
	if (p2.access == 3 && !p2.rd_hi) {
		p2.rd_hi = 1;
		return c & 0xFF;
	}
	p2.rd_hi = 0;
	p2.latched = 0;
	return p2.access == 1 ? c & 0xFF : c >> 8;				/* low only, or the high byte: of a pair, or alone */
#endif
}

/* ---- fw_cfg ---- */
static uint16_t fw_sel;
static uint32_t fw_pos;
static uint8_t fw_scratch[64];

/* the files: selector 0x20 + index; the directory (selector 0x19) lists them, all numbers big-endian */
#define FW_MAXFILES	16
static struct { char name[56]; const uint8_t *data; uint32_t len; int writable; } fw_file[FW_MAXFILES];
static unsigned fw_nfiles;
static uint8_t fw_dir[4 + FW_MAXFILES * 64];

void
fwcfg_add(const char *name, const uint8_t *data, uint32_t len)
{
	unsigned i;

	if (fw_nfiles == FW_MAXFILES)
		return;
	for (i = 0; i < 55 && name[i]; i++)
		fw_file[fw_nfiles].name[i] = name[i];
	fw_file[fw_nfiles].data = data;
	fw_file[fw_nfiles].len = len;
	fw_file[fw_nfiles].writable = 0;
	fw_nfiles++;
}

void
fwcfg_add_rw(const char *name, uint8_t *data, uint32_t len)
{
	if (fw_nfiles == FW_MAXFILES)					/* a full table: not published, and the last file does not turn writable in its place */
		return;
	fwcfg_add(name, data, len);
	fw_file[fw_nfiles - 1].writable = 1;
}

static const uint8_t *
fw_item(uint16_t sel, uint32_t *len)
{
	*len = 0;
	switch (sel) {
	case 0x0000: memcpy(fw_scratch, "QEMU", 4); *len = 4; return fw_scratch;
	case 0x0001: fw_scratch[0] = 3; fw_scratch[1] = fw_scratch[2] = fw_scratch[3] = 0; *len = 4; return fw_scratch;	/* traditional and DMA */
	case 0x000E: fw_scratch[0] = fw_scratch[1] = 0; *len = 2; return fw_scratch;				/* boot menu: none */
	case 0x0005: case 0x000F: fw_scratch[0] = 1; fw_scratch[1] = 0; *len = 2; return fw_scratch;		/* one CPU */
	case 0x0003: {								/* RAM size */
		uint64_t b = guest_ram_bytes;

		for (unsigned k = 0; k < 8; k++)
			fw_scratch[k] = (uint8_t)(b >> (8 * k));
		*len = 8;
		return fw_scratch;
	}
	case 0x0019: {								/* the directory */
#ifdef VMM_HOOKBIOS
		{
			static int shown;

			if (!shown++) { sot_puts("vmm: fw_cfg files:"); for (unsigned f = 0; f < fw_nfiles; f++) { sot_puts(" "); sot_puts(fw_file[f].name); } sot_puts("\n"); }
		}
#endif
		memset(fw_dir, 0, sizeof(fw_dir));
		fw_dir[0] = (uint8_t)(fw_nfiles >> 24); fw_dir[1] = (uint8_t)(fw_nfiles >> 16);
		fw_dir[2] = (uint8_t)(fw_nfiles >> 8); fw_dir[3] = (uint8_t)fw_nfiles;
		for (unsigned f = 0; f < fw_nfiles; f++) {
			uint8_t *e = fw_dir + 4 + f * 64;
			uint16_t id = (uint16_t)(0x20 + f);

			e[0] = (uint8_t)(fw_file[f].len >> 24); e[1] = (uint8_t)(fw_file[f].len >> 16);
			e[2] = (uint8_t)(fw_file[f].len >> 8); e[3] = (uint8_t)fw_file[f].len;
			e[4] = (uint8_t)(id >> 8); e[5] = (uint8_t)id;
			memcpy(e + 8, fw_file[f].name, 56);
		}
		*len = 4 + fw_nfiles * 64;
		return fw_dir;
	}
	}
	if (sel >= 0x20 && sel < 0x20u + fw_nfiles) {
		*len = fw_file[sel - 0x20].len;
		return fw_file[sel - 0x20].data;
	}
	return NULL;
}

/* ---- the dispatch ---- */
/* fw_cfg DMA (ports 0x514/0x518): the guest hands over the address of {control, length, address}, all big-endian.  OVMF's ramfb driver
 * can only write its configuration this way; SeaBIOS and OVMF read their tables with it too. */
static uint64_t dma_hi;

static uint32_t bswap32(uint32_t v) { return v >> 24 | (v >> 8 & 0xFF00) | (v << 8 & 0xFF0000) | v << 24; }
static uint64_t bswap64(uint64_t v) { return (uint64_t)bswap32((uint32_t)v) << 32 | bswap32((uint32_t)(v >> 32)); }

static void
fw_dma(uint64_t gpa)
{
	uint8_t *d = gpa_ptr(gpa, 16);
	uint32_t ctl, len, flen = 0;
	uint64_t addr;
	const uint8_t *item;
	uint8_t *dst;

	if (!d)
		return;
	ctl = bswap32(*(uint32_t *)d);
	len = bswap32(*(uint32_t *)(d + 4));
	addr = bswap64(*(uint64_t *)(d + 8));
	if (ctl & 8) {								/* select */
		fw_sel = (uint16_t)(ctl >> 16);
		fw_pos = 0;
	}
	item = fw_item(fw_sel, &flen);
#ifdef VMM_HOOKBIOS
	{
		static unsigned nlog;

		if (nlog++ < 0) {
			sot_puts("vmm: fwcfg dma ctl "); sot_puthex(ctl); sot_puts(" sel "); sot_puthex(fw_sel); sot_puts(" len "); sot_puthex(len);
			if (fw_sel >= 0x20 && fw_sel < 0x20u + fw_nfiles) { sot_puts(" "); sot_puts(fw_file[fw_sel - 0x20].name); }
			sot_puts("\n");
		}
	}
#endif
	if (ctl & 2) {								/* read */
		dst = gpa_ptr(addr, len);
		if (!dst) {
			*(uint32_t *)d = bswap32(1);
			return;
		}
		for (uint32_t i = 0; i < len; i++)				/* an item that does not exist reads as zeros, as in QEMU */
			dst[i] = (item && fw_pos < flen) ? item[fw_pos++] : 0;
	} else if (ctl & 4) {							/* skip */
		fw_pos += len;
	} else if (ctl & 16) {							/* write: only a file made writable (ramfb's configuration) */
		dst = gpa_ptr(addr, len);
		/* not "fw_pos + len > flen": the guest moves the position (a skip of any length) and chooses the length, and that sum wraps in 32 bits */
#ifdef MUT_FWCFG_WRITE_WRAPS
		if (!dst || !item || fw_sel < 0x20 || !fw_file[fw_sel - 0x20].writable || fw_pos + len > flen) {
#else
		if (!dst || !item || fw_sel < 0x20 || !fw_file[fw_sel - 0x20].writable || !span_in(fw_pos, len, 0, flen)) {
#endif
			*(uint32_t *)d = bswap32(1);
			return;
		}
		for (uint32_t i = 0; i < len; i++)
			((uint8_t *)item)[fw_pos++] = dst[i];
	}
#ifdef VMM_HOOKBIOS
	if ((ctl & 2) && len == 0x38 && fw_sel == 0x19) {
		static unsigned nn;
		uint8_t *q = gpa_ptr(addr, 56);

		if (q && nn++ < 12) { char t[57]; for (unsigned k = 0; k < 56; k++) t[k] = (char)q[k]; t[56] = 0; sot_puts("vmm: dir name served: "); sot_puts(t); sot_puts("\n"); }
	}
#endif
	*(uint32_t *)d = 0;							/* done, no error */
}

/* the ACPI fixed-hardware block the BIOS-mode FADT points at: PM1a_EVT 0x600 (status, enable: nothing ever happens), PM1a_CNT 0x604
 * (SCI_EN reads back set), and the PM timer at 0x608, a free-running 24-bit counter at 3.579545 MHz */
static uint32_t pm1_cnt;
static uint64_t pm_t0;

/* a guest booted with no firmware (Linux): the PM block where SeaBIOS would have put it, enabled */
void
pc_pm_preset(uint32_t base)
{
	pdev[3].cfg[0x40] = (uint8_t)(base | 1);
	pdev[3].cfg[0x41] = (uint8_t)(base >> 8);
	pdev[3].cfg[0x80] |= 1;
}

/* the block sits where the firmware put it (PMBA, config register 0x40, once PMREGMISC bit 0 enables it): SeaBIOS says 0x600, OVMF 0x600 too */
static int
pm_off(uint32_t port, uint32_t *off)
{
	uint32_t base = (pdev[3].cfg[0x40] | pdev[3].cfg[0x41] << 8) & 0xFFC0;

	if (!(pdev[3].cfg[0x80] & 1) || base == 0)
		return 0;
	if (port >= base - 0x20 && port < base - 0x1C) {			/* the GPE0 block: status and enable, all clear */
		*off = 0x20 + (port - (base - 0x20));
		return 1;
	}
	if (port < base || port >= base + 0x10)
		return 0;
	*off = port - base;
	return 1;
}

static uint32_t
pm_read(uint32_t off)
{
	uint32_t w = 0;

	if (off >= 4 && off <= 5)
		w = (pm1_cnt | 1) >> ((off - 4) * 8);
	else if (off >= 8 && off <= 11) {
		uint64_t d, q;

		if (!pm_t0)
			pm_t0 = rdtsc();
		d = rdtsc() - pm_t0;
		q = d / tsc_hz * 3579545 + (d % tsc_hz) * 3579545 / tsc_hz;
		w = (uint32_t)(q & 0xFFFFFF) >> ((off - 8) * 8);
	}
	return w;
}

int
pc_io_in(uint32_t port, uint32_t size, uint32_t *v)
{
	{
		uint32_t off;

		if (pm_off(port, &off)) {
			*v = pm_read(off) & (size == 1 ? 0xFFu : size == 2 ? 0xFFFFu : 0xFFFFFFFFu);
			return 1;
		}
	}
	if (port == 0xB2 || port == 0xB3) {					/* APM control/status: no SMM here */
		*v = 0;
		return 1;
	}
	if (port == 0xCF8) {
		*v = cf8;
		return 1;
	}
	if (port >= 0xCFC && port <= 0xCFF) {
		uint32_t w = pci_cfg_read(size);

		if (pio_rip >> 47)
			win_cfg_r[(cf8 >> 11) & 31]++;

		*v = (size >= 4 ? w : (w >> ((port - 0xCFC) * 8)) & (size == 1 ? 0xFFu : 0xFFFFu));
		if (pci_find(cf8) == NULL)
			*v = size == 1 ? 0xFF : size == 2 ? 0xFFFF : 0xFFFFFFFFu;
#ifdef VMM_HOOKBIOS
		pci_log(cf8 + (port - 0xCFC), size, 0, *v);
#endif
		return 1;
	}
	if (port == 0x60 || port == 0x64) {
		*v = i8042_read(port);
		return 1;
	}
	if (port == 0x92) {
		*v = 0x02;							/* A20 enabled */
		return 1;
	}
	if (port == 0x61) {
		*v = (port61 & 0x0F) | (out2() ? 0x20u : 0) | ((rdtsc() >> 14) & 1 ? 0x10u : 0);
		return 1;
	}
	if (port == 0x42) {
		*v = pit2_read();
		return 1;
	}
	if (port >= 0x514 && port <= 0x51B) {					/* the DMA address registers read back the signature */
		static const char sig[] = "QEMU CFG";
		uint32_t w = 0;

		for (unsigned k = 0; k < size && port - 0x514 + k < 8; k++)
			w |= (uint32_t)(uint8_t)sig[port - 0x514 + k] << (8 * k);
		*v = w;
		return 1;
	}
	if (port == 0x510 || port == 0x511) {
		uint32_t len;
		const uint8_t *d = fw_item(fw_sel, &len);

		*v = (port == 0x511 && d && fw_pos < len) ? d[fw_pos++] : 0;
		if (port == 0x510)
			*v = fw_sel;
		return 1;
	}
	if (port == 0x402) {
		*v = 0xE9;							/* the BIOS debug port reads back its signature */
		return 1;
	}
	if (port == 0x71) {
		*v = cmos_read();
		return 1;
	}
	return 0;
}

uint32_t bios_calls[256], bios_last_ax[256];

int
pc_io_out(uint32_t port, uint32_t size, uint32_t v)
{
	{
		uint32_t off;

		if (pm_off(port, &off)) {
			if (off == 4) {
				pm1_cnt = v & 0xFFFF;
				if (pm_powers_off(v)) {				/* \\_S5 with SLP_EN: the guest turned itself off */
					guest_off = 1;
					guest_done = 1;
				}
			}
			return 1;
		}
	}
	if (port == 0xB2 || port == 0xB3)
		return 1;
	if (port >= 0x1000 && port < 0x1100) {					/* a hooked BIOS call: which, and with what AX */
		bios_calls[port & 0xFF]++;
		bios_last_ax[port & 0xFF] = v;
		return 1;
	}
	if (port == 0xCF8) {
		cf8 = v;
		return 1;
	}
	if (port >= 0xCFC && port <= 0xCFF) {
#ifdef VMM_HOOKBIOS
		pci_log(cf8 + (port - 0xCFC), size, 1, v);
#endif
		if (pio_rip >> 47) {
			win_cfg_w[(cf8 >> 11) & 31]++;
			win_cfg_log[win_cfg_n++ & 15] = ((cf8 >> 11) & 31) << 24 | ((cf8 & 0xFC) + (port - 0xCFC)) << 16 | (v & 0xFFFF);
		}
		pci_cfg_write(port - 0xCFC, size, v);
		return 1;
	}
	if (port == 0x60 || port == 0x64) {
		i8042_write(port, (uint8_t)v);
		return 1;
	}
	if (port == 0x92) {
		if (v & 1)
			guest_done = 1;						/* fast reset */
		return 1;
	}
	if (port == 0x61) {
		port61 = (uint8_t)v;
		pit2_gate(v & 1);
		return 1;
	}
	if (port == 0x42) {
		pit2_write((uint8_t)v);
		return 1;
	}
	if (port == 0x514 && size == 4) {
		dma_hi = bswap32(v);
		return 1;
	}
	if (port == 0x518 && size == 4) {
		fw_dma(dma_hi << 32 | bswap32(v));
		return 1;
	}
	if (port == 0x510) {
#ifdef VMM_HOOKBIOS
		{
			static unsigned nsel;

			if (nsel++ < 150) { sot_puts("vmm: fwcfg select "); sot_puthex(v & 0xFFFF); sot_puts("\n"); }
		}
#endif
		fw_sel = (uint16_t)v;
		fw_pos = 0;
		return 1;
	}
	if (port == 0x402) {
		vmm_console_putc((char)v);
		return 1;
	}
	if (port == 0x70) {
		cmos_idx = (uint8_t)v;
		return 1;
	}
	if (port == 0x71) {
		cmos_wr[cmos_idx & 0x7F] = (uint8_t)v;
		cmos_set[cmos_idx & 0x7F] = 1;
		return 1;
	}
	return 0;
}

/* the display OVMF can drive without a PCI card: it writes {address, fourcc, flags, width, height, stride} (big-endian) here and the
 * pixels appear in that guest memory */
uint8_t ramfb_cfg[28];

void
pc_init(void)
{
	static const uint8_t sercon[2] = { 0xF8, 0x03 };			/* COM1: SeaBIOS (and what boots from it) writes its screen there */

	pci_init();
	fwcfg_add("etc/sercon-port", sercon, sizeof(sercon));
	acpi_fwcfg();
	smbios_fwcfg();
	fwcfg_add_rw("etc/ramfb", ramfb_cfg, sizeof(ramfb_cfg));
}

#ifdef VMM_AHCI
uint64_t pci_ahci_bar(void) { return pdev[4].cfg[0x24] | pdev[4].cfg[0x25] << 8 | pdev[4].cfg[0x26] << 16 | (uint32_t)pdev[4].cfg[0x27] << 24; }

int
ahci_owns(uint64_t gpa)
{
	uint64_t b = pci_ahci_bar() & ~0xFULL;

	return pdev[4].present && (pdev[4].cfg[4] & 2) && b && gpa >= b && gpa < b + 0x1000;
}

/* the controller's interrupt: an MSI if the OS enabled one, else INTx on ISA IRQ 10 */
void
pci_ahci_irq(void)
{
	if (pdev[4].cfg[0x82] & 1) {
		apic_msi(pdev[4].cfg[0x8C]);
	} else {
		ioapic_irq(10, 1);
		ioapic_irq(10, 0);
	}
}
#else
int ahci_owns(uint64_t gpa) { (void)gpa; return 0; }
void pci_ahci_irq(void) {}
uint64_t pci_ahci_bar(void) { return 0; }
#endif
uint32_t pci_ahci_cmd(void) { return pdev[4].cfg[4] | pdev[4].cfg[5] << 8 | (pdev[4].cfg[0x82] & 1) << 16; }
