/*
 * vmm_mmio.c -- serving a guest's load or store to a device's memory (the APICs).
 *
 * VMX tells us WHERE the access went (the guest-physical address) and how long the instruction was, but not what it was.  So the
 * instruction is read from the guest (through its own page tables), and decoded just far enough: which of MOV / MOVZX / MOVSX it is,
 * the operand size, and the register.  The address needs no decoding (it is `gpa`), and the immediate of MOV r/m, imm is the last
 * bytes of the instruction.  Anything else (a read-modify-write like OR [mem], reg, which would also need RFLAGS) is refused, with
 * its bytes printed: the list grows when a guest shows a new one.
 */
#include "vmm.h"

#define PTE_ADDR	0x000FFFFFFFFFF000ULL

int
guest_gva_to_gpa(const struct sot_vm_run *r, uint64_t va, uint64_t *pa)
{
	uint64_t t;

	if (!(r->cr0 & (1ULL << 31))) {					/* paging off: flat */
		*pa = va;
		return 0;
	}
	if (!(r->efer & (1ULL << 10)))
		return -1;						/* legacy 32-bit paging: not decoded */
	t = r->cr3 & PTE_ADDR;
	for (int lvl = 3; lvl >= 0; lvl--) {
		uint64_t idx = (va >> (12 + 9 * lvl)) & 511, e;

		const uint8_t *ep = gpa_ptr(t + idx * 8, 8);

		if (!ep)
			return -1;
		e = *(volatile const uint64_t *)ep;
		if (!(e & 1))
			return -1;
		if (lvl == 0 || (lvl <= 2 && (e & 0x80))) {
			uint64_t sz = 1ULL << (12 + 9 * lvl);

			*pa = (e & PTE_ADDR & ~(sz - 1)) | (va & (sz - 1));
			return 0;
		}
		t = e & PTE_ADDR;
	}
	return -1;
}

static int
fetch(const struct sot_vm_run *r, uint8_t *out, unsigned n)
{
	uint64_t pa = 0;

	for (unsigned i = 0; i < n; i++) {
		uint64_t va = r->rip + i;

		if (i == 0 || (va & 0xFFF) == 0) {
			if (guest_gva_to_gpa(r, va, &pa) != 0)
				return i ? 0 : -1;		/* past a page we cannot read: fine if the instruction ended before it */
		} else {
			pa++;
		}
		{
			const uint8_t *bp = gpa_ptr(pa, 1);

			if (!bp)
				return i ? 0 : -1;
			out[i] = *bp;
		}
	}
	return 0;
}

/* the instruction at the guest's rip (vmm_trace.c) */
int
guest_fetch(const struct sot_vm_run *r, uint8_t *out, unsigned n)
{
	return fetch(r, out, n);
}

/* ---- the HPET: a main counter at 14.318 MHz, three timers that store their programming and never fire (Windows' clock is the local APIC
 * timer; the HPET is the performance counter) ---- */
#define HPET_BASE	0xFED00000ULL
#define HPET_FREQ	14318180ULL
static uint64_t hpet_cfg, hpet_off, hpet_start, hpet_tcfg[3], hpet_tcmp[3], hpet_tper[3];
static int hpet_arm[3], hpet_second[3];			/* armed; the next comparator write of a periodic timer is its period */
static int hpet_on;

static uint64_t
hpet_counter(void)
{
	uint64_t d, q;

	if (!hpet_on)
		return hpet_off;
	d = rdtsc() - hpet_start;
	q = d / tsc_hz * HPET_FREQ + (d % tsc_hz) * HPET_FREQ / tsc_hz;
	return hpet_off + q;
}

static uint64_t
hpet_read(uint64_t off, unsigned size)
{
	uint64_t v = 0, a = off & ~7ULL;

	switch (a) {
	case 0x00: v = 0x8086A201ULL | (69841279ULL << 32); break;	/* 3 timers, 64-bit counter, legacy route capable; 69841279 fs per tick */
	case 0x10: v = hpet_cfg; break;
	case 0x20: v = 0; break;
	case 0xF0: v = hpet_counter(); break;
	default:
		if (a >= 0x100 && a < 0x160) {
			unsigned n = (unsigned)(a - 0x100) / 0x20;

			switch (a & 0x1F) {
			case 0x00: v = hpet_tcfg[n] | (0x00F00000ULL << 32) | (1u << 4) | (1u << 5); break;	/* periodic and 64-bit capable; routes 20..23 */
			case 0x08: v = hpet_tcmp[n]; break;
			}
		}
	}
	v >>= (off & 7) * 8;
	return size >= 8 ? v : v & ((1ULL << (8 * size)) - 1);
}

static void
hpet_write(uint64_t off, unsigned size, uint64_t v)
{
	uint64_t a = off & ~7ULL, cur = hpet_read(a, 8), sh = (off & 7) * 8, m = (size >= 8 ? ~0ULL : ((1ULL << (8 * size)) - 1)) << sh;

	v = (cur & ~m) | ((v << sh) & m);
	if (a == 0x10) {
		int on = (v & 1) != 0;

		if (on && !hpet_on)
			hpet_start = rdtsc();
		else if (!on && hpet_on)
			hpet_off = hpet_counter();
		hpet_on = on;
		hpet_cfg = v & 3;
	} else if (a == 0xF0) {
		hpet_off = v;
		hpet_start = rdtsc();
	} else if (a >= 0x100 && a < 0x160) {
		unsigned n = (unsigned)(a - 0x100) / 0x20;

		if ((a & 0x1F) == 0x00) {
			hpet_tcfg[n] = v & 0xFFFFULL;
			if (v & (1u << 6))					/* "set accumulator": the next write is the absolute value, the one after it the period */
				hpet_second[n] = 0;
		} else if ((a & 0x1F) == 0x08) {
			if ((hpet_tcfg[n] & (1u << 3)) && hpet_second[n]) {
				hpet_tper[n] = v;				/* periodic: the period */
				hpet_second[n] = 0;
			} else {
				hpet_tcmp[n] = v;
				hpet_arm[n] = 1;
				if (hpet_tcfg[n] & (1u << 3)) {
					hpet_second[n] = 1;
					hpet_tper[n] = v;
				}
				hpet_tcfg[n] &= ~(1ULL << 6);
			}
		}
	}
}

/* how far the counter is past a timer's comparator (negative: not yet).  A timer in 32-bit mode (Tn_32MODE_CNF) compares the low 32 bits only: Windows'
 * HAL writes the comparator as a dword and reads the counter as one, so after 2^32 ticks (five minutes at 14.3 MHz) a 64-bit compare left every
 * comparator in the past and the clock interrupt fired without end. */
static int64_t
hpet_past(unsigned n, uint64_t c)
{
	if (hpet_tcfg[n] & (1u << 8))
		return (int32_t)((uint32_t)c - (uint32_t)hpet_tcmp[n]);
	return (int64_t)(c - hpet_tcmp[n]);
}

/* The comparators fire: timer 0 and 1 go to the PIT's and the RTC's lines while legacy replacement is on, the others to the route they were
 * given.  Windows' kernel clock is timer 0 (one shot or periodic), and its HAL checks that the interrupt arrives. */
void
hpet_poll(void)
{
	uint64_t c;

	if (!hpet_on)
		return;
	c = hpet_counter();
	for (unsigned n = 0; n < 3; n++) {
		unsigned gsi;

		if (!hpet_arm[n] || !(hpet_tcfg[n] & (1u << 2)) || hpet_past(n, c) < 0)
			continue;
		if (hpet_tcfg[n] & (1u << 3)) {
			if (hpet_tper[n] == 0)
				hpet_tper[n] = 1;
			do
				hpet_tcmp[n] += hpet_tper[n];
			while (hpet_past(n, c) >= 0);
		} else {
			hpet_arm[n] = 0;
		}
		gsi = (hpet_cfg & 2) && n == 0 ? 2 : (hpet_cfg & 2) && n == 1 ? 8 : (unsigned)((hpet_tcfg[n] >> 9) & 31);
		ioapic_irq(gsi, 1);
		ioapic_irq(gsi, 0);
	}
}

uint64_t
hpet_deadline(void)
{
	uint64_t c, best = 0;

	if (!hpet_on)
		return 0;
	c = hpet_counter();
	for (unsigned n = 0; n < 3; n++) {
		uint64_t d, t;

		if (!hpet_arm[n] || !(hpet_tcfg[n] & (1u << 2)))
			continue;
		d = hpet_past(n, c) < 0 ? (uint64_t)-hpet_past(n, c) : 0;
		t = rdtsc() + d / HPET_FREQ * tsc_hz + (d % HPET_FREQ) * tsc_hz / HPET_FREQ;
		if (best == 0 || t < best)
			best = t;
	}
	return best;
}

void
hpet_dump(void)
{
	sot_puts("\nvmm: HPET cfg "); sot_puthex(hpet_cfg); sot_puts(" on "); sot_puthex((uint64_t)hpet_on); sot_puts(" count "); sot_puthex(hpet_counter());
	for (unsigned n = 0; n < 3; n++) { sot_puts(" | t"); sot_puthex(n); sot_puts(" cfg "); sot_puthex(hpet_tcfg[n]); sot_puts(" cmp "); sot_puthex(hpet_tcmp[n]); }
}

uint32_t mm_cnt[8], mm_lr[64], mm_lw[64], mm_hr[64];
uint64_t mmio_rip, ahci_win_rd, ahci_win_wr, ahci_win_log[16], ahci_win_n;	/* mmio_rip: where the guest was when it touched the device (Windows' kernel is in the upper half) */

static int
nic_owns(uint64_t gpa)
{
	uint64_t b = pci_nic_mem_bar();

	return b && gpa >= b && gpa < b + NIC_MMIO_SIZE;
}

static uint64_t
dev_read(uint64_t gpa, unsigned size)
{
	uint32_t w;

	if (nic_owns(gpa))
		return e1000_mmio_read((uint32_t)(gpa - pci_nic_mem_bar()), size);

	if (gpa >= HPET_BASE && gpa < HPET_BASE + 0x400) { mm_cnt[0]++; mm_hr[((gpa - HPET_BASE) >> 3) & 63]++; }
	else if (gpa >= LAPIC_BASE && gpa < LAPIC_BASE + 0x1000) { mm_cnt[1]++; mm_lr[((gpa - LAPIC_BASE) >> 4) & 63]++; }
	else if (gpa >= IOAPIC_BASE && gpa < IOAPIC_BASE + 0x1000) mm_cnt[2]++;
	else mm_cnt[3]++;

	if (ahci_owns(gpa)) {
		extern uint64_t pci_ahci_bar(void);
		uint32_t x;

		if (mmio_rip >> 47) ahci_win_rd++;
		x = ahci_read((uint32_t)(gpa - (pci_ahci_bar() & ~0xFULL)) & ~3u);

		return size >= 4 ? x : (x >> ((gpa & 3) * 8)) & (size == 1 ? 0xFFu : 0xFFFFu);
	}
	if (gpa >= HPET_BASE && gpa < HPET_BASE + 0x400)
		return hpet_read(gpa - HPET_BASE, size);
	if (gpa >= LAPIC_BASE && gpa < LAPIC_BASE + 0x1000)
		w = lapic_read((uint32_t)(gpa - LAPIC_BASE) & ~3u);
	else if (gpa >= IOAPIC_BASE && gpa < IOAPIC_BASE + 0x1000)
		w = ioapic_read((uint32_t)(gpa - IOAPIC_BASE) & ~3u);
	else
		w = 0xFFFFFFFFu;						/* open bus: a TPM, an HPET, a device the firmware probes for and is not there */
	return size >= 4 ? w : (w >> ((gpa & 3) * 8)) & (size == 1 ? 0xFFu : 0xFFFFu);
}

static void
dev_write(uint64_t gpa, unsigned size, uint64_t v)
{
	uint32_t off = (uint32_t)(gpa & 0xFFF) & ~3u;

	if (nic_owns(gpa)) {
		e1000_mmio_write((uint32_t)(gpa - pci_nic_mem_bar()), size, (uint32_t)v);
		return;
	}

	if (ahci_owns(gpa)) {
		extern uint64_t pci_ahci_bar(void);

		if (mmio_rip >> 47) { ahci_win_wr++; ahci_win_log[ahci_win_n++ & 15] = ((gpa - (pci_ahci_bar() & ~0xFULL)) << 32) | (uint32_t)v; }
		ahci_write((uint32_t)(gpa - (pci_ahci_bar() & ~0xFULL)) & ~3u, (uint32_t)v);
		return;
	}
	if (gpa >= LAPIC_BASE && gpa < LAPIC_BASE + 0x1000) mm_lw[((gpa - LAPIC_BASE) >> 4) & 63]++;
	mm_cnt[4 + (gpa >= HPET_BASE && gpa < HPET_BASE + 0x400 ? 0 : gpa >= LAPIC_BASE && gpa < LAPIC_BASE + 0x1000 ? 1 : 2)]++;
	if (gpa >= HPET_BASE && gpa < HPET_BASE + 0x400) {
		hpet_write(gpa - HPET_BASE, size, v);
		return;
	}
	if (size < 4) {							/* a partial write of a 32-bit register: merge */
		uint32_t old = (uint32_t)dev_read(gpa & ~3ULL, 4), sh = (uint32_t)(gpa & 3) * 8, m = (size == 1 ? 0xFFu : 0xFFFFu) << sh;

		v = (old & ~m) | (((uint32_t)v << sh) & m);
	}
	if (gpa >= LAPIC_BASE && gpa < LAPIC_BASE + 0x1000)
		lapic_write(off, (uint32_t)v);
	else if (gpa >= IOAPIC_BASE && gpa < IOAPIC_BASE + 0x1000)
		ioapic_write(off, (uint32_t)v);
}

static uint64_t
getreg(const struct sot_vm_run *r, unsigned reg, unsigned size, int rex)
{
	if (size == 1 && !rex && reg >= 4 && reg < 8)
		return (r->gpr[reg - 4] >> 8) & 0xFF;			/* AH CH DH BH */
	return r->gpr[reg] & (size == 1 ? 0xFFULL : size == 2 ? 0xFFFFULL : size == 4 ? 0xFFFFFFFFULL : ~0ULL);
}

static uint64_t
putreg(const struct sot_vm_run *r, unsigned reg, unsigned size, int rex, uint64_t v)
{
	uint64_t old = r->gpr[reg];

	if (size == 1 && !rex && reg >= 4 && reg < 8)
		return (r->gpr[reg - 4] & ~0xFF00ULL) | ((v & 0xFF) << 8);
	if (size == 1)
		return (old & ~0xFFULL) | (v & 0xFF);
	if (size == 2)
		return (old & ~0xFFFFULL) | (v & 0xFFFF);
	return size == 4 ? v & 0xFFFFFFFFULL : v;			/* a 32-bit write clears the upper half */
}

/*
 * The length of a ModRM-encoded instruction, for a CPU that does not report it: AMD's SVM gives no instruction length for a nested
 * page fault (instr_len = 0), Intel's VMX does.  c[] holds the instruction's bytes from rip, `at` is the index of its ModRM byte
 * (prefixes, REX and opcode come before it), `imm` is the size of the immediate that follows the operand (0, 1, 2 or 4).  The address
 * size is 32 or 64 bits: the ModRM forms are the same for both (in 64-bit mode mod 00 r/m 101 is rip + disp32).  Returns the whole
 * length, `at` included.
 */
static unsigned
modrm_insn_len(const uint8_t *c, unsigned at, unsigned imm)
{
	unsigned mod = c[at] >> 6, rm = c[at] & 7, n = at + 1;		/* past the ModRM byte */

	if (mod == 3)
		return n + imm;						/* a register: nothing more */
	if (rm == 4 && (c[n++] & 7) == 5 && mod == 0)
		n += 4;							/* SIB with no base: disp32 */
	if (mod == 0 && rm == 5)
		n += 4;							/* disp32 (rip-relative in 64-bit mode) */
	else if (mod == 1)
		n += 1;
	else if (mod == 2)
		n += 4;
	return n + imm;
}

int
mmio_exit(const struct sot_vm_run *r, struct sot_vm_run *next)
{
	mmio_rip = r->rip;
	uint8_t c[16];
	unsigned i = 0, size, reg, dsz, len, immsz = 0;
	int opsz16 = 0, asz = 0, rex = 0, write = 0, ext = 0, sign = 0, moffs = 0;
	int code64 = (r->cs_ar >> 13) & 1, code32 = !code64 && ((r->cs_ar >> 14) & 1);
	uint8_t op, modrm;
	uint64_t gpa = r->gpa, v;

	if (!(ahci_owns(gpa) || nic_owns(gpa) || (gpa >= LAPIC_BASE && gpa < LAPIC_BASE + 0x1000) || (gpa >= IOAPIC_BASE && gpa < IOAPIC_BASE + 0x1000) ||
	    (gpa >= 0xC0000000ULL && gpa < 0x100000000ULL)))
		return -1;
	memset(c, 0, sizeof(c));
	if (fetch(r, c, 15) != 0 || r->instr_len > 15)
		return -1;
	for (;; i++) {
		if (c[i] == 0x66)
			opsz16 = 1;
		else if (c[i] == 0x67)
			asz = 1;
		else if (c[i] == 0xF2 || c[i] == 0xF3 || c[i] == 0xF0 || c[i] == 0x2E || c[i] == 0x36 || c[i] == 0x3E ||
		    c[i] == 0x26 || c[i] == 0x64 || c[i] == 0x65)
			;
		else
			break;
	}
	if ((c[i] & 0xF0) == 0x40)
		rex = c[i++];
	op = c[i++];
	dsz = (rex & 8) ? 8 : opsz16 ? 2 : 4;
	if (op == 0x0F) {						/* MOVZX / MOVSX */
		uint8_t o2 = c[i++];

		if (o2 != 0xB6 && o2 != 0xB7 && o2 != 0xBE && o2 != 0xBF)
			goto unsupported;
		size = (o2 & 1) ? 2 : 1;
		sign = o2 >= 0xBE;
		ext = 1;
		modrm = c[i];
		reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
	} else if (op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B) {
		size = (op & 1) ? dsz : 1;
		write = op < 0x8A;
		modrm = c[i];
		reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
	} else if (op >= 0xA0 && op <= 0xA3) {				/* MOV AL/AX/EAX, moffs and back: the address is in the instruction */
		size = (op & 1) ? dsz : 1;
		write = op >= 0xA2;
		reg = 0;
		modrm = 0;
		moffs = 1;
	} else if (op == 0xC6 || op == 0xC7) {
		size = op == 0xC6 ? 1 : dsz;
		immsz = size == 1 ? 1 : size == 2 ? 2 : 4;
		write = 1;
		modrm = c[i];
		if (((modrm >> 3) & 7) != 0)
			goto unsupported;
		reg = 0;
	} else {
		goto unsupported;
	}
	if (r->instr_len)
		len = r->instr_len;
	else if (!code64 && !code32)
		goto unsupported;				/* 16-bit code: its ModRM forms are another table, and no firmware does MMIO from it here */
	else if (moffs)
		len = i + (code64 ? (asz ? 4 : 8) : (asz ? 2 : 4));
	else if (code32 && asz)
		goto unsupported;				/* 16-bit addressing from 32-bit code */
	else
		len = modrm_insn_len(c, i, immsz);
	if (len == 0 || len > 15)
		goto unsupported;
	memset(next, 0, sizeof(*next));
	if (write) {
		if (op == 0xC6 || op == 0xC7) {				/* the immediate is the last bytes of the instruction */
			unsigned isz = size == 1 ? 1 : size == 2 ? 2 : 4;
			uint64_t imm = 0;

			for (unsigned k = 0; k < isz; k++)
				imm |= (uint64_t)c[len - isz + k] << (8 * k);
			if (size == 8 && (imm & 0x80000000ULL))
				imm |= 0xFFFFFFFF00000000ULL;
			v = imm;
		} else {
			v = getreg(r, reg, size, rex);
		}
		if (size == 8 && !(gpa >= HPET_BASE && gpa < HPET_BASE + 0x400)) {		/* a qword to a device that takes dwords: low then high */
			dev_write(gpa, 4, v & 0xFFFFFFFFu);
			dev_write(gpa + 4, 4, v >> 32);
		} else {
			dev_write(gpa, size, v);					/* the HPET has 64-bit registers: Linux reads and writes them with one MOV */
		}
	} else {
		if (size == 8 && !(gpa >= HPET_BASE && gpa < HPET_BASE + 0x400))
			v = dev_read(gpa, 4) | (uint64_t)dev_read(gpa + 4, 4) << 32;
		else
			v = dev_read(gpa, size);
		if (ext) {
			if (sign)
				v = size == 1 ? (uint64_t)(int64_t)(int8_t)v : (uint64_t)(int64_t)(int16_t)v;
			next->wr_val = putreg(r, reg, dsz, rex, v);
		} else {
			next->wr_val = putreg(r, reg, size, rex, v);
		}
		next->wr_valid = 1;
		next->wr_reg = reg;
	}
	next->rip_adv = len;
	return 0;
unsupported:
	sot_puts("vmm: MMIO instruction not decoded, bytes");
	for (unsigned k = 0; k < 12; k++) {
		sot_puts(" ");
		sot_puthex(c[k]);
	}
	sot_puts(" at gpa ");
	sot_puthex(gpa);
	sot_puts("\n");
	return -1;
}
