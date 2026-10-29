/*
 * vmm_main.c -- a virtual machine monitor in ring 3: it boots a Linux bzImage on the VMX module's vCPU.
 *
 * The kernel's side is the CPU (SOT_OBJ_VM_* in include/sotk/abi.h); this is the machine around it: the guest's RAM (one Frame,
 * mapped into the guest by VM_MAP and into this task by MAP), the boot protocol, and the few devices a Linux kernel needs to get
 * to its init without ACPI, PCI or an APIC: a 16550 UART on COM1, the 8259 PIC, the 8254 PIT, the CMOS clock.  Every other port
 * reads as all ones and ignores writes, as on a bus with nothing on it.
 *
 * It enters the kernel by the 64-bit boot protocol (Documentation/arch/x86/boot.rst): no firmware, already in long mode, an
 * identity map for the first GiB, the zero page in rsi.  The guest ends by asking for a reboot (the keyboard controller's reset).
 */
#include "vmm.h"

#define DEVMEM		SOT_ROOT_DEVMEM_SLOT
#define UT		SOT_ROOT_UNTYPED_SLOT
#define RAM_MIB		128
#define RAM_PAGES	(RAM_MIB * 256)
#define RAM_VA		0x0000008100000000ULL
#define S_ARENA		10
#define S_RAM		11

/* guest-physical layout */
#define GDT_GPA		0x8000
#define PML4_GPA	0x9000
#define PDPT_GPA	0xA000
#define PD_GPA		0xB000
#define BP_GPA		0x10000		/* boot_params, the "zero page" */
#define CMDLINE_GPA	0x20000
#define KERNEL_GPA	0x1000000	/* 16 MiB, the kernel's preferred address */
#define INITRD_GPA	0x4000000	/* 64 MiB: above where the kernel decompresses itself (init_size) */

extern const uint8_t linux_img[], linux_img_end[], initrd_img[], initrd_img_end[];

void *memset(void *d, int c, size_t n) { uint8_t *p = d; while (n--) *p++ = (uint8_t)c; return d; }
void *memcpy(void *d, const void *s, size_t n) { uint8_t *p = d; const uint8_t *q = s; while (n--) *p++ = *q++; return d; }

uint8_t *ram = (uint8_t *)RAM_VA;
uint64_t tsc_hz;

static void
die(const char *why, int64_t v)
{
	sot_puts("vmm: ");
	sot_puts(why);
	sot_puts(" ");
	sot_puthex((uint64_t)v);
	sot_puts("\n");
	sot_exit(1);
}

static int64_t arena(uint64_t dst, uint64_t pages) { return sot_obj(SOT_OBJ_ARENA, UT, pages, dst, 0); }
static int64_t frame(uint64_t arena_slot, uint64_t pages, uint64_t dst) { return sot_obj(SOT_OBJ_RETYPE, arena_slot, SOT_T_FRAME, pages, dst); }

/* ---- the console: COM1's transmitter, line by line ---- */
static char sbuf[120];
static unsigned sn;

static void
serial_flush(void)
{
	if (sn)
		(void)sot_write(sbuf, sn);
	sn = 0;
}

static void
serial_putc(char c)
{
	if (c == '\r')
		return;
	sbuf[sn++] = c;
	if (c == '\n' || sn == sizeof(sbuf))
		serial_flush();
}

/* ---- the 16550 on COM1 (0x3F8): enough for the kernel's early console, its probe and its console driver ---- */
static struct {
	uint8_t ier, lcr, mcr, scr, fcr, dll, dlm, loop_data;
	int thre_pend, loop_ready;
} uart;

/* ---- the 8259 pair: the master is real (IRQ0 timer, IRQ4 COM1); the slave only remembers what the kernel writes ---- */
struct pic {
	uint8_t irr, isr, imr, base, icw, ocw3_isr;
	int ic4;
};
static struct pic pic0, pic1;
static uint8_t line_prev;

static void
pic_line(unsigned irq, int level)
{
	ioapic_irq(irq == 0 ? 2 : irq, level);					/* the same line, on the I/O APIC (the PIT is on pin 2) */
	if (level && !(line_prev & (1u << irq)))
		pic0.irr |= (uint8_t)(1u << irq);			/* edge-triggered */
	if (level)
		line_prev |= (uint8_t)(1u << irq);
	else
		line_prev &= (uint8_t)~(1u << irq);
}

static int
pic_pending(void)
{
	uint8_t req = pic0.irr & (uint8_t)~pic0.imr;

	for (unsigned i = 0; i < 8; i++) {
		if (pic0.isr & (1u << i))
			return -1;					/* an equal or higher priority interrupt is in service */
		if (req & (1u << i))
			return pic0.base + (int)i;
	}
	return -1;
}

static void
pic_taken(int vec)
{
	unsigned irq = (unsigned)(vec - pic0.base);

	pic0.irr &= (uint8_t)~(1u << irq);
	pic0.isr |= (uint8_t)(1u << irq);
}

static void
pic_write(struct pic *p, int a0, uint8_t v)
{
	if (!a0) {
		if (v & 0x10) {						/* ICW1 */
			p->icw = 2;
			p->ic4 = v & 1;
			p->imr = 0;
			p->isr = p->irr = 0;
		} else if (v & 0x08) {					/* OCW3 */
			if ((v & 3) >= 2)
				p->ocw3_isr = v & 1;
		} else if ((v & 0xE0) == 0x20) {			/* non-specific EOI */
			for (unsigned i = 0; i < 8; i++)
				if (p->isr & (1u << i)) {
					p->isr &= (uint8_t)~(1u << i);
					break;
				}
		} else if ((v & 0xE0) == 0x60) {			/* specific EOI */
			p->isr &= (uint8_t)~(1u << (v & 7));
		}
		return;
	}
	if (p->icw == 2) {
		p->base = v & 0xF8;
		p->icw = 3;
	} else if (p->icw == 3) {
		p->icw = p->ic4 ? 4 : 0;
	} else if (p->icw == 4) {
		p->icw = 0;
	} else {
		p->imr = v;
	}
}

/* ---- the 8254 PIT, channel 0 only (the others read as an idle counter) ---- */
#define PIT_HZ	1193182ULL
static struct {
	uint32_t reload;
	int access, mode, hi_next, running;
	uint64_t next_fire, period;
	uint8_t lo;
} pit;

static void
pit_start(uint32_t count)
{
	pit.reload = count ? count : 65536;
	pit.period = (uint64_t)pit.reload * tsc_hz / PIT_HZ;
	pit.next_fire = rdtsc() + pit.period;
	pit.running = 1;
}

static void
pit_poll(void)
{
	uint64_t now;

	if (!pit.running)
		return;
	now = rdtsc();
	if (now < pit.next_fire)
		return;
	pic_line(0, 1);
	pic_line(0, 0);
	if (pit.mode == 2 || pit.mode == 3) {
		pit.next_fire += pit.period;
		if (pit.next_fire < now)				/* far behind: do not fire a burst */
			pit.next_fire = now + pit.period;
	} else {
		pit.running = 0;
	}
}

/* ---- the CMOS clock: a fixed time, BCD, 24 hours ---- */
static uint8_t cmos_idx;

static uint32_t
cmos_read(void)
{
	switch (cmos_idx & 0x7F) {
	case 0: case 2: return 0x00;
	case 4: return 0x12;
	case 6: return 0x05;
	case 7: return 0x29;
	case 8: return 0x10;
	case 9: return 0x26;
	case 0x0A: return 0x26;
	case 0x0B: return 0x02;
	case 0x0D: return 0x80;
	case 0x32: return 0x20;
	}
	return 0;
}

static int guest_done;
static uint32_t inj_hist[256];

static uint32_t
io_in(uint32_t port, uint32_t size)
{
	uint32_t ones = size == 1 ? 0xFF : size == 2 ? 0xFFFF : 0xFFFFFFFFu;

	if (port >= 0x3F8 && port <= 0x3FF) {
		switch (port - 0x3F8) {
		case 0:
			if (uart.lcr & 0x80)
				return uart.dll;
			if (uart.loop_ready) {
				uart.loop_ready = 0;
				return uart.loop_data;
			}
			return 0;
		case 1: return (uart.lcr & 0x80) ? uart.dlm : uart.ier;
		case 2: {
			uint32_t iir = (uart.fcr & 1) ? 0xC0 : 0;

			if (uart.thre_pend && (uart.ier & 2)) {
				uart.thre_pend = 0;
				pic_line(4, 0);
				return iir | 0x02;
			}
			return iir | 0x01;
		}
		case 3: return uart.lcr;
		case 4: return uart.mcr;
		case 5: return 0x60 | (uart.loop_ready ? 1 : 0);
		case 6:
			if (uart.mcr & 0x10)
				return ((uart.mcr & 2) << 3) | ((uart.mcr & 1) << 5) | ((uart.mcr & 4) << 4) | ((uart.mcr & 8) << 4);
			return 0xB0;
		case 7: return uart.scr;
		}
	}
	if (port >= 0x20 && port <= 0x21)
		return port == 0x20 ? (pic0.ocw3_isr ? pic0.isr : pic0.irr) : pic0.imr;
	if (port >= 0xA0 && port <= 0xA1)
		return port == 0xA0 ? 0 : pic1.imr;
	if (port == 0x71)
		return cmos_read();
	if (port == 0x40) {
		uint64_t left = pit.running ? (pit.next_fire - rdtsc()) * PIT_HZ / tsc_hz : 0;

		return (uint32_t)left & 0xFF;
	}
	if (port == 0x61)
		return (uint32_t)(rdtsc() >> 14) & 0x20;			/* the refresh toggle some probes watch */
	return ones;
}

static void
io_out(uint32_t port, uint32_t size, uint32_t v)
{
	(void)size;
	if (port >= 0x3F8 && port <= 0x3FF) {
		switch (port - 0x3F8) {
		case 0:
			if (uart.lcr & 0x80) {
				uart.dll = (uint8_t)v;
			} else if (uart.mcr & 0x10) {
				uart.loop_data = (uint8_t)v;
				uart.loop_ready = 1;
			} else {
				serial_putc((char)v);
				uart.thre_pend = 1;
			}
			break;
		case 1:
			if (uart.lcr & 0x80) {
				uart.dlm = (uint8_t)v;
			} else {
				uart.ier = v & 0x0F;
				if (uart.ier & 2)
					uart.thre_pend = 1;				/* the holding register is empty: the interrupt is immediate */
			}
			break;
		case 2: uart.fcr = (uint8_t)v; break;
		case 3: uart.lcr = (uint8_t)v; break;
		case 4: uart.mcr = (uint8_t)v; break;
		case 7: uart.scr = (uint8_t)v; break;
		}
		pic_line(4, uart.thre_pend && (uart.ier & 2));
		return;
	}
	if (port == 0x20 || port == 0x21)
		pic_write(&pic0, port == 0x21, (uint8_t)v);
	else if (port == 0xA0 || port == 0xA1)
		pic_write(&pic1, port == 0xA1, (uint8_t)v);
	else if (port == 0x70)
		cmos_idx = (uint8_t)v;
	else if (port == 0x43) {
		int ch = (int)(v >> 6) & 3;

		if (ch == 0) {
			pit.access = (int)(v >> 4) & 3;
			pit.mode = (int)(v >> 1) & 7;
			pit.hi_next = 0;
			if (pit.mode >= 6)
				pit.mode -= 4;
		}
	} else if (port == 0x40) {
		if (pit.access == 1) {
			pit_start(v & 0xFF);
		} else if (pit.access == 2) {
			pit_start((v & 0xFF) << 8);
		} else if (pit.access == 3) {
			if (!pit.hi_next) {
				pit.lo = (uint8_t)v;
				pit.hi_next = 1;
			} else {
				pit.hi_next = 0;
				pit_start(pit.lo | ((v & 0xFF) << 8));
			}
		}
	} else if (port == 0x64 && (v & 0xFF) == 0xFE) {
		guest_done = 1;								/* the keyboard controller's CPU reset pulse: the guest rebooted */
	} else if (port == 0xCF9 && (v & 4)) {
		guest_done = 1;
	}
}

/* ---- loading Linux ---- */
static void
put64(uint64_t gpa, uint64_t v)
{
	*(volatile uint64_t *)(ram + gpa) = v;
}

static void
load_linux(struct sot_vm_state *s)
{
	const uint8_t *img = linux_img;
	uint64_t img_len = (uint64_t)(linux_img_end - linux_img), setup = (img[0x1F1] ? img[0x1F1] : 4) + 1;
	uint64_t kern_len = img_len - setup * 512, hdr_len = 0x202u + img[0x201] - 0x1F1u;
	uint64_t rd_len = (uint64_t)(initrd_img_end - initrd_img);
	uint8_t *bp = ram + BP_GPA;
	static const char cmdline[] = "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 rdinit=/init pci=off "
	    "nokaslr tsc=reliable mitigations=off loglevel=7 panic=-1 reboot=k";

	if (img[0x202] != 'H' || img[0x203] != 'd' || img[0x204] != 'r' || img[0x205] != 'S')
		die("not a bzImage", 0);
	if (!(img[0x236] & 1))
		die("the kernel has no 64-bit entry point", img[0x236]);
	if (KERNEL_GPA + kern_len > INITRD_GPA || INITRD_GPA + rd_len > (uint64_t)RAM_MIB << 20)
		die("the images do not fit the guest RAM", kern_len);
	memcpy(ram + KERNEL_GPA, img + setup * 512, kern_len);
	memcpy(ram + INITRD_GPA, initrd_img, rd_len);
	memcpy(ram + CMDLINE_GPA, cmdline, sizeof(cmdline));

	memset(bp, 0, 4096);
	memcpy(bp + 0x1F1, img + 0x1F1, hdr_len);
	bp[0x210] = 0xFF;								/* type_of_loader: unregistered */
	bp[0x211] |= 0x80;								/* CAN_USE_HEAP */
	*(uint16_t *)(bp + 0x224) = 0xFE00;						/* heap_end_ptr */
	*(uint32_t *)(bp + 0x228) = CMDLINE_GPA;
	*(uint64_t *)(bp + 0x70) = acpi_build();					/* acpi_rsdp_addr */
	*(uint32_t *)(bp + 0x218) = INITRD_GPA;
	*(uint32_t *)(bp + 0x21C) = (uint32_t)rd_len;
	*(uint16_t *)(bp + 0x1FA) = 0xFFFF;						/* vid_mode: normal */
	bp[0x1E8] = 2;									/* e820_entries */
	{
		uint8_t *e = bp + 0x2D0;

		*(uint64_t *)(e + 0) = 0;			*(uint64_t *)(e + 8) = 0x9F000;			*(uint32_t *)(e + 16) = 1;
		*(uint64_t *)(e + 20) = 0x100000;		*(uint64_t *)(e + 28) = ((uint64_t)RAM_MIB << 20) - 0x100000;
		*(uint32_t *)(e + 36) = 1;
	}

	put64(GDT_GPA + 0x10, 0x00AF9A000000FFFFULL);					/* __BOOT_CS: 64-bit code */
	put64(GDT_GPA + 0x18, 0x00CF92000000FFFFULL);					/* __BOOT_DS */
	put64(PML4_GPA, PDPT_GPA | 3);
	put64(PDPT_GPA, PD_GPA | 3);
	for (uint64_t i = 0; i < 512; i++)							/* the first GiB, identity, 2 MiB pages */
		put64(PD_GPA + i * 8, (i << 21) | 0x83);

	memset(s, 0, sizeof(*s));
	s->rip = KERNEL_GPA + 0x200;
	s->gpr[6] = BP_GPA;									/* rsi */
	s->rflags = 2;
	s->cr0 = 0x80000033;									/* PG NE ET MP PE */
	s->cr3 = PML4_GPA;
	s->cr4 = 0x20;										/* PAE */
	s->efer = 0x500;									/* LME LMA */
	s->cs = (struct sot_vm_seg){ .base = 0, .limit = 0xFFFFFFFF, .ar = 0xA09B, .sel = 0x10 };
	s->ds = s->es = s->ss = s->fs = s->gs = (struct sot_vm_seg){ .base = 0, .limit = 0xFFFFFFFF, .ar = 0xC093, .sel = 0x18 };
	s->ldtr = (struct sot_vm_seg){ .ar = 0x10000 };
	s->tr = (struct sot_vm_seg){ .base = 0, .limit = 0x67, .ar = 0x8B, .sel = 0x20 };
	s->gdtr_base = GDT_GPA;
	s->gdtr_limit = 0x27;
}

static void
dump_state(void)
{
	struct sot_vm_state s;

	if (sot_obj(SOT_OBJ_VM_GET, DEVMEM, (uint64_t)&s, 0, 0) != 0)
		return;
	sot_puts("vmm: guest rip "); sot_puthex(s.rip);
	sot_puts(" rsp "); sot_puthex(s.gpr[4]);
	sot_puts(" rflags "); sot_puthex(s.rflags);
	sot_puts("\nvmm: cr0 "); sot_puthex(s.cr0);
	sot_puts(" cr3 "); sot_puthex(s.cr3);
	sot_puts(" cr4 "); sot_puthex(s.cr4);
	sot_puts(" efer "); sot_puthex(s.efer);
	sot_puts("\nvmm: rax "); sot_puthex(s.gpr[0]);
	sot_puts(" rcx "); sot_puthex(s.gpr[1]);
	sot_puts(" rdx "); sot_puthex(s.gpr[2]);
	sot_puts("\n");
}

void
_start_c(const struct sot_bootinfo *bi)
{
	struct sot_vm_state st;
	struct sot_vm_run run;
	int inflight = -1, src_apic = 0;
	struct sot_vm_run mmio_next;
	int mmio_pending = 0;
	uint64_t t0, exits_user = 0, exits_cpu = 0, io_value = 0;
	int io_done = 0;
	int64_t r;

	if (bi->magic != SOT_BOOTINFO_MAGIC)
		die("bad boot info", 0);
	tsc_hz = bi->tsc_hz;
	sot_puts("vmm: a Linux guest on the VMX module; TSC ");
	sot_puthex(tsc_hz);
	sot_puts(" Hz\n");

	if ((r = arena(S_ARENA, RAM_PAGES + 16)) <= 0)
		die("arena for the guest RAM", r);
	if ((r = frame(S_ARENA, RAM_PAGES, S_RAM)) != 0)
		die("frame for the guest RAM", r);
	if ((r = sot_obj(SOT_OBJ_MAP, S_RAM, RAM_VA, SOT_R | SOT_W, SOT_CNODE_SELF)) != 0)
		die("mapping the guest RAM here", r);
	if ((r = sot_obj(SOT_OBJ_VM_MAP, DEVMEM, S_RAM, 0, 0)) != 0)
		die("mapping the guest RAM into the guest (no VMX?)", r);
	apic_init();
	load_linux(&st);
	sot_puts("vmm: kernel and initramfs loaded; entering the guest\n");
	if ((r = sot_obj(SOT_OBJ_VM_SET, DEVMEM, (uint64_t)&st, 0, 0)) != 0)
		die("setting the vCPU state", r);

	t0 = rdtsc();
	for (uint64_t iter = 0; !guest_done; iter++) {
		pit_poll();
		apic_poll();
		if (inflight < 0) {
			src_apic = apic_active();
			inflight = src_apic ? apic_pending() : pic_pending();
		}
		memset(&run, 0, sizeof(run));
		if (mmio_pending) {
			run.wr_valid = mmio_next.wr_valid;
			run.wr_reg = mmio_next.wr_reg;
			run.wr_val = mmio_next.wr_val;
			run.rip_adv = mmio_next.rip_adv;
			mmio_pending = 0;
		}
		run.inject = inflight;
		run.deadline = apic_deadline();
		if (pit.running && (run.deadline == 0 || pit.next_fire < run.deadline))
			run.deadline = pit.next_fire;
		run.io_done = (uint32_t)io_done;
		run.io_value = io_value;
		io_done = 0;
		if ((r = sot_obj(SOT_OBJ_VM_RUN, DEVMEM, (uint64_t)&run, 0, 0)) != 0)
			die("VM_RUN", r);
		exits_cpu += run.exits_cpu;
		if (run.injected && inflight >= 0) {
			inj_hist[inflight & 255]++;
			if (src_apic)
				apic_taken(inflight);
			else
				pic_taken(inflight);
			inflight = -1;
		}
		switch (run.reason) {
		case SOT_VMEXIT_IO:
			exits_user++;
			if (run.io_in) {
				io_value = io_in(run.io_port, run.io_size);
			} else {
				io_out(run.io_port, run.io_size, (uint32_t)run.io_value);
				io_value = 0;
			}
			io_done = 1;
			break;
		case SOT_VMEXIT_HLT:
			serial_flush();
			while (!guest_done && inflight < 0 && (apic_active() ? apic_pending() : pic_pending()) < 0) {
				pit_poll();
				apic_poll();
				if (rdtsc() - t0 > tsc_hz * 120)
					die("the guest has been idle too long", 0);
			}
			break;
		case SOT_VMEXIT_INTR:
			break;
		case SOT_VMEXIT_EPT:
			if (mmio_exit(&run, &mmio_next) == 0) {
				mmio_pending = 1;
				exits_user++;
				break;
			}
			serial_flush();
			sot_puts("vmm: the guest touched an unmapped address "); sot_puthex(run.gpa);
			sot_puts(" (qualification "); sot_puthex(run.qual); sot_puts(")\n");
			dump_state();
			sot_exit(2);
		case SOT_VMEXIT_SHUTDOWN:
			serial_flush();
			sot_puts("vmm: the guest triple-faulted\n");
			dump_state();
			sot_exit(2);
		default:
			serial_flush();
			sot_puts("vmm: the VMX module gave up, reason "); sot_puthex(run.reason);
			sot_puts(" qualification "); sot_puthex(run.qual); sot_puts("\n");
			dump_state();
			sot_exit(2);
		}
		if (rdtsc() - t0 > tsc_hz * 120)
			die("the guest did not finish in 120 s", iter);
	}
	serial_flush();
	for (unsigned v = 0; v < 256; v++)
		if (inj_hist[v]) {
			sot_puts("vmm: vector "); sot_puthex(v); sot_puts(" injected "); sot_puthex(inj_hist[v]); sot_puts(" times\n");
		}
	{ extern uint32_t st_fire, st_eoi, st_poll; sot_puts("vmm: lapic timer fired "); sot_puthex(st_fire); sot_puts(" eoi "); sot_puthex(st_eoi); sot_puts(" polls "); sot_puthex(st_poll); sot_puts("\n"); }
	sot_puts("vmm: the guest asked for a reset: done. I/O exits served here ");
	sot_puthex(exits_user);
	sot_puts(", CPU exits served by the kernel ");
	sot_puthex(exits_cpu);
	sot_puts("\n");
	sot_exit(0);
}
