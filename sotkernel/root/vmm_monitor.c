/*
 * vmm_monitor.c -- a virtual machine monitor in ring 3: it boots a Linux bzImage on the VMX module's vCPU.
 *
 * The kernel's side is the CPU (SOT_OBJ_VM_* in include/sotk/abi.h); this is the machine around it: the guest's RAM (one Frame,
 * mapped into the guest by VM_MAP and into this task by MAP), the boot protocol, and the few devices a Linux kernel needs to get
 * to its init without ACPI, PCI or an APIC: a 16550 UART on COM1, the 8259 PIC, the 8254 PIT, the CMOS clock.  Every other port
 * reads as all ones and ignores writes, as on a bus with nothing on it.
 *
 * It enters the kernel by the 64-bit boot protocol (Documentation/arch/x86/boot.rst): no firmware, already in long mode, an
 * identity map for the first GiB, the zero page in rsi.  The guest ends by asking for a reboot (the keyboard controller's reset).
 *
 * The monitor is not a root task and holds no image of a guest: what it works with it is given (struct vmm_boot in vmm.h -- the
 * capability the VM is asked through, the Frames for the guest's memory, where the guest's images are), and vmm_run() is its only
 * way in.  The one who gives it today is vmm_main.c, a root task with the images in its own binary; tools/build_vmm.sh links the
 * monitor on its own first, and a monitor that names anything of that root task does not build.  What still reaches past the
 * struct is the test host's disk (vmm_blk.c: the root task's I/O ports and its Untyped), which is a device of the host and goes
 * with step V6 of docs/vm-integration-design.md.
 */
#include "vmm.h"
#include "vmm_gpa.h"
#include "vmm_vmi.h"
#include "vmm_net.h"
#ifdef VMM_HOOKBIOS
#include "vmm_winsym.h"
#include "winsym/winsym_tables.h"
#endif

#define RAM_MIB		RAM_MIB_
#define RAM_VA		0x0000008100000000ULL

/* guest-physical layout */
#define GDT_GPA		0x8000
#define PML4_GPA	0x9000
#define PDPT_GPA	0xA000
#define PD_GPA		0xB000
#define BP_GPA		0x10000		/* boot_params, the "zero page" */
#define CMDLINE_GPA	0x20000
#define KERNEL_GPA	0x1000000	/* 16 MiB, the kernel's preferred address */
#define INITRD_GPA	0x4000000	/* 64 MiB: above where the kernel decompresses itself (init_size) */

static struct vmm_boot given;		/* what vmm_run() was handed */
#define VM		given.vm		/* the capability every SOT_OBJ_VM_* call is made with */
#ifdef MUT_MONITOR_NAMES_BLOB		/* a monitor that reaches for the root task's embedded image instead of what it was given: it must not build (tools/build_vmm.sh) */
extern const uint8_t linux_img[];
#endif

uint8_t *ram;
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

/* ---- the console: COM1's transmitter, line by line ---- */
#if defined(VMM_MODE_BIOS) || defined(VMM_INTERACTIVE)
#define GUEST_SECS 3600		/* an installer, or a shell, is run by hand: no short leash */
#else
#define GUEST_SECS 120
#endif
#if defined(VMM_INTERACTIVE)
#define HB_SECS 86400		/* a shell on the console: the monitor's own lines would land in the middle of it */
#elif defined(VMM_MODE_BIOS)
#define HB_SECS 3		/* a line every half minute is enough to see that the guest moves */
#else
#define HB_SECS 3
#endif
static char sbuf[120];
static unsigned sn;

static void
serial_flush(void)
{
	if (sn)
		(void)sot_write(sbuf, sn);
	sn = 0;
}

void vmm_console_putc(char c);

static void
serial_putc(char c)
{
	if (c == '\r')
		return;
	sbuf[sn++] = c;
	if (c == '\n' || sn == sizeof(sbuf))
		serial_flush();
}

int guest_done, guest_off;

#ifdef VMM_TEST_ACPI
/* A firmware with no disk has done all it does when it says so ("No bootable device", "No bootable option"): look at the tables it left,
 * and end.  Where it says so depends on how it was built: on COM1 when that is its screen (OVMF, a 256 KiB SeaBIOS), and on the debug port
 * alone when it has no screen (Fedora's 128 KiB SeaBIOS).  One that uses both writes them letter by letter, so each port has its own place
 * in the phrase. */
enum fw_port { FW_COM1, FW_DEBUG };
static int fw_idle;			/* it said so, and the run was ended there (tools/qemu_test.sh) */

static void
fw_says(enum fw_port port, char c)
{
	static const char want[] = "No bootable ";
	static unsigned at[2];

	at[port] = c == want[at[port]] ? at[port] + 1 : c == want[0];
	if (want[at[port]])
		return;
	at[port] = 0;
	if (fw_idle)
		return;
	serial_flush();
	sot_puts("\nvmm: the firmware found nothing to boot; the tables it left:\n");
	acpi_firmware_check();
	smbios_firmware_check();
	fw_idle = guest_done = 1;
}
#endif

/* The BIOS debug port, 0x402. */
void
vmm_console_putc(char c)
{
#ifdef VMM_TEST_ACPI
	fw_says(FW_DEBUG, c);
#endif
	serial_putc(c);
}

/* What the GUEST writes on its console.  On a real machine the only output is the screen, which is slow and has no scrolling (a full
 * page is cleared): with VMM_RESULTS_PAGE only the lines of the guest's init ("init: ...") are shown, they are kept, and at the end
 * they are printed again on a clean page and the monitor stays there, so that the kernel's closing lines do not push them out
 * (tools/make_baremetal_iso.sh, docs/baremetal.md). */
#ifdef VMM_RESULTS_PAGE
static char res_saved[2048], res_line[200];
static unsigned res_n, res_ln;

static int
res_has(const char *w)
{
	for (unsigned i = 0; i < res_ln; i++) {
		unsigned k = 0;

		while (w[k] && i + k < res_ln && res_line[i + k] == w[k])
			k++;
		if (!w[k])
			return 1;
	}
	return 0;
}

static void
guest_putc(char c)
{
	if (c == '\r')
		return;
	if (c != '\n') {
		if (res_ln < sizeof(res_line) - 1)
			res_line[res_ln++] = c;
		return;
	}
	for (unsigned i = 2; i + 6 <= res_ln; i++)		/* "] init: ": a line init wrote through /dev/kmsg, not a kernel line that happens to end in "init: " */
		if (res_line[i - 2] == ']' && res_line[i - 1] == ' ' && res_line[i] == 'i' && res_line[i + 1] == 'n' && res_line[i + 2] == 'i' && res_line[i + 3] == 't' &&
		    res_line[i + 4] == ':' && res_line[i + 5] == ' ') {
			int keep = res_has("rdtsc") || res_has("hypervisor");

#ifdef MUT_RESULTS_KEEP_ALL
			keep = 1;
#endif	/* the last page is short: the kernel's ~21 closing lines follow it, and a screen has 33 rows or more */

			for (unsigned k = i; k < res_ln; k++) {
				serial_putc(res_line[k]);
				if (keep && res_n < sizeof(res_saved) - 1)
					res_saved[res_n++] = res_line[k];
			}
			serial_putc('\n');
			if (keep && res_n < sizeof(res_saved))
				res_saved[res_n++] = '\n';
			break;
		}
	res_ln = 0;
}

static void
results_page(void)
{
	serial_flush();
	sot_puts("\f--- sotHyper: what the Linux guest's init measured in this boot ---\n");
	for (unsigned i = 0; i < res_n; i += 100)
		(void)sot_write(res_saved + i, res_n - i < 100 ? res_n - i : 100);
	sot_puts("--- end. The machine stays here: photograph this page, then power off. ---\n");
	for (;;)						/* not an exit: the kernel prints its closing lines under this and halts */
		__asm__ volatile("pause");
}
#else
#define guest_putc serial_putc
#endif

/* ---- the 16550 on COM1 (0x3F8): enough for the kernel's early console, its probe and its console driver ---- */
static struct {
	uint8_t ier, lcr, mcr, scr, fcr, dll, dlm, loop_data;
	int thre_pend, loop_ready;
	uint8_t rx[16];
	unsigned rx_head, rx_tail;
} uart;

static void pic_line(unsigned irq, int level);

/* a byte arrives on COM1's receiver (the guest's "keyboard", through the serial console) */
/* the firmware's ROM at the top of the 4 GiB is guest memory the instruction decoder and the string-I/O path must be able to read too */
uint8_t *rom_ptr;
uint64_t rom_gpa, rom_len;

/* Every device's way from an address the guest gave to a pointer.  The check is in vmm_gpa.h because it must not form gpa + n: the
 * guest chooses both, and the sum wraps. */
uint8_t *
gpa_ptr(uint64_t gpa, uint64_t n)
{
	return gpa_lookup(gpa, n, ram, RAM_BYTES_, rom_ptr, rom_gpa, rom_len);
}

uint32_t u_in[8], u_out[8], u_irq4, u_iir[4];

static void
uart_rx_push(uint8_t b)
{
	uart.rx[uart.rx_tail++ & 15] = b;
	if (uart.ier & 1)
		pic_line(4, 1);
}

#include "vmm_pic.h"

void
kbd_irq(int level)
{
	pic_line(1, level);
}

uint64_t guest_ram_bytes;
uint64_t guest_fw_bytes;
static uint32_t inj_hist[256];
static uint32_t port_hist[65536];
#define PROF_N 64
static struct { uint32_t key, n; } prof[PROF_N];

static void
prof_add(uint32_t key)
{
	unsigned i = (key * 2654435761u >> 26) % PROF_N;

	for (unsigned k = 0; k < PROF_N; k++, i = (i + 1) % PROF_N)
		if (prof[i].n == 0 || prof[i].key == key) {
			prof[i].key = key;
			prof[i].n++;
			return;
		}
}

uint32_t port_hits[2][65536];
extern uint64_t pio_rip;

#ifdef VMM_TEST_PROT
/* A test's window onto SOT_OBJ_VM_PROT, for guest/init.c and NOT in any monitor a real guest runs under (three ports that answer are a
 * hypervisor a guest can find): the guest names one of its own page frames and how to protect it, touches it, and reads back what the
 * monitor saw.  v[]: 0 a magic number, 1 permission exits so far, 2/3 the last one's rip, 4 its frame number, 5 its access bits,
 * 6 what the last SOT_OBJ_VM_PROT answered, 7/8 its guest-linear address, 9 whether the CPU gave one.
 *
 * And onto single-step, the way an introspecting monitor uses the two together: port 0x5EC names a frame to TRACE.  It loses execute;
 * each fetch from it is noted (v[10] fetches, v[11]/v[12] a bit for each of the 64 bytes from offset 0x200 whose instruction ran), the
 * page gets execute back for ONE instruction (`step`, v[13] steps), and loses it again.  0xFFFFFFFF ends the trace. */
static struct { uint32_t idx, v[15]; uint64_t trace; int tracing, step; } pt = { 0, { 0x534F5450 }, 0, 0, 0 };	/* v[14]: see the permission exit */
#endif

static uint32_t
io_in(uint32_t port, uint32_t size)
{
#ifdef VMM_TEST_PROT
	if (port == 0x5E8 && size == 4)
		return pt.v[pt.idx % 15];
#endif
	port_hits[0][port & 0xFFFF]++;
	uint32_t ones = size == 1 ? 0xFF : size == 2 ? 0xFFFF : 0xFFFFFFFFu, hv;

	if (ide_io_in(port, size, &hv) || pc_io_in(port, size, &hv))
		return hv;

	if (port >= 0x3F8 && port <= 0x3FF) {
		u_in[port - 0x3F8]++;
		switch (port - 0x3F8) {
		case 0:
			if (uart.lcr & 0x80)
				return uart.dll;
			if (uart.loop_ready) {
				uart.loop_ready = 0;
				return uart.loop_data;
			}
			if (uart.rx_head != uart.rx_tail) {
				uint8_t b = uart.rx[uart.rx_head++ & 15];

				if (uart.rx_head == uart.rx_tail)
					pic_line(4, uart.thre_pend && (uart.ier & 2));
				return b;
			}
			return 0;
		case 1: return (uart.lcr & 0x80) ? uart.dlm : uart.ier;
		case 2: {
			uint32_t iir = (uart.fcr & 1) ? 0xC0 : 0;

			u_iir[(uart.rx_head != uart.rx_tail && (uart.ier & 1)) ? 1 : (uart.thre_pend && (uart.ier & 2)) ? 2 : 0]++;

			if (uart.rx_head != uart.rx_tail && (uart.ier & 1))
				return iir | 0x04;						/* received data available */
			if (uart.thre_pend && (uart.ier & 2)) {
				uart.thre_pend = 0;
				pic_line(4, 0);
				return iir | 0x02;
			}
			return iir | 0x01;
		}
		case 3: return uart.lcr;
		case 4: return uart.mcr;
		case 5: return 0x60 | ((uart.loop_ready || uart.rx_head != uart.rx_tail) ? 1 : 0);
		case 6:
			if (uart.mcr & 0x10)
				return ((uart.mcr & 2) << 3) | ((uart.mcr & 1) << 5) | ((uart.mcr & 4) << 4) | ((uart.mcr & 8) << 4);
			return 0xB0;
		case 7: return uart.scr;
		}
	}
	if ((port >= 0x20 && port <= 0x21) || (port >= 0xA0 && port <= 0xA1))
		return pic_read(port);
	if (port == 0x40)
		return pit_read();
	return ones;
}

static void
io_out(uint32_t port, uint32_t size, uint32_t v)
{
#ifdef VMM_TEST_PROT
	if (size == 4 && (port == 0x5E0 || port == 0x5E4)) {		/* the page with this frame number: no-execute (0x5E0) or read-only (0x5E4) */
		pt.v[6] = (uint32_t)sot_obj(SOT_OBJ_VM_PROT, VM, (uint64_t)v << 12, 4096, port == 0x5E0 ? SOT_R | SOT_W : SOT_R | SOT_X);
		return;
	}
	if (size == 4 && port == 0x5E8) {
		pt.idx = v;
		return;
	}
	if (size == 4 && port == 0x5EC) {
		if (pt.tracing)
			(void)sot_obj(SOT_OBJ_VM_PROT, VM, pt.trace, 4096, SOT_R | SOT_W | SOT_X);
		pt.tracing = v != 0xFFFFFFFFu;
		pt.trace = (uint64_t)v << 12;
		if (pt.tracing)
			pt.v[6] = (uint32_t)sot_obj(SOT_OBJ_VM_PROT, VM, pt.trace, 4096, SOT_R | SOT_W);
		return;
	}
#endif
	port_hits[1][port & 0xFFFF]++;
	if (ide_io_out(port, size, v) || pc_io_out(port, size, v))
		return;
	if (port >= 0x3F8 && port <= 0x3FF) {
		u_out[port - 0x3F8]++;
		switch (port - 0x3F8) {
		case 0:
			if (uart.lcr & 0x80) {
				uart.dll = (uint8_t)v;
			} else if (uart.mcr & 0x10) {
				uart.loop_data = (uint8_t)v;
				uart.loop_ready = 1;
			} else {
#ifdef VMM_TEST_ACPI
				fw_says(FW_COM1, (char)v);
#endif
				guest_putc((char)v);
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
	else if (port == 0x43) {
		int ch = (int)(v >> 6) & 3;

		if (ch == 2)
			pit2_ctl((uint8_t)v);
		if (ch == 0)
			pit_ctl((uint8_t)v);
	} else if (port == 0x40) {
		pit_data(v);
	} else if (port == 0xCF9 && (v & 4)) {
		guest_done = 1;
	}
}

/* ---- loading Linux ---- */
#ifndef VMM_MODE_BIOS
static void
put64(uint64_t gpa, uint64_t v)
{
	*(volatile uint64_t *)(ram + gpa) = v;
}

static void
load_linux(struct sot_vm_state *s)
{
#ifdef MUT_MONITOR_NAMES_BLOB
	const uint8_t *img = linux_img;
#else
	const uint8_t *img = given.kernel;
#endif
	uint64_t img_len = given.kernel_len, setup = (img[0x1F1] ? img[0x1F1] : 4) + 1;
	uint64_t kern_len = img_len - setup * 512, hdr_len = 0x202u + img[0x201] - 0x1F1u;
	uint64_t rd_len = given.initrd_len;
	uint8_t *bp = ram + BP_GPA;
	static const char cmdline[] = "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 rdinit=/init pci=off "
	    "nokaslr tsc=reliable mitigations=off loglevel=7 panic=-1 reboot=k printk.devkmsg=on";	/* devkmsg=on: init reports through /dev/kmsg, which the kernel otherwise cuts at ten lines in five seconds */

	if (img[0x202] != 'H' || img[0x203] != 'd' || img[0x204] != 'r' || img[0x205] != 'S')
		die("not a bzImage", 0);
	if (!(img[0x236] & 1))
		die("the kernel has no 64-bit entry point", img[0x236]);
	if (KERNEL_GPA + kern_len > INITRD_GPA || INITRD_GPA + rd_len > (uint64_t)RAM_MIB << 20)
		die("the images do not fit the guest RAM", kern_len);
	memcpy(ram + KERNEL_GPA, img + setup * 512, kern_len);
	memcpy(ram + INITRD_GPA, given.initrd, rd_len);
	memcpy(ram + CMDLINE_GPA, cmdline, sizeof(cmdline));

	memset(bp, 0, 4096);
	memcpy(bp + 0x1F1, img + 0x1F1, hdr_len);
	bp[0x210] = 0xFF;								/* type_of_loader: unregistered */
	bp[0x211] |= 0x80;								/* CAN_USE_HEAP */
	*(uint16_t *)(bp + 0x224) = 0xFE00;						/* heap_end_ptr */
	*(uint32_t *)(bp + 0x228) = CMDLINE_GPA;
	*(uint64_t *)(bp + 0x70) = acpi_build();					/* acpi_rsdp_addr */
	smbios_place();									/* and the machine's identity where Linux scans for it */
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
#endif

#ifdef VMM_MODE_BIOS
#define ROM_VA		0x0000008300000000ULL

/* SeaBIOS as the firmware: its image is the ROM at the top of the 4 GiB (where the CPU starts), and its copy in the legacy window
 * at 0xE0000, which the chipset shadows over RAM; the CPU starts as after a reset, in real mode at F000:FFF0. */
static void
load_bios(struct sot_vm_state *s)
{
	uint64_t len = given.firmware_len, pages = VMM_ROM_PAGES(len);
	int64_t r;

	if (len == 0 || len > VMM_ROM_MAX)
		die("no BIOS image", (int64_t)len);
	if ((r = sot_obj(SOT_OBJ_MAP, given.rom_frame, ROM_VA, SOT_R | SOT_W, SOT_CNODE_SELF)) != 0)
		die("the ROM frame", r);
	memcpy((void *)ROM_VA, given.firmware, len);
	rom_ptr = (uint8_t *)ROM_VA; rom_gpa = 0x100000000ULL - pages * 4096; rom_len = pages * 4096;
	if ((r = sot_obj(SOT_OBJ_VM_MAP, VM, given.rom_frame, 0x100000000ULL - pages * 4096, 0)) != 0)
		die("mapping the ROM into the guest", r);
	if (len <= 0x40000)
		memcpy(ram + 0x100000 - len, given.firmware, len);		/* SeaBIOS also lives in the shadowed legacy window; UEFI firmware does not */

	memset(s, 0, sizeof(*s));
	s->gpr[2] = 0x663;								/* rdx: the CPU signature after a reset */
	s->rip = 0xFFF0;
	s->rflags = 2;
	s->cr0 = 0x60000010;								/* ET, and the caches off, as at reset */
	s->cs = (struct sot_vm_seg){ .base = 0xFFFF0000, .limit = 0xFFFF, .ar = 0x9B, .sel = 0xF000 };
	s->ds = s->es = s->ss = s->fs = s->gs = (struct sot_vm_seg){ .base = 0, .limit = 0xFFFF, .ar = 0x93, .sel = 0 };
	s->ldtr = (struct sot_vm_seg){ .ar = 0x10000 };
	s->tr = (struct sot_vm_seg){ .base = 0, .limit = 0xFFFF, .ar = 0x8B, .sel = 0 };
	s->gdtr_limit = 0xFFFF;
	s->idtr_limit = 0xFFFF;
}
#endif

/* the guest's text screen (VGA text mode memory is plain RAM here): what a monitor would show */
static void
dump_screen(void)
{
	char line[81];
	int any = 0;

	for (unsigned r = 0; r < 25; r++) {
		unsigned last = 0;

		for (unsigned c = 0; c < 80; c++) {
			uint8_t ch = ram[0xB8000 + (r * 80 + c) * 2];

			line[c] = ch >= 32 && ch < 127 ? (char)ch : ' ';
			if (line[c] != ' ')
				last = c + 1;
		}
		if (last) {
			line[last] = 0;
			if (!any)
				sot_puts("vmm: --- guest screen ---\n");
			any = 1;
			sot_puts(line);
			sot_puts("\n");
		}
	}
}

/* Hook the BIOS interrupts the loader may use: in the guest's vector table, each one points at a little stub that reports AX on a port
 * of its own (0x1000 + vector) and jumps to the original handler.  Done once SeaBIOS has finished and the guest starts reading the disc. */
extern uint32_t bios_calls[256], bios_last_ax[256];
extern int ide_read_seen;
static int hooked;

static void __attribute__((unused))
hook_bios(void)
{
	static const uint8_t vecs[] = { 0x10, 0x13, 0x15, 0x16, 0x1A };

	for (unsigned k = 0; k < sizeof(vecs); k++) {
		unsigned v = vecs[k];
		uint8_t *ivt = ram + v * 4, *st = ram + 0x9E000 + v * 32;
		uint16_t off = ivt[0] | ivt[1] << 8, seg = ivt[2] | ivt[3] << 8, port = 0x1000 + v;

		st[0] = 0x9C; st[1] = 0x50; st[2] = 0x52;				/* pushf; push ax; push dx */
		st[3] = 0xBA; st[4] = (uint8_t)port; st[5] = (uint8_t)(port >> 8);	/* mov dx, port */
		st[6] = 0xEF;								/* out dx, ax */
		st[7] = 0x5A; st[8] = 0x58; st[9] = 0x9D;				/* pop dx; pop ax; popf */
		st[10] = 0xEA; st[11] = (uint8_t)off; st[12] = (uint8_t)(off >> 8);	/* jmp far orig */
		st[13] = (uint8_t)seg; st[14] = (uint8_t)(seg >> 8);
		ivt[0] = (uint8_t)((0x9E000 + v * 32) & 0xF); ivt[1] = 0;		/* offset */
		ivt[2] = (uint8_t)(((0x9E000 + v * 32) >> 4) & 0xFF); ivt[3] = (uint8_t)((0x9E000 + v * 32) >> 12);
	}
	hooked = 1;
}

#ifdef VMM_HOOKBIOS
/* read 8 bytes of guest virtual memory (or n bytes as hex into out) through the guest's own page tables */
static int
rd64(const struct sot_vm_run *tr, uint64_t gva, uint64_t *v)
{
	struct sot_vm_run t = *tr;
	uint64_t pa;
	uint8_t *p;

	if (guest_gva_to_gpa(&t, gva, &pa) != 0 || (p = gpa_ptr(pa, 8)) == 0)
		return -1;
	*v = *(uint64_t *)p;
	return 0;
}

static void
dump_code(const struct sot_vm_run *tr, const char *tag, uint64_t from, unsigned n)
{
	static const char hx[] = "0123456789abcdef";

	sot_puts(tag); sot_puthex(from); sot_puts(":");
	for (unsigned k = 0; k < n; k++) {
		struct sot_vm_run t = *tr;
		uint64_t pa;
		uint8_t *p;
		char b[3];

		if (guest_gva_to_gpa(&t, from + k, &pa) != 0 || (p = gpa_ptr(pa, 1)) == 0)
			break;
		b[0] = hx[p[0] >> 4]; b[1] = hx[p[0] & 15]; b[2] = 0;
		sot_puts(b);
	}
	sot_puts("\n");
}
#endif

#ifdef VMM_HOOKBIOS
static void
dump_loader(uint64_t rip, uint64_t esp)
{
	static const char hx[] = "0123456789abcdef";
	uint64_t base = (rip & ~0x3FFULL) - 0x400;

	sot_puts("vmm: DUMP rip "); sot_puthex(rip); sot_puts(" esp "); sot_puthex(esp); sot_puts(" base "); sot_puthex(base); sot_puts("\n");
	for (uint64_t a = base; a < base + 0x1000; a += 32) {
		char ln[80]; unsigned n = 0;
		ln[n++] = 'D'; ln[n++] = 'D'; ln[n++] = ':';
		for (unsigned q = 0; q < 32; q++) { ln[n++] = hx[ram[a + q] >> 4]; ln[n++] = hx[ram[a + q] & 15]; }
		ln[n++] = '\n'; ln[n] = 0;
		sot_puts(ln);
	}
	for (uint64_t a = esp; a < esp + 128; a += 32) {
		char ln[80]; unsigned n = 0;
		ln[n++] = 'S'; ln[n++] = 'S'; ln[n++] = ':';
		for (unsigned q = 0; q < 32; q++) { ln[n++] = hx[ram[a + q] >> 4]; ln[n++] = hx[ram[a + q] & 15]; }
		ln[n++] = '\n'; ln[n] = 0;
		sot_puts(ln);
	}
}
#endif

#ifdef VMM_HOOKBIOS
static void kbd_report(void);
#endif

#ifdef VMM_HOOKBIOS
extern uint8_t ramfb_cfg[28];

/* the guest's framebuffer (ramfb), run-length encoded on the serial line: "FB:<y>:<rrggbb>*<n>,..." per row, for tools/fbdecode.py */
static void
dump_fb(void)
{
	static const char hx[] = "0123456789abcdef";
	const uint8_t *c = ramfb_cfg;
	uint64_t addr = (uint64_t)c[0] << 56 | (uint64_t)c[1] << 48 | (uint64_t)c[2] << 40 | (uint64_t)c[3] << 32 | (uint64_t)c[4] << 24 | c[5] << 16 | c[6] << 8 | c[7];
	uint32_t w = (uint32_t)c[16] << 24 | c[17] << 16 | c[18] << 8 | c[19], h = (uint32_t)c[20] << 24 | c[21] << 16 | c[22] << 8 | c[23], st = (uint32_t)c[24] << 24 | c[25] << 16 | c[26] << 8 | c[27];

	if (addr == 0 || w == 0 || h == 0 || w > 4096 || h > 4096)
		return;
	serial_flush();
	sot_puts("\nFB:begin "); sot_puthex(w); sot_puts(" "); sot_puthex(h); sot_puts("\n");
	for (uint32_t y = 0; y < h; y++) {
		const uint32_t *row = (const uint32_t *)gpa_ptr(addr + (uint64_t)y * st, (uint64_t)w * 4);
		char ln[160];
		unsigned n = 0;

		if (!row)
			break;
		ln[n++] = 'F'; ln[n++] = 'B'; ln[n++] = ':';
		for (uint32_t x = 0; x < w;) {
			uint32_t px = row[x] & 0xFFFFFF, run = 1;

			while (x + run < w && (row[x + run] & 0xFFFFFF) == px)
				run++;
			if (n > 100) {						/* SYS_WRITE drops anything over 128 bytes: a line stays under that */
				ln[n++] = '\n'; ln[n] = 0; sot_puts(ln); n = 0;
				ln[n++] = 'F'; ln[n++] = 'B'; ln[n++] = ':';
			}
			for (int sh = 20; sh >= 0; sh -= 4)
				ln[n++] = hx[(px >> sh) & 15];
			ln[n++] = '*';
			for (int sh = 12; sh >= 0; sh -= 4)
				ln[n++] = hx[(run >> sh) & 15];
			ln[n++] = ',';
			x += run;
		}
		ln[n++] = '/'; ln[n++] = '\n'; ln[n] = 0;
		sot_puts(ln);
	}
	sot_puts("FB:end\n");
}
#endif

#ifdef VMM_HOOKBIOS
/* the debug report of the devices Windows talks to: the keyboard and mouse controller, the I/O APIC, the 16550, the MMIO devices, the IDE and the SCSI commands behind it */
extern uint32_t kb_rd, kb_wr, kb_irq1, kb_cmd, kb_dat, kb_keys, kb_nlog, io_wn, u_in[], u_out[], u_irq4, u_iir[], mm_cnt[], mm_lr[], mm_lw[], mm_hr[];
extern uint32_t ide_n[2][2], ide_pci_hits, ide_off_r[], ide_off_w[], ide_ring[], ide_ring_n, sc_op[], sc_err[], sc_last[], sc_nlast, dev_hits[], port_hits[2][65536];
extern uint16_t kb_log[];
extern uint64_t io_wl[];
uint64_t ioapic_redir(unsigned p);
uint32_t ide_pci_cmd(void);

static void
put_kv(const char *k, uint64_t v)
{
	sot_puts(" "); sot_puts(k); sot_puts(" "); sot_puthex(v);
}

static void
report_kbd(void)
{
	put_kv("kbd rd", kb_rd); put_kv("wr", kb_wr); put_kv("dat", kb_dat); put_kv("keys", kb_keys); put_kv("irq1", kb_irq1); put_kv("lastcmd", kb_cmd);
	sot_puts("\nkbdlog:");
	for (uint32_t i = kb_nlog > 256 ? kb_nlog - 256 : 0; i < kb_nlog; i++) {
		sot_puts(" "); sot_puthex(kb_log[i & 255]);
		if ((i & 7) == 7)
			sot_puts("\nkbdlog:");
	}
}

static void
report_ioapic(void)
{
	sot_puts("\niowr:");
	for (uint32_t i = 0; i < io_wn; i++) { sot_puts(" "); sot_puthex(io_wl[i]); }
	sot_puts("\nioapic:");
	for (unsigned q = 0; q < 24; q++) {
		uint64_t r = ioapic_redir(q);

		if ((r & 0xFF) != 0xFF || !((r >> 16) & 1)) { sot_puts(" pin"); sot_puthex(q); sot_puts("="); sot_puthex(r); }
	}
}

static void
report_uart_mmio(void)
{
	sot_puts("\nuart:");
	for (unsigned q = 0; q < 8; q++) { sot_puts(" "); sot_puthex(u_in[q]); sot_puts("/"); sot_puthex(u_out[q]); }
	put_kv("iir none", u_iir[0]); put_kv("rx", u_iir[1]); put_kv("thre", u_iir[2]); put_kv("irq4", u_irq4);
	sot_puts("\nmmio rd hpet/lapic/ioapic/other");
	for (unsigned q = 0; q < 4; q++) { sot_puts(" "); sot_puthex(mm_cnt[q]); }
	sot_puts(" wr hpet/lapic/ioapic");
	for (unsigned q = 4; q < 7; q++) { sot_puts(" "); sot_puthex(mm_cnt[q]); }
	sot_puts("\nhot:");
	for (unsigned q = 0; q < 64; q++) {
		if (mm_hr[q] > 2000) { put_kv("hpet+", q * 8); put_kv("=", mm_hr[q]); }
		if (mm_lr[q] > 2000) { put_kv("lapic-r+", q * 16); put_kv("=", mm_lr[q]); }
		if (mm_lw[q] > 2000) { put_kv("lapic-w+", q * 16); put_kv("=", mm_lw[q]); }
	}
}

static void
report_ide(void)
{
	{ extern uint32_t ahci_cmds, ahci_irqs, ahci_pci_hits, pci_ahci_cmd(void); extern uint64_t pci_ahci_bar(void); { extern uint32_t pci_net_cmd(void); extern uint64_t pci_net_bar(void); const struct net_stats *ns = net_stats(); sot_puts("\nnet:"); put_kv("bar", pci_net_bar()); put_kv("cmd|msi<<16", pci_net_cmd()); put_kv("resets", ns->resets); put_kv("tx", ns->tx_frames); put_kv("txdrop", ns->tx_dropped); put_kv("rx", ns->rx_frames); put_kv("rxdrop", ns->rx_dropped); put_kv("rxwait", ns->rx_waiting); put_kv("irqs", ns->irqs); put_kv("psplit", ns->unsupported_rx); } sot_puts("\nahci:"); put_kv("pci hits", ahci_pci_hits); put_kv("bar", pci_ahci_bar()); put_kv("cmd|msi<<16", pci_ahci_cmd()); put_kv("cmds", ahci_cmds); { extern uint32_t ahci_dsk_ops, ahci_dsk_rd, ahci_dsk_wr; put_kv("disk ops", ahci_dsk_ops); { extern uint32_t ahci_dlog[64][3], ahci_dn; sot_puts("\ndisk cmds (cmd lba cnt):"); for (unsigned q = ahci_dn > 64 ? ahci_dn - 64 : 0; q < ahci_dn; q++) { sot_puts(" "); sot_puthex(ahci_dlog[q & 63][0]); sot_puts(","); sot_puthex(ahci_dlog[q & 63][1]); sot_puts(","); sot_puthex(ahci_dlog[q & 63][2]); } } put_kv("sectors rd", ahci_dsk_rd); put_kv("wr", ahci_dsk_wr); } put_kv("irqs", ahci_irqs); { extern uint64_t ahci_win_rd, ahci_win_wr, ahci_win_log[], ahci_win_n; put_kv("win rd", ahci_win_rd); put_kv("win wr", ahci_win_wr); sot_puts("\nahciwin (off<<32|val):"); for (unsigned q = ahci_win_n > 16 ? ahci_win_n - 16 : 0; q < ahci_win_n; q++) { sot_puts(" "); sot_puthex(ahci_win_log[q & 15]); } } { extern uint32_t ahci_rd, ahci_wr, ahci_wlog[], ahci_wn; put_kv("mmio rd", ahci_rd); put_kv("wr", ahci_wr); sot_puts("\nahcilog (last 16 writes, off val):"); for (unsigned q = ahci_wn > 32 ? ahci_wn - 32 : 0; q < ahci_wn; q++) { sot_puts(" "); sot_puthex(ahci_wlog[q & 31]); } { extern uint32_t ahci_ops[], ahci_nops; sot_puts("\nahciops (last 16, cmd<<8|cdb0):"); for (unsigned q = ahci_nops > 16 ? ahci_nops - 16 : 0; q < ahci_nops; q++) { sot_puts(" "); sot_puthex(ahci_ops[q & 15]); } } } }
	sot_puts("\nide: pri in/out "); sot_puthex(ide_n[0][0]); sot_puts("/"); sot_puthex(ide_n[0][1]);
	sot_puts(" sec "); sot_puthex(ide_n[1][0]); sot_puts("/"); sot_puthex(ide_n[1][1]);
	put_kv("pci cmd", ide_pci_cmd());
	{ extern uint32_t win_cfg_r[32], win_cfg_w[32], win_cfg_log[16], win_cfg_n; sot_puts("\nwin cfg rd by dev:"); for (unsigned q = 0; q < 32; q++) if (win_cfg_r[q] || win_cfg_w[q]) { sot_puts(" "); sot_puthex(q); sot_puts(":"); sot_puthex(win_cfg_r[q]); sot_puts("/"); sot_puthex(win_cfg_w[q]); } sot_puts("\nwin cfg last writes (dev<<24|reg<<16|val16):"); for (unsigned q = win_cfg_n > 16 ? win_cfg_n - 16 : 0; q < win_cfg_n; q++) { sot_puts(" "); sot_puthex(win_cfg_log[q & 15]); } }
	sot_puts("\npci hits host/isa/ide/pm/absent:");
	for (unsigned q = 0; q < 5; q++) { sot_puts(" "); sot_puthex(q == 2 ? ide_pci_hits : dev_hits[q]); }
	sot_puts("\nidecfg:");
	for (unsigned q = 0; q < 64; q++) {
		if (ide_off_r[q]) { sot_puts(" r"); sot_puthex(q * 4); sot_puts("="); sot_puthex(ide_off_r[q]); }
		if (ide_off_w[q]) { sot_puts(" w"); sot_puthex(q * 4); sot_puts("="); sot_puthex(ide_off_w[q]); }
	}
	sot_puts("\nidelog (chan kind val dev; kind 1 cmd, 2 ctl):");
	for (uint32_t i = ide_ring_n > 64 ? ide_ring_n - 64 : 0; i < ide_ring_n; i++) { sot_puts(" "); sot_puthex(ide_ring[i & 127]); }
	put_kv("total", ide_ring_n);
	sot_puts("\nscsi ops (op:count/errors):");
	for (unsigned q = 0; q < 256; q++)
		if (sc_op[q]) { sot_puts(" "); sot_puthex(q); sot_puts(":"); sot_puthex(sc_op[q]); sot_puts("/"); sot_puthex(sc_err[q]); }
	sot_puts("\nscsi last (op key asc):");
	for (uint32_t i = sc_nlast > 16 ? sc_nlast - 16 : 0; i < sc_nlast; i++) { sot_puts(" "); sot_puthex(sc_last[i & 15]); }
	sot_puts("\nports (in/out, all but the 16550, the PIC, the PIT and the keyboard):");
	for (unsigned q = 0; q < 65536; q++) {
		if ((q >= 0x3F8 && q <= 0x3FF) || q == 0x20 || q == 0x21 || q == 0xA0 || q == 0xA1 || (q >= 0x40 && q <= 0x43) || q == 0x60 || q == 0x64)
			continue;
		if (port_hits[0][q] + port_hits[1][q] >= 20) { sot_puts(" "); sot_puthex(q); sot_puts(":"); sot_puthex(port_hits[0][q]); sot_puts("/"); sot_puthex(port_hits[1][q]); }
	}
}

static void
kbd_report(void)
{
	report_uart_mmio();
	report_ide();
	report_ioapic();
	report_kbd();
	sot_puts("\n");
}
#endif

static void
dump_state(void)
{
	struct sot_vm_state s;

	if (sot_obj(SOT_OBJ_VM_GET, VM, (uint64_t)&s, 0, 0) != 0)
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

/* What the operator types on the host's serial line, handed to the guest: its COM1 receiver, its PS/2 keyboard, and the mouse escapes.
 *
 * By TIME, not by count of trips round the monitor's loop.  It used to be one byte every 64 trips, and an idle guest makes few: it sits
 * in HLT, where the loop below spins without coming back here.  Measured with a shell on the guest's console: a third of a second per
 * typed character.  Now the line is looked at every half millisecond, from the main loop AND from the HLT wait, and what is there is
 * taken at once -- but only while the 16550's sixteen bytes have room: uart_rx_push does not check, and a byte pushed onto a full queue
 * overwrites one the guest has not read.  What does not fit stays in the host's UART for the next look. */
/* How often the guest leaves, by reason: what docs/hybrid-guest-plan.md (F0.2) asks to measure before choosing where to trap.  The
 * operator byte 0x12 prints them (tools/guest_exit_rates.py takes two prints and divides). */
static uint64_t exit_n[8], exit_kernel, exit_t0;
/* H-013 · WHERE the EPT exits go.  A count per guest page, for the first 24 pages touched and one for the rest; and, for the pages of the
 * interrupt controllers and the HPET (0xFEC00000 and up, where a page is a handful of registers), a count per register for the first 40.
 * The same operator byte prints both, before the line above, so that line stays the last one. */
static struct ept_cnt { uint64_t at, n; } ept_page[24], ept_reg[40];
static uint64_t ept_page_rest, ept_reg_rest;

static void
ept_tally(uint64_t at, unsigned n, struct ept_cnt *t, uint64_t *rest)
{
	for (unsigned i = 0; i < n; i++) {
		if (t[i].n == 0)
			t[i].at = at;
		if (t[i].at == at) {
			t[i].n++;
			return;
		}
	}
	(*rest)++;
}

static void
ept_note(uint64_t gpa)
{
	ept_tally(gpa >> 12, 24, ept_page, &ept_page_rest);
	if (gpa >= 0xFEC00000ULL)
		ept_tally(gpa & ~3ULL, 40, ept_reg, &ept_reg_rest);
}

static void
ept_print(const char *what, unsigned n, const struct ept_cnt *t, uint64_t rest)
{
	sot_puts(what);
	for (unsigned i = 0; i < n && t[i].n != 0; i++) {
		sot_puts(" "); sot_puthex(t[i].at); sot_puts(":"); sot_puthex(t[i].n);
	}
	sot_puts(" rest "); sot_puthex(rest); sot_puts(" end\n");
}

static void
host_rx_poll(void)
{
	static uint64_t next;
	static unsigned mst_n; static uint16_t mst_v[2]; static unsigned mst_k;	/* the operator's mouse over the serial line (QEMU's multiplexer eats 0x01, so ASCII): 0x0E then 8 hex digits move by (dx, dy), 0x0F presses, 0x10 releases, 0x11 homes */
	uint64_t now = rdtsc();

#ifdef MUT_RX_ONE_IN_64						/* the defect as it was: by count, and (below) never from the HLT wait; tools/guest_console_check.py must see it */
	{ static unsigned n64; (void)now; (void)next; if ((++n64 & 63) != 0) return; }
#else
	if (now < next)
		return;
	next = now + tsc_hz / 2000;
#endif
#ifdef MUT_RX_ONE_IN_64
	for (unsigned n = 0; n < 1; n++) {				/* and one byte a look */
#else
	for (unsigned n = 0; n < 8 && uart.rx_tail - uart.rx_head < 12; n++) {
#endif
		int c = host_serial_getc(), hx;

		if (c < 0)
			break;
		hx = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
		if (mst_n) {
			if (hx >= 0) { mst_v[mst_k >> 2] = (uint16_t)(mst_v[mst_k >> 2] << 4 | hx); mst_k++; }
			if (--mst_n == 0) mouse_move((int16_t)mst_v[0], (int16_t)mst_v[1]);
		}
		else if (c == 0x0E) { mst_n = 8; mst_k = 0; mst_v[0] = mst_v[1] = 0; }
		else if (c == 0x0F) mouse_button(1);
		else if (c == 0x10) mouse_button(0);
		else if (c == 0x11) mouse_move(-900, -700);
		else if (c == 0x12) {
			ept_print("vmm: ept pages", 24, ept_page, ept_page_rest);
			ept_print("vmm: ept registers", 40, ept_reg, ept_reg_rest);
			sot_puts("vmm: exits ms "); sot_puthex((rdtsc() - exit_t0) / (tsc_hz / 1000));
			sot_puts(" io "); sot_puthex(exit_n[SOT_VMEXIT_IO]); sot_puts(" hlt "); sot_puthex(exit_n[SOT_VMEXIT_HLT]);
			sot_puts(" intr "); sot_puthex(exit_n[SOT_VMEXIT_INTR]); sot_puts(" ept "); sot_puthex(exit_n[SOT_VMEXIT_EPT]);
			sot_puts(" kernel "); sot_puthex(exit_kernel); sot_puts(" end\n");
		}
		else { uart_rx_push(c == '\n' ? '\r' : (uint8_t)c); kbd_ascii((uint8_t)c); }
	}
}

/* The guest's network cable: what its card sends goes to the synthetic gateway (vmm_netsyn.c), and the answer, if any, comes back. */
void
net_backend_tx(const uint8_t *frame, unsigned len)
{
	static uint8_t out[NET_FRAME_MAX];
	unsigned r = netsyn_reply(frame, len, out, sizeof(out));

	if (r)
		(void)net_rx(out, r);
}

#ifdef VMM_HOOKBIOS
/* Which Windows is this?  The table for the image rip is in (vmm_winsym.c), or none; with it, the stop code and its four parameters
 * (KiBugCheckData), which are zero while Windows has not stopped. */
static void
winsym_report(const struct sot_vm_state *hs)
{
	struct vmi_cpu vc = { hs->cr0, hs->cr3, hs->cr4, hs->efer };
	uint64_t wb = 0, kd, d[5];
	const struct winsym_table *wt = winsym_find(winsym_tables, sizeof(winsym_tables) / sizeof(winsym_tables[0]), &vc, hs->rip, &wb);

	if (!wt) {
		sot_puts("\nvmm: winsym: no table matches the image the guest is running in, rip "); sot_puthex(hs->rip); sot_puts("\n");
		return;
	}
	sot_puts("\nvmm: winsym: ntoskrnl stamp "); sot_puthex(wt->time_date_stamp); sot_puts(" at "); sot_puthex(wb); sot_puts(" rip rva "); sot_puthex(hs->rip - wb);
	if ((kd = winsym_data(wt, wb, WINSYM_DATA_KiBugCheckData)) != 0 && vmi_read(&vc, kd, d, sizeof(d)) == VMI_OK) {
		sot_puts("\nvmm: winsym: bugcheck");
		for (unsigned q = 0; q < 5; q++) { sot_puts(" "); sot_puthex(d[q]); }
	}
	sot_puts("\n");
}
#endif

/* The monitor.  It is given what it works with and does not come back: when the guest is done it prints its closing lines and ends
 * the task. */
void
vmm_run(const struct vmm_boot *b)
{
	struct sot_vm_state st;
	struct sot_vm_run run;
	uint64_t ram_off;
	int inflight = -1, src_apic = 0;
	struct sot_vm_run mmio_next;
	int mmio_pending = 0;
	uint64_t t0, exits_user = 0, exits_cpu = 0, io_value = 0;
	int io_done = 0;
	uint32_t last_port = 0;
	int64_t r;

	given = *b;
	tsc_hz = given.tsc_hz;
	sot_puts("vmm: a Linux guest on the VMX module; TSC ");
	sot_puthex(tsc_hz);
	sot_puts(" Hz\n");

	if ((r = sot_obj(SOT_OBJ_FRAME_ADDR, given.ram_frame, 0, 0, 0)) < 0)
		die("the frame's physical address", r);
	ram_off = (0x200000 - ((uint64_t)r & 0x1FFFFF)) & 0x1FFFFF;			/* the Frame has 512 pages of slack (VMM_RAM_FRAME_PAGES): the RAM starts on a 2 MiB boundary */
	if ((r = sot_obj(SOT_OBJ_MAP, given.ram_frame, RAM_VA, SOT_R | SOT_W, SOT_CNODE_SELF)) != 0)
		die("mapping the guest RAM here", r);
	ram = (uint8_t *)(RAM_VA + ram_off);
	if ((r = sot_obj(SOT_OBJ_VM_MAP, VM, given.ram_frame, 0, ram_off)) != 0)
		die("mapping the guest RAM into the guest (no VMX?)", r);
	apic_init();
	guest_ram_bytes = RAM_BYTES_;
	guest_fw_bytes = given.firmware_len;
	pc_init();
	if ((r = blk_init()) == 0) {							/* the host's disk, if it attached one: read its first ISO descriptor */
		static uint8_t sec[2048];

		if (blk_read(16 * 4, sec, 4) == 0)
			sot_puts(sec[1] == 'C' && sec[2] == 'D' && sec[3] == '0' ? "vmm: host disk: an ISO 9660 volume\n" : "vmm: host disk: not ISO\n");
		else
			sot_puts("vmm: host disk: read failed\n");
		sot_puts("vmm: host disk MiB "); sot_puthex(blk_bytes() >> 20); sot_puts("\n");
	}
	if (blkd_init() == 0) {								/* a second host disk, if there is one: the guest's target disk (AHCI port 1) */
		sot_puts("vmm: scratch disk MiB "); sot_puthex(blkd_bytes() >> 20); sot_puts("\n");
	}
	ide_init(r == 0);
#ifdef VMM_MODE_BIOS
	load_bios(&st);
	sot_puts("vmm: SeaBIOS loaded; the CPU starts at the reset vector\n");
#else
	load_linux(&st);
	sot_puts("vmm: kernel and initramfs loaded; entering the guest\n");
#endif
	if ((r = sot_obj(SOT_OBJ_VM_SET, VM, (uint64_t)&st, 0, 0)) != 0)
		die("setting the vCPU state", r);
#ifdef VMM_TEST_DEADLINE			/* a run whose deadline passed long ago comes back at once and the guest has not moved (tools/qemu_test.sh) */
	{
		struct sot_vm_run tr;
		struct sot_vm_state after;

		memset(&tr, 0, sizeof(tr));
		tr.inject = -1;
		tr.deadline = 1;
		(void)sot_obj(SOT_OBJ_VM_RUN, VM, (uint64_t)&tr, 0, 0);
		(void)sot_obj(SOT_OBJ_VM_GET, VM, (uint64_t)&after, 0, 0);
		sot_puts("vmm: a run whose deadline had passed came back with reason "); sot_puthex(tr.reason);
		sot_puts(after.rip == st.rip ? ", the guest where it was\n" : ", the guest MOVED\n");
	}
#endif

	t0 = rdtsc();
	uint64_t beat = t0, sample_at = t0;
	for (uint64_t iter = 0; !guest_done; iter++) {
		if (rdtsc() - sample_at > tsc_hz / 50) {					/* a sample of where the guest is, 50 times a second */
			struct sot_vm_state ps;

			sample_at = rdtsc();
			if (sot_obj(SOT_OBJ_VM_GET, VM, (uint64_t)&ps, 0, 0) == 0)
				prof_add((uint32_t)(((uint64_t)ps.cs.sel << 16) + (ps.rip >> 4)) ^ (uint32_t)(ps.cr0 & 1) << 31);
		}
		if (rdtsc() - beat > tsc_hz * HB_SECS) {						/* a heartbeat: where the guest is, and what it has been asking for */
			struct sot_vm_state hs;

			beat = rdtsc();
			serial_flush();
			if (sot_obj(SOT_OBJ_VM_GET, VM, (uint64_t)&hs, 0, 0) == 0) {
				dump_screen();
				{ unsigned found = 0; for (uint64_t a = 0xE0000; a < 0x100000; a += 16) if (*(uint64_t *)(ram + a) == 0x2052545020445352ULL) { sot_puts("vmm: RSDP at "); sot_puthex(a); sot_puts(" xsdt "); sot_puthex(*(uint64_t *)(ram + a + 24)); sot_puts("\n"); found = 1; } if (!found) sot_puts("vmm: no RSDP in 0xE0000-0xFFFFF\n"); }
#ifdef VMM_HOOKBIOS				/* a dump of the firmware's RSDP and of what its XSDT field points at: that field is the guest's, so each line goes through gpa_ptr */
				{ static int once; if (!once++) { static const char hx[] = "0123456789abcdef"; uint64_t xs = *(uint64_t *)(ram + 0xF0E40 + 24); for (unsigned part = 0; part < 2; part++) { uint64_t base = part ? xs : 0xF0E40; unsigned len = part ? 0x800 : 48; const uint8_t *lp; for (uint64_t a = base; a < base + len && (lp = gpa_ptr(a, 32)) != 0; a += 32) { char ln[80]; unsigned n = 0; ln[n++] = 'A'; ln[n++] = 'T'; ln[n++] = ':'; for (unsigned q = 0; q < 32; q++) { ln[n++] = hx[lp[q] >> 4]; ln[n++] = hx[lp[q] & 15]; } ln[n++] = '\n'; ln[n] = 0; sot_puts(ln); } sot_puts("AT:--\n"); } } }
#endif
				sot_puts("vmm: int1A result seen by the loader (CX:DX) "); sot_puthex(*(volatile uint16_t *)(ram + 0x3000c)); sot_puts(":"); sot_puthex(*(volatile uint16_t *)(ram + 0x30010)); sot_puts(" calib "); sot_puthex(*(volatile uint32_t *)(ram + 0x4c1320)); sot_puts("\n");
				sot_puts("vmm: BDA ticks "); sot_puthex(*(volatile uint32_t *)(ram + 0x46C)); sot_puts(" kbd head/tail "); sot_puthex(*(volatile uint16_t *)(ram + 0x41A)); sot_puts("/"); sot_puthex(*(volatile uint16_t *)(ram + 0x41C)); sot_puts(" kbd buf "); sot_puthex(*(volatile uint16_t *)(ram + 0x41E)); sot_puts(" PIC base "); sot_puthex(pic0.base); sot_puts("\n");
				if (hooked) { sot_puts("vmm: BIOS calls (vector:count:last AX):"); for (unsigned q = 0; q < 256; q++) if (bios_calls[q]) { sot_puts(" "); sot_puthex(q); sot_puts(":"); sot_puthex(bios_calls[q]); sot_puts(":"); sot_puthex(bios_last_ax[q]); bios_calls[q] = 0; } sot_puts("\n"); }
				{ sot_puts("vmm: hot spots (cs:ip>>4, pe, samples):"); for (unsigned k = 0; k < 8; k++) { unsigned bi = 0, bn = 0; for (unsigned q = 0; q < PROF_N; q++) if (prof[q].n > bn) { bn = prof[q].n; bi = q; } if (!bn) break; sot_puts(" "); sot_puthex((prof[bi].key >> 16) & 0x7FFF); sot_puts(":"); sot_puthex((prof[bi].key & 0xFFFF) << 4); sot_puts(prof[bi].key >> 31 ? "p" : "r"); sot_puts("="); sot_puthex(bn); prof[bi].n = 0; } sot_puts("\n"); for (unsigned q = 0; q < PROF_N; q++) prof[q].n = 0; }
				{ static int once; if (!once++) { sot_puts("vmm: code 0x20800:"); for (unsigned q = 0; q < 0x200; q++) { if (q % 32 == 0) sot_puts("\nvmm:  "); sot_puthex(ram[0x20800 + q]); sot_puts(" "); } sot_puts("\n"); } }
#ifdef VMM_HOOKBIOS
				{
					static uint64_t next_fb;
					static unsigned nfb;

					if (rdtsc() > next_fb && nfb < 120) {
						next_fb = rdtsc() + tsc_hz * 30;
						if (ramfb_cfg[19] | ramfb_cfg[18]) { nfb++; dump_fb(); kbd_report(); }
					}
				}
				{
					static int parked;
					static uint64_t nt_base, last_rip;
					static unsigned same_rip;
					uint64_t pa;
					struct sot_vm_run tr = { .cr0 = hs.cr0, .cr3 = hs.cr3, .efer = hs.efer };

					same_rip = hs.rip == last_rip ? same_rip + 1 : 0;
					last_rip = hs.rip;
					if ((!parked || same_rip == 6) && (hs.cr0 & 0x80000000) && guest_gva_to_gpa(&tr, hs.rip, &pa) == 0 && gpa_ptr(pa, 2) && ((gpa_ptr(pa, 2)[0] == 0xEB && gpa_ptr(pa, 2)[1] == 0xFE) || (hs.rip >> 44 == 0xFFFFF && rdtsc() - t0 > tsc_hz * 100))) {
						parked = 1;
						sot_puts("vmm: the guest is parked in a jmp $ (a bugcheck's end?) at "); sot_puthex(hs.rip);
						winsym_report(&hs);
						{	/* the kernel image: walk back from rip to its MZ header, then read KiBugCheckData (RVA 0xC2B2E0 in this build's ntoskrnl) and KeBugCheckCount */
							uint64_t va = hs.rip & ~0xFFFULL, w0;

							for (unsigned pg = 0; pg < 12000; pg++, va -= 0x1000) {
								if (rd64(&tr, va, &w0) == 0 && (w0 & 0xFFFF) == 0x5A4D) {
									uint64_t e;

									if (rd64(&tr, va + 0x3C, &e) == 0 && (e & 0xFFFFFFFF) < 0x1000 && rd64(&tr, va + (e & 0xFFFFFFFF), &e) == 0 && (e & 0xFFFFFFFF) == 0x4550) {
										sot_puts("\nvmm: kernel image at "); sot_puthex(va); nt_base = va;
										sot_puts("\nvmm: KiBugCheckData");
										for (unsigned q = 0; q < 5; q++) { uint64_t x; if (rd64(&tr, va + 0xC2B2E0 + q * 8, &x) == 0) { sot_puts(" "); sot_puthex(x); } }
										{ uint64_t x; if (rd64(&tr, va + 0xC3133C, &x) == 0) { sot_puts(" count "); sot_puthex(x & 0xFFFFFFFF); } }
										break;
									}
								}
							}
						}
						{	/* the thread's own kernel stack (KPCR.CurrentThread at gs:0x188, KTHREAD.InitialStack at +0x28): the first bugcheck's frame is there, KeBugCheck2 ran on another stack */
							uint64_t cur, init;

							if (rd64(&tr, hs.gs.base + 0x188, &cur) == 0 && rd64(&tr, cur + 0x28, &init) == 0) {
								sot_puts("\nvmm: thread "); sot_puthex(cur); sot_puts(" initial stack "); sot_puthex(init);
								for (uint64_t a = init - 0x8000; a < init; a += 8) {
									uint64_t w0, w1;

									if (rd64(&tr, a, &w0) == 0 && w0 == 0x5C && rd64(&tr, a + 8, &w1) == 0 && (w1 == 0x8000 || w1 == 0x110)) {
										uint64_t ret;

										sot_puts("\nvmm: 5C frame at "); sot_puthex(a);
										for (uint64_t b = a - 0x400; b < a + 0x400 && nt_base; b += 8) { uint64_t x; if (rd64(&tr, b, &x) == 0 && x > nt_base && x - nt_base < 0x1000000) { sot_puts("\nRV: "); sot_puthex(b - a); sot_puts(" rva "); sot_puthex(x - nt_base); } }
						if (rd64(&tr, a - 8, &ret) == 0) { sot_puts(" ret "); sot_puthex(ret); sot_puts("\n"); dump_code(&tr, "CB:", ret - 160, 192); }
										break;
									}
								}
							}
						}
						{
							extern struct pcitr { uint32_t cf8, val; uint8_t size, wr; } pci_trace[512];
							extern unsigned pci_trace_n;

							sot_puts("\nvmm: last PCI config accesses (cf8 size r/w value):");
							for (unsigned k = 0; k < 400 && k < pci_trace_n; k++) {
								struct pcitr *t = &pci_trace[k & 511];

								sot_puts("\nPC: "); sot_puthex(t->cf8); sot_puts(" "); sot_puthex(t->size); sot_puts(t->wr ? " W " : " R "); sot_puthex(t->val);
							}
						}
						{ extern uint32_t st_fire, st_eoi, st_poll; sot_puts("\nvmm: LAPIC LVT timer "); sot_puthex(lapic_read(0x320)); sot_puts(" init "); sot_puthex(lapic_read(0x380)); sot_puts(" cur "); sot_puthex(lapic_read(0x390)); sot_puts(" div "); sot_puthex(lapic_read(0x3E0)); sot_puts(" svr "); sot_puthex(lapic_read(0xF0)); sot_puts(" irr "); sot_puthex(lapic_read(0x200)); sot_puts(" isr "); sot_puthex(lapic_read(0x100)); sot_puts(" fired "); sot_puthex(st_fire); sot_puts(" eoi "); sot_puthex(st_eoi); sot_puts(" polls "); sot_puthex(st_poll); kbd_report(); }
						{ extern void hpet_dump(void); hpet_dump(); }
						if (nt_base) {	/* a spin: who called, and what the lock holds (RVA 0xCEBF70 in this build's ntoskrnl) */
							uint64_t x, rsp = hs.gpr[4];

							if (rd64(&tr, nt_base + 0xCEBF70, &x) == 0) { sot_puts("\nvmm: lock@CEBF70 "); sot_puthex(x); }
							sot_puts("\nvmm: rip rva "); sot_puthex(hs.rip - nt_base); sot_puts(" cr8-ish rsp "); sot_puthex(rsp);
							for (uint64_t b = rsp; b < rsp + 0x300; b += 8)
								if (rd64(&tr, b, &x) == 0 && x > nt_base && x - nt_base < 0x1000000) { sot_puts("\nST: +"); sot_puthex(b - rsp); sot_puts(" rva "); sot_puthex(x - nt_base); }
						}
						sot_puts("\nvmm: regs");
						for (unsigned q = 0; q < 16; q++) { sot_puts(" r"); sot_puthex(q); sot_puts("="); sot_puthex(hs.gpr[q]); }
						dump_fb();
						for (uint64_t a = 0; a < RAM_BYTES_ - 8; a += 16)
							if (*(uint64_t *)(ram + a) == 0x2052545020445352ULL && a != 0xE0000) {
								sot_puts("\nvmm: RSDP-like at "); sot_puthex(a); sot_puts(" oem "); { char t[7]; for (unsigned k = 0; k < 6; k++) t[k] = (char)ram[a + 9 + k]; t[6] = 0; sot_puts(t); } sot_puts(" rev "); sot_puthex(ram[a + 15]); sot_puts(" xsdt "); sot_puthex(*(uint64_t *)(ram + a + 24)); sot_puts(" rsdt "); sot_puthex(*(uint32_t *)(ram + a + 16));
								{	/* the RSDT behind it: each table's signature, length and checksum as Windows will see them */
									uint32_t rs = *(uint32_t *)(ram + a + 16);

									if ((uint64_t)rs + 36 < RAM_BYTES_) {
										uint32_t rl = *(uint32_t *)(ram + rs + 4);

										{
										uint64_t xs = *(uint64_t *)(ram + a + 0x14 + 24);

										sot_puts("\nvmm: XSDT at "); sot_puthex(xs);
										if (span_in(xs, 200 + 8, 0, RAM_BYTES_) && ram[xs] == 'X') {
											uint32_t xl = *(uint32_t *)(ram + xs + 4);

											for (uint32_t e = 36; e + 8 <= xl && e < 200; e += 8) {
												uint64_t tp = *(uint64_t *)(ram + xs + e);

												sot_puts(" "); sot_puthex(tp);
												if (span_in(tp, 4, 0, RAM_BYTES_)) { sot_puts(":"); char t[5]; for (unsigned k = 0; k < 4; k++) t[k] = (char)ram[tp + k]; t[4] = 0; sot_puts(t); }
											}
										}
									}
									{
										sot_puts("\nvmm: FACP/FACS signatures in RAM:");
										for (uint64_t z = 0x100000; z < RAM_BYTES_ - 8; z += 8)
											if ((*(uint32_t *)(ram + z) == 0x50434146u || *(uint32_t *)(ram + z) == 0x53434146u) && *(uint32_t *)(ram + z + 4) >= 36 && *(uint32_t *)(ram + z + 4) < 0x400) {
												sot_puts(" "); sot_puthex(z); sot_puts(*(uint32_t *)(ram + z) == 0x50434146u ? ":FACP/" : ":FACS/"); sot_puthex(*(uint32_t *)(ram + z + 4));
												if (*(uint32_t *)(ram + z) == 0x50434146u) {
													uint8_t sm = 0;
													char hb[3];
													static const char hx[] = "0123456789abcdef";

													for (unsigned k = 0; k < 244; k++) sm = (uint8_t)(sm + ram[z + k]);
													sot_puts(" sum244 "); sot_puthex(sm); sot_puts("\nFD:");
													for (unsigned k = 0; k < 244; k++) { hb[0] = hx[ram[z + k] >> 4]; hb[1] = hx[ram[z + k] & 15]; hb[2] = 0; sot_puts(hb); }
													sot_puts("\n");
												}
											}
									}
									sot_puts("\nvmm: pages near the RSDT:");
										for (uint32_t pg = (rs & ~0xFFFu) - 0x8000; pg <= (rs & ~0xFFFu) + 0x2000; pg += 0x1000) {
											char t[5];

											for (unsigned k = 0; k < 4; k++) t[k] = ram[pg + k] >= 32 && ram[pg + k] < 127 ? (char)ram[pg + k] : '.';
											t[4] = 0;
											sot_puts(" "); sot_puthex(pg); sot_puts("="); sot_puts(t); sot_puts("/"); sot_puthex(*(uint32_t *)(ram + pg + 4));
										}
										sot_puts("\nvmm: RSDT len "); sot_puthex(rl);
										for (uint32_t e = 36; e + 4 <= rl && e < 200; e += 4) {
											uint32_t tp = *(uint32_t *)(ram + rs + e);

											if ((uint64_t)tp + 36 < RAM_BYTES_) {
												uint32_t tl = *(uint32_t *)(ram + tp + 4);
												uint8_t sum = 0;

												for (uint32_t z = 0; z < tl && tp + z < RAM_BYTES_; z++)
													sum = (uint8_t)(sum + ram[tp + z]);
												sot_puts("\nvmm:  table "); { char t[5]; for (unsigned k = 0; k < 4; k++) t[k] = (char)ram[tp + k]; t[4] = 0; sot_puts(t); }
												sot_puts(" at "); sot_puthex(tp); sot_puts(" len "); sot_puthex(tl); sot_puts(" rev "); sot_puthex(ram[tp + 8]); sot_puts(" sum "); sot_puthex(sum);
											}
										}
									}
								}
							}
						sot_puts("\n");
						for (unsigned q = 0; q < 6; q++) {		/* the code before each return address on the stack: the call that led here, and with what */
							uint64_t sa, ra, ca;
							struct sot_vm_run t2 = tr, t3 = tr;
							static const char hx[] = "0123456789abcdef";

							if (guest_gva_to_gpa(&t2, hs.gpr[4] + q * 8, &sa) != 0 || !gpa_ptr(sa, 8))
								continue;
							ra = *(uint64_t *)gpa_ptr(sa, 8);
							if ((ra >> 44) != 0xFFFFF)
								continue;
							sot_puts("CD:"); sot_puthex(ra - 96); sot_puts(":");
							for (unsigned k = 0; k < 96; k++) {
								char b[3];

								if (guest_gva_to_gpa(&t3, ra - 96 + k, &ca) != 0 || !gpa_ptr(ca, 1))
									break;
								b[0] = hx[gpa_ptr(ca, 1)[0] >> 4]; b[1] = hx[gpa_ptr(ca, 1)[0] & 15]; b[2] = 0;
								sot_puts(b);
							}
							sot_puts("\n");
						}
						{
							static const char hx[] = "0123456789abcdef";

							for (unsigned q = 0; q < 600; q++) {	/* a KeBugCheckEx frame: code 0x1E, exception 0x80000003, then where the int3 was: dump that code */
								uint64_t a[4], pa2;
								struct sot_vm_run t4 = tr;
								int ok = 1;

								for (unsigned k = 0; k < 4 && ok; k++) {
									struct sot_vm_run t5 = tr;

									if (guest_gva_to_gpa(&t5, hs.gpr[4] + (q + k) * 8, &pa2) != 0 || !gpa_ptr(pa2, 8))
										ok = 0;
									else
										a[k] = *(uint64_t *)gpa_ptr(pa2, 8);
								}
								(void)t4;
								if (ok && a[0] == 0x1E && a[1] == 0xFFFFFFFF80000003ULL && (a[2] >> 44) == 0xFFFFF && a[3] == 0) {
									sot_puts("\nvmm: BUGCHECK 0x1E, exception 0x80000003 at "); sot_puthex(a[2]); sot_puts("\nXC:"); sot_puthex(a[2] - 64); sot_puts(":");
									for (unsigned k = 0; k < 192; k++) {
										struct sot_vm_run t6 = tr;
										uint64_t ca;
										char b[3];

										if (guest_gva_to_gpa(&t6, a[2] - 64 + k, &ca) != 0 || !gpa_ptr(ca, 1))
											break;
										b[0] = hx[gpa_ptr(ca, 1)[0] >> 4]; b[1] = hx[gpa_ptr(ca, 1)[0] & 15]; b[2] = 0;
										sot_puts(b);
									}
									sot_puts("\n");
									{	/* the trap frame of the int3: Rip (the next byte), CS 0x10, EFlags, Rsp -> the caller of DbgBreakPoint is at [Rsp] */
										for (unsigned q2 = 0; q2 < 640; q2++) {
											uint64_t w[5];
											int g = 1;

											for (unsigned k = 0; k < 5 && g; k++)
												if (rd64(&tr, hs.gpr[4] + (q2 + k) * 8, &w[k]) != 0)
													g = 0;
											if (g && w[0] == a[2] + 1 && w[1] == 0x10 && w[3] >> 44 == 0xFFFFF) {
												uint64_t sp = w[3];

												{
													uint64_t fr0 = 0;

													for (unsigned k = 0; k < 40; k++) { uint64_t r; if (rd64(&tr, sp + k * 8, &r) == 0 && (r >> 44) == 0xFFFFF) { fr0 = r; break; } }
													for (unsigned k = 900, d = 0; k < 1300 && d < 6; k++) {
														uint64_t r;

														if (rd64(&tr, sp + k * 8, &r) == 0 && fr0 && r > fr0 - 0x2000000 && r < fr0 + 0x2000000) {
															dump_code(&tr, "CY:", r - 96, 128);
															d++;
														}
													}
												}
												sot_puts("\nTQ:"); for (unsigned k = 0; k < 12000; k++) { uint64_t r; if (rd64(&tr, sp + k * 8, &r) == 0) { sot_puthex(r); sot_puts(","); } } sot_puts("\n");
												sot_puts("vmm: int3 trap frame rsp "); sot_puthex(sp); sot_puts(" frames:");
												for (unsigned k = 0; k < 24; k++) {
													uint64_t r;

													if (rd64(&tr, sp + k * 8, &r) == 0 && (r >> 44) == 0xFFFFF) { sot_puts(" "); sot_puthex(r); }
												}
												sot_puts("\n");
												uint64_t first = 0;

												for (unsigned k = 0, d = 0; k < 40 && d < 6; k++) {
													uint64_t r;

													if (rd64(&tr, sp + k * 8, &r) == 0 && (r >> 44) == 0xFFFFF && (first == 0 || (r > first - 0x2000000 && r < first + 0x2000000))) {
														if (!first) first = r;
														dump_code(&tr, "CC:", r - 96, 128);
														d++;
													}
												}
												break;
											}
										}
									}
									break;
								}
							}
						}
						sot_puts("\nvmm: stack");
						for (unsigned q = 0; q < 6000; q++) {
							uint64_t sa;
							struct sot_vm_run t2 = tr;

							if (guest_gva_to_gpa(&t2, hs.gpr[4] + q * 8, &sa) == 0 && gpa_ptr(sa, 8)) { sot_puts(" "); sot_puthex(*(uint64_t *)gpa_ptr(sa, 8)); }
						}
						sot_puts("\n");
					}
				}
#endif
				sot_puts("\nvmm: heartbeat rip "); sot_puthex(hs.rip); sot_puts(" cs "); sot_puthex(hs.cs.sel);
				sot_puts(" cr0 "); sot_puthex(hs.cr0); sot_puts(" I/O exits "); sot_puthex(exits_user);
				sot_puts(" last port "); sot_puthex(last_port); sot_puts(" if "); sot_puthex(hs.rflags & 0x200);
				{
					struct sot_vm_run tmp;
					uint64_t lin = hs.cs.base + hs.rip, pa;

					memset(&tmp, 0, sizeof(tmp));
					tmp.cr0 = hs.cr0; tmp.cr3 = hs.cr3; tmp.efer = hs.efer;
					sot_puts(" rflags "); sot_puthex(hs.rflags); sot_puts(" csbase "); sot_puthex(hs.cs.base); sot_puts(" csar "); sot_puthex(hs.cs.ar);
					sot_puts("\nvmm: bytes @ "); sot_puthex(lin); sot_puts(":");
					if (guest_gva_to_gpa(&tmp, lin, &pa) == 0 && pa + 24 < RAM_BYTES_)
						for (unsigned q = 0; q < 24; q++) { sot_puts(" "); sot_puthex(ram[pa + q]); }
					sot_puts("\nvmm:");
				}
				sot_puts(" | pic irr/isr/imr "); sot_puthex(pic0.irr); sot_puts("/"); sot_puthex(pic0.isr); sot_puts("/"); sot_puthex(pic0.imr);
				{ unsigned top = 0, topn = 0; for (unsigned q = 0; q < 65536; q++) if (port_hist[q] > topn) { topn = port_hist[q]; top = q; } sot_puts(" top port "); sot_puthex(top); sot_puts(" x"); sot_puthex(topn); sot_puts(" [3f8 "); sot_puthex(port_hist[0x3f8]); sot_puts(" 60 "); sot_puthex(port_hist[0x60]); sot_puts(" 64 "); sot_puthex(port_hist[0x64]); sot_puts(" 1f0-7 "); { unsigned t = 0; for (unsigned q = 0x1f0; q < 0x1f8; q++) t += port_hist[q]; sot_puthex(t); } sot_puts(" 40-43 "); sot_puthex(port_hist[0x40] + port_hist[0x43]); sot_puts(" 402 "); sot_puthex(port_hist[0x402]); sot_puts(" pm600-60b "); { unsigned t = 0; for (unsigned q = 0x600; q < 0x60C; q++) t += port_hist[q]; sot_puthex(t); } sot_puts("]"); for (unsigned q = 0; q < 65536; q++) port_hist[q] = 0; }
				sot_puts(" base "); sot_puthex(pic0.base); sot_puts(" inj8 "); sot_puthex(inj_hist[8]); sot_puts(" pit "); sot_puthex(pit.running); sot_puts("/"); sot_puthex(pit.mode); sot_puts("/"); sot_puthex(pit.reload); sot_puts("\n");
			}
		}
		pit_poll();
		apic_poll();
		hpet_poll();
		host_rx_poll();
#ifdef VMM_HOOKBIOS
		if (ide_read_seen && !hooked && rom_len <= 0x40000)
			hook_bios();
#endif
#ifdef VMM_AUTOKEY
		{								/* a key every 2 s once the firmware has handed over (the installer's "press any key") */
			static uint64_t next_key;

			if (next_key == 0)
				next_key = t0 + tsc_hz * 6;
			static unsigned kstep;
			static const struct { unsigned at; char key; } kseq[] = { { 900, 'S' }, { 901, 'S' }, { 902, 'S' }, { 903, '\r' } };	/* seconds after t0: a letter to see the combo change, then Enter */

			static unsigned mstep;
			static const struct { unsigned at; int dx, dy, b; } mseq[] = { { 130, -900, -700, 0 }, { 150, 769, 515, 0 }, { 160, 0, 0, 1 }, { 162, 0, 0, 0 },
				{ 260, -900, -700, 0 }, { 275, 466, 338, 0 }, { 285, 0, 0, 1 }, { 287, 0, 0, 0 } };	/* then the same trip to "Install now" */	/* to the corner, then a known distance: where the cursor lands gives the pointer's gain */

			if (mstep < 8 && rdtsc() > t0 + tsc_hz * mseq[mstep].at) {
				mouse_move(mseq[mstep].dx, mseq[mstep].dy);
				mouse_button(mseq[mstep].b);
				mstep++;
			}
			mouse_pump();
			if (kstep < 4 && rdtsc() > t0 + tsc_hz * kseq[kstep].at)
				kbd_ascii((uint8_t)kseq[kstep++].key);
			if (rdtsc() > next_key && uart.rx_head == uart.rx_tail) {
				uart_rx_push(' ');
				next_key += tsc_hz * 2;

			}
		}
#endif
		if (inflight < 0) {
			inflight = apic_pending();
			src_apic = inflight >= 0;
			if (inflight < 0 && apic_extint_ok())
				inflight = pic_pending();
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
		run.tpr = (int32_t)(lapic_read(0x80) >> 4) & 15;			/* the guest's CR8 and the TPR of its local APIC are one register */
		run.irr_cls = apic_irr_cls();
#ifdef VMM_MODE_BIOS
		run.step_int3 = 1;							/* Windows runs with no debugger: its DbgBreakPoint must not become a second bugcheck */
#endif
		run.deadline = apic_deadline();
		{ uint64_t hd = hpet_deadline(); if (hd && (run.deadline == 0 || hd < run.deadline)) run.deadline = hd; }
		{ uint64_t md = mouse_deadline(); if (md && (run.deadline == 0 || md < run.deadline)) run.deadline = md; }
		if (pit.running && (run.deadline == 0 || pit.next_fire < run.deadline))
			run.deadline = pit.next_fire;
		{	/* never hand the vCPU over for longer than a quarter second: the heartbeat, the keyboard poll and the timers get their turn even when the guest asks for nothing */
			uint64_t cap = rdtsc() + tsc_hz / 4;

			if (run.deadline == 0 || run.deadline > cap)
				run.deadline = cap;
		}
		run.io_done = (uint32_t)io_done;
		run.io_value = io_value;
		io_done = 0;
#ifdef VMM_TEST_PROT
		run.step = (uint32_t)pt.step;
		if (pt.step && sot_obj(SOT_OBJ_VM_RUN, VM, (uint64_t)&run, 0, 0) == 0)
			r = 0;
		else if (pt.step) {						/* a module that cannot step (AMD today): the trace ends, and the guest is told (v[6]) */
			pt.step = pt.tracing = 0;
			run.step = 0;
			pt.v[6] = 38;
			(void)sot_obj(SOT_OBJ_VM_PROT, VM, pt.trace, 4096, SOT_R | SOT_W | SOT_X);
			continue;
		} else
#endif
		if ((r = sot_obj(SOT_OBJ_VM_RUN, VM, (uint64_t)&run, 0, 0)) != 0)
			die("VM_RUN", r);
		exits_cpu += run.exits_cpu;
		exit_kernel += run.exits_cpu;
		exit_n[run.reason & 7]++;
		if (!exit_t0)
			exit_t0 = rdtsc();
		lapic_write(0x80, (uint32_t)run.tpr << 4);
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
#ifdef VMM_HOOKBIOS
			if ((exits_user & 0x3FFF) == 0) { sot_puts("vmm: exits "); sot_puthex(exits_user); sot_puts(" port "); sot_puthex(run.io_port); sot_puts("\n"); }
#endif
			last_port = run.io_port;
			port_hist[run.io_port & 0xFFFF]++;
#ifdef VMM_HOOKBIOS
			if (hooked && exits_user < 300000 && (run.io_port == 0x1016 || run.io_port == 0x101A || run.io_port == 0x1010 || run.io_port == 0x1013 || run.io_port == 0x1015)) {
				static uint32_t seen[64]; static unsigned nseen;
				struct sot_vm_state g;

				if (sot_obj(SOT_OBJ_VM_GET, VM, (uint64_t)&g, 0, 0) == 0) {
					uint8_t *sp = ram + g.ss.base + (g.gpr[4] & 0xFFFF);
					static int pmd;

					if (!pmd && exits_user > 1500 && run.io_port == 0x101A) {	/* the loader's own stack: the thunk saved the 32-bit ESP on the real-mode stack at 0x147C */
						uint32_t pe = *(uint32_t *)(ram + g.ss.base + 0x147C), w = 0;

						pmd = 1;
						for (unsigned q = 0; q < 40; q++) { uint32_t v = *(uint32_t *)(ram + pe + q * 4); if (v >= 0x418000 && v < 0x419000) { w = v; break; } }
						sot_puts("vmm: loader TSC calibration [0x4c1320] "); sot_puthex(*(uint32_t *)(ram + 0x4c1320)); sot_puts("/"); sot_puthex(*(uint32_t *)(ram + 0x4c1324)); sot_puts(" host TSC Hz "); sot_puthex(tsc_hz); sot_puts("\nvmm: PM esp "); sot_puthex(pe); sot_puts(" ret "); sot_puthex(w); sot_puts("\n");
						if (w)
							dump_loader(w, pe);
					}
					uint32_t key = (run.io_port << 20) ^ (sp[6] | sp[7] << 8 | sp[8] << 16 | (uint32_t)sp[9] << 24);
					unsigned k;

					for (k = 0; k < nseen && seen[k] != key; k++)
						;
					if (k == nseen && nseen < 64) {
						seen[nseen++] = key;
						sot_puts("vmm: BIOS call port "); sot_puthex(run.io_port); sot_puts(" ax "); sot_puthex(run.io_value & 0xFFFF);
						sot_puts(" from "); sot_puthex(sp[8] | sp[9] << 8); sot_puts(":"); sot_puthex(sp[6] | sp[7] << 8); sot_puts("\n");
					}
				}
			}
#endif
			pio_rip = run.rip;
			if (run.io_str & 1) {							/* INS / OUTS: as many elements as the guest asked for */
				uint64_t n = 0;
				int64_t stride = (run.io_str & 4) ? -(int64_t)run.io_size : (int64_t)run.io_size;

				for (; n < run.io_count; n++) {
					uint64_t pa, v = 0;

					uint8_t *mp;

					if (guest_gva_to_gpa(&run, run.io_addr + (uint64_t)((int64_t)n * stride), &pa) != 0 || (mp = gpa_ptr(pa, run.io_size)) == 0)
						break;
					if (run.io_in) {
						v = io_in(run.io_port, run.io_size);
						for (unsigned k = 0; k < run.io_size; k++)
							mp[k] = (uint8_t)(v >> (8 * k));
					} else {
						for (unsigned k = 0; k < run.io_size; k++)
							v |= (uint64_t)mp[k] << (8 * k);
						io_out(run.io_port, run.io_size, (uint32_t)v);
					}
				}
				if (n == 0) {
					serial_flush();
					sot_puts("vmm: string I/O on memory that cannot be reached, address "); sot_puthex(run.io_addr); sot_puts("\n");
					dump_state();
					sot_exit(2);
				}
				io_value = n;
				io_done = 1;
				break;
			}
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
			while (!guest_done && inflight < 0 && apic_pending() < 0 && !(apic_extint_ok() && pic_pending() >= 0)) {
#ifdef VMM_HOOKBIOS
				{	/* an idle guest never comes back to the heartbeat: say what it waits for */
					static uint64_t nxt;

					if (rdtsc() > nxt) {
						nxt = rdtsc() + tsc_hz * 10;
						sot_puts("vmm: HLT-wait: LVT timer "); sot_puthex(lapic_read(0x320)); sot_puts(" init "); sot_puthex(lapic_read(0x380));
						sot_puts(" cur "); sot_puthex(lapic_read(0x390)); sot_puts(" div "); sot_puthex(lapic_read(0x3E0)); sot_puts(" tpr "); sot_puthex(lapic_read(0x80));
						sot_puts(" svr "); sot_puthex(lapic_read(0xF0)); sot_puts(" irr "); sot_puthex(lapic_read(0x200)); sot_puts(" isr "); sot_puthex(lapic_read(0x100)); sot_puts(" pit "); sot_puthex(pit.running); sot_puts("/"); sot_puthex(pit.reload); sot_puts("\n");
					}
				}
#endif
				pit_poll();
				apic_poll();
				hpet_poll();
#ifndef MUT_RX_ONE_IN_64
				host_rx_poll();						/* a key wakes an idle guest: uart_rx_push raises its line and this wait ends */
#endif
				if (rdtsc() - t0 > tsc_hz * GUEST_SECS)
					die("the guest has been idle too long", 0);
			}
			break;
		case SOT_VMEXIT_INTR:
			break;
#ifdef VMM_TEST_PROT
		case SOT_VMEXIT_STEP:						/* the traced page's instruction ran: take execute away again */
			pt.v[13]++;
			pt.step = 0;
			if (pt.tracing && sot_obj(SOT_OBJ_VM_PROT, VM, pt.trace, 4096, SOT_R | SOT_W) != 0)
				die("VM_PROT (trace)", pt.trace);
			break;
		case SOT_VMEXIT_EPT_PERM:					/* note it, give the page back whole, and let the instruction run again */
			if (pt.tracing && (run.gpa & ~0xFFFULL) == pt.trace && (run.qual & 4)) {
				uint32_t off = (uint32_t)(run.rip & 0xFFF) - 0x200;

				pt.v[10]++;
				if (off < 64)
					pt.v[11 + off / 32] |= 1u << (off % 32);
				if (sot_obj(SOT_OBJ_VM_PROT, VM, pt.trace, 4096, SOT_R | SOT_W | SOT_X) != 0)
					die("VM_PROT (trace, step)", run.gpa);
				pt.step = 1;					/* ...for one instruction */
				break;
			}
			pt.v[1]++;
			if (run.qual & 4) {					/* v[14]: the introspection library (vmm_vmi.c) reads, through the guest's own page
										 * tables, the six bytes init put where it is now executing: mov $42, %eax; ret */
				struct vmi_cpu vc = { run.cr0, run.cr3, run.cr4, run.efer };
				uint8_t ib[6] = { 0 };
				uint64_t pa = 0;

				pt.v[14] = vmi_read(&vc, run.rip, ib, 6) == VMI_OK && ib[0] == 0xB8 && ib[1] == 0x2A && ib[5] == 0xC3 &&
				    vmi_gva_to_gpa(&vc, run.rip, &pa, 0) == VMI_OK && pa == run.gpa;
			}
			pt.v[2] = (uint32_t)run.rip; pt.v[3] = (uint32_t)(run.rip >> 32);
			pt.v[4] = (uint32_t)(run.gpa >> 12); pt.v[5] = (uint32_t)run.qual;
			pt.v[7] = (uint32_t)run.gla; pt.v[8] = (uint32_t)(run.gla >> 32); pt.v[9] = run.gla_valid;
			if (sot_obj(SOT_OBJ_VM_PROT, VM, run.gpa & ~0xFFFULL, 4096, SOT_R | SOT_W | SOT_X) != 0)
				die("VM_PROT (restore)", run.gpa);
			break;
#endif
		case SOT_VMEXIT_EPT:
			ept_note(run.gpa);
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
		if (rdtsc() - t0 > tsc_hz * GUEST_SECS)
			die("the guest did not finish in time", iter);
	}
	serial_flush();
#ifdef VMM_RESULTS_PAGE
	results_page();
#endif
	for (unsigned v = 0; v < 256; v++)
		if (inj_hist[v]) {
			sot_puts("vmm: vector "); sot_puthex(v); sot_puts(" injected "); sot_puthex(inj_hist[v]); sot_puts(" times\n");
		}
	{ extern uint32_t st_fire, st_eoi, st_poll; sot_puts("vmm: lapic timer fired "); sot_puthex(st_fire); sot_puts(" eoi "); sot_puthex(st_eoi); sot_puts(" polls "); sot_puthex(st_poll); sot_puts("\n"); }
#ifdef VMM_HOOKBIOS
	{ struct sot_vm_state rs; if (sot_obj(SOT_OBJ_VM_GET, VM, (uint64_t)&rs, 0, 0) == 0 && (rs.rip >> 47)) winsym_report(&rs); }	/* a Windows that resets after a stop: why */
#endif
#ifdef VMM_TEST_ACPI
	if (fw_idle)
		sot_puts("vmm: the firmware was stopped there: done. I/O exits served here ");
	else
#endif
	sot_puts(guest_off ? "vmm: the guest powered off (ACPI S5): done. I/O exits served here " : "vmm: the guest asked for a reset: done. I/O exits served here ");
	sot_puthex(exits_user);
	sot_puts(", CPU exits served by the kernel ");
	sot_puthex(exits_cpu);
	sot_puts("\n");
	sot_exit(0);
}
