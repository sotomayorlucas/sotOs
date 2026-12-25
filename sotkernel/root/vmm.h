/* vmm.h -- what the pieces of the VMM share. */
#ifndef VMM_H
#define VMM_H

#include <sot.h>

extern uint8_t *ram;
extern uint64_t tsc_hz;
#define RAM_BYTES_		((uint64_t)RAM_MIB_ << 20)
#ifndef RAM_MIB_
#define RAM_MIB_		128
#endif

static inline uint64_t
rdtsc(void)
{
	uint32_t lo, hi;

	__asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return ((uint64_t)hi << 32) | lo;
}

/* The three string functions the monitor calls.  It does not define them: whoever links it does (vmm_main.c; a C library). */
void *memset(void *d, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);
size_t strlen(const char *s);

/* vmm_monitor.c: the monitor, and what it is given.  It takes nothing else from whoever starts it -- not a root task's slots, not an
 * image in its own binary -- so that the one who starts it need not be a root task (docs/vm-integration-design.md, step V2). */
struct vmm_boot {
	uint64_t	tsc_hz;			/* the TSC's rate, as the kernel measured it */
	uint64_t	vm;			/* slot of the capability the VM is asked through (SOT_OBJ_VM_*) */
	uint64_t	ram_frame;		/* slot of a Frame of VMM_RAM_FRAME_PAGES pages, mapped nowhere yet: the guest's RAM */
	uint64_t	rom_frame;		/* slot of a Frame of VMM_ROM_PAGES(firmware_len) pages: the firmware's ROM; not looked at without a firmware */
	const uint8_t	*kernel, *initrd;	/* a Linux bzImage and its initramfs, readable here; not looked at with a firmware */
	uint64_t	kernel_len, initrd_len;
	const uint8_t	*firmware;		/* the firmware's image (SeaBIOS, OVMF), readable here; not looked at without one */
	uint64_t	firmware_len;
};
#define VMM_RAM_FRAME_PAGES	((uint64_t)RAM_MIB_ * 256 + 512)	/* the RAM, and 2 MiB of slack to start it on a 2 MiB boundary */
#define VMM_ROM_MAX		0x400000ULL				/* a firmware image is at most this long */
#define VMM_ROM_PAGES(len)	(((uint64_t)(len) + 4095) / 4096)
void		vmm_run(const struct vmm_boot *b);	/* does not return: it ends the task when the guest is done */
extern uint64_t	guest_fw_bytes;			/* the firmware image's length, 0 without one: which firmware it is decides where the PM block goes (vmm_acpi.c) */

/* vmm_apic.c: the local APIC and the I/O APIC (both memory-mapped; reached through vmm_mmio.c) */
#define LAPIC_BASE	0xFEE00000ULL
#define IOAPIC_BASE	0xFEC00000ULL
void		apic_init(void);
int		apic_active(void);
int		apic_extint_ok(void);			/* the 8259 can interrupt the CPU (LAPIC off, or LINT0 is an unmasked ExtINT) */			/* the guest enabled its local APIC */
void		apic_poll(void);			/* time-driven events: the LAPIC timer */
int		apic_pending(void);			/* a vector the guest can take now, or -1 */
void		apic_taken(int vec);			/* it was injected */
int		apic_irr_cls(void);				/* 1 + the class of the highest vector waiting in the IRR, 0 = none */
void		hpet_poll(void);				/* the HPET comparators */
uint64_t	hpet_deadline(void);			/* the next comparator, as a TSC value; 0 = none */
uint64_t	apic_deadline(void);			/* the LAPIC timer's next expiry, as a TSC value; 0 = none */
uint32_t	lapic_read(uint32_t off);
void		lapic_write(uint32_t off, uint32_t v);
uint32_t	ioapic_read(uint32_t off);
void		ioapic_write(uint32_t off, uint32_t v);
void		kbd_irq(int level);			/* the keyboard's IRQ1 line */
void		mouse_move(int dx, int dy);		/* the mouse, in pixels; down is positive */
void		mouse_button(int b);			/* bit 0 left, 1 right, 2 middle */
uint64_t	mouse_deadline(void);			/* the TSC of the next packet, 0 if none is waiting */
void		mouse_pump(void);			/* one packet into the controller, when it has room */
void		kbd_ascii(uint8_t c);			/* a host key, as scancodes into the i8042 */
void		ioapic_irq(unsigned gsi, int level);	/* a device line changes */

/* vmm_mmio.c: an EPT exit on a device's memory */
int		guest_gva_to_gpa(const struct sot_vm_run *r, uint64_t va, uint64_t *pa);	/* through the guest's own page tables (or flat) */
int		mmio_exit(const struct sot_vm_run *run, struct sot_vm_run *next);	/* 0 = served (next says how to resume) */

/* vmm_acpi.c: the tables, in guest memory; returns the RSDP's guest-physical address */
uint64_t	acpi_build(void);
void	pc_pm_preset(uint32_t base);		/* vmm_pc.c: the PIIX4 PM block programmed as a firmware would */

/* vmm_blk.c: the VMM's disk (a virtio-blk of the host machine) */
int		blk_init(void);				/* 0, or negative: no such device */
uint64_t	blk_bytes(void);
int		blkd_init(void);			/* the second disk: the one the guest installs to */
uint64_t	blkd_bytes(void);
int		blkd_read(uint64_t lba512, void *dst, unsigned nsect);
int		blkd_write(uint64_t lba512, const void *src, unsigned nsect);
int		blk_read(uint64_t lba512, void *dst, unsigned nsect);

/* vmm_pc.c: PCI, CMOS, the keyboard controller, fw_cfg, ports 0x61/0x92/0x402; vmm_ide.c: the IDE channels.  io handlers return 1 if the port is theirs. */
void		pc_init(void);
int		pc_io_in(uint32_t port, uint32_t size, uint32_t *v);
int		pc_io_out(uint32_t port, uint32_t size, uint32_t v);
void		fwcfg_add(const char *name, const uint8_t *data, uint32_t len);	/* publish a file to the firmware */
void		pit2_ctl(uint8_t v);
void		pit2_write(uint8_t v);
uint32_t	pit2_read(void);
void		ide_init(int have_cd);
/* vmm_ahci.c: an AHCI controller with the CD on it, behind a PCI function of vmm_pc.c */
void		ahci_init(void);
int		ahci_present(void);
uint32_t	ahci_read(uint32_t off);
void		ahci_write(uint32_t off, uint32_t v);
int		ahci_owns(uint64_t gpa);		/* the guest-physical address is in its BAR */
void		pci_ahci_irq(void);
void		apic_msi(unsigned vec);
int		ide_io_in(uint32_t port, uint32_t size, uint32_t *v);
int		ide_io_out(uint32_t port, uint32_t size, uint32_t v);

int host_serial_getc(void);
void acpi_fwcfg(void);
void acpi_firmware_check(void);		/* -DVMM_TEST_ACPI: the tables as the firmware left them, read the way an OS reads them */
uint64_t uefi_cfg_table(const uint8_t guid[16]);	/* -DVMM_TEST_ACPI: what a UEFI firmware's configuration table pairs with that GUID, or 0 */
/* vmm_smbios.c: the guest's SMBIOS table (which machine this is) */
void smbios_fwcfg(void);		/* with a firmware: two fw_cfg files */
void smbios_place(void);		/* with none: the entry point in the F segment, the table behind it */
void smbios_firmware_check(void);	/* -DVMM_TEST_ACPI: the table as the firmware left it */
void fwcfg_add_rw(const char *name, uint8_t *data, uint32_t len);
uint8_t *gpa_ptr(uint64_t gpa, uint64_t n);
#endif /* VMM_H */
