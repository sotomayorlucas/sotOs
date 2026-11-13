/* vmm.h -- what the pieces of the VMM share. */
#ifndef VMM_H
#define VMM_H

#include <sot.h>

/* VMM_TAG (TAG=1 in build_vmm.sh): every line the monitor itself writes (its messages, the OCSF events, the operator console's answers) starts with the byte 0x1E, and the guest's console output
 * does not, so that tools/guest_view.py can tell the two streams apart without cutting the guest's own bytes (a full-screen installer is not made of lines). */
static inline int64_t vmm_raw_write(const void *b, size_t n) { return sot_write(b, n); }
#ifdef VMM_TAG
int64_t vmm_write_tagged(const void *b, size_t n);
void vmm_puts_tagged(const char *s);
void vmm_puthex_tagged(uint64_t v);
void vmm_tag_end_line(void);
#define sot_write(b, n)	vmm_write_tagged((b), (n))
#define sot_puts(s)	vmm_puts_tagged(s)
#define sot_puthex(v)	vmm_puthex_tagged(v)
#else
static inline void vmm_tag_end_line(void) {}
#endif

extern uint8_t *ram;
extern uint64_t tsc_hz;
#define RAM_BYTES_		((uint64_t)RAM_MIB_ << 20)
#ifndef RAM_MIB_
#define RAM_MIB_		128
#endif

extern uint64_t vtsc_skew;

/* the host's TSC */
static inline uint64_t
host_rdtsc(void)
{
	uint32_t lo, hi;

	__asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return ((uint64_t)hi << 32) | lo;
}

/* the guest machine's time: the host's TSC less the time the monitor held the guest stopped, so that every device clock (PIT, HPET, the APIC timer)
 * stands still during a pause, like the guest's own TSC (SOT_OBJ_VM_RUN's tsc_hold).  Deadlines handed to the kernel go back to host time. */
static inline uint64_t
rdtsc(void)
{
	return host_rdtsc() - vtsc_skew;
}

void *memset(void *d, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);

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
void fwcfg_add_rw(const char *name, uint8_t *data, uint32_t len);
uint8_t *gpa_ptr(uint64_t gpa, uint64_t n);
/* the JSON event builder of vmm_trace.c (OCSF 1.3.0 NDJSON, as sottrace writes it): begin an event, append fields with lput/ju/jtext, then jend */
void		lput(const char *s);
void		ju(uint64_t v);
void		jtext(const char *s);
void		jbegin(uint32_t cls, const char *cname, uint32_t act, const char *aname, uint32_t sev, uint64_t pid, const char *comm);
void		jend(void);
void		janchor(void);
extern int	jhasbytes;
extern uint64_t	jbytes;
extern const char *jextra;

/* the e1000 front end (vmm_e1000.c): a 128 KiB register file in a memory BAR, found by the guest's own PCI enumeration */
#define NIC_MMIO_SIZE	0x20000
uint32_t	e1000_mmio_read(uint32_t off, unsigned size);
void		e1000_mmio_write(uint32_t off, unsigned size, uint32_t v);
void		e1000_rx_flush(void);
uint64_t	pci_nic_mem_bar(void);			/* where the guest put it, or 0 (not there, or memory decoding off) */

/* holding the guest stopped (vmm_main.c): the network policy does it, or the operator with 0x15 on the console; 0x14 resumes.  The time it was held is taken off its clocks. */
void		vm_pause(void);
int		vm_paused(void);
void		vm_resume(void);

/* the virtual network card (vmm_net.c): a legacy virtio-net behind a synthetic network (ARP, DHCP, DNS, ICMP, a TCP sink), every flow logged */
void		net_init(void);
/* the synthetic network behind a card (vmm_net.c): a front end hands it each frame the guest sends and takes the frames it has for the guest */
extern const uint8_t net_guest_mac[6];
void		net_backend_init(void);
unsigned	net_backend_rules(void);
int		netpol_add(const char *text, unsigned n);	/* the operator's console: a rule in front of the others (-1: the line meant nothing) */
void		netpol_clear(void);
int		netpol_text(unsigned i, char *out, unsigned max);	/* rule i as a line, -1 past the last */
int		syspol_add(const char *text, unsigned n);
void		syspol_clear(void);
int		syspol_text(unsigned i, char *out, unsigned max);
extern int	trace_armed;					/* is the system-call interception on? (the operator's "trace on|off", a network trigger) */
void		trace_arm(int on);
void		net_trigger_set(const char *host);		/* arm the trace when the guest resolves this name ("" = none) */
const char	*net_trigger_get(void);
int		op_feed(int c);					/* the operator's byte from the console: 1 if the command line consumed it (0x1D opens one) */
void		net_backend_tx(const uint8_t *f, unsigned len);
const uint8_t	*net_rx_peek(unsigned *len);		/* the next frame waiting for the guest, or 0 */
void		net_rx_drop(void);			/* ...which the front end has delivered */
void		net_rx_reset(void);
void		netpol_load(const char *text, unsigned n);
int		net_io_in(uint32_t port, uint32_t size, uint32_t *v);
int		net_io_out(uint32_t port, uint32_t size, uint32_t v);
uint32_t	pci_net_bar(void);

#endif /* VMM_H */
