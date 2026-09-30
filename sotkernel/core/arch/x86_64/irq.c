/*
 * irq.c -- I/O APIC lines bound to notifications.  A line is masked when it fires and stays masked until its owner
 * acknowledges (level-triggered lines would storm otherwise); a notification whose arena has died drops the signal and the
 * line stays masked -- a dead driver cannot flood the machine.  The I/O APIC page is mapped uncached into the kernel tables
 * the first time it is needed, which is before the allocator freezes.
 */
#include <stddef.h>
#include <stdint.h>

#include "acpi.h"
#include "apic.h"
#include "idt.h"
#include "ipc.h"
#include "irq.h"
#include "paging.h"
#include "../../kassert.h"
#include "../../kprintf.h"

struct binding {
	uint8_t		used, masked, level, low;
	uint64_t	nf_cid, badge;
};

static struct binding bind[IRQ_GSI_MAX];
static volatile uint32_t *ioapic;
static unsigned ioapic_pins;

static uint32_t
io_read(unsigned reg)
{
	ioapic[0] = reg;
	return ioapic[4];
}

static void
io_write(unsigned reg, uint32_t v)
{
	ioapic[0] = reg;
	ioapic[4] = v;
}

static int
ioapic_ready(void)
{
	if (ioapic != NULL)
		return 1;
	if (acpi_ioapic_addr == 0 || acpi_ioapic_gsi_base != 0 || apic_id() > 254)
		return 0;			/* no I/O APIC, a second-tier layout, or an APIC id an RTE cannot address */
	ioapic = paging_map_mmio(acpi_ioapic_addr);
	ioapic_pins = ((io_read(1) >> 16) & 0xFF) + 1;
	kprintf("irq: I/O APIC at %x with %u pins\n", acpi_ioapic_addr, ioapic_pins);
	return 1;
}

static void
rte_write(unsigned gsi, uint32_t low)
{
	io_write(0x11 + 2 * gsi, (uint32_t)apic_id() << 24);
	io_write(0x10 + 2 * gsi, low);
}

static uint32_t
rte_low(unsigned gsi, int masked)
{
	const struct binding *b = &bind[gsi];

	return (IRQ_VEC_BASE + gsi) | (b->low ? 1u << 13 : 0) | (b->level ? 1u << 15 : 0) | (masked ? 1u << 16 : 0);
}

int
irq_bind(unsigned gsi, unsigned level, unsigned active_low, uint64_t nf_cid, uint64_t badge)
{
	if (gsi >= IRQ_GSI_MAX || !ioapic_ready() || gsi >= ioapic_pins)
		return -1;
	if (bind[gsi].used)
		return -2;
	bind[gsi] = (struct binding){ 1, 0, (uint8_t)(level != 0), (uint8_t)(active_low != 0), nf_cid, badge };
	rte_write(gsi, rte_low(gsi, 0));
	return 0;
}

void
irq_unbind(unsigned gsi)
{
	if (gsi >= IRQ_GSI_MAX || !bind[gsi].used || ioapic == NULL)
		return;
	rte_write(gsi, 1u << 16);			/* masked, before anything else changes */
	bind[gsi] = (struct binding){ 0 };
}

int
irq_ack(unsigned gsi)
{
	if (gsi >= IRQ_GSI_MAX || !bind[gsi].used)
		return -1;
	bind[gsi].masked = 0;
#ifdef SOTK_TRACE_IRQ
	kprintf("irq: ack gsi=%u\n", gsi);
#endif
	rte_write(gsi, rte_low(gsi, 0));
	return 0;
}

struct trapframe *
irq_dispatch(struct trapframe *tf)
{
	unsigned gsi = (unsigned)(tf->vec - IRQ_VEC_BASE);
	struct binding *b;

	KASSERT(gsi < IRQ_GSI_MAX);
	b = &bind[gsi];
	if (!b->used) {				/* a line nobody owns fired: keep it quiet */
		rte_write(gsi, 1u << 16);
		apic_eoi();
		return tf;
	}
#ifdef SOTK_TRACE_IRQ
	kprintf("irq: fire gsi=%u\n", gsi);
#endif
	rte_write(gsi, rte_low(gsi, 1));	/* masked until the owner acknowledges */
	b->masked = 1;
	apic_eoi();
	return ipc_signal_irq(tf, b->nf_cid, b->badge);
}
