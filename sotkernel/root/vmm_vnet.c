/*
 * vmm_vnet.c -- the guest's network card, as a legacy virtio-net (PCI 1af4:1000) at 00:03.0.
 *
 * Its registers are in an I/O BAR and its interrupt is INTA, routed by the _PRT of vmm_acpi.c to GSI 11.  Linux has the driver; Windows has none in the
 * box (see vmm_e1000.c for the card Windows knows).  The frames go to, and come from, the synthetic network of vmm_net.c.
 *
 * Not part of the TCB: ring 3, outside the 10k lines.
 */
#include "vmm.h"

#if defined(VMM_NET) && !defined(VMM_NET_E1000)

#define QN		256				/* the queue size of both queues: legacy virtio has the device say it */
#define IRQ_GSI		11
#define HDR		10				/* struct virtio_net_hdr without VIRTIO_NET_F_MRG_RXBUF */
#define F_MAC		(1u << 5)
#define F_STATUS	(1u << 16)

/* ---- the device: registers and queues ---- */
struct vq {
	uint64_t desc, avail, used;
	uint16_t last_avail, used_idx;
	int on;
};

static struct {
	uint32_t feat_guest;
	uint32_t pfn[2];
	uint16_t qsel;
	uint8_t status, isr;
	struct vq q[2];			/* 0 receive, 1 transmit */
} nic;

static uint16_t
rd16(uint64_t gpa)
{
	const uint8_t *p = gpa_ptr(gpa, 2);

	return p ? (uint16_t)(p[0] | p[1] << 8) : 0;
}

static uint32_t
rd32(uint64_t gpa)
{
	const uint8_t *p = gpa_ptr(gpa, 4);

	return p ? (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24 : 0;
}

static uint64_t
rd64(uint64_t gpa)
{
	return rd32(gpa) | (uint64_t)rd32(gpa + 4) << 32;
}

static void
wr16(uint64_t gpa, uint16_t v)
{
	uint8_t *p = gpa_ptr(gpa, 2);

	if (p) {
		p[0] = (uint8_t)v;
		p[1] = (uint8_t)(v >> 8);
	}
}

static void
wr32(uint64_t gpa, uint32_t v)
{
	uint8_t *p = gpa_ptr(gpa, 4);

	if (p)
		for (unsigned k = 0; k < 4; k++)
			p[k] = (uint8_t)(v >> (8 * k));
}

static void
irq_update(void)
{
	ioapic_irq(IRQ_GSI, nic.isr != 0);
}

static void
vq_setup(unsigned n)
{
	struct vq *q = &nic.q[n];
	uint64_t base = (uint64_t)nic.pfn[n] << 12;

	memset(q, 0, sizeof(*q));
	if (base == 0 || gpa_ptr(base, 4096) == 0)
		return;
	q->desc = base;
	q->avail = base + 16 * QN;
	q->used = (q->avail + 6 + 2 * QN + 4095) & ~4095ULL;		/* the used ring starts on the next page */
	q->on = 1;
}

/* the bytes of a descriptor chain the driver made readable (a frame to send), up to max */
static unsigned
chain_read(const struct vq *q, uint16_t head, uint8_t *out, unsigned max)
{
	unsigned got = 0, idx = head;

	for (unsigned n = 0; n < 32; n++) {
		uint64_t d = q->desc + 16ULL * (idx % QN), addr = rd64(d);
		uint32_t len = rd32(d + 8);
		uint16_t flags = rd16(d + 12), next = rd16(d + 14);
		const uint8_t *src;

		if (flags & 2)
			break;							/* a write-only buffer: nothing to read */
		if (len > max - got)
			len = max - got;
		if ((src = gpa_ptr(addr, len)) != 0) {
			memcpy(out + got, src, len);
			got += len;
		}
		if (!(flags & 1))
			break;
		idx = next;
	}
	return got;
}

/* write data into the buffers the driver made writable for a received frame; returns what was written */
static unsigned
chain_write(const struct vq *q, uint16_t head, const uint8_t *data, unsigned n)
{
	unsigned put = 0, idx = head;

	for (unsigned k = 0; k < 32 && put < n; k++) {
		uint64_t d = q->desc + 16ULL * (idx % QN), addr = rd64(d);
		uint32_t len = rd32(d + 8);
		uint16_t flags = rd16(d + 12), next = rd16(d + 14);
		uint8_t *dst;

		if (!(flags & 2))
			break;
		if (len > n - put)
			len = n - put;
		if ((dst = gpa_ptr(addr, len)) != 0) {
			memcpy(dst, data + put, len);
			put += len;
		}
		if (!(flags & 1))
			break;
		idx = next;
	}
	return put;
}

static void
used_put(struct vq *q, uint16_t head, uint32_t len)
{
	uint64_t e = q->used + 4 + 8ULL * (q->used_idx % QN);

	wr32(e, head);
	wr32(e + 4, len);
	q->used_idx++;
	__asm__ volatile("" ::: "memory");
	wr16(q->used + 2, q->used_idx);
}


static void
rx_flush(void)
{
	struct vq *q = &nic.q[0];
	int any = 0;

	if (!q->on)
		return;
	for (;;) {
		uint16_t head;
		static uint8_t buf[HDR + 1600];
		unsigned len, put;
		const uint8_t *fr = net_rx_peek(&len);

		if (!fr)
			break;

		if (q->last_avail == rd16(q->avail + 2))
			break;							/* no buffer posted yet: the frame waits */
		head = rd16(q->avail + 4 + 2 * (q->last_avail % QN));
		memset(buf, 0, HDR);
		memcpy(buf + HDR, fr, len);
		put = chain_write(q, head, buf, HDR + len);
		used_put(q, head, put);
		q->last_avail++;
		net_rx_drop();
		any = 1;
	}
	if (any) {
		nic.isr |= 1;
		irq_update();
	}
}

/* ---- transmit queue ---- */
static void
tx_process(void)
{
	struct vq *q = &nic.q[1];
	int any = 0;

	if (!q->on)
		return;
	while (q->last_avail != rd16(q->avail + 2)) {
		uint16_t head = rd16(q->avail + 4 + 2 * (q->last_avail % QN));
		static uint8_t buf[2048];
		unsigned n = chain_read(q, head, buf, sizeof(buf));

		if (n > HDR)
			net_backend_tx(buf + HDR, n - HDR);
		used_put(q, head, 0);
		q->last_avail++;
		any = 1;
	}
	if (any) {
		nic.isr |= 1;
		irq_update();
	}
	rx_flush();								/* what the frames just sent made the network say */
}

/* ---- the registers ---- */
#define REG_SIZE	0x20

static uint32_t
reg_dword(unsigned off)
{
	switch (off) {
	case 0x00: return F_MAC | F_STATUS;
	case 0x04: return nic.feat_guest;
	case 0x08: return nic.pfn[nic.qsel & 1];
	case 0x0C: return (nic.qsel < 2 ? QN : 0) | (uint32_t)nic.qsel << 16;
	case 0x10: return (uint32_t)nic.status << 16 | (uint32_t)nic.isr << 24;
	case 0x14: return (uint32_t)net_guest_mac[0] | (uint32_t)net_guest_mac[1] << 8 | (uint32_t)net_guest_mac[2] << 16 | (uint32_t)net_guest_mac[3] << 24;
	case 0x18: return (uint32_t)net_guest_mac[4] | (uint32_t)net_guest_mac[5] << 8 | 1u << 16;	/* the link is up */
	default: return 0;
	}
}

int
net_io_in(uint32_t port, uint32_t size, uint32_t *v)
{
	uint32_t base = pci_net_bar(), off, w;

	if (base == 0 || port < base || port + size > base + REG_SIZE)
		return 0;
	off = port - base;
	w = reg_dword(off & ~3u) >> (8 * (off & 3));
	*v = size == 1 ? (w & 0xFF) : size == 2 ? (w & 0xFFFF) : w;
	if (off <= 0x13 && off + size > 0x13) {				/* reading the interrupt status clears it, and drops the line */
		nic.isr = 0;
		irq_update();
	}
	return 1;
}

static void
dev_reset(void)
{
	nic.status = 0;
	nic.isr = 0;
	nic.feat_guest = 0;
	nic.pfn[0] = nic.pfn[1] = 0;
	memset(nic.q, 0, sizeof(nic.q));
	net_rx_reset();
	irq_update();
}

int
net_io_out(uint32_t port, uint32_t size, uint32_t v)
{
	uint32_t base = pci_net_bar(), off;

	if (base == 0 || port < base || port + size > base + REG_SIZE)
		return 0;
	off = port - base;
	switch (off) {
	case 0x04: nic.feat_guest = v; break;
	case 0x08:
		nic.pfn[nic.qsel & 1] = v;
		if (nic.qsel < 2)
			vq_setup(nic.qsel);
		break;
	case 0x0E: nic.qsel = (uint16_t)v; break;
	case 0x10:
		if ((v & 0xFFFF) == 1)
			tx_process();
		else
			rx_flush();
		break;
	case 0x12:
		if ((v & 0xFF) == 0)
			dev_reset();
		else
			nic.status = (uint8_t)v;
		break;
	default: break;
	}
	return 1;
}

void
net_init(void)
{
	dev_reset();
	net_backend_init();
	sot_puts("vmm: virtual network: a virtio-net at 00:03.0, GSI 11; the network behind it is synthetic (DHCP 10.0.2.15, every name gets an address of its own, a TCP sink; policy rules: ");
	sot_puthex(net_backend_rules());
	sot_puts(")\n");
}

#elif !defined(VMM_NET)
int net_io_in(uint32_t port, uint32_t size, uint32_t *v) { (void)port; (void)size; (void)v; return 0; }
int net_io_out(uint32_t port, uint32_t size, uint32_t v) { (void)port; (void)size; (void)v; return 0; }
#endif
