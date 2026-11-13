/*
 * vmm_e1000.c -- the guest's network card as an Intel 82540EM (PCI 8086:100e, "PRO/1000 MT Desktop"), at 00:03.0.
 *
 * The card Windows has a driver for in the box and Linux's e1000 knows, and one that does not say "virtio": a guest that looks at its PCI bus for
 * the signs of a hypervisor finds an Intel network card.  What the guest sees is a register file of 128 KiB in a memory BAR (the registers a driver
 * actually uses), a microwire EEPROM read by bit-banging EECD (the driver takes the MAC address and the configuration from it, and checks that its
 * words add up to 0xBABA), a Marvell 88E1011 PHY behind MDIC (link up, 1000 Mb/s full duplex, autonegotiation done), a receive ring and a transmit ring
 * of 16-byte descriptors, the checksum offload and the TCP segmentation offload the Linux driver turns on, and the interrupt causes in ICR/IMS.
 * Its interrupt is INTA, routed by the _PRT of vmm_acpi.c to GSI 11.
 *
 * The frames go to, and come from, the synthetic network of vmm_net.c.  Not part of the TCB: ring 3, outside the 10k lines.
 */
#include "vmm.h"

#if defined(VMM_NET) && defined(VMM_NET_E1000)

#define IRQ_GSI		11
#define NREG		(NIC_MMIO_SIZE / 4)

/* registers (byte offsets) */
#define CTRL		0x0000
#define STATUS		0x0008
#define EECD		0x0010
#define EERD		0x0014
#define CTRL_EXT	0x0018
#define MDIC		0x0020
#define ICR		0x00C0
#define ITR		0x00C4
#define ICS		0x00C8
#define IMS		0x00D0
#define IMC		0x00D8
#define RCTL		0x0100
#define TCTL		0x0400
#define PBA		0x1000
#define RDBAL		0x2800
#define RDBAH		0x2804
#define RDLEN		0x2808
#define RDH		0x2810
#define RDT		0x2818
#define TDBAL		0x3800
#define TDBAH		0x3804
#define TDLEN		0x3808
#define TDH		0x3810
#define TDT		0x3818
#define RAL0		0x5400
#define RAH0		0x5404

/* interrupt causes */
#define IC_TXDW		0x01
#define IC_TXQE		0x02
#define IC_LSC		0x04
#define IC_RXDMT0	0x10
#define IC_RXT0		0x80

uint32_t e1000_nrd, e1000_nwr, e1000_nio, e1000_wlog[32][2], e1000_wn;	/* how much the driver touched the card, and its last writes (offset, value) */
static uint32_t io_addr;						/* the I/O BAR's IOADDR: IODATA reaches the register it names */
static uint32_t r[NREG];
static uint16_t eeprom[64];
static uint16_t phy[32];

static struct {					/* the microwire EEPROM, as the driver clocks it through EECD */
	uint32_t old, val_in;
	unsigned bitnum_in, bitnum_out;
	int reading;
} ee;

static void
irq_update(void)
{
	ioapic_irq(IRQ_GSI, (r[ICR / 4] & r[IMS / 4]) != 0);
}

static void
raise_cause(uint32_t c)
{
	r[ICR / 4] |= c;
	irq_update();
}

static void
build_eeprom(void)
{
	static const uint16_t tmpl[64] = {
		0x0000, 0x0000, 0x0000, 0x0000, 0xffff, 0x0000, 0x0000, 0x0000,
		0x3000, 0x1000, 0x6403, 0x100e, 0x8086, 0x100e, 0x8086, 0x3040,
		0x0008, 0x2000, 0x7e14, 0x0048, 0x1000, 0x00d8, 0x0000, 0x2700,
		0x6cc9, 0x3150, 0x0722, 0x040b, 0x0984, 0x0000, 0xc000, 0x0706,
		0x1008, 0x0000, 0x0f04, 0x7fff, 0x4d01, 0xffff, 0xffff, 0xffff,
		0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
		0x0100, 0x4000, 0x121c, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
		0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000,
	};
	uint16_t sum = 0;

	memcpy(eeprom, tmpl, sizeof(eeprom));
	for (unsigned i = 0; i < 3; i++)
		eeprom[i] = (uint16_t)(net_guest_mac[2 * i] | net_guest_mac[2 * i + 1] << 8);
	for (unsigned i = 0; i < 63; i++)
		sum = (uint16_t)(sum + eeprom[i]);
	eeprom[63] = (uint16_t)(0xBABA - sum);				/* the words add up to 0xBABA */
}

/* the PHY: a Marvell 88E1011, link up at 1000 Mb/s full duplex, autonegotiation complete */
static void
phy_reset(void)
{
	memset(phy, 0, sizeof(phy));
	phy[0] = 0x1140;						/* control: 1000 Mb/s, autonegotiation, full duplex */
	phy[1] = 0x796D;						/* status: link up, autonegotiation complete, all the speeds */
	phy[2] = 0x0141;						/* ID1 */
	phy[3] = 0x0C20;						/* ID2: M88E1011 (0x01410c20) */
	phy[4] = 0x01E1;						/* autonegotiation advertisement */
	phy[5] = 0x45E1;						/* link partner ability */
	phy[6] = 0x0001;
	phy[9] = 0x0300;						/* 1000BASE-T control */
	phy[10] = 0x7C00;						/* 1000BASE-T status */
	phy[15] = 0x3000;
	phy[16] = 0x0360;						/* specific control */
	phy[17] = 0xAC00;						/* specific status: 1000 Mb/s, full duplex, resolved, link up */
	phy[20] = 0x0D60;						/* extended specific control */
}

static void
mac_reset(void)
{
	memset(r, 0, sizeof(r));
	r[PBA / 4] = 0x00100030;
	r[0x0E00 / 4] = 0x602;						/* LEDCTL */
	r[CTRL / 4] = 0x00140240;					/* SWDPIN2 | SWDPIN0 | SPD_1000 | SLU */
	r[STATUS / 4] = 0x80080783;					/* full duplex, link up, 1000 Mb/s, the bus master enabled */
	r[RAL0 / 4] = (uint32_t)(net_guest_mac[0] | net_guest_mac[1] << 8 | net_guest_mac[2] << 16 | (uint32_t)net_guest_mac[3] << 24);
	r[RAH0 / 4] = (uint32_t)(net_guest_mac[4] | net_guest_mac[5] << 8) | 0x80000000u;
	memset(&ee, 0, sizeof(ee));
	net_rx_reset();
	irq_update();
}

/* ---- EECD: the driver clocks a 93C46 microwire EEPROM bit by bit (SK 1, CS 2, DI 4, DO 8) ---- */
static uint32_t
eecd_read(void)
{
	uint32_t v = (ee.old & 0xFFFFFFF7u) | 0x100 | 0x80;		/* the present and grant bits, always */

	if (ee.reading) {
		unsigned w = (ee.bitnum_out >> 4) & 0x3F, b = 15 - (ee.bitnum_out & 15);

		if ((eeprom[w] >> b) & 1)
			v |= 8;
	}
	return v;
}

static void
eecd_write(uint32_t v)
{
	uint32_t was = ee.old;

	ee.old = v & 0x77;						/* SK, CS, DI, FWE, REQ */
	if (!(v & 2))							/* chip select low: idle */
		return;
	if ((v ^ was) & 2) {						/* CS rose: start over */
		ee.val_in = 0;
		ee.bitnum_in = ee.bitnum_out = 0;
		ee.reading = 0;
	}
	if (!((v ^ was) & 1))						/* no clock edge */
		return;
	if (!(v & 1)) {							/* falling edge: the next bit */
		ee.bitnum_out++;
		return;
	}
	ee.val_in = (ee.val_in << 1) | ((v & 4) ? 1 : 0);
	if (++ee.bitnum_in == 9 && !ee.reading) {			/* 3 opcode bits and 6 address bits: a read starts at that word */
		ee.bitnum_out = ((ee.val_in & 0x3F) << 4) - 1;
		ee.reading = ((ee.val_in >> 6) & 7) == 6;
	}
}

/* ---- MDIC: one PHY register at a time, always PHY address 1 ---- */
static void
mdic_write(uint32_t v)
{
	uint32_t reg = (v >> 16) & 31, data = v & 0xFFFF, op = (v >> 26) & 3;

	if (((v >> 21) & 31) != 1) {					/* nobody else is there */
		r[MDIC / 4] = v | (1u << 28) | (1u << 30);
		return;
	}
	if (op == 2) {							/* read */
		v = (v & 0xFFFF0000u) | phy[reg];
	} else if (op == 1) {						/* write */
		if (reg == 0) {
			if (data & 0x8000)				/* reset: it is back at once */
				phy_reset();
			else
				phy[0] = (uint16_t)(data & ~0x0200u);	/* restart autonegotiation clears itself */
		} else if (reg != 1 && reg != 2 && reg != 3) {
			phy[reg] = (uint16_t)data;
		}
	}
	r[MDIC / 4] = v | (1u << 28);					/* ready */
	if (v & (1u << 29))
		raise_cause(0x200);					/* the MDI access is complete */
}

/* ---- the receive ring ---- */
static unsigned
rx_bufsize(void)
{
	uint32_t rc = r[RCTL / 4];
	unsigned sz = 2048u >> ((rc >> 16) & 3);

	return (rc & (1u << 25)) ? sz * 16 : sz;			/* BSEX */
}

void
e1000_rx_flush(void)
{
	unsigned any = 0;

	for (;;) {
		unsigned len, n = r[RDLEN / 4] / 16, flen, crc;
		const uint8_t *fr = net_rx_peek(&len);
		uint64_t desc, buf;
		uint8_t *d, *b;
		static uint8_t pad[1600 + 8];

		if (!fr || !(r[RCTL / 4] & 2) || n == 0)		/* nothing waiting, the receiver is off, or there is no ring */
			break;
		if (r[RDH / 4] == r[RDT / 4])				/* head caught the tail: no buffer free */
			break;
		flen = len < 60 ? 60 : len;
		crc = (r[RCTL / 4] & (1u << 26)) ? 0 : 4;		/* SECRC: the card strips the CRC itself (Windows asks for that); otherwise it is there and the driver cuts it off */
		memset(pad, 0, sizeof(pad));
		memcpy(pad, fr, len);					/* short frames are padded to 60 and a (zero) CRC follows: the driver cuts the last 4 bytes */
		if (flen + crc > rx_bufsize()) {
			net_rx_drop();
			continue;
		}
		desc = ((uint64_t)r[RDBAH / 4] << 32 | r[RDBAL / 4]) + 16ULL * r[RDH / 4];
		if ((d = gpa_ptr(desc, 16)) == 0)
			break;
		buf = (uint64_t)d[0] | (uint64_t)d[1] << 8 | (uint64_t)d[2] << 16 | (uint64_t)d[3] << 24 | (uint64_t)d[4] << 32 | (uint64_t)d[5] << 40 |
		    (uint64_t)d[6] << 48 | (uint64_t)d[7] << 56;
		if ((b = gpa_ptr(buf, flen + crc)) == 0) {
			net_rx_drop();
			continue;
		}
		memcpy(b, pad, flen + crc);
		d[8] = (uint8_t)(flen + crc); d[9] = (uint8_t)((flen + crc) >> 8);	/* length, with the CRC if it is there */
		d[10] = d[11] = 0;						/* packet checksum */
		d[12] = 0x03;							/* status: descriptor done, end of packet */
		d[13] = 0;							/* no errors */
		d[14] = d[15] = 0;
		r[RDH / 4] = (r[RDH / 4] + 1) % n;
		net_rx_drop();
		any = 1;
	}
	if (any)
		raise_cause(IC_RXT0);
}

/* ---- the transmit ring ---- */
static uint8_t txb[65536 + 256];
static unsigned txlen;
static struct {					/* the last context descriptor */
	uint8_t ipcss, ipcso, tucss, tucso;
	uint16_t ipcse, tucse, mss;
	uint8_t hdr_len;
	int tse, tcp;
} cx;

static void
put16be(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static uint16_t
fold(uint32_t s)
{
	while (s >> 16)
		s = (s & 0xFFFF) + (s >> 16);
	return (uint16_t)s;
}

static uint32_t
sum16(const uint8_t *p, unsigned n)
{
	uint32_t s = 0;

	for (; n > 1; n -= 2, p += 2)
		s += (uint32_t)(p[0] << 8 | p[1]);
	if (n)
		s += (uint32_t)(p[0] << 8);
	return s;
}

/* the checksum a data descriptor asked the card to fill in: the IP header's, and the TCP or UDP one over the segment (the driver left the
 * pseudo-header in the field; the card adds the segment and complements) */
static void
offload(uint8_t *f, unsigned n, unsigned popts)
{
	if (popts & 1) {						/* IXSM */
		unsigned end = cx.ipcse && cx.ipcse < n ? cx.ipcse + 1u : n;

		if (cx.ipcso + 1u < n && cx.ipcss < end) {
			uint16_t c;

			put16be(f + cx.ipcso, 0);
			c = (uint16_t)~fold(sum16(f + cx.ipcss, end - cx.ipcss));
			put16be(f + cx.ipcso, c);
		}
	}
	if (popts & 2) {						/* TXSM */
		unsigned end = cx.tucse && cx.tucse < n ? cx.tucse + 1u : n;

		if (cx.tucso + 1u < n && cx.tucss < end) {
			uint16_t c = (uint16_t)~fold(sum16(f + cx.tucss, end - cx.tucss));

			if (c == 0)
				c = 0xFFFF;					/* a zero UDP checksum means "none" */
			put16be(f + cx.tucso, c);
		}
	}
}

/* TCP segmentation: the descriptors held one big TCP segment with its headers up front (hdr_len bytes); cut it into mss-sized frames */
static void
segment(void)
{
	unsigned hl = cx.hdr_len, mss = cx.mss, total = txlen - hl, off = 0, k = 0;
	unsigned ipl = (unsigned)(txb[cx.ipcss] & 15) * 4, tcpoff = cx.tucss;
	static uint8_t fr[1600 + 256];

	if (mss == 0 || hl >= txlen || hl > 200 || mss > 1500 || ipl < 20 || tcpoff + 20 > hl)
		return;
	while (off < total || (total == 0 && k == 0)) {
		unsigned n = total - off < mss ? total - off : mss, last = off + n >= total, tl;
		uint32_t seq, s;
		uint16_t id, c;

		memcpy(fr, txb, hl);
		memcpy(fr + hl, txb + hl + off, n);
		tl = hl - tcpoff + n;					/* the TCP header and data of this frame */
		put16be(fr + cx.ipcss + 2, (uint16_t)(hl - cx.ipcss + n));	/* IP total length */
		id = (uint16_t)(fr[cx.ipcss + 4] << 8 | fr[cx.ipcss + 5]);
		put16be(fr + cx.ipcss + 4, (uint16_t)(id + k));
		seq = (uint32_t)fr[tcpoff + 4] << 24 | (uint32_t)fr[tcpoff + 5] << 16 | (uint32_t)fr[tcpoff + 6] << 8 | fr[tcpoff + 7];
		seq += off;
		fr[tcpoff + 4] = (uint8_t)(seq >> 24); fr[tcpoff + 5] = (uint8_t)(seq >> 16); fr[tcpoff + 6] = (uint8_t)(seq >> 8); fr[tcpoff + 7] = (uint8_t)seq;
		if (!last)
			fr[tcpoff + 13] = (uint8_t)(fr[tcpoff + 13] & ~0x09);	/* no FIN or PSH until the last one */
		if (k)
			fr[tcpoff + 13] = (uint8_t)(fr[tcpoff + 13] & ~0x80);	/* CWR only on the first */
		put16be(fr + cx.ipcso, 0);
		c = (uint16_t)~fold(sum16(fr + cx.ipcss, ipl));
		put16be(fr + cx.ipcso, c);
		put16be(fr + cx.tucso, 0);					/* the TCP checksum over the pseudo-header and the segment */
		s = sum16(fr + cx.ipcss + 12, 8) + 6 + tl;
		c = (uint16_t)~fold(s + sum16(fr + tcpoff, tl));
		put16be(fr + cx.tucso, c);
		net_backend_tx(fr, hl + n);
		off += n;
		k++;
		if (total == 0)
			break;
	}
}

static void
tx_run(void)
{
	unsigned n = r[TDLEN / 4] / 16, sent = 0;

	if (!(r[TCTL / 4] & 2) || n == 0)
		return;
	while (r[TDH / 4] != r[TDT / 4]) {
		uint64_t desc = ((uint64_t)r[TDBAH / 4] << 32 | r[TDBAL / 4]) + 16ULL * r[TDH / 4];
		uint8_t *d = gpa_ptr(desc, 16);
		uint32_t dw2, dw3;
		unsigned cmd, dtyp, len;

		if (!d)
			break;
		dw2 = (uint32_t)d[8] | (uint32_t)d[9] << 8 | (uint32_t)d[10] << 16 | (uint32_t)d[11] << 24;
		dw3 = (uint32_t)d[12] | (uint32_t)d[13] << 8 | (uint32_t)d[14] << 16 | (uint32_t)d[15] << 24;
		cmd = dw2 >> 24;
		if (cmd & 0x20) {					/* DEXT: an extended descriptor */
			dtyp = (dw2 >> 20) & 15;
			if (dtyp == 0) {				/* a context: where the checksums go, and how to segment */
				cx.ipcss = d[0]; cx.ipcso = d[1]; cx.ipcse = (uint16_t)(d[2] | d[3] << 8);
				cx.tucss = d[4]; cx.tucso = d[5]; cx.tucse = (uint16_t)(d[6] | d[7] << 8);
				cx.tse = (dw2 >> 26) & 1;
				cx.tcp = (dw2 >> 24) & 1;
				cx.hdr_len = d[13];
				cx.mss = (uint16_t)(d[14] | d[15] << 8);
				goto done;
			}
			len = dw2 & 0xFFFFF;
		} else {
			len = dw2 & 0xFFFF;
		}
		{
			uint64_t buf = (uint64_t)d[0] | (uint64_t)d[1] << 8 | (uint64_t)d[2] << 16 | (uint64_t)d[3] << 24 | (uint64_t)d[4] << 32 | (uint64_t)d[5] << 40 |
			    (uint64_t)d[6] << 48 | (uint64_t)d[7] << 56;
			const uint8_t *src = gpa_ptr(buf, len);

			if (src && txlen + len <= 65536) {
				memcpy(txb + txlen, src, len);
				txlen += len;
			}
		}
		if (cmd & 1) {						/* end of packet */
			if ((cmd & 0x20) && cx.tse)
				segment();
			else if (txlen) {
				if (cmd & 0x20)
					offload(txb, txlen, (dw3 >> 8) & 0xFF);
				net_backend_tx(txb, txlen);
			}
			txlen = 0;
			sent = 1;
		}
done:
		if (cmd & 8)						/* RS: report status, descriptor done */
			d[12] |= 1;
		r[TDH / 4] = (r[TDH / 4] + 1) % n;
	}
	if (sent)
		raise_cause(IC_TXDW | IC_TXQE);
	e1000_rx_flush();						/* what these frames made the network say */
}

/* ---- the register file ---- */
uint32_t
e1000_mmio_read(uint32_t off, unsigned size)
{
	uint32_t v, idx = (off & ~3u) / 4;

	e1000_nrd++;
	if (idx >= NREG)
		return 0;
	switch (off & ~3u) {
	case EECD: v = eecd_read(); break;
	case EERD: {
		uint32_t e = r[EERD / 4];

		if (e & 1) {						/* a read the driver started (the 82540 normally clocks EECD, but an EERD read works) */
			unsigned a = (e >> 8) & 0xFF;

			v = (uint32_t)(a < 64 ? eeprom[a] : 0xFFFF) << 16 | 0x10 | (e & ~1u & 0xFFFF);
		} else {
			v = e;
		}
		break;
	}
	case ICR:
		v = r[ICR / 4];
		r[ICR / 4] = 0;						/* read to clear */
		irq_update();
		break;
	case ICS: v = r[ICR / 4]; break;
	default:
		v = (off & ~3u) >= 0x4000 && (off & ~3u) < 0x4100 ? 0 : r[idx];	/* the statistics registers read as zero */
		break;
	}
	v >>= 8 * (off & 3);
	return size >= 4 ? v : v & ((1u << (8 * size)) - 1);
}

void
e1000_mmio_write(uint32_t off, unsigned size, uint32_t v)
{
	uint32_t idx = (off & ~3u) / 4;

	e1000_nwr++;
	e1000_wlog[e1000_wn % 32][0] = off;
	e1000_wlog[e1000_wn++ % 32][1] = v;
	if (idx >= NREG)
		return;
	if (size < 4) {							/* a partial write: merge into the register */
		uint32_t m = ((1u << (8 * size)) - 1) << (8 * (off & 3));

		v = (r[idx] & ~m) | ((v << (8 * (off & 3))) & m);
	}
	switch (off & ~3u) {
	case CTRL:
		if (v & (1u << 26)) {					/* RST: the whole card starts over */
			mac_reset();
			phy_reset();
			return;
		}
		if (v & (1u << 31))					/* PHY_RST */
			phy_reset();
		r[idx] = v & ~(1u << 31);
		break;
	case STATUS: break;						/* read only */
	case EECD: eecd_write(v); r[idx] = v; break;
	case EERD: r[idx] = v; break;
	case MDIC: mdic_write(v); break;
	case ICS: raise_cause(v); break;
	case IMS: r[IMS / 4] |= v; irq_update(); break;
	case IMC: r[IMS / 4] &= ~v; irq_update(); break;
	case ICR: r[ICR / 4] &= ~v; irq_update(); break;		/* write one to clear */
	case RCTL:
		r[idx] = v;
		e1000_rx_flush();
		break;
	case RDT: r[idx] = v; e1000_rx_flush(); break;
	case RDH: r[idx] = v; break;
	case TDT: r[idx] = v; tx_run(); break;
	case TCTL: r[idx] = v; tx_run(); break;
	default:
		r[idx] = v;
		break;
	}
}

/* the I/O BAR: IOADDR at +0 names a register, IODATA at +4 reads or writes it (what a driver uses when it does not map the memory BAR for a register) */
int
net_io_in(uint32_t port, uint32_t size, uint32_t *v)
{
	uint32_t base = pci_net_bar();

	if (base == 0 || port < base || port + size > base + 0x40)
		return 0;
	e1000_nio++;
	*v = port - base < 4 ? io_addr : (port - base) < 8 ? e1000_mmio_read(io_addr & 0x1FFFC, 4) : 0;
	if (size < 4)
		*v &= (1u << (8 * size)) - 1;
	return 1;
}

int
net_io_out(uint32_t port, uint32_t size, uint32_t v)
{
	uint32_t base = pci_net_bar();

	if (base == 0 || port < base || port + size > base + 0x40)
		return 0;
	e1000_nio++;
	if (port - base < 4)
		io_addr = v;
	else if (port - base < 8)
		e1000_mmio_write(io_addr & 0x1FFFC, 4, v);
	return 1;
}

void
net_init(void)
{
	build_eeprom();
	mac_reset();
	phy_reset();
	net_backend_init();
	sot_puts("vmm: virtual network: an Intel 82540EM (e1000, 8086:100e) at 00:03.0, GSI 11; the network behind it is synthetic (DHCP 10.0.2.15, every name gets an address of its own, a TCP sink; policy rules: ");
	sot_puthex(net_backend_rules());
	sot_puts(")\n");
}

#else
uint32_t e1000_nrd, e1000_nwr, e1000_nio, e1000_wlog[32][2], e1000_wn;
uint32_t e1000_mmio_read(uint32_t off, unsigned size) { (void)off; (void)size; return 0; }
void e1000_mmio_write(uint32_t off, unsigned size, uint32_t v) { (void)off; (void)size; (void)v; }
void e1000_rx_flush(void) {}
#endif
