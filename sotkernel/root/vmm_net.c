/*
 * vmm_net.c -- an Intel 82574L gigabit Ethernet controller (8086:10D3), the card Windows has a driver for in the box (e1i65x64.sys).
 * Pure logic: registers in, frames out through net_backend_tx, frames in through net_rx, an interrupt through net_irq.  Guest memory
 * only through gpa_ptr, which bounds it.
 *
 * What it models: reset, the NVM through EERD (the MAC address and a valid checksum), the PHY through MDIC (link up, 1000 Mb/s, full
 * duplex), the interrupt cause/mask registers, one transmit ring (legacy and advanced descriptors) and one receive ring (legacy and
 * extended descriptors).  What it does not: checksum and segmentation offload (a frame goes out as the guest left it; a burst longer
 * than a frame is dropped and counted), packet-split receive, MSI-X, VLAN, wake-up, flash.  Statistics read as zero.
 *
 * Nothing the guest writes is trusted: ring bases, lengths and indices are checked on every use, a walk of a ring is bounded by the
 * ring's size, and a frame never grows past NET_FRAME_MAX.
 */
#include "vmm.h"
#include "vmm_net.h"

enum { CTRL = 0x0, STATUS = 0x8, EECD = 0x10, EERD = 0x14, CTRL_EXT = 0x18, MDIC = 0x20, ICR = 0xC0, ICS = 0xC8, IMS = 0xD0, IMC = 0xD8,
       IAM = 0xE0, RCTL = 0x100, TCTL = 0x400, TIPG = 0x410, PBA = 0x1000, EEMNGCTL = 0x1010, RDBAL = 0x2800, RDBAH = 0x2804, RDLEN = 0x2808,
       RDH = 0x2810, RDT = 0x2818, TDBAL = 0x3800, TDBAH = 0x3804, TDLEN = 0x3808, TDH = 0x3810, TDT = 0x3818, RFCTL = 0x5008,
       RAL0 = 0x5400, RAH0 = 0x5404, SWSM = 0x5B50 };
enum { I_TXDW = 1u << 0, I_TXQE = 1u << 1, I_LSC = 1u << 2, I_RXT0 = 1u << 7, I_MDAC = 1u << 9 };
#define NREG	(0x8000 / 4)
#define RXQ	8

static struct {
	uint32_t reg[NREG], icr, ims;
	uint16_t phy[32], nvm[64];
	uint8_t mac[6];
	int link_event;						/* a link change the driver has not been told of: told when it unmasks LSC */
	uint8_t tx[NET_FRAME_MAX];
	unsigned txlen;
	int txdrop;
	uint8_t rxq[RXQ][NET_FRAME_MAX];
	uint16_t rxq_len[RXQ];
	unsigned rxq_h, rxq_n;
	struct net_stats st;
} n;

#define R(off)	n.reg[(off) >> 2]

const struct net_stats *net_stats(void) { return &n.st; }

static void
cause(uint32_t bits)
{
	n.icr |= bits;
	if (n.icr & n.ims) {
		n.st.irqs++;
		net_irq();
	}
}

static void
link_event(void)
{
	if (n.ims & I_LSC)
		cause(I_LSC);
	else
		n.link_event = 1;
}

static void
net_reset(void)
{
	static const uint16_t phy0[32] = { [0] = 0x1140, [1] = 0x796D, [2] = 0x0141, [3] = 0x0CB1, [4] = 0x0DE1, [5] = 0xCDE1, [6] = 0x000F,
		[9] = 0x0E00, [10] = 0x7C00, [15] = 0x3000, [16] = 0x0350, [17] = 0xAC08 };

	memset(n.reg, 0, sizeof(n.reg));
	memcpy(n.phy, phy0, sizeof(n.phy));
	n.icr = n.ims = 0;
	n.txlen = 0; n.txdrop = 0;
	n.rxq_h = n.rxq_n = 0;
	R(CTRL) = 0x241;						/* full duplex, set link up, 1000 Mb/s */
	R(EECD) = 0x300;						/* NVM present, auto-read done */
	R(EEMNGCTL) = 1u << 18;					/* configuration done */
	R(PBA) = 0x00140014;
	R(TIPG) = 0x00602008;
	R(RAL0) = (uint32_t)n.mac[0] | (uint32_t)n.mac[1] << 8 | (uint32_t)n.mac[2] << 16 | (uint32_t)n.mac[3] << 24;
	R(RAH0) = (uint32_t)n.mac[4] | (uint32_t)n.mac[5] << 8 | 1u << 31;
	n.link_event = 1;
	n.st.resets++;
}

void
net_init(const uint8_t mac[6])
{
	static const uint16_t nvm0[64] = {
		0, 0, 0, 0x0420, 0xF746, 0x2010, 0xFFFF, 0xFFFF, 0, 0, 0x026B, 0xA01F, 0x8086, 0x10D3, 0, 0x8058,
		0, 0x2001, 0x7E7C, 0xFFFF, 0x1000, 0x00C8, 0, 0x2704, 0x6CC9, 0x3150, 0x070E, 0x460B, 0x2D84, 0x0100, 0xF000, 0x0706,
		0x6000, 0x0080, 0x0F04, 0x7FFF, 0x4F01, 0xC600, 0, 0x20FF, 0x0028, 0x0003, 0, 0, 0, 0x0003, 0, 0xFFFF,
		0x0100, 0xC000, 0x121C, 0xC007, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0, 0x0120, 0xFFFF, 0 };
	uint16_t sum = 0;

	memset(&n, 0, sizeof(n));
	memcpy(n.mac, mac, 6);
	memcpy(n.nvm, nvm0, sizeof(n.nvm));
	for (unsigned i = 0; i < 3; i++)
		n.nvm[i] = (uint16_t)(mac[2 * i] | mac[2 * i + 1] << 8);
	for (unsigned i = 0; i < 63; i++)
		sum = (uint16_t)(sum + n.nvm[i]);
	n.nvm[63] = (uint16_t)(0xBABA - sum);			/* the words must add up to 0xBABA, or the driver refuses the card */
	net_reset();
	n.st.resets = 0;
}

/* a ring the guest described: its base, and how many 16-byte descriptors; 0 = not a usable ring */
static unsigned
ring(unsigned bal, uint64_t *base)
{
	uint32_t len = n.reg[(bal + 8) >> 2] & 0xFFF80;		/* RDLEN/TDLEN: a multiple of 128 bytes, below 1 MiB */

	*base = ((uint64_t)n.reg[(bal + 4) >> 2] << 32 | n.reg[bal >> 2]) & ~0xFULL;
	return len / 16;
}

/* ---- transmit: from TDH up to TDT, gather buffers into a frame until the end-of-packet bit, hand the frame to the cable ---- */
static void
tx_run(void)
{
	uint64_t base;
	unsigned cnt = ring(TDBAL, &base), head = R(TDH), tail = R(TDT), did = 0;

	if (!(R(TCTL) & 2) || cnt == 0 || tail >= cnt)
		return;
#ifndef MUT_NET_NO_INDEX_CHECK
	if (head >= cnt)
		return;
#endif
	for (unsigned k = 0; k < cnt && head != tail; k++) {
		uint8_t *d = gpa_ptr(base + (uint64_t)head * 16, 16);
		uint64_t addr;
		uint32_t lower, len;
		int eop;

		if (!d)
			break;
		memcpy(&addr, d, 8);
		memcpy(&lower, d + 8, 4);
		if ((lower & (1u << 29)) && ((lower >> 20) & 0xF) == 0) {	/* an advanced CONTEXT descriptor: offload parameters, no data */
			d[12] |= 1;
		} else {
			len = (lower & (1u << 29)) ? (lower & 0xFFFFF) : (lower & 0xFFFF);
			eop = (lower >> 24) & 1;
#ifndef MUT_NET_TX_NO_CAP
			if (len > NET_FRAME_MAX - n.txlen)
				n.txdrop = 1;
#endif
			if (!n.txdrop && len) {
				const uint8_t *p = gpa_ptr(addr, len);

				if (p) {
					memcpy(n.tx + n.txlen, p, len);
					n.txlen += len;
				} else {
					n.txdrop = 1;
				}
			}
			d[12] |= 1;						/* descriptor done */
			if (eop) {
				if (!n.txdrop && n.txlen >= 14) {
					n.st.tx_frames++;
					net_backend_tx(n.tx, n.txlen);
				} else {
					n.st.tx_dropped++;
				}
				n.txlen = 0; n.txdrop = 0;
			}
		}
		head = (head + 1) % cnt;
		did = 1;
	}
	R(TDH) = head;
	if (did)
		cause(I_TXDW | (head == tail ? I_TXQE : 0));
}

/* ---- receive: one frame into as many buffers as it needs; 1 = out of the queue (delivered or dropped), 0 = no room yet ---- */
static int
rx_deliver(const uint8_t *frame, unsigned len)
{
	uint8_t f[NET_FRAME_MAX + 4];
	uint64_t base;
	unsigned cnt = ring(RDBAL, &base), head = R(RDH), tail = R(RDT), total, bufsz, need, ext = (R(RFCTL) >> 15) & 1;
	uint32_t rctl = R(RCTL);

	if (!(rctl & 2) || cnt == 0 || head >= cnt || tail >= cnt)
		return 0;
	if ((rctl >> 10) & 3) {						/* packet-split descriptors: not modelled */
		n.st.unsupported_rx++;
		n.st.rx_dropped++;
		return 1;
	}
	memset(f, 0, sizeof(f));
	memcpy(f, frame, len);
	total = (len < 60 ? 60 : len) + ((rctl & (1u << 26)) ? 0 : 4);	/* padded to the minimum; the CRC's four bytes unless the driver strips it */
	bufsz = 2048u >> ((rctl >> 16) & 3);
	if (rctl & (1u << 25))
		bufsz *= 16;
	if ((rctl >> 27) & 0xF)
		bufsz = ((rctl >> 27) & 0xF) * 1024;
	need = (total + bufsz - 1) / bufsz;
#ifndef MUT_NET_RX_NO_ROOM_CHECK
	if ((tail + cnt - head) % cnt < need)
		return 0;
#endif
	for (unsigned pass = 0; pass < 2; pass++) {			/* first every buffer is checked, then every buffer is written */
		unsigned h = head, off = 0;

		for (unsigned k = 0; k < need; k++, h = (h + 1) % cnt) {
			unsigned chunk = total - off < bufsz ? total - off : bufsz;
			uint8_t *d = gpa_ptr(base + (uint64_t)h * 16, 16), *p;
			uint64_t addr;

			if (!d) { n.st.rx_dropped++; return 1; }
			memcpy(&addr, d, 8);
			if (!(p = gpa_ptr(addr, chunk))) { n.st.rx_dropped++; return 1; }
			if (pass) {
				uint8_t st = (uint8_t)(1 | (k == need - 1 ? 2 : 0) | 4);	/* done, end of packet on the last, checksum not looked at */
				uint16_t l16 = (uint16_t)chunk;

				memcpy(p, f + off, chunk);
				memset(d, 0, 16);
				if (ext) {
					uint32_t se = st;

					memcpy(d + 8, &se, 4);
					memcpy(d + 12, &l16, 2);
				} else {
					memcpy(d, &addr, 8);
					memcpy(d + 8, &l16, 2);
					d[12] = st;
				}
			}
			off += chunk;
		}
	}
	R(RDH) = (head + need) % cnt;
	n.st.rx_frames++;
	return 1;
}

static void
rx_flush(void)
{
	int any = 0;

	while (n.rxq_n && rx_deliver(n.rxq[n.rxq_h], n.rxq_len[n.rxq_h])) {
		n.rxq_h = (n.rxq_h + 1) % RXQ;
		n.rxq_n--;
		any = 1;
	}
	n.st.rx_waiting = n.rxq_n;
	if (any)
		cause(I_RXT0);
}

int
net_rx(const uint8_t *frame, unsigned len)
{
	unsigned slot;

	if (len < 14 || len > NET_FRAME_MAX || n.rxq_n == RXQ) {
		n.st.rx_dropped++;
		return -1;
	}
	slot = (n.rxq_h + n.rxq_n) % RXQ;
	memcpy(n.rxq[slot], frame, len);
	n.rxq_len[slot] = (uint16_t)len;
	n.rxq_n++;
	rx_flush();
	return 0;
}

uint32_t
net_read(uint32_t off)
{
	uint32_t v;

	off &= ~3u;
	if (off >= NREG * 4)
		return 0;
	switch (off) {
	case STATUS:
		return 0x283 | ((R(CTRL) & 4) ? 0 : 1u << 19);		/* full duplex, link up, 1000 Mb/s; bus mastering unless the driver turned it off */
	case ICR:
		v = n.icr | ((n.icr & n.ims) ? 1u << 31 : 0);
		n.icr = 0;
		if (R(CTRL_EXT) & (1u << 27))
			n.ims &= ~R(IAM);
		return v;
	case IMS:
		return n.ims;
	case ICS: case IMC:
		return 0;
	case SWSM:
		v = R(SWSM);
		R(SWSM) = v | 1;					/* the semaphore: taken by the read that finds it free */
		return v;
	default:
		if (off >= 0x4000 && off < 0x4128)
			return 0;					/* statistics */
		return R(off);
	}
}

void
net_write(uint32_t off, uint32_t v)
{
	off &= ~3u;
	if (off >= NREG * 4)
		return;
	switch (off) {
	case CTRL:
		if (v & (1u << 26)) {
			net_reset();
			return;
		}
		R(CTRL) = v & ~(1u << 31);
		return;
	case STATUS:
		return;
	case EECD:
		R(EECD) = (v & 0xF) | 0x300;
		return;
	case EERD: {
		unsigned a = (v >> 2) & 0x3FFF;

		R(EERD) = (v & 0xFFFC) | 2 | (uint32_t)(a < 64 ? n.nvm[a] : 0xFFFF) << 16;
		return;
	}
	case CTRL_EXT:
		R(CTRL_EXT) = v & ~(1u << 13);
		return;
	case MDIC: {
		unsigned reg = (v >> 16) & 31, phy = (v >> 21) & 31, op = (v >> 26) & 3;
		uint32_t out = (v & 0x2FFF0000u) | 1u << 28;		/* ready */

		if (phy != 1) {
			out |= 1u << 30;				/* no PHY at that address */
		} else if (op == 2) {
			out |= n.phy[reg];
		} else if (op == 1) {
			out |= v & 0xFFFF;
			if (reg == 0) {
				n.phy[0] = (uint16_t)(v & ~0x8200u);	/* reset and restart-negotiation finish at once */
				if (v & 0x8200)
					link_event();
			} else if (reg != 1 && reg != 2 && reg != 3 && reg != 5 && reg != 6 && reg != 10 && reg != 15 && reg != 17) {
				n.phy[reg] = (uint16_t)v;
			}
		}
		R(MDIC) = out;
		if (v & (1u << 29))
			cause(I_MDAC);
		return;
	}
	case ICR:
		n.icr &= ~v;
		return;
	case ICS:
		cause(v & 0x7FFFFFFF);
		return;
	case IMS:
		n.ims |= v;
		if (n.link_event && (n.ims & I_LSC)) {
			n.link_event = 0;
			n.icr |= I_LSC;
		}
		cause(0);
		return;
	case IMC:
		n.ims &= ~v;
		return;
	case RCTL:
		R(RCTL) = v;
		rx_flush();
		return;
	case RDH: case TDH:
		R(off) = v & 0xFFFF;
		return;
	case RDT:
		R(RDT) = v & 0xFFFF;
		rx_flush();
		return;
	case TDT:
		R(TDT) = v & 0xFFFF;
		tx_run();
		return;
	default:
		if (off >= 0x4000 && off < 0x4128)
			return;
		R(off) = v;
	}
}
