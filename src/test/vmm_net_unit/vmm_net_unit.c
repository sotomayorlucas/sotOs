/* Host test of the guest's network card (sotkernel/root/vmm_net.c, an Intel 82574L) and of the synthetic gateway at the other end
 * (vmm_netsyn.c), driven the way a driver drives the card: reset, NVM, PHY, rings, frames.  The guest's memory is a buffer of the exact
 * size, so a read or write outside it is an ASan report.  Then what a hostile guest can do: indices past the ring, frames longer than
 * a frame, buffers and rings outside its memory, no room to receive; truncated packets to the gateway; and a fuzz pass.
 * Mutants that must make the test die: MUT_NET_NO_INDEX_CHECK, MUT_NET_TX_NO_CAP, MUT_NET_RX_NO_ROOM_CHECK, MUT_NETSYN_TRUST_IPLEN. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
#define GBYTES (1u << 20)
static uint8_t *gmem;
static uint8_t *
gpa_ptr(uint64_t gpa, uint64_t n)
{
	return (gpa <= GBYTES && n <= GBYTES - gpa) ? gmem + gpa : 0;
}
#include "../../../sotkernel/root/vmm_net.c"
#include "../../../sotkernel/root/vmm_netsyn.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-net-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static unsigned irqs, sent, sent_len;
static int fuzzing;
void net_irq(void) { irqs++; }
void
net_backend_tx(const uint8_t *f, unsigned len)			/* the cable, as vmm_monitor.c wires it: to the gateway and back */
{
	uint8_t out[NET_FRAME_MAX];
	unsigned r;

	if (!fuzzing)
		CHECK(len >= 14 && len <= NET_FRAME_MAX);
	sent++; sent_len = len;
	if ((r = netsyn_reply(f, len, out, sizeof(out))) != 0)
		(void)net_rx(out, r);
}

enum { RXR = 0x10000, TXR = 0x11000, RXB = 0x20000, TXB = 0x30000 };
static const uint8_t mac[6] = { 0x68, 0x05, 0xCA, 0x12, 0x34, 0x56 };

static void w64(uint32_t a, uint64_t v) { memcpy(gmem + a, &v, 8); }
static void w32(uint32_t a, uint32_t v) { memcpy(gmem + a, &v, 4); }
static uint16_t r16(uint32_t a) { uint16_t v; memcpy(&v, gmem + a, 2); return v; }
static uint32_t r32(uint32_t a) { uint32_t v; memcpy(&v, gmem + a, 4); return v; }
static uint16_t nvm(unsigned a) { net_write(EERD, a << 2 | 1); CHECK(net_read(EERD) & 2); return (uint16_t)(net_read(EERD) >> 16); }
static uint32_t mdio(unsigned phy, unsigned reg) { net_write(MDIC, 2u << 26 | phy << 21 | reg << 16); return net_read(MDIC); }

/* the rings a driver would set up: 8 receive descriptors with 2048-byte buffers, 8 transmit descriptors */
static void
rings(uint32_t rctl_extra)
{
	for (unsigned i = 0; i < 8; i++) { w64(RXR + i * 16, RXB + i * 2048); w64(RXR + i * 16 + 8, 0); }
	memset(gmem + TXR, 0, 8 * 16);
	net_write(RDBAL, RXR); net_write(RDBAH, 0); net_write(RDLEN, 128); net_write(RDH, 0); net_write(RDT, 7);
	net_write(TDBAL, TXR); net_write(TDBAH, 0); net_write(TDLEN, 128); net_write(TDH, 0); net_write(TDT, 0);
	net_write(RCTL, 2 | 1u << 26 | rctl_extra);			/* enabled, CRC stripped */
	net_write(TCTL, 2);
}

/* one legacy transmit descriptor at ring slot i */
static void
txd(unsigned i, uint64_t addr, unsigned len, int eop)
{
	w64(TXR + i * 16, addr);
	w32(TXR + i * 16 + 8, len | (eop ? 1u << 24 : 0) | 1u << 27);
	w32(TXR + i * 16 + 12, 0);
}

static unsigned
arp(uint8_t *f, uint32_t target)
{
	memset(f, 0xFF, 6); memcpy(f + 6, mac, 6); f[12] = 8; f[13] = 6;
	f[14] = 0; f[15] = 1; f[16] = 8; f[17] = 0; f[18] = 6; f[19] = 4; f[20] = 0; f[21] = 1;
	memcpy(f + 22, mac, 6); memset(f + 28, 0, 4); memset(f + 32, 0, 6); put32(f + 38, target);
	return 42;
}

static unsigned
ip(uint8_t *f, uint8_t proto, uint32_t src, uint32_t dst, unsigned paylen)
{
	memset(f, 0xFF, 6); memcpy(f + 6, mac, 6); f[12] = 8; f[13] = 0;
	memset(f + 14, 0, 20); f[14] = 0x45; put16(f + 16, (uint16_t)(20 + paylen)); f[22] = 128; f[23] = proto; put32(f + 26, src); put32(f + 30, dst);
	return 34;
}

static unsigned
dhcp(uint8_t *f, uint8_t type)
{
	unsigned o = ip(f, 17, 0, 0xFFFFFFFFu, 8 + 244), k;
	uint8_t *b = f + o + 8;

	put16(f + o, 68); put16(f + o + 2, 67); put16(f + o + 4, 8 + 244); put16(f + o + 6, 0);
	memset(b, 0, 244); b[0] = 1; b[1] = 1; b[2] = 6; put32(b + 4, 0xA1B2C3D4); b[10] = 0x80; memcpy(b + 28, mac, 6); put32(b + 236, 0x63825363);
	k = 240; b[k++] = 53; b[k++] = 1; b[k++] = type; b[k++] = 255;
	return o + 8 + 244;
}

static unsigned
ping(uint8_t *f, uint32_t dst, unsigned data)
{
	unsigned o = ip(f, 1, NETSYN_GUEST_IP, dst, 8 + data);

	memset(f + o, 0, 8 + data); f[o] = 8; f[o + 4] = 0x12; f[o + 6] = 0x34;
	for (unsigned i = 0; i < data; i++) f[o + 8 + i] = (uint8_t)('a' + i % 23);
	return o + 8 + data;
}

int
main(void)
{
	uint8_t f[NET_FRAME_MAX];
	uint64_t x = 0x9E3779B97F4A7C15ULL;
	unsigned len;
	uint16_t sum = 0;

	gmem = malloc(GBYTES);
	if (!gmem)
		return 1;
	memset(gmem, 0, GBYTES);
	net_init(mac);

	/* ---- 1 · what a driver reads first */
	CHECK(nvm(0) == 0x0568 && nvm(1) == 0x12CA && nvm(2) == 0x5634);
	for (unsigned i = 0; i < 64; i++) sum = (uint16_t)(sum + nvm(i));
	CHECK(sum == 0xBABA);
	CHECK(nvm(64) == 0xFFFF && nvm(0x3FFF) == 0xFFFF);
	CHECK((net_read(STATUS) & 0xC3) == 0x83);				/* link up, full duplex, 1000 Mb/s */
	CHECK(net_read(STATUS) & (1u << 19)); net_write(CTRL, net_read(CTRL) | 4); CHECK(!(net_read(STATUS) & (1u << 19))); net_write(CTRL, net_read(CTRL) & ~4u);
	CHECK((mdio(1, 2) & 0x1000FFFF) == 0x10000141 && (mdio(1, 3) & 0xFFFF) == 0x0CB1 && (mdio(1, 1) & 0x24) == 0x24);
	CHECK(mdio(2, 2) & (1u << 30));						/* no PHY there */
	net_write(MDIC, 1u << 26 | 1u << 21 | 2u << 16 | 0xDEAD); CHECK((mdio(1, 2) & 0xFFFF) == 0x0141);	/* the identity is not writable */
	CHECK(net_read(RAL0) == 0x12CA0568 && net_read(RAH0) == (0x80000000u | 0x5634));
	CHECK((net_read(SWSM) & 1) == 0 && (net_read(SWSM) & 1) == 1); net_write(SWSM, 0); CHECK((net_read(SWSM) & 1) == 0);
	CHECK(net_read(0x4000) == 0 && net_read(0x40C0) == 0 && net_read(0x8000) == 0 && net_read(0x1FFFC) == 0 && net_read(0xFFFFFFFC) == 0);
	net_write(0x8000, 1); net_write(0xFFFFFFFC, 1);

	/* ---- 2 · interrupts: a cause only interrupts through its mask; the link is announced when its mask opens; a read clears */
	irqs = 0;
	net_write(ICS, 1u << 4); CHECK(irqs == 0);
	net_write(IMS, I_LSC); CHECK(irqs == 1 && net_read(IMS) == I_LSC);
	CHECK(net_read(ICR) == (0x80000000u | I_LSC | 1u << 4) && net_read(ICR) == 0);
	net_write(IMC, I_LSC); net_write(ICS, I_LSC); CHECK(irqs == 1 && net_read(ICR) == I_LSC);
	net_write(IMS, I_LSC | I_RXT0 | I_TXDW);
	net_write(MDIC, 1u << 26 | 1u << 21 | 0u << 16 | 0x1340); CHECK(irqs == 2 && (net_read(ICR) & I_LSC) && (mdio(1, 0) & 0xFFFF) == 0x1140);	/* restart negotiation: done, link event */

	/* ---- 3 · frames: ARP for the gateway, out through one descriptor and back into the first receive buffer */
	rings(0);
	irqs = sent = 0;
	len = arp(gmem + TXB, NETSYN_GW_IP);
	txd(0, TXB, len, 1);
	net_write(TDT, 1);
	CHECK(sent == 1 && sent_len == 42 && net_read(TDH) == 1 && (gmem[TXR + 12] & 1));
	CHECK(net_read(RDH) == 1 && r16(RXR + 8) == 60 && gmem[RXR + 12] == 7);
	CHECK(memcmp(gmem + RXB, mac, 6) == 0 && memcmp(gmem + RXB + 6, netsyn_gw_mac, 6) == 0 && gmem[RXB + 21] == 2 &&
	    memcmp(gmem + RXB + 22, netsyn_gw_mac, 6) == 0 && be32(gmem + RXB + 28) == NETSYN_GW_IP && memcmp(gmem + RXB + 32, mac, 6) == 0);
	CHECK(irqs >= 1 && (net_read(ICR) & (I_TXDW | I_TXQE | I_RXT0)) == (I_TXDW | I_TXQE | I_RXT0));
	/* a probe for the guest's OWN address stays unanswered (or Windows would decide the address is taken) */
	len = arp(gmem + TXB, NETSYN_GUEST_IP); txd(1, TXB, len, 1); net_write(TDT, 2);
	CHECK(sent == 2 && net_read(RDH) == 1);

	/* DHCP DISCOVER in two advanced data descriptors after a context descriptor; the OFFER comes back; then REQUEST and ACK.
	 * The CRC is not stripped now (4 more bytes), and the receive buffers are 256 bytes: the reply takes two descriptors. */
	rings(3u << 16); net_write(RCTL, 2 | 3u << 16);
	len = dhcp(gmem + TXB, 1);
	w64(TXR, 0); w32(TXR + 8, 1u << 29 | 0u << 20); w32(TXR + 12, 0);				/* context */
	w64(TXR + 16, TXB); w32(TXR + 24, 1u << 29 | 1u << 20 | 100); w32(TXR + 28, 0);		/* data, 100 bytes */
	w64(TXR + 32, TXB + 100); w32(TXR + 40, 1u << 29 | 1u << 20 | 1u << 24 | (len - 100)); w32(TXR + 44, 0);
	sent = 0;
	net_write(TDT, 3);
	CHECK(sent == 1 && sent_len == len && net_read(TDH) == 3);
	CHECK(net_read(RDH) == 2 && r16(RXR + 8) == 256 && gmem[RXR + 12] == 5 && r16(RXR + 16 + 8) == 342 + 4 - 256 && gmem[RXR + 16 + 12] == 7);
	{ uint8_t whole[346], *b = whole + 42;					/* the reply, put back together from its two buffers */
	  memcpy(whole, gmem + RXB, 256); memcpy(whole + 256, gmem + RXB + 2048, 90);
	  CHECK(b[0] == 2 && be32(b + 4) == 0xA1B2C3D4 && be32(b + 16) == NETSYN_GUEST_IP && memcmp(b + 28, mac, 6) == 0 && b[10] == 0x80);
	  CHECK(be32(b + 236) == 0x63825363 && b[240] == 53 && b[242] == 2);
	  CHECK(csum(whole + 14, 20) == 0 && be16(whole + 16) == 328 && be16(whole + 36) == 68 && be32(whole + 342) == 0); }
	/* the same with extended receive descriptors: status and length live elsewhere */
	rings(0); net_write(RFCTL, 1u << 15);
	len = dhcp(gmem + TXB, 3); txd(0, TXB, len, 1); net_write(TDT, 1);
	CHECK(net_read(RDH) == 1 && (r32(RXR + 8) & 7) == 7 && r16(RXR + 12) == 342 && gmem[RXB + 42 + 242] == 5);
	CHECK(be32(gmem + RXB + 42 + 240 + 3 + 2) == NETSYN_GW_IP && be32(gmem + RXB + 42 + 240 + 3 + 6 + 6 + 2) == NETSYN_MASK);
	net_write(RFCTL, 0);
	len = dhcp(gmem + TXB, 7); rings(0); txd(0, TXB, len, 1); net_write(TDT, 1); CHECK(net_read(RDH) == 0);	/* RELEASE: heard, not answered */
	/* ping the gateway: the reply carries the data and a checksum that adds up; ping anything else: silence */
	rings(0);
	len = ping(gmem + TXB, NETSYN_GW_IP, 32); txd(0, TXB, len, 1); net_write(TDT, 1);
	CHECK(net_read(RDH) == 1 && r16(RXR + 8) == len && gmem[RXB + 34] == 0 && csum(gmem + RXB + 34, 40) == 0 && memcmp(gmem + RXB + 42, gmem + TXB + 42, 32) == 0 &&
	    be32(gmem + RXB + 26) == NETSYN_GW_IP && be32(gmem + RXB + 30) == NETSYN_GUEST_IP);
	len = ping(gmem + TXB, 0x08080808, 32); txd(1, TXB, len, 1); net_write(TDT, 2); CHECK(net_read(RDH) == 1);
	/* packet-split receive is not modelled: the frame is dropped and the count says why */
	rings(1u << 10); len = arp(gmem + TXB, NETSYN_GW_IP); txd(0, TXB, len, 1); net_write(TDT, 1);
	CHECK(net_read(RDH) == 0 && net_stats()->unsupported_rx == 1);

	/* ---- 4 · a hostile guest */
	/* the head past the ring: nothing is read from there (a valid descriptor is waiting at that address to prove it) */
	rings(0); sent = 0;
	len = arp(gmem + TXB, NETSYN_GW_IP);
	w64(TXR + 100 * 16, TXB); w32(TXR + 100 * 16 + 8, len | 1u << 24);
	net_write(TDH, 100); net_write(TDT, 1);
	CHECK(sent == 0);
	/* the tail past the ring, a ring of no length, a ring outside the guest, the transmitter off */
	rings(0); txd(0, TXB, len, 1); net_write(TDT, 8); CHECK(sent == 0);
	rings(0); net_write(TDLEN, 0); txd(0, TXB, len, 1); net_write(TDT, 1); CHECK(sent == 0);
	rings(0); net_write(TDBAH, 0x7FFF); net_write(TDT, 1); CHECK(sent == 0);
	rings(0); net_write(TCTL, 0); txd(0, TXB, len, 1); net_write(TDT, 1); CHECK(sent == 0);
	/* a "frame" of three 1000-byte buffers: longer than a frame, dropped whole; the next frame is unharmed */
	rings(0); sent = 0;
	{ uint32_t d0 = net_stats()->tx_dropped;
	  txd(0, TXB, 1000, 0); txd(1, TXB, 1000, 0); txd(2, TXB, 1000, 1); txd(3, TXB, len, 1); net_write(TDT, 4);
	  CHECK(sent == 1 && sent_len == len && net_stats()->tx_dropped == d0 + 1 && net_read(TDH) == 4);
	  /* a buffer outside the guest, a frame shorter than a header, an advanced descriptor claiming a megabyte */
	  rings(0); sent = 0;
	  txd(0, 0xFFFFFFFFFFFFF000ULL, 64, 1); txd(1, TXB, 13, 1);
	  w64(TXR + 32, TXB); w32(TXR + 40, 1u << 29 | 1u << 20 | 1u << 24 | 0xFFFFF);
	  net_write(TDT, 3);
	  CHECK(sent == 0 && net_stats()->tx_dropped == d0 + 4); }
	/* receive with no room: the frame waits, and arrives when the driver gives a descriptor back */
	rings(0); net_write(RDT, 0);
	len = arp(f, NETSYN_GW_IP);
	CHECK(net_rx(f, len) == 0 && net_read(RDH) == 0 && net_stats()->rx_waiting == 1 && gmem[RXR + 12] == 0);
	net_write(RDT, 1); CHECK(net_read(RDH) == 1 && net_stats()->rx_waiting == 0 && gmem[RXR + 12] == 7);
	/* a frame needing two buffers when one is free waits too */
	rings(3u << 16); net_write(RDT, 1); memset(f, 0x5A, 300); CHECK(net_rx(f, 300) == 0 && net_read(RDH) == 0 && net_stats()->rx_waiting == 1);
	net_write(RDT, 2); CHECK(net_read(RDH) == 2);
	/* frames that are not frames; a full queue */
	CHECK(net_rx(f, 13) == -1 && net_rx(f, NET_FRAME_MAX + 1) == -1);
	rings(0); net_write(RCTL, 0);
	for (unsigned i = 0; i < 8; i++) CHECK(net_rx(f, 64) == 0);
	CHECK(net_rx(f, 64) == -1);
	net_write(CTRL, 1u << 26);						/* a reset empties the queue */
	CHECK(net_stats()->resets == 1);
	/* a receive ring outside the guest, a receive buffer outside the guest: dropped, nothing written */
	rings(0); net_write(RDBAH, 0x1234); CHECK(net_rx(f, 64) == 0 && net_stats()->rx_waiting == 0);
	rings(0); w64(RXR, 0xFFFFFFFFFFFF0000ULL); { uint32_t d0 = net_stats()->rx_dropped; CHECK(net_rx(f, 64) == 0 && net_stats()->rx_dropped == d0 + 1 && net_read(RDH) == 0); }
	rings(0); net_write(RDH, 9); CHECK(net_rx(f, 64) == 0 && net_stats()->rx_waiting == 1);		/* a head past the ring: nothing delivered */
	/* reset: the rings are forgotten, the address is not */
	net_write(CTRL, 1u << 26);
	CHECK(net_read(RDLEN) == 0 && net_read(TCTL) == 0 && net_read(IMS) == 0 && net_read(RAL0) == 0x12CA0568 && net_stats()->resets == 2);

	/* ---- 5 · the gateway alone: every truncation of every request, from a buffer of the exact length */
	{
		uint8_t out[NET_FRAME_MAX];
		unsigned lens[4];

		for (unsigned t = 0; t < 4; t++) {
			lens[t] = t == 0 ? arp(f, NETSYN_GW_IP) : t == 1 ? dhcp(f, 1) : t == 2 ? ping(f, NETSYN_GW_IP, 64) : ping(f, NETSYN_GW_IP, 1400);
			for (unsigned l = 0; l <= lens[t]; l++) {
				uint8_t *exact = malloc(l ? l : 1);
				unsigned r;

				memcpy(exact, f, l);
				r = netsyn_reply(exact, l, out, sizeof(out));
				CHECK(r <= sizeof(out) && (l == lens[t] ? r != 0 : (t == 0 ? (l >= 42) == (r != 0) : r == 0)));
				free(exact);
			}
		}
		CHECK(netsyn_reply(f, lens[3], out, 341) == 0);				/* no room for an answer: none */
		len = ping(f, NETSYN_GW_IP, 1400); CHECK(netsyn_reply(f, len, out, 1000) == 0);
		len = ping(f, NETSYN_GW_IP, 64); f[20] = 0x20; CHECK(netsyn_reply(f, len, out, sizeof(out)) == 0);	/* a fragment */
		len = ping(f, NETSYN_GW_IP, 64); f[14] = 0x4F; CHECK(netsyn_reply(f, len, out, sizeof(out)) == 0);	/* a header longer than the packet says */
		len = dhcp(f, 1); f[14 + 20 + 8 + 240 + 1] = 200; CHECK(netsyn_reply(f, len, out, sizeof(out)) == 0);	/* an option running off the end */
		len = dhcp(f, 1); put16(f + 14 + 20 + 4, 4000); CHECK(netsyn_reply(f, len, out, sizeof(out)) == 0);	/* a UDP length past the packet */
	}

	/* ---- 6 · fuzz: random registers, random ring contents, random frames in */
	fuzzing = 1;
	net_init(mac);
	for (unsigned it = 0; it < 300000; it++) {
		static const uint32_t regs[] = { CTRL, EERD, MDIC, ICR, ICS, IMS, IMC, RCTL, TCTL, RDBAL, RDBAH, RDLEN, RDH, RDT, TDBAL, TDBAH, TDLEN, TDH, TDT, RFCTL, CTRL_EXT, IAM, SWSM };
		uint32_t v;

		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		v = (uint32_t)(x >> 20);
		switch (x & 15) {
		case 0: case 1: case 2: case 3: case 4: case 5: {
			uint32_t r = regs[(x >> 8) % (sizeof(regs) / sizeof(regs[0]))];
			if (r == CTRL) v &= ~(1u << 26) | ((x >> 50) & 63 ? 0 : 1u << 26);	/* a reset now and then */
			if (r == RDBAH || r == TDBAH) v = (x >> 40) & 7 ? 0 : v;
			if (r == RDBAL || r == TDBAL) v &= GBYTES * 2 - 1;
			if (r == RDLEN || r == TDLEN) v &= 0x3FF;
			if (r == RDH || r == RDT || r == TDH || r == TDT) v &= 63;
			net_write(r, v); break; }
		case 6: case 7: (void)net_read((uint32_t)(x >> 30) & 0x1FFFF); break;
		case 8: case 9: net_write(TCTL, 2); net_write(RCTL, 2 | (v & (3u << 16 | 1u << 26 | 1u << 25))); break;
		case 10: case 11: case 12: {						/* a descriptor-shaped scribble somewhere in the guest */
			uint32_t a = (uint32_t)(x >> 24) & (GBYTES - 1) & ~15u;
			w64(a, (x >> 9) & 3 ? (x >> 30) & (GBYTES * 2 - 1) : x); w32(a + 8, v); break; }
		default: {
			unsigned l = (unsigned)(x >> 33) % (NET_FRAME_MAX + 40);
			for (unsigned i = 0; i < 64 && i < sizeof(f); i++) f[i] = (uint8_t)(x >> (i % 56));
			(void)net_rx(f, l > sizeof(f) ? sizeof(f) : l); break; }
		}
	}
	printf("[vmm-net-unit] ALL PASS · %lu checks\n", checks);
	free(gmem);
	return 0;
}
