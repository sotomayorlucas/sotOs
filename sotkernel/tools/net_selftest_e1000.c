/*
 * net_selftest_e1000.c -- the Intel 82540EM card (root/vmm_e1000.c) driven the way Linux's e1000 driver drives it, against the real synthetic network
 * (root/vmm_net.c): the EEPROM clocked bit by bit through EECD, the PHY through MDIC, a reset, the rings, the interrupt causes, the checksum offload and the
 * TCP segmentation offload.  Built for the host by net_selftest.sh; memory and the console are simulated.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vmm.h"

char host_out[1 << 20];
size_t host_out_n;
uint64_t tsc_hz = 3000000000ULL;
uint64_t vtsc_skew;
uint64_t guest_ram_bytes = 4 << 20;
const uint8_t netpol_img[1] = { 0 };
extern const uint8_t netpol_img_end[1] __attribute__((alias("netpol_img")));

static uint8_t mem[4 << 20];
static int irq_level;
static int fails;
static int held_flag;

uint8_t *gpa_ptr(uint64_t gpa, uint64_t n) { return gpa + n <= sizeof(mem) ? mem + gpa : 0; }
void ioapic_irq(unsigned gsi, int level) { (void)gsi; irq_level = level; }
void vm_pause(void) { held_flag = 1; }
int vm_paused(void) { return held_flag; }
void vm_resume(void) { held_flag = 0; }
uint32_t pci_net_bar(void) { return 0x7000; }
uint64_t pci_nic_mem_bar(void) { return 0x80000000; }
int guest_fetch(const struct sot_vm_run *r, uint8_t *o, unsigned n) { (void)r; (void)o; (void)n; return -1; }
int guest_gva_to_gpa(const struct sot_vm_run *r, uint64_t va, uint64_t *pa) { (void)r; (void)va; (void)pa; return -1; }

/* what the card hands to the network, kept for inspection, and then passed on to the real one */
static uint8_t cap[16][1700];
static unsigned caplen[16], ncap;
void __real_net_backend_tx(const uint8_t *f, unsigned len);
void __wrap_net_backend_tx(const uint8_t *f, unsigned len)
{
	if (ncap < 16 && len <= sizeof(cap[0])) {
		memcpy(cap[ncap], f, len);
		caplen[ncap++] = len;
	}
	__real_net_backend_tx(f, len);
}

#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } else printf("ok:   " __VA_ARGS__), printf("\n"); } while (0)

static uint32_t rd(uint32_t off) { return e1000_mmio_read(off, 4); }
static void wr(uint32_t off, uint32_t v) { e1000_mmio_write(off, 4, v); }

static void w16(uint64_t a, unsigned v) { mem[a] = (uint8_t)v; mem[a + 1] = (uint8_t)(v >> 8); }
static void w32(uint64_t a, uint32_t v) { for (int i = 0; i < 4; i++) mem[a + i] = (uint8_t)(v >> (8 * i)); }
static void w64(uint64_t a, uint64_t v) { w32(a, (uint32_t)v); w32(a + 4, (uint32_t)(v >> 32)); }
static unsigned r16(uint64_t a) { return (unsigned)(mem[a] | mem[a + 1] << 8); }

#define EECD 0x10
#define MDIC 0x20
#define ICR 0xC0
#define ICS 0xC8
#define IMS 0xD0
#define IMC 0xD8
#define RCTL 0x100
#define TCTL 0x400
#define RDBAL 0x2800
#define RDBAH 0x2804
#define RDLEN 0x2808
#define RDH 0x2810
#define RDT 0x2818
#define TDBAL 0x3800
#define TDBAH 0x3804
#define TDLEN 0x3808
#define TDH 0x3810
#define TDT 0x3818

static const uint8_t gmac[6] = { 0xD4, 0xBE, 0xD9, 0x4A, 0x9E, 0x21 };
static const uint8_t rmac[6] = { 0xF4, 0xF2, 0x6D, 0x8B, 0x31, 0xA0 };
static const uint8_t bc[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

/* ---- the microwire EEPROM, as the driver reads it ---- */
static void
ee_clock_bit(uint32_t *eecd, int bit)
{
	*eecd = (*eecd & ~4u) | (bit ? 4u : 0);
	wr(EECD, *eecd);
	*eecd |= 1; wr(EECD, *eecd);					/* raise SK */
	*eecd &= ~1u; wr(EECD, *eecd);				/* lower SK */
}

static unsigned
ee_read_word(unsigned a)
{
	uint32_t eecd = rd(EECD);
	unsigned w = 0;

	wr(EECD, eecd & ~(1u | 4u));
	eecd = (rd(EECD) | 2) & ~(1u | 4u | 8u);			/* request, chip select */
	wr(EECD, eecd);
	for (int i = 2; i >= 0; i--) ee_clock_bit(&eecd, (6 >> i) & 1);		/* READ opcode, 3 bits */
	for (int i = 5; i >= 0; i--) ee_clock_bit(&eecd, (a >> i) & 1);		/* 6 address bits */
	eecd &= ~4u;
	for (int i = 0; i < 16; i++) {					/* shift in: raise the clock, read DO, lower it */
		eecd |= 1; wr(EECD, eecd);
		w = (w << 1) | ((rd(EECD) & 8) ? 1 : 0);
		eecd &= ~1u; wr(EECD, eecd);
	}
	eecd &= ~2u; wr(EECD, eecd);					/* chip select off */
	return w;
}

/* ---- rings ---- */
#define TXR 0x10000
#define RXR 0x20000
#define TXB 0x30000
#define RXB 0x80000
#define NT 16
#define NR 16

static unsigned rx_tail_seen;

static void
setup_rings(void)
{
	wr(TDBAL, TXR); wr(TDBAH, 0); wr(TDLEN, NT * 16); wr(0x3810, 0); wr(0x3818, 0);
	wr(RDBAL, RXR); wr(RDBAH, 0); wr(RDLEN, NR * 16); wr(RDH, 0);
	for (unsigned i = 0; i < NR; i++) { w64(RXR + 16ULL * i, RXB + 2048ULL * i); memset(mem + RXR + 16ULL * i + 8, 0, 8); }
	wr(RDT, NR - 1);						/* all but one buffer given to the card */
	wr(TCTL, 2);							/* enabled */
	wr(RCTL, 2 | (1u << 15));					/* enabled, broadcast accept, 2048-byte buffers */
	rx_tail_seen = 0;
}

static unsigned ntx;

/* a frame as one legacy descriptor */
static void
tx_legacy(const uint8_t *f, unsigned n)
{
	unsigned i = ntx % NT;
	uint64_t d = TXR + 16ULL * i;

	memcpy(mem + TXB + 2048ULL * i, f, n);
	w64(d, TXB + 2048ULL * i); w16(d + 8, n); mem[d + 10] = 0; mem[d + 11] = 0x0B; mem[d + 12] = 0; mem[d + 13] = 0; w16(d + 14, 0);	/* EOP | IFCS | RS */
	ntx++;
	ncap = 0;
	wr(TDT, ntx % NT);
}

static uint8_t got[16][2048];
static unsigned gotlen[16], ngot;

static void
collect(void)
{
	ngot = 0;
	while (rx_tail_seen != rd(RDH)) {
		uint64_t d = RXR + 16ULL * rx_tail_seen;

		if (ngot < 16 && (mem[d + 12] & 1)) {
			gotlen[ngot] = r16(d + 8);
			memcpy(got[ngot++], mem + RXB + 2048ULL * rx_tail_seen, r16(d + 8));
		}
		rx_tail_seen = (rx_tail_seen + 1) % NR;
		wr(RDT, (rd(RDT) + 1) % NR);				/* the buffer goes back to the card */
	}
}

static unsigned
csum(const uint8_t *p, unsigned n, uint32_t s)
{
	while (n > 1) { s += (unsigned)(p[0] << 8 | p[1]); p += 2; n -= 2; }
	if (n) s += (unsigned)(p[0] << 8);
	while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
	return (~s) & 0xFFFF;
}

static unsigned
fold(uint32_t s)
{
	while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
	return s;
}

static uint32_t
sum(const uint8_t *p, unsigned n)
{
	uint32_t s = 0;

	for (; n > 1; n -= 2, p += 2) s += (unsigned)(p[0] << 8 | p[1]);
	return s;
}

int
main(void)
{
	uint32_t v;
	uint8_t f[1600];
	static const uint8_t gip[4] = { 10, 0, 2, 15 }, gw[4] = { 10, 0, 2, 2 }, far[4] = { 93, 184, 216, 34 };

	net_init();

	/* the EEPROM: the MAC address, the device id, and words that add up to 0xBABA */
	{
		uint16_t w[64];
		uint16_t s = 0;

		for (unsigned i = 0; i < 64; i++) { w[i] = (uint16_t)ee_read_word(i); s = (uint16_t)(s + w[i]); }
		CHECK(w[0] == (gmac[0] | gmac[1] << 8) && w[1] == (gmac[2] | gmac[3] << 8) && w[2] == (gmac[4] | gmac[5] << 8), "EEPROM words 0..2 are the MAC address (bit-banged through EECD)");
		CHECK(s == 0xBABA, "the 64 EEPROM words add up to 0xBABA (0x%04x)", s);
		CHECK(w[0x0B] == 0x100E && w[0x0D] == 0x100E, "the device id in the EEPROM is 0x100e");
	}
	wr(0x14, 1 | (3u << 8));						/* EERD: read word 3 */
	v = rd(0x14);
	CHECK((v & 0x10) && (v >> 16) == 0x0000, "EERD also answers (done, word 3)");

	/* the I/O BAR: IOADDR names a register, IODATA reads or writes it */
	{
		uint32_t x;

		CHECK(net_io_out(0x7000, 4, 0x8) == 1 && net_io_in(0x7004, 4, &x) == 1 && x == rd(0x8), "I/O BAR: IOADDR=STATUS, IODATA reads it (0x%x)", x);
		(void)net_io_out(0x7000, 4, 0xD0); (void)net_io_out(0x7004, 4, 0x80);
		CHECK(rd(0xD0) == 0x80, "I/O BAR: IODATA writes the register IOADDR names (IMS)");
		wr(IMC, 0xFFFFFFFF);
		CHECK(net_io_in(0x6000, 4, &x) == 0, "I/O BAR: ports outside the BAR are not the card's");
	}

	/* the PHY */
	wr(MDIC, (2u << 26) | (2u << 16) | (1u << 21)); v = rd(MDIC);
	CHECK((v & (1u << 28)) && (v & 0xFFFF) == 0x0141, "MDIC: PHY ID1 is 0x0141 (0x%x)", v & 0xFFFF);
	wr(MDIC, (2u << 26) | (3u << 16) | (1u << 21)); v = rd(MDIC);
	CHECK((v & 0xFFF0) == 0x0C20, "MDIC: PHY ID2 is 0x0c20, an M88E1011 (0x%x)", v & 0xFFFF);
	wr(MDIC, (2u << 26) | (1u << 16) | (1u << 21)); v = rd(MDIC);
	CHECK((v & 4) && (v & 0x20), "MDIC: PHY status says link up and autonegotiation complete (0x%x)", v & 0xFFFF);
	wr(MDIC, (2u << 26) | (2u << 16) | (2u << 21)); v = rd(MDIC);
	CHECK((v & (1u << 30)) != 0, "MDIC: nobody at PHY address 2: the error bit");
	v = rd(0x8);
	CHECK((v & 3) == 3 && (v & 0x80), "STATUS: full duplex, link up, 1000 Mb/s (0x%x)", v);

	/* a reset starts over */
	wr(IMS, 0x80); wr(0x2828, 0x1234);
	wr(0x0, (1u << 26));
	CHECK(rd(IMS) == 0 && rd(0x2828) == 0 && !irq_level, "CTRL.RST: the interrupt mask and the other registers are back to zero");
	CHECK(rd(0x5404) == (uint32_t)(gmac[4] | gmac[5] << 8 | 0x80000000u), "after the reset the receive address is still the MAC (RAH0 0x%x)", rd(0x5404));

	setup_rings();

	/* ARP through the legacy descriptors: a reply comes back in the receive ring, with the CRC the driver cuts off */
	memset(f, 0, 64); memcpy(f, bc, 6); memcpy(f + 6, gmac, 6); f[12] = 8; f[13] = 6;
	f[14] = 0; f[15] = 1; f[16] = 8; f[17] = 0; f[18] = 6; f[19] = 4; f[20] = 0; f[21] = 1;
	memcpy(f + 22, gmac, 6); memcpy(f + 28, gip, 4); memcpy(f + 38, gw, 4);
	wr(IMS, 0x80 | 0x01);
	tx_legacy(f, 42);
	collect();
	CHECK(mem[TXR + 12] & 1, "the transmit descriptor is marked done (RS)");
	CHECK(rd(0x3810) == rd(0x3818), "the transmit head caught the tail");
	CHECK(ngot == 1 && gotlen[0] == 64 && got[0][12] == 8 && got[0][13] == 6 && got[0][21] == 2 && memcmp(got[0] + 22, rmac, 6) == 0, "the ARP reply arrives: 60 bytes padded plus the 4-byte CRC (length %u)", gotlen[0]);
	CHECK(irq_level == 1, "the interrupt line is up (transmit done, receive timer)");
	v = rd(ICR);
	CHECK((v & 0x81) == 0x81 && !irq_level && rd(ICR) == 0, "reading ICR gives TXDW and RXT0, clears them and drops the line (0x%x)", v);
	wr(IMC, 0xFFFFFFFF);
	tx_legacy(f, 42);
	collect();
	CHECK(ngot == 1 && !irq_level, "with the mask clear the frame still arrives, and the line stays down");
	(void)rd(ICR);

	/* SECRC: with CRC stripping on, the length is the frame without the 4 bytes */
	wr(RCTL, 2 | (1u << 15) | (1u << 26));
	tx_legacy(f, 42);
	collect();
	CHECK(ngot == 1 && gotlen[0] == 60, "RCTL.SECRC: the received length has no CRC (%u)", gotlen[0]);
	wr(RCTL, 2 | (1u << 15));

	/* the receive ring runs out of buffers: the frame waits, and comes when the driver gives one back */
	wr(RDT, rd(RDH));						/* tail = head: nothing free */
	tx_legacy(f, 42);
	collect();
	CHECK(ngot == 0, "no free receive descriptor: the frame waits");
	wr(RDT, (rd(RDH) + 3) % NR);
	collect();
	CHECK(ngot == 1, "RDT written: the waiting frame is delivered");

	/* checksum offload: a context descriptor and an extended data descriptor ask for the IP and the TCP checksum */
	{
		uint8_t pkt[200];
		unsigned o = 14, c, tcplen = 20, i;
		uint64_t d;

		memset(pkt, 0, sizeof(pkt)); memcpy(pkt, rmac, 6); memcpy(pkt + 6, gmac, 6); pkt[12] = 8; pkt[13] = 0;
		pkt[o] = 0x45; pkt[o + 2] = 0; pkt[o + 3] = 40; pkt[o + 6] = 0x40; pkt[o + 8] = 64; pkt[o + 9] = 6; memcpy(pkt + o + 12, gip, 4); memcpy(pkt + o + 16, far, 4);
		pkt[34] = 0xC3; pkt[35] = 0x50; pkt[36] = 1; pkt[37] = 0xBB; pkt[41] = 5; pkt[46] = 0x50; pkt[47] = 0x02; pkt[48] = 0xFF; pkt[49] = 0xFF;	/* a SYN to :443 */
		c = fold(sum(pkt + 26, 8) + 6 + tcplen);			/* the driver leaves the pseudo-header in the TCP checksum field */
		pkt[50] = (uint8_t)(c >> 8); pkt[51] = (uint8_t)c;
		i = ntx % NT; d = TXR + 16ULL * i;
		memset(mem + d, 0, 16);						/* the context: IP header at 14, checksum at 24; TCP at 34, checksum at 50 */
		mem[d] = 14; mem[d + 1] = 24; w16(d + 2, 33); mem[d + 4] = 34; mem[d + 5] = 50; w16(d + 6, 0);
		mem[d + 11] = 0x20 | 0x02 | 0x01;				/* DEXT, IP, TCP; DTYP 0 */
		ntx++;
		i = ntx % NT; d = TXR + 16ULL * i;
		memcpy(mem + TXB + 2048ULL * i, pkt, 54);
		memset(mem + d, 0, 16); w64(d, TXB + 2048ULL * i); w16(d + 8, 54); mem[d + 10] = 0x10;	/* a data descriptor: DTYP 1 */
		mem[d + 11] = 0x20 | 0x01 | 0x02 | 0x08; mem[d + 13] = 0x03;	/* DEXT, EOP, IFCS, RS; POPTS = IXSM | TXSM */
		ntx++;
		ncap = 0;
		wr(TDT, ntx % NT);
		collect();
		CHECK(ncap == 1 && caplen[0] == 54, "offload: one frame reached the network (%u bytes)", ncap ? caplen[0] : 0);
		CHECK(ncap == 1 && csum(cap[0] + 14, 20, 0) == 0, "offload: the IP header checksum was filled in and is valid");
		{
			uint32_t s = sum(cap[0] + 26, 8) + 6 + tcplen;

			CHECK(ncap == 1 && csum(cap[0] + 34, tcplen, s) == 0, "offload: the TCP checksum was completed and is valid");
		}
		CHECK(ngot == 1 && (got[0][14 + 20 + 13] & 0x12) == 0x12, "offload: the network answered the SYN with a SYN-ACK");
	}

	/* TCP segmentation offload: 3500 bytes of payload with mss 1000 become four frames */
	{
		static uint8_t big[54 + 3500];
		unsigned i, k;
		uint64_t d;
		unsigned ok_len = 1, ok_seq = 1, ok_flags = 1, ok_sum = 1;

		memset(big, 0, sizeof(big)); memcpy(big, rmac, 6); memcpy(big + 6, gmac, 6); big[12] = 8; big[13] = 0;
		big[14] = 0x45; big[16] = (3500 + 40) >> 8; big[17] = (uint8_t)(3500 + 40); big[18] = 0x12; big[19] = 0x34; big[20] = 0x40; big[22] = 64; big[23] = 6;
		memcpy(big + 26, gip, 4); memcpy(big + 30, far, 4);
		big[34] = 0xC3; big[35] = 0x51; big[36] = 1; big[37] = 0xBB; big[38] = 0; big[39] = 0; big[40] = 0x10; big[41] = 0x00;	/* seq 0x00001000 */
		big[42] = 0; big[43] = 0; big[44] = 0; big[45] = 1; big[46] = 0x50; big[47] = 0x18 | 0x01; big[48] = 0xFF; big[49] = 0xFF;	/* PSH ACK FIN */
		for (k = 0; k < 3500; k++) big[54 + k] = (uint8_t)k;
		i = ntx % NT; d = TXR + 16ULL * i;
		memset(mem + d, 0, 16); mem[d] = 14; mem[d + 1] = 24; w16(d + 2, 33); mem[d + 4] = 34; mem[d + 5] = 50; w16(d + 6, 0);
		mem[d + 11] = 0x20 | 0x04 | 0x02 | 0x01; mem[d + 13] = 54; w16(d + 14, 1000);	/* DEXT, TSE, IP, TCP; header 54 bytes, mss 1000 */
		ntx++;
		/* the data in two descriptors, the way a driver splits a buffer */
		i = ntx % NT; d = TXR + 16ULL * i;
		memcpy(mem + TXB + 2048ULL * i, big, 1800);
		memset(mem + d, 0, 16); w64(d, TXB + 2048ULL * i); w16(d + 8, 1800); mem[d + 10] = 0x10; mem[d + 11] = 0x20 | 0x04 | 0x02; mem[d + 13] = 0x03;
		ntx++;
		i = ntx % NT; d = TXR + 16ULL * i;
		memcpy(mem + TXB + 2048ULL * i, big + 1800, sizeof(big) - 1800);
		memset(mem + d, 0, 16); w64(d, TXB + 2048ULL * i); w16(d + 8, sizeof(big) - 1800); mem[d + 10] = 0x10; mem[d + 11] = 0x20 | 0x04 | 0x02 | 0x01 | 0x08; mem[d + 13] = 0x03;
		ntx++;
		ncap = 0;
		wr(TDT, ntx % NT);
		collect();
		CHECK(ncap == 4, "TSO: 3500 bytes at mss 1000 reach the network as %u frames", ncap);
		for (k = 0; k < ncap && k < 4; k++) {
			const uint8_t *fr = cap[k];
			unsigned n = k < 3 ? 1000 : 500, tl = 20 + n;
			uint32_t seq = (uint32_t)(fr[38] << 24 | fr[39] << 16 | fr[40] << 8 | fr[41]), s;

			if (caplen[k] != 54 + n || (unsigned)(fr[16] << 8 | fr[17]) != 40 + n) ok_len = 0;
			if (seq != 0x1000 + 1000 * k) ok_seq = 0;
			if (((fr[47] & 0x09) != 0) != (k == 3)) ok_flags = 0;
			s = sum(fr + 26, 8) + 6 + tl;
			if (csum(fr + 14, 20, 0) != 0 || csum(fr + 34, tl, s) != 0) ok_sum = 0;
			if (((unsigned)(fr[18] << 8 | fr[19]) != 0x1234 + k)) ok_len = 0;
		}
		CHECK(ok_len, "TSO: every frame has its own IP length and id");
		CHECK(ok_seq, "TSO: the TCP sequence numbers advance by the mss");
		CHECK(ok_flags, "TSO: FIN and PSH only on the last frame");
		CHECK(ok_sum, "TSO: the IP and TCP checksums of every frame are valid");
		CHECK(ncap == 4 && memcmp(cap[3] + 54, big + 54 + 3000, 500) == 0, "TSO: the last frame carries the last 500 bytes");
	}

	printf("%s\n", fails ? "net_selftest_e1000: FAILED" : "net_selftest_e1000: all checks passed");
	return fails != 0;
}
