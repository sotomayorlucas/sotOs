/*
 * net_selftest.c -- the virtual network card and the synthetic network behind it (root/vmm_net.c), driven the way a guest driver drives them:
 * virtio rings in simulated guest memory, I/O ports for the registers.  Built for the host by net_selftest.sh together with the real vmm_net.c and
 * vmm_trace.c (the event builder); the console is a buffer, checked at the end.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vmm.h"

char host_out[1 << 20];
size_t host_out_n;
uint64_t tsc_hz = 3000000000ULL;
uint64_t vtsc_skew;
uint64_t guest_ram_bytes = 1 << 20;
const uint8_t netpol_img[1] = { 0 };
extern const uint8_t netpol_img_end[1] __attribute__((alias("netpol_img")));

static uint8_t mem[1 << 20];
static int irq_level;
static int fails;

uint8_t *gpa_ptr(uint64_t gpa, uint64_t n) { return gpa + n <= sizeof(mem) ? mem + gpa : 0; }
void ioapic_irq(unsigned gsi, int level) { (void)gsi; irq_level = level; }
uint32_t pci_net_bar(void) { return 0x6000; }
static int held_flag;
void vm_pause(void) { held_flag = 1; }
int vm_paused(void) { return held_flag; }
void vm_resume(void) { held_flag = 0; }
int guest_fetch(const struct sot_vm_run *r, uint8_t *o, unsigned n) { (void)r; (void)o; (void)n; return -1; }
int guest_gva_to_gpa(const struct sot_vm_run *r, uint64_t va, uint64_t *pa) { (void)r; (void)va; (void)pa; return -1; }

#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } else printf("ok:   " __VA_ARGS__), printf("\n"); } while (0)

#define BASE 0x6000
#define QN 256
#define RXQ 0x10000
#define TXQ 0x20000
#define TXBUF 0x30000
#define RXBUF 0x40000

static void w16(uint64_t a, unsigned v) { mem[a] = (uint8_t)v; mem[a + 1] = (uint8_t)(v >> 8); }
static void w32(uint64_t a, uint32_t v) { for (int i = 0; i < 4; i++) mem[a + i] = (uint8_t)(v >> (8 * i)); }
static void w64(uint64_t a, uint64_t v) { w32(a, (uint32_t)v); w32(a + 4, (uint32_t)(v >> 32)); }
static unsigned r16(uint64_t a) { return (unsigned)(mem[a] | mem[a + 1] << 8); }

static unsigned rx_seen, tx_avail, rx_avail;
static uint8_t got[16][1600];
static unsigned gotlen[16], ngot;

static uint64_t used_of(uint64_t q) { return (q + 16 * QN + 6 + 2 * QN + 4095) & ~4095ULL; }

static void
setup(void)
{
	uint32_t v;

	net_init();
	(void)net_io_in(BASE + 0x00, 4, &v);
	CHECK(v == ((1u << 5) | (1u << 16)), "features: MAC and STATUS (got 0x%x)", v);
	(void)net_io_in(BASE + 0x14, 4, &v);
	CHECK(v == 0x4AD9BED4u, "mac bytes 0..3 (got 0x%x)", v);
	(void)net_io_in(BASE + 0x18, 4, &v);
	CHECK((v & 0xFFFF) == 0x219E && (v >> 16) == 1, "mac bytes 4..5 and link up (got 0x%x)", v);
	net_io_out(BASE + 0x0E, 2, 0); (void)net_io_in(BASE + 0x0C, 2, &v);
	CHECK(v == QN, "queue 0 has %u entries", v);
	net_io_out(BASE + 0x0E, 2, 2); (void)net_io_in(BASE + 0x0C, 2, &v);
	CHECK(v == 0, "queue 2 does not exist");
	net_io_out(BASE + 0x0E, 2, 0); net_io_out(BASE + 0x08, 4, RXQ >> 12);
	net_io_out(BASE + 0x0E, 2, 1); net_io_out(BASE + 0x08, 4, TXQ >> 12);
	net_io_out(BASE + 0x12, 1, 1 | 2 | 4);
	for (unsigned i = 0; i < 32; i++) {					/* receive buffers */
		uint64_t d = RXQ + 16 * i;

		w64(d, RXBUF + 2048ULL * i); w32(d + 8, 2048); w16(d + 12, 2); w16(d + 14, 0);
		w16(RXQ + 16 * QN + 4 + 2 * i, i);
	}
	rx_avail = 32;
	w16(RXQ + 16 * QN + 2, rx_avail);
	net_io_out(BASE + 0x10, 2, 0);
}

static void
collect(void)
{
	uint64_t used = used_of(RXQ);

	while (rx_seen != r16(used + 2)) {
		uint64_t e = used + 4 + 8ULL * (rx_seen % QN);
		unsigned id = r16(e), len = r16(e + 4);

		if (ngot < 16 && len > 10 && len <= 1610) {
			memcpy(got[ngot], mem + RXBUF + 2048ULL * id + 10, len - 10);
			gotlen[ngot++] = len - 10;
		}
		rx_seen++;
		w16(RXQ + 16 * QN + 4 + 2 * (rx_avail % QN), id);			/* the buffer goes back to the card, as a driver gives it back */
		rx_avail++;
		w16(RXQ + 16 * QN + 2, rx_avail);
		net_io_out(BASE + 0x10, 2, 0);
	}
}

static void
send_frame(const uint8_t *f, unsigned n)
{
	unsigned i = tx_avail % 32;
	uint64_t d = TXQ + 16 * i;

	memset(mem + TXBUF + 2048ULL * i, 0, 10);
	memcpy(mem + TXBUF + 2048ULL * i + 10, f, n);
	w64(d, TXBUF + 2048ULL * i); w32(d + 8, 10 + n); w16(d + 12, 0); w16(d + 14, 0);
	w16(TXQ + 16 * QN + 4 + 2 * (tx_avail % QN), i);
	tx_avail++;
	w16(TXQ + 16 * QN + 2, tx_avail);
	ngot = 0;
	net_io_out(BASE + 0x10, 2, 1);
	collect();
}

static const uint8_t gmac[6] = { 0xD4, 0xBE, 0xD9, 0x4A, 0x9E, 0x21 };
static const uint8_t rmac[6] = { 0xF4, 0xF2, 0x6D, 0x8B, 0x31, 0xA0 };
static const uint8_t bc[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

static unsigned
csum(const uint8_t *p, unsigned n, uint32_t s)
{
	while (n > 1) { s += (unsigned)(p[0] << 8 | p[1]); p += 2; n -= 2; }
	if (n) s += (unsigned)(p[0] << 8);
	while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
	return (~s) & 0xFFFF;
}

static unsigned
ip_udp(uint8_t *f, const uint8_t *dmac, const uint8_t *sip, const uint8_t *dip, unsigned sp, unsigned dp, const uint8_t *d, unsigned n)
{
	unsigned o = 0, tot = 28 + n, c;

	memcpy(f, dmac, 6); memcpy(f + 6, gmac, 6); f[12] = 8; f[13] = 0; o = 14;
	f[o] = 0x45; f[o + 1] = 0; f[o + 2] = (uint8_t)(tot >> 8); f[o + 3] = (uint8_t)tot; f[o + 4] = f[o + 5] = 0; f[o + 6] = 0x40; f[o + 7] = 0; f[o + 8] = 64; f[o + 9] = 17;
	f[o + 10] = f[o + 11] = 0; memcpy(f + o + 12, sip, 4); memcpy(f + o + 16, dip, 4);
	c = csum(f + o, 20, 0); f[o + 10] = (uint8_t)(c >> 8); f[o + 11] = (uint8_t)c;
	o += 20;
	f[o] = (uint8_t)(sp >> 8); f[o + 1] = (uint8_t)sp; f[o + 2] = (uint8_t)(dp >> 8); f[o + 3] = (uint8_t)dp;
	f[o + 4] = (uint8_t)((8 + n) >> 8); f[o + 5] = (uint8_t)(8 + n); f[o + 6] = f[o + 7] = 0;
	memcpy(f + o + 8, d, n);
	return o + 8 + n;
}

static unsigned
ip_tcp(uint8_t *f, const uint8_t *sip, const uint8_t *dip, unsigned sp, unsigned dp, uint32_t seq, uint32_t ack, unsigned flags, const uint8_t *d, unsigned n)
{
	unsigned o = 14, tot = 40 + n, c, t;
	uint32_t s;

	memcpy(f, rmac, 6); memcpy(f + 6, gmac, 6); f[12] = 8; f[13] = 0;
	f[o] = 0x45; f[o + 1] = 0; f[o + 2] = (uint8_t)(tot >> 8); f[o + 3] = (uint8_t)tot; f[o + 4] = f[o + 5] = 0; f[o + 6] = 0x40; f[o + 7] = 0; f[o + 8] = 64; f[o + 9] = 6;
	f[o + 10] = f[o + 11] = 0; memcpy(f + o + 12, sip, 4); memcpy(f + o + 16, dip, 4);
	c = csum(f + o, 20, 0); f[o + 10] = (uint8_t)(c >> 8); f[o + 11] = (uint8_t)c;
	o += 20; t = o;
	f[o++] = (uint8_t)(sp >> 8); f[o++] = (uint8_t)sp; f[o++] = (uint8_t)(dp >> 8); f[o++] = (uint8_t)dp;
	for (int k = 3; k >= 0; k--) f[o++] = (uint8_t)(seq >> (8 * k));
	for (int k = 3; k >= 0; k--) f[o++] = (uint8_t)(ack >> (8 * k));
	f[o++] = 0x50; f[o++] = (uint8_t)flags; f[o++] = 0xFF; f[o++] = 0xFF; f[o++] = 0; f[o++] = 0; f[o++] = 0; f[o++] = 0;
	if (n)
		memcpy(f + o, d, n);
	s = 6 + 20 + n;
	for (int k = 0; k < 4; k += 2) { s += (unsigned)(sip[k] << 8 | sip[k + 1]); s += (unsigned)(dip[k] << 8 | dip[k + 1]); }
	c = csum(f + t, 20 + n, s); f[t + 16] = (uint8_t)(c >> 8); f[t + 17] = (uint8_t)c;
	return o + n;
}

static int
tcp_ok(const uint8_t *f, unsigned len)
{
	const uint8_t *ip = f + 14;
	unsigned n = len - 14 - 20;
	uint32_t s = 6 + n;

	for (int k = 12; k < 20; k += 2) s += (unsigned)(ip[k] << 8 | ip[k + 1]);
	return csum(ip + 20, n, s) == 0 && csum(ip, 20, 0) == 0;
}


/* resolve a name through the DNS of the network behind the card: the address the guest is given for it */
static int
resolve(const char *name, uint8_t *ip_out)
{
	static const uint8_t gip[4] = { 10, 0, 2, 15 }, dnsip[4] = { 10, 0, 2, 3 };
	uint8_t d[300], f[600];
	unsigned o = 12, n, l;
	const char *s = name;

	memset(d, 0, sizeof(d)); d[0] = 0x77; d[1] = 0x88; d[2] = 1; d[5] = 1;
	while (*s) {
		const char *e = s;

		while (*e && *e != '.') e++;
		l = (unsigned)(e - s);
		d[o++] = (uint8_t)l; memcpy(d + o, s, l); o += l;
		s = *e ? e + 1 : e;
	}
	d[o++] = 0; d[o++] = 0; d[o++] = 1; d[o++] = 0; d[o++] = 1;
	n = ip_udp(f, rmac, gip, dnsip, 40100, 53, d, o);
	send_frame(f, n);
	if (ngot != 1)
		return -1;
	memcpy(ip_out, got[0] + 14 + 28 + o + 12, 4);
	return 0;
}

/* a GET over a fresh connection to ip:80: the data frames the server sends back, concatenated into out; returns their length */
static unsigned
http_get(const uint8_t *ip, unsigned sport, uint8_t *out)
{
	static const uint8_t gip[4] = { 10, 0, 2, 15 };
	uint8_t f[1600];
	uint32_t sseq;
	unsigned n, len = 0;
	static const char req[] = "GET /connecttest.txt HTTP/1.1\r\nHost: x\r\n\r\n";

	n = ip_tcp(f, gip, ip, sport, 80, 7000, 0, 0x02, 0, 0);
	send_frame(f, n);
	if (ngot != 1)
		return 0;
	sseq = (uint32_t)(got[0][38] << 24 | got[0][39] << 16 | got[0][40] << 8 | got[0][41]);
	n = ip_tcp(f, gip, ip, sport, 80, 7001, sseq + 1, 0x10, 0, 0);
	send_frame(f, n);
	n = ip_tcp(f, gip, ip, sport, 80, 7001, sseq + 1, 0x18, (const uint8_t *)req, sizeof(req) - 1);
	send_frame(f, n);
	for (unsigned k = 0; k < ngot; k++) {
		unsigned dl = gotlen[k] - 14 - 20 - 20;

		if (gotlen[k] > 54 && !(got[k][14 + 20 + 13] & 0x11 && dl == 0)) {
			memcpy(out + len, got[k] + 54, dl);
			len += dl;
		}
	}
	out[len] = 0;
	return len;
}

int
main(void)
{
	uint8_t f[1600], d[600];
	static const uint8_t gip[4] = { 10, 0, 2, 15 }, zip[4] = { 0, 0, 0, 0 }, gw[4] = { 10, 0, 2, 2 }, dnsip[4] = { 10, 0, 2, 3 }, far[4] = { 93, 184, 216, 34 };
	unsigned n, o;
	uint32_t v;

	setup();

	/* ARP: every address is at the router; a probe and the guest's own address are not answered */
	memset(f, 0, sizeof(f)); memcpy(f, bc, 6); memcpy(f + 6, gmac, 6); f[12] = 8; f[13] = 6;
	f[14] = 0; f[15] = 1; f[16] = 8; f[17] = 0; f[18] = 6; f[19] = 4; f[20] = 0; f[21] = 1;
	memcpy(f + 22, gmac, 6); memcpy(f + 28, gip, 4); memcpy(f + 38, gw, 4);
	send_frame(f, 42);
	CHECK(ngot == 1 && got[0][12] == 8 && got[0][13] == 6 && got[0][21] == 2 && memcmp(got[0] + 22, rmac, 6) == 0 && memcmp(got[0] + 28, gw, 4) == 0, "ARP who-has the router: answered with its MAC");
	CHECK(irq_level == 1, "the interrupt line is asserted after a received frame");
	(void)net_io_in(BASE + 0x13, 1, &v);
	CHECK((v & 1) == 1 && irq_level == 0, "reading the ISR returns 1 and drops the line");
	memcpy(f + 28, zip, 4);
	send_frame(f, 42);
	CHECK(ngot == 0, "ARP probe (sender 0.0.0.0): no answer");
	memcpy(f + 28, gip, 4); memcpy(f + 38, gip, 4);
	send_frame(f, 42);
	CHECK(ngot == 0, "ARP for the guest's own address: no answer");
	memcpy(f + 38, far, 4);
	send_frame(f, 42);
	CHECK(ngot == 1 && memcmp(got[0] + 28, far, 4) == 0, "ARP for a far address: the router answers for it");

	/* DHCP */
	memset(d, 0, sizeof(d)); d[0] = 1; d[1] = 1; d[2] = 6; d[4] = 0x12; d[5] = 0x34; memcpy(d + 28, gmac, 6);
	d[236] = 0x63; d[237] = 0x82; d[238] = 0x53; d[239] = 0x63; d[240] = 53; d[241] = 1; d[242] = 1; d[243] = 255;
	n = ip_udp(f, bc, zip, (const uint8_t[]){ 255, 255, 255, 255 }, 68, 67, d, 244);
	send_frame(f, n);
	CHECK(ngot == 1 && got[0][14 + 20 + 8] == 2 && memcmp(got[0] + 14 + 28 + 16, gip, 4) == 0, "DHCP discover: an offer of 10.0.2.15");
	d[242] = 3;
	n = ip_udp(f, bc, zip, (const uint8_t[]){ 255, 255, 255, 255 }, 68, 67, d, 244);
	send_frame(f, n);
	{
		const uint8_t *o2 = got[0] + 14 + 28 + 240;
		CHECK(ngot == 1 && o2[0] == 53 && o2[2] == 5, "DHCP request: an ack");
	}

	/* DNS */
	memset(d, 0, sizeof(d)); d[0] = 0xAB; d[1] = 0xCD; d[2] = 1; d[5] = 1;
	o = 12; d[o++] = 7; memcpy(d + o, "example", 7); o += 7; d[o++] = 3; memcpy(d + o, "com", 3); o += 3; d[o++] = 0; d[o++] = 0; d[o++] = 1; d[o++] = 0; d[o++] = 1;
	n = ip_udp(f, rmac, gip, dnsip, 40000, 53, d, o);
	send_frame(f, n);
	{
		const uint8_t *r = got[0] + 14 + 28;
		CHECK(ngot == 1 && r[0] == 0xAB && r[1] == 0xCD && (r[2] & 0x80) && r[7] == 1 && r[o + 12] == 10 && r[o + 13] == 1 && r[o + 14] == 0 && r[o + 15] == 1, "DNS A example.com: resolves to an address of its own, 10.1.0.1");
	}
	d[o - 3] = 28;
	n = ip_udp(f, rmac, gip, dnsip, 40000, 53, d, o);
	send_frame(f, n);
	CHECK(ngot == 1 && got[0][14 + 28 + 7] == 0, "DNS AAAA: no answer");

	/* ICMP */
	{
		uint8_t ic[16] = { 8, 0, 0, 0, 0x11, 0x22, 0, 1, 'p', 'i', 'n', 'g', 0, 0, 0, 0 };
		unsigned c = csum(ic, 16, 0), t = 14;

		ic[2] = (uint8_t)(c >> 8); ic[3] = (uint8_t)c;
		memcpy(f, rmac, 6); memcpy(f + 6, gmac, 6); f[12] = 8; f[13] = 0;
		f[t] = 0x45; f[t + 1] = 0; f[t + 2] = 0; f[t + 3] = 36; f[t + 4] = f[t + 5] = 0; f[t + 6] = 0x40; f[t + 7] = 0; f[t + 8] = 64; f[t + 9] = 1; f[t + 10] = f[t + 11] = 0;
		memcpy(f + t + 12, gip, 4); memcpy(f + t + 16, far, 4);
		c = csum(f + t, 20, 0); f[t + 10] = (uint8_t)(c >> 8); f[t + 11] = (uint8_t)c;
		memcpy(f + t + 20, ic, 16);
		send_frame(f, 14 + 36);
		CHECK(ngot == 1 && got[0][14 + 20] == 0 && csum(got[0] + 14 + 20, 16, 0) == 0 && memcmp(got[0] + 14 + 12, far, 4) == 0, "ICMP echo to a far address: a valid reply from it");
	}

	/* TCP: handshake, a TLS ClientHello with a server name, close */
	{
		uint32_t seq = 1000, sseq;
		uint8_t hello[200];
		unsigned h = 0, sni_len = 16, ext_len, hs_len;
		const char *sni = "api.snapcraft.io";

		n = ip_tcp(f, gip, far, 50000, 443, seq, 0, 0x02, 0, 0);
		send_frame(f, n);
		CHECK(ngot == 1 && tcp_ok(got[0], gotlen[0]) && (got[0][14 + 20 + 13] & 0x12) == 0x12, "TCP SYN to 93.184.216.34:443: a SYN-ACK with a valid checksum");
		sseq = (uint32_t)(got[0][38] << 24 | got[0][39] << 16 | got[0][40] << 8 | got[0][41]);
		CHECK(((uint32_t)(got[0][42] << 24 | got[0][43] << 16 | got[0][44] << 8 | got[0][45])) == seq + 1, "the SYN-ACK acknowledges seq+1");
		seq++;
		n = ip_tcp(f, gip, far, 50000, 443, seq, sseq + 1, 0x10, 0, 0);
		send_frame(f, n);
		CHECK(ngot == 0, "the handshake's last ACK: nothing to answer");
		ext_len = 4 + 5 + sni_len;
		hs_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + ext_len;
		hello[h++] = 0x16; hello[h++] = 3; hello[h++] = 1; hello[h++] = (uint8_t)((hs_len + 4) >> 8); hello[h++] = (uint8_t)(hs_len + 4);
		hello[h++] = 1; hello[h++] = 0; hello[h++] = (uint8_t)(hs_len >> 8); hello[h++] = (uint8_t)hs_len;
		hello[h++] = 3; hello[h++] = 3; memset(hello + h, 0x42, 32); h += 32; hello[h++] = 0;
		hello[h++] = 0; hello[h++] = 2; hello[h++] = 0x13; hello[h++] = 0x01; hello[h++] = 1; hello[h++] = 0;
		hello[h++] = (uint8_t)(ext_len >> 8); hello[h++] = (uint8_t)ext_len;
		hello[h++] = 0; hello[h++] = 0; hello[h++] = (uint8_t)((5 + sni_len) >> 8); hello[h++] = (uint8_t)(5 + sni_len);
		hello[h++] = (uint8_t)((3 + sni_len) >> 8); hello[h++] = (uint8_t)(3 + sni_len); hello[h++] = 0; hello[h++] = (uint8_t)(sni_len >> 8); hello[h++] = (uint8_t)sni_len;
		memcpy(hello + h, sni, sni_len); h += sni_len;
		n = ip_tcp(f, gip, far, 50000, 443, seq, sseq + 1, 0x18, hello, h);
		send_frame(f, n);
		CHECK(ngot == 1 && tcp_ok(got[0], gotlen[0]) && ((uint32_t)(got[0][42] << 24 | got[0][43] << 16 | got[0][44] << 8 | got[0][45])) == seq + h, "the ClientHello is acknowledged (%u bytes)", h);
		seq += h;
		n = ip_tcp(f, gip, far, 50000, 443, seq, sseq + 1, 0x11, 0, 0);
		send_frame(f, n);
		CHECK(ngot == 1 && (got[0][14 + 20 + 13] & 0x01), "FIN: the sink closes its side too");
		n = ip_tcp(f, gip, far, 50001, 80, 77, 5, 0x18, (const uint8_t *)"GET / HTTP/1.1\r\nHost: stray.example\r\n\r\n", 37);
		send_frame(f, n);
		CHECK(ngot == 1 && (got[0][14 + 20 + 13] & 0x04), "data on a connection the sink never saw: a reset");
	}

	/* the policy: services, refusals, silence, names that do not exist, a pause */
	{
		static const char pol[] =
			"nxdomain *.evil.test\n# a comment\nrefuse * 23\ndrop * 3389\nserve * 22 ssh\nserve * 25 smtp\nserve web.corp.test 80 http\nserve www.msftconnecttest.com 80 ncsi\nserve connectivity-check.ubuntu.com 80 204\npause canary.corp.test *\nsink * *\n";
		uint8_t ip[4];
		uint32_t sseq = 0;

		netpol_load(pol, sizeof(pol) - 1);
		memset(d, 0, sizeof(d)); d[0] = 0x11; d[1] = 0x22; d[2] = 1; d[5] = 1;
		o = 12; d[o++] = 1; d[o++] = 'x'; d[o++] = 4; memcpy(d + o, "evil", 4); o += 4; d[o++] = 4; memcpy(d + o, "test", 4); o += 4; d[o++] = 0; d[o++] = 0; d[o++] = 1; d[o++] = 0; d[o++] = 1;
		n = ip_udp(f, rmac, gip, dnsip, 40001, 53, d, o);
		send_frame(f, n);
		CHECK(ngot == 1 && (got[0][14 + 28 + 3] & 15) == 3 && got[0][14 + 28 + 7] == 0, "nxdomain *.evil.test: the name does not exist (rcode 3, no answer)");

		memset(d, 0, sizeof(d)); d[0] = 0x33; d[1] = 0x44; d[2] = 1; d[5] = 1;
		o = 12; d[o++] = 3; memcpy(d + o, "web", 3); o += 3; d[o++] = 4; memcpy(d + o, "corp", 4); o += 4; d[o++] = 4; memcpy(d + o, "test", 4); o += 4; d[o++] = 0; d[o++] = 0; d[o++] = 1; d[o++] = 0; d[o++] = 1;
		n = ip_udp(f, rmac, gip, dnsip, 40002, 53, d, o);
		send_frame(f, n);
		memcpy(ip, got[0] + 14 + 28 + o + 12, 4);
		CHECK(ngot == 1 && ip[0] == 10 && ip[1] == 1 && ip[3] == 2, "web.corp.test resolves to its own address 10.1.0.2");

		n = ip_tcp(f, gip, ip, 51000, 80, 5000, 0, 0x02, 0, 0);
		send_frame(f, n);
		sseq = (uint32_t)(got[0][38] << 24 | got[0][39] << 16 | got[0][40] << 8 | got[0][41]);
		CHECK(ngot == 1 && (got[0][14 + 20 + 13] & 0x12) == 0x12, "serve web.corp.test 80 http: the connection is accepted");
		n = ip_tcp(f, gip, ip, 51000, 80, 5001, sseq + 1, 0x10, 0, 0);
		send_frame(f, n);
		CHECK(ngot == 0, "an http service does not speak first");
		n = ip_tcp(f, gip, ip, 51000, 80, 5001, sseq + 1, 0x18, (const uint8_t *)"GET / HTTP/1.1\r\nHost: web.corp.test\r\n\r\n", 37);
		send_frame(f, n);
		CHECK(ngot == 3 && memcmp(got[1] + 14 + 20 + 20, "HTTP/1.1 200 OK", 15) == 0 && (got[2][14 + 20 + 13] & 1), "the request is answered with a 200 page and the connection closes (%u frames)", ngot);
		CHECK(tcp_ok(got[1], gotlen[1]), "the HTTP response has a valid TCP checksum");

		n = ip_tcp(f, gip, far, 51001, 22, 9000, 0, 0x02, 0, 0);
		send_frame(f, n);
		sseq = (uint32_t)(got[0][38] << 24 | got[0][39] << 16 | got[0][40] << 8 | got[0][41]);
		n = ip_tcp(f, gip, far, 51001, 22, 9001, sseq + 1, 0x10, 0, 0);
		send_frame(f, n);
		CHECK(ngot == 1 && memcmp(got[0] + 14 + 20 + 20, "SSH-2.0-OpenSSH", 15) == 0, "serve * 22 ssh: the banner arrives after the handshake");

		n = ip_tcp(f, gip, far, 51002, 25, 100, 0, 0x02, 0, 0);
		send_frame(f, n);
		sseq = (uint32_t)(got[0][38] << 24 | got[0][39] << 16 | got[0][40] << 8 | got[0][41]);
		n = ip_tcp(f, gip, far, 51002, 25, 101, sseq + 1, 0x10, 0, 0);
		send_frame(f, n);
		CHECK(ngot == 1 && memcmp(got[0] + 14 + 20 + 20, "220 mail", 8) == 0, "serve * 25 smtp: a 220 greeting");

		n = ip_tcp(f, gip, far, 51003, 23, 200, 0, 0x02, 0, 0);
		send_frame(f, n);
		CHECK(ngot == 1 && (got[0][14 + 20 + 13] & 0x04), "refuse * 23: a reset (connection refused)");
		n = ip_tcp(f, gip, far, 51004, 3389, 300, 0, 0x02, 0, 0);
		send_frame(f, n);
		CHECK(ngot == 0, "drop * 3389: no answer at all");

		{
			static uint8_t page[1200];
			uint8_t pip[4];
			unsigned pl;

			CHECK(resolve("www.msftconnecttest.com", pip) == 0, "www.msftconnecttest.com resolves");
			pl = http_get(pip, 52000, page);
			CHECK(pl > 0 && strstr((char *)page, "HTTP/1.1 200 OK") != 0 && strstr((char *)page, "Content-Length: 22") != 0 && strstr((char *)page, "\r\n\r\nMicrosoft Connect Test") != 0,
			    "serve ... ncsi: Windows' connectivity probe reads exactly \"Microsoft Connect Test\" (%u bytes)", pl);
			CHECK(resolve("connectivity-check.ubuntu.com", pip) == 0, "connectivity-check.ubuntu.com resolves");
			pl = http_get(pip, 52001, page);
			CHECK(pl > 0 && strstr((char *)page, "HTTP/1.1 204 No Content") != 0 && strstr((char *)page, "Content-Length") == 0, "serve ... 204: the empty answer Ubuntu's check waits for (%u bytes)", pl);
		}

		memset(d, 0, sizeof(d)); d[0] = 0x55; d[1] = 0x66; d[2] = 1; d[5] = 1;
		o = 12; d[o++] = 6; memcpy(d + o, "canary", 6); o += 6; d[o++] = 4; memcpy(d + o, "corp", 4); o += 4; d[o++] = 4; memcpy(d + o, "test", 4); o += 4; d[o++] = 0; d[o++] = 0; d[o++] = 1; d[o++] = 0; d[o++] = 1;
		n = ip_udp(f, rmac, gip, dnsip, 40003, 53, d, o);
		send_frame(f, n);
		memcpy(ip, got[0] + 14 + 28 + o + 12, 4);
		CHECK(!vm_paused(), "the guest is running before it touches the canary");
		n = ip_tcp(f, gip, ip, 51005, 443, 400, 0, 0x02, 0, 0);
		send_frame(f, n);
		CHECK(vm_paused(), "pause canary.corp.test: the guest is stopped (it resolved to %u.%u.%u.%u, %u frames back)", ip[0], ip[1], ip[2], ip[3], ngot);
		vm_resume();
		CHECK(!vm_paused(), "the operator resumes it");
	}

	/* the trace trigger: armed when the guest resolves the name, not before, and once */
	{
		uint8_t tip[4];

		trace_arm(0);
		net_trigger_set("*.evil.example");
		CHECK(resolve("harmless.example", tip) == 0 && !trace_armed, "trace trigger *.evil.example: another name does not arm the trace");
		CHECK(resolve("c2.evil.example", tip) == 0 && trace_armed, "trace trigger *.evil.example: resolving c2.evil.example arms the trace");
		CHECK(net_trigger_get()[0] == 0, "the trigger fires once and is gone");
		trace_arm(0);
		CHECK(resolve("c2.evil.example", tip) == 0 && !trace_armed, "the same name again does not arm it");
	}

	/* the events */
	host_out[host_out_n] = 0;
	CHECK(strstr(host_out, "\"class_name\":\"DHCP Activity\"") != 0, "event: DHCP Activity");
	CHECK(strstr(host_out, "\"hostname\":\"example.com\",\"type\":\"A\"") != 0, "event: DNS query for example.com");
	CHECK(strstr(host_out, "\"rdata\":\"10.1.0.1\"") != 0, "event: the DNS answer");
	CHECK(strstr(host_out, "\"hostname\":\"api.snapcraft.io\",\"port\":443") != 0, "event: the TLS server name api.snapcraft.io on the flow");
	CHECK(strstr(host_out, "\"activity_name\":\"Close\"") != 0, "event: the connection's close");
	CHECK(strstr(host_out, "\"activity_name\":\"Clock Anchor\"") != 0, "event: a clock anchor");
	CHECK(strstr(host_out, "\"policy\":\"serve:http\"") != 0 && strstr(host_out, "\"hostname\":\"web.corp.test\"") != 0, "event: a flow served by policy, with its name");
	CHECK(strstr(host_out, "\"activity_name\":\"Refuse\"") != 0 && strstr(host_out, "\"policy\":\"refuse\"") != 0, "event: a refused connection");
	CHECK(strstr(host_out, "\"rcode\":\"NXDomain\"") != 0, "event: a name that does not exist");
	CHECK(strstr(host_out, "guest paused by network policy: canary.corp.test:443") != 0, "event: the guest paused, with the name and the port");
	{
		FILE *fp = fopen("/tmp/net_selftest.events", "w");

		if (fp) { fwrite(host_out, 1, host_out_n, fp); fclose(fp); }
	}
	printf("%s\n", fails ? "net_selftest: FAILED" : "net_selftest: all checks passed");
	return fails != 0;
}
