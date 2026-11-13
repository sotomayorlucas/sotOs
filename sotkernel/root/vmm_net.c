/*
 * vmm_net.c -- the guest's network card, and the network behind it.
 *
 * The card is a legacy virtio-net (PCI 1af4:1000) at 00:03.0 with its registers in an I/O BAR and its interrupt on INTA, routed by the _PRT of
 * vmm_acpi.c to GSI 11.  Linux has the driver; Windows has none in the box (an e1000 would be the next card).
 *
 * Behind it there is no wire: a synthetic network the monitor owns.  It answers ARP for every address but the guest's own, hands out a lease
 * by DHCP, resolves every name to one sinkhole address, answers pings, and accepts a TCP connection to any address and port.  Nothing leaves the
 * machine, so nothing the guest does can reach a third party, and every flow is a sottrace event (OCSF 1.3.0 NDJSON on the console, the same
 * objects as the system-call trace, see tools/sottrace_ocsf.py): DHCP Activity 4004, DNS Activity 4003, Network Activity 4001.  This is the
 * "off" mode of docs/vmi-design.md phase 5; letting selected flows reach the real wire (guarded) is a policy on top of the same hooks.
 *
 * Not part of the TCB: ring 3, outside the 10k lines.
 */
#include "vmm.h"

#ifdef VMM_NET

#define QN		256				/* the queue size of both queues: legacy virtio has the device say it */
#define IRQ_GSI		11
#define HDR		10				/* struct virtio_net_hdr without VIRTIO_NET_F_MRG_RXBUF */
#define F_MAC		(1u << 5)
#define F_STATUS	(1u << 16)

static const uint8_t nic_mac[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
static const uint8_t gw_mac[6]  = { 0x52, 0x54, 0x00, 0x12, 0x35, 0x02 };	/* the router every address is behind */
static const uint8_t guest_ip[4] = { 10, 0, 2, 15 };
static const uint8_t gw_ip[4]    = { 10, 0, 2, 2 };
static const uint8_t dns_ip[4]   = { 10, 0, 2, 3 };
static const uint8_t sink_ip[4]  = { 10, 0, 2, 100 };			/* what every name resolves to */

static int
same(const uint8_t *a, const uint8_t *b, unsigned n)
{
	for (unsigned i = 0; i < n; i++)
		if (a[i] != b[i])
			return 0;
	return 1;
}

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

/* ---- frames for the guest ---- */
#define RXN	64
static struct { uint16_t len; uint8_t d[1600]; } rxq[RXN];
static unsigned rx_head, rx_tail;

static void
rx_push(const uint8_t *f, unsigned len)
{
	if (len > sizeof(rxq[0].d) || (unsigned)(rx_tail - rx_head) >= RXN)
		return;								/* the guest is not keeping up: the frame is lost, as on a wire */
	memcpy(rxq[rx_tail % RXN].d, f, len);
	rxq[rx_tail % RXN].len = (uint16_t)len;
	rx_tail++;
}

static void
rx_flush(void)
{
	struct vq *q = &nic.q[0];
	int any = 0;

	if (!q->on)
		return;
	while (rx_head != rx_tail) {
		uint16_t head;
		static uint8_t buf[HDR + 1600];
		unsigned len = rxq[rx_head % RXN].len, put;

		if (q->last_avail == rd16(q->avail + 2))
			break;							/* no buffer posted yet: the frame waits */
		head = rd16(q->avail + 4 + 2 * (q->last_avail % QN));
		memset(buf, 0, HDR);
		memcpy(buf + HDR, rxq[rx_head % RXN].d, len);
		put = chain_write(q, head, buf, HDR + len);
		used_put(q, head, put);
		q->last_avail++;
		rx_head++;
		any = 1;
	}
	if (any) {
		nic.isr |= 1;
		irq_update();
	}
}

/* ---- the synthetic network ---- */
static uint16_t
csum16(const uint8_t *p, unsigned n, uint32_t sum)
{
	while (n > 1) {
		sum += (uint32_t)(p[0] << 8 | p[1]);
		p += 2;
		n -= 2;
	}
	if (n)
		sum += (uint32_t)(p[0] << 8);
	while (sum >> 16)
		sum = (sum & 0xFFFF) + (sum >> 16);
	return (uint16_t)~sum;
}

static unsigned
eth_put(uint8_t *f, const uint8_t *dst, uint16_t type)
{
	memcpy(f, dst, 6);
	memcpy(f + 6, gw_mac, 6);
	f[12] = (uint8_t)(type >> 8);
	f[13] = (uint8_t)type;
	return 14;
}

static unsigned
ip_put(uint8_t *f, uint8_t proto, const uint8_t *src, const uint8_t *dst, unsigned payload)
{
	static uint16_t id;
	unsigned total = 20 + payload;
	uint16_t c;

	f[0] = 0x45; f[1] = 0;
	f[2] = (uint8_t)(total >> 8); f[3] = (uint8_t)total;
	id++;
	f[4] = (uint8_t)(id >> 8); f[5] = (uint8_t)id;
	f[6] = 0x40; f[7] = 0;
	f[8] = 64; f[9] = proto;
	f[10] = f[11] = 0;
	memcpy(f + 12, src, 4);
	memcpy(f + 16, dst, 4);
	c = csum16(f, 20, 0);
	f[10] = (uint8_t)(c >> 8); f[11] = (uint8_t)c;
	return 20;
}

static void
udp_send(const uint8_t *dmac, const uint8_t *src, const uint8_t *dst, unsigned sport, unsigned dport, const uint8_t *data, unsigned n)
{
	static uint8_t f[1600];
	unsigned o = eth_put(f, dmac, 0x0800);

	if (n > 1400)
		return;
	o += ip_put(f + o, 17, src, dst, 8 + n);
	f[o++] = (uint8_t)(sport >> 8); f[o++] = (uint8_t)sport;
	f[o++] = (uint8_t)(dport >> 8); f[o++] = (uint8_t)dport;
	f[o++] = (uint8_t)((8 + n) >> 8); f[o++] = (uint8_t)(8 + n);
	f[o++] = 0; f[o++] = 0;						/* no UDP checksum: allowed over IPv4 */
	memcpy(f + o, data, n);
	rx_push(f, o + n);
}

/* ---- the events ---- */
static void
jip(const uint8_t *ip)
{
	for (unsigned k = 0; k < 4; k++) {
		if (k)
			lput(".");
		ju(ip[k]);
	}
}

static void
jendpoint(const char *key, const uint8_t *ip, unsigned port, const char *host)
{
	lput(",\""); lput(key); lput("\":{\"ip\":\""); jip(ip); lput("\"");
	if (host && host[0]) {
		lput(",\"hostname\":\""); jtext(host); lput("\"");
	}
	if (port) {
		lput(",\"port\":"); ju(port);
	}
	lput("}");
}

static void
jmac(const uint8_t *m)
{
	static const char hx[] = "0123456789abcdef";
	char t[18];

	for (unsigned k = 0; k < 6; k++) {
		t[3 * k] = hx[m[k] >> 4];
		t[3 * k + 1] = hx[m[k] & 15];
		t[3 * k + 2] = k < 5 ? ':' : 0;
	}
	t[17] = 0;
	lput(t);
}

/* printable bytes of a payload, escaped for JSON, as an `unmapped` fragment: "preview":"..." */
static char pvbuf[200];

static void
set_preview(const uint8_t *d, unsigned n)
{
	unsigned o = 0;
	static const char key[] = "\"preview\":\"";

	for (unsigned k = 0; key[k]; k++)
		pvbuf[o++] = key[k];
	for (unsigned k = 0; k < n && k < 120 && o + 8 < sizeof(pvbuf); k++) {
		uint8_t c = d[k];

		if (c == '"' || c == '\\') {
			pvbuf[o++] = '\\';
			pvbuf[o++] = (char)c;
		} else if (c >= 0x20 && c < 0x7F) {
			pvbuf[o++] = (char)c;
		} else {
			pvbuf[o++] = '.';
		}
	}
	pvbuf[o++] = '"';
	pvbuf[o] = 0;
	jextra = pvbuf;
}

static void
ev_flow(unsigned act, const char *aname, const char *proto, const uint8_t *src, unsigned sport, const uint8_t *dst, unsigned dport, uint64_t bytes, const char *host)
{
	janchor();
	jbegin(4001, "Network Activity", act, aname, act == 1 ? 2 : 1, 0, 0);
	lput(",\"device\":{\"os\":{\"type_id\":200}}");
	jendpoint("src_endpoint", src, sport, 0);
	jendpoint("dst_endpoint", dst, dport, host);
	lput(",\"connection_info\":{\"direction_id\":2,\"direction\":\"Outbound\",\"protocol_name\":\""); lput(proto); lput("\"}");
	if (act == 6 || act == 2) {
		lput(",\"traffic\":{\"bytes\":"); ju(bytes); lput("}");
	}
	jend();
}

/* ---- ARP, ICMP ---- */
static void
do_arp(const uint8_t *a, unsigned n)
{
	static uint8_t f[64];
	unsigned o;

	if (n < 28 || a[6] != 0 || a[7] != 1)				/* only requests */
		return;
	if ((a[14] | a[15] | a[16] | a[17]) == 0)			/* an address probe: the guest is checking the lease is free; nobody answers */
		return;
	if (same(a + 24, guest_ip, 4))				/* asking for itself */
		return;
	o = eth_put(f, a + 8, 0x0806);
	f[o++] = 0; f[o++] = 1; f[o++] = 8; f[o++] = 0; f[o++] = 6; f[o++] = 4; f[o++] = 0; f[o++] = 2;
	memcpy(f + o, gw_mac, 6); o += 6;
	memcpy(f + o, a + 24, 4); o += 4;				/* every address is at the router */
	memcpy(f + o, a + 8, 6); o += 6;
	memcpy(f + o, a + 14, 4); o += 4;
	rx_push(f, o);
}

static void
do_icmp(const uint8_t *smac, const uint8_t *ip, unsigned ihl, unsigned tot)
{
	static uint8_t f[1600];
	const uint8_t *ic = ip + ihl;
	unsigned n = tot - ihl, o;
	uint16_t c;

	if (n < 8 || n > 1400 || ic[0] != 8)
		return;
	ev_flow(6, "Traffic", "icmp", ip + 12, 0, ip + 16, 0, n, 0);
	o = eth_put(f, smac, 0x0800);
	o += ip_put(f + o, 1, ip + 16, ip + 12, n);
	memcpy(f + o, ic, n);
	f[o] = 0;							/* echo reply */
	f[o + 2] = f[o + 3] = 0;
	c = csum16(f + o, n, 0);
	f[o + 2] = (uint8_t)(c >> 8); f[o + 3] = (uint8_t)c;
	rx_push(f, o + n);
}

/* ---- DHCP ---- */
static void
do_dhcp(const uint8_t *smac, const uint8_t *d, unsigned n)
{
	static uint8_t r[400];
	uint8_t type = 0;
	unsigned o = 0;
	static const uint8_t bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, bip[4] = { 255, 255, 255, 255 };

	if (n < 240 || d[0] != 1 || d[236] != 0x63 || d[237] != 0x82 || d[238] != 0x53 || d[239] != 0x63)
		return;
	for (unsigned k = 240; k + 2 <= n && d[k] != 255;) {
		if (d[k] == 0) {
			k++;
			continue;
		}
		if (d[k] == 53 && k + 2 < n)
			type = d[k + 2];
		k += 2 + d[k + 1];
	}
	if (type != 1 && type != 3)					/* discover, request */
		return;
	memset(r, 0, sizeof(r));
	r[0] = 2; r[1] = 1; r[2] = 6;
	memcpy(r + 4, d + 4, 4);					/* xid */
	memcpy(r + 10, d + 10, 2);					/* flags */
	memcpy(r + 16, guest_ip, 4);					/* yiaddr */
	memcpy(r + 20, gw_ip, 4);					/* siaddr */
	memcpy(r + 28, d + 28, 6);					/* chaddr */
	r[236] = 0x63; r[237] = 0x82; r[238] = 0x53; r[239] = 0x63;
	o = 240;
	r[o++] = 53; r[o++] = 1; r[o++] = type == 1 ? 2 : 5;		/* offer, ack */
	r[o++] = 54; r[o++] = 4; memcpy(r + o, gw_ip, 4); o += 4;
	r[o++] = 51; r[o++] = 4; r[o++] = 0; r[o++] = 1; r[o++] = 0x51; r[o++] = 0x80;	/* a day */
	r[o++] = 1; r[o++] = 4; r[o++] = 255; r[o++] = 255; r[o++] = 255; r[o++] = 0;
	r[o++] = 3; r[o++] = 4; memcpy(r + o, gw_ip, 4); o += 4;
	r[o++] = 6; r[o++] = 4; memcpy(r + o, dns_ip, 4); o += 4;
	r[o++] = 255;
	udp_send(bcast, gw_ip, bip, 67, 68, r, o);
	if (type == 3) {
		janchor();
		jbegin(4004, "DHCP Activity", 1, "Assign", 1, 0, 0);
		lput(",\"device\":{\"os\":{\"type_id\":200}},\"src_endpoint\":{\"mac\":\""); jmac(smac); lput("\"}");
		jendpoint("dst_endpoint", guest_ip, 0, 0);
		lput(",\"lease_dur\":86400");
		jend();
	}
}

/* ---- DNS ---- */
static void
do_dns(const uint8_t *smac, const uint8_t *ip, const uint8_t *u, unsigned n)
{
	static uint8_t r[600];
	const uint8_t *d = u + 8;
	char name[96];
	unsigned dn = n - 8, p = 12, k = 0, qtype, qend, o;
	uint16_t flags;

	if (n < 8 + 17 || (d[2] & 0xF8) != 0 || d[4] != 0 || d[5] != 1)	/* a standard query with one question */
		return;
	while (p < dn && d[p]) {
		unsigned l = d[p++];

		if (l > 63 || p + l > dn || k + l + 2 > sizeof(name))
			return;
		if (k)
			name[k++] = '.';
		for (unsigned i = 0; i < l; i++)
			name[k++] = (char)d[p + i];
		p += l;
	}
	name[k] = 0;
	if (p + 5 > dn)
		return;
	qtype = (unsigned)(d[p + 1] << 8 | d[p + 2]);
	qend = p + 5;
	flags = (uint16_t)(0x8180 | ((d[2] & 1) << 8));
	memcpy(r, d, 2);
	r[2] = (uint8_t)(flags >> 8); r[3] = (uint8_t)flags;
	r[4] = 0; r[5] = 1; r[6] = 0; r[7] = qtype == 1 ? 1 : 0; r[8] = r[9] = r[10] = r[11] = 0;
	memcpy(r + 12, d + 12, qend - 12);
	o = qend;
	if (qtype == 1) {						/* A: everything resolves to the sinkhole */
		r[o++] = 0xC0; r[o++] = 0x0C; r[o++] = 0; r[o++] = 1; r[o++] = 0; r[o++] = 1;
		r[o++] = 0; r[o++] = 0; r[o++] = 0; r[o++] = 60; r[o++] = 0; r[o++] = 4;
		memcpy(r + o, sink_ip, 4); o += 4;
	}
	udp_send(smac, ip + 16, ip + 12, 53, (unsigned)(u[0] << 8 | u[1]), r, o);
	janchor();
	jbegin(4003, "DNS Activity", 1, "Query", 2, 0, 0);
	lput(",\"device\":{\"os\":{\"type_id\":200}}");
	jendpoint("src_endpoint", ip + 12, (unsigned)(u[0] << 8 | u[1]), 0);
	jendpoint("dst_endpoint", ip + 16, 53, 0);
	lput(",\"query\":{\"hostname\":\""); jtext(name); lput("\",\"type\":\"");
	lput(qtype == 1 ? "A" : qtype == 28 ? "AAAA" : qtype == 12 ? "PTR" : qtype == 15 ? "MX" : qtype == 16 ? "TXT" : qtype == 5 ? "CNAME" : "other");
	lput("\"}");
	if (qtype == 1) {
		lput(",\"answers\":[{\"rdata\":\""); jip(sink_ip); lput("\",\"type\":\"A\"}]");
	}
	jend();
}

/* ---- the name a client asked for: a TLS ClientHello's server_name, or an HTTP request's Host header ---- */
static void
host_of(const uint8_t *p, unsigned n, char *out, unsigned max)
{
	out[0] = 0;
	if (n > 43 && p[0] == 0x16 && p[1] == 3 && p[5] == 1) {		/* a TLS handshake record holding a ClientHello */
		unsigned k = 43;						/* record 5, handshake 4, version 2, random 32 */

		if (k + 1 > n)
			return;
		k += 1 + p[k];							/* session id */
		if (k + 2 > n)
			return;
		k += 2 + (unsigned)(p[k] << 8 | p[k + 1]);			/* cipher suites */
		if (k + 1 > n)
			return;
		k += 1 + p[k];							/* compression methods */
		if (k + 2 > n)
			return;
		k += 2;								/* the length of the extensions */
		while (k + 4 <= n) {
			unsigned type = (unsigned)(p[k] << 8 | p[k + 1]), l = (unsigned)(p[k + 2] << 8 | p[k + 3]);

			k += 4;
			if (type == 0 && k + 5 <= n && l >= 5) {		/* server_name: list length 2, name type 1, name length 2 */
				unsigned nl = (unsigned)(p[k + 3] << 8 | p[k + 4]);

				if (nl && nl < max && k + 5 + nl <= n) {
					for (unsigned i = 0; i < nl; i++)
						out[i] = (char)(p[k + 5 + i] >= 0x20 && p[k + 5 + i] < 0x7F ? p[k + 5 + i] : '?');
					out[nl] = 0;
				}
				return;
			}
			k += l;
		}
		return;
	}
	for (unsigned k = 0; k + 6 < n && k < 512; k++) {			/* "Host: name" after a line break */
		if ((k == 0 || p[k - 1] == '\n') && (p[k] | 0x20) == 'h' && (p[k + 1] | 0x20) == 'o' && (p[k + 2] | 0x20) == 's' && (p[k + 3] | 0x20) == 't' && p[k + 4] == ':') {
			unsigned i = k + 5, o = 0;

			while (i < n && p[i] == ' ')
				i++;
			while (i < n && p[i] >= 0x21 && p[i] < 0x7F && o + 1 < max)
				out[o++] = (char)p[i++];
			out[o] = 0;
			return;
		}
	}
}

/* ---- TCP: a sink that accepts every connection ---- */
struct conn {
	uint8_t used;
	uint8_t gip[4], rip[4];
	uint16_t gport, rport;
	uint32_t seq, ack;				/* the next sequence number we send, the next one we expect from the guest */
	uint64_t bytes_in;
	uint8_t seen_data;
	uint8_t gmac[6];
	char host[72];					/* the name the client asked for: the TLS server name, or the HTTP Host header */
};
#define NCONN	64
static struct conn conns[NCONN];
static unsigned conn_next;

static void
tcp_send(const struct conn *c, uint8_t flags, const uint8_t *data, unsigned n)
{
	static uint8_t f[1600];
	unsigned o = eth_put(f, c->gmac, 0x0800), t, hl = (flags & 2) ? 24 : 20;
	uint32_t sum;
	uint16_t cs;

	if (n > 1400)
		return;
	o += ip_put(f + o, 6, c->rip, c->gip, hl + n);
	t = o;
	f[o++] = (uint8_t)(c->rport >> 8); f[o++] = (uint8_t)c->rport;
	f[o++] = (uint8_t)(c->gport >> 8); f[o++] = (uint8_t)c->gport;
	f[o++] = (uint8_t)(c->seq >> 24); f[o++] = (uint8_t)(c->seq >> 16); f[o++] = (uint8_t)(c->seq >> 8); f[o++] = (uint8_t)c->seq;
	f[o++] = (uint8_t)(c->ack >> 24); f[o++] = (uint8_t)(c->ack >> 16); f[o++] = (uint8_t)(c->ack >> 8); f[o++] = (uint8_t)c->ack;
	f[o++] = (uint8_t)((hl / 4) << 4); f[o++] = flags;
	f[o++] = 0xFF; f[o++] = 0xFF;					/* window */
	f[o++] = 0; f[o++] = 0;						/* checksum, below */
	f[o++] = 0; f[o++] = 0;						/* urgent */
	if (flags & 2) {						/* SYN: an MSS option */
		f[o++] = 2; f[o++] = 4; f[o++] = 0x05; f[o++] = 0xB4;
	}
	if (n)
		memcpy(f + o, data, n);
	sum = 6 + hl + n;						/* the pseudo header: protocol and length */
	for (unsigned k = 0; k < 4; k += 2) {
		sum += (uint32_t)(c->rip[k] << 8 | c->rip[k + 1]);
		sum += (uint32_t)(c->gip[k] << 8 | c->gip[k + 1]);
	}
	cs = csum16(f + t, hl + n, sum);
	f[t + 16] = (uint8_t)(cs >> 8); f[t + 17] = (uint8_t)cs;
	rx_push(f, o + n);
}

static struct conn *
conn_find(const uint8_t *gip, unsigned gport, const uint8_t *rip, unsigned rport)
{
	for (unsigned i = 0; i < NCONN; i++)
		if (conns[i].used && conns[i].gport == gport && conns[i].rport == rport && same(conns[i].gip, gip, 4) && same(conns[i].rip, rip, 4))
			return &conns[i];
	return 0;
}

static void
do_tcp(const uint8_t *smac, const uint8_t *ip, unsigned ihl, unsigned tot)
{
	const uint8_t *t = ip + ihl;
	unsigned n = tot - ihl, gport, rport, doff, plen;
	uint32_t seq;
	uint8_t flags;
	struct conn *c;
	const uint8_t *pay;

	if (n < 20)
		return;
	gport = (unsigned)(t[0] << 8 | t[1]);
	rport = (unsigned)(t[2] << 8 | t[3]);
	seq = (uint32_t)t[4] << 24 | (uint32_t)t[5] << 16 | (uint32_t)t[6] << 8 | t[7];
	doff = (unsigned)(t[12] >> 4) * 4;
	flags = t[13];
	if (doff < 20 || doff > n)
		return;
	pay = t + doff;
	plen = n - doff;
	c = conn_find(ip + 12, gport, ip + 16, rport);
	if ((flags & 2) && !(flags & 0x10)) {				/* SYN: the sink accepts */
		struct conn *e = c;

		if (!e) {
			e = &conns[conn_next++ % NCONN];
			memset(e, 0, sizeof(*e));
			e->used = 1;
			memcpy(e->gip, ip + 12, 4);
			memcpy(e->rip, ip + 16, 4);
			e->gport = (uint16_t)gport;
			e->rport = (uint16_t)rport;
			memcpy(e->gmac, smac, 6);
			e->seq = 0x10000000u + conn_next * 0x01000193u;
			ev_flow(1, "Open", "tcp", ip + 12, gport, ip + 16, rport, 0, 0);
		}
		e->ack = seq + 1;
		tcp_send(e, 0x12, 0, 0);				/* SYN ACK */
		e->seq++;
		return;
	}
	if (!c) {
		if (!(flags & 4) && (plen || (flags & 1))) {		/* data or a FIN for a connection the sink never saw: reset */
			struct conn r;

			memset(&r, 0, sizeof(r));
			memcpy(r.gip, ip + 12, 4);
			memcpy(r.rip, ip + 16, 4);
			r.gport = (uint16_t)gport;
			r.rport = (uint16_t)rport;
			memcpy(r.gmac, smac, 6);
			r.seq = (uint32_t)(t[8] << 24 | t[9] << 16 | t[10] << 8 | t[11]);
			r.ack = seq + plen + ((flags & 1) ? 1 : 0);
			tcp_send(&r, 0x14, 0, 0);
		}
		return;
	}
	if (flags & 4) {						/* RST */
		ev_flow(2, "Close", "tcp", c->gip, c->gport, c->rip, c->rport, c->bytes_in, c->host);
		c->used = 0;
		return;
	}
	if (plen && seq == c->ack) {
		c->ack += plen;
		c->bytes_in += plen;
		if (!c->seen_data) {					/* the first bytes of the first request are the interesting ones */
			c->seen_data = 1;
			host_of(pay, plen, c->host, sizeof(c->host));
			set_preview(pay, plen);
			ev_flow(6, "Traffic", "tcp", c->gip, c->gport, c->rip, c->rport, plen, c->host);
		}
		tcp_send(c, 0x10, 0, 0);
	} else if (plen) {
		tcp_send(c, 0x10, 0, 0);				/* out of order: say what we expect */
	}
	if (flags & 1) {						/* FIN: close our side too */
		c->ack++;
		tcp_send(c, 0x11, 0, 0);
		c->seq++;
		ev_flow(2, "Close", "tcp", c->gip, c->gport, c->rip, c->rport, c->bytes_in, c->host);
		c->used = 0;
	}
}

/* ---- a frame from the guest ---- */
static void
net_tx(const uint8_t *f, unsigned len)
{
	unsigned type, ihl, tot;
	const uint8_t *ip;

	if (len < 14)
		return;
	type = (unsigned)(f[12] << 8 | f[13]);
	if (type == 0x0806) {
		do_arp(f + 14, len - 14);
		return;
	}
	if (type != 0x0800 || len < 14 + 20)
		return;								/* IPv6 and the rest: the sink does not speak them */
	ip = f + 14;
	ihl = (unsigned)(ip[0] & 15) * 4;
	tot = (unsigned)(ip[2] << 8 | ip[3]);
	if ((ip[0] >> 4) != 4 || ihl < 20 || tot > len - 14 || tot < ihl)
		return;
	if (ip[9] == 1) {
		do_icmp(f + 6, ip, ihl, tot);
	} else if (ip[9] == 6) {
		do_tcp(f + 6, ip, ihl, tot);
	} else if (ip[9] == 17 && tot >= ihl + 8) {
		const uint8_t *u = ip + ihl;
		unsigned dport = (unsigned)(u[2] << 8 | u[3]), ulen = (unsigned)(u[4] << 8 | u[5]);

		if (ulen < 8 || ulen > tot - ihl)
			return;
		if (dport == 67)
			do_dhcp(f + 6, u + 8, ulen - 8);
		else if (dport == 53)
			do_dns(f + 6, ip, u, ulen);
		else
			ev_flow(6, "Traffic", "udp", ip + 12, (unsigned)(u[0] << 8 | u[1]), ip + 16, dport, ulen - 8, 0);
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
			net_tx(buf + HDR, n - HDR);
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
	case 0x14: return (uint32_t)nic_mac[0] | (uint32_t)nic_mac[1] << 8 | (uint32_t)nic_mac[2] << 16 | (uint32_t)nic_mac[3] << 24;
	case 0x18: return (uint32_t)nic_mac[4] | (uint32_t)nic_mac[5] << 8 | 1u << 16;	/* the link is up */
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
	rx_head = rx_tail = 0;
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
	sot_puts("vmm: virtual network: a virtio-net at 00:03.0, GSI 11; the network behind it is synthetic (DHCP 10.0.2.15, every name -> 10.0.2.100, a TCP sink)\n");
}

#else
int net_io_in(uint32_t port, uint32_t size, uint32_t *v) { (void)port; (void)size; (void)v; return 0; }
int net_io_out(uint32_t port, uint32_t size, uint32_t v) { (void)port; (void)size; (void)v; return 0; }
void net_init(void) {}
#endif
