/*
 * vmm_netsyn.c -- what is at the other end of the guest's cable until sotNet is (docs: hybrid-guest-plan.md, W1.3 and W3): a network
 * of one gateway.  It answers ARP for the gateway's address, DHCP with one lease, and ICMP echo sent to the gateway.  Everything else
 * is heard and not answered.  Pure: one frame in, at most one frame out, every length checked against what was received.
 * Checksums of what the guest sends are not looked at (its card leaves them to offload, which vmm_net.c does not do).
 */
#include "vmm.h"
#include "vmm_net.h"

const uint8_t netsyn_gw_mac[6] = { 0x00, 0x1B, 0x54, 0x3A, 0x9C, 0x01 };

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static uint16_t
csum(const uint8_t *p, unsigned len)
{
	uint32_t s = 0;

	for (unsigned i = 0; i + 1 < len; i += 2)
		s += (uint32_t)(p[i] << 8 | p[i + 1]);
	if (len & 1)
		s += (uint32_t)p[len - 1] << 8;
	while (s >> 16)
		s = (s & 0xFFFF) + (s >> 16);
	return (uint16_t)~s;
}

/* Ethernet + IPv4 headers of a reply from the gateway; returns the offset of the payload (34) */
static unsigned
ip_head(uint8_t *out, const uint8_t *dmac, uint32_t dst, uint8_t proto, unsigned paylen)
{
	memcpy(out, dmac, 6);
	memcpy(out + 6, netsyn_gw_mac, 6);
	out[12] = 0x08; out[13] = 0x00;
	memset(out + 14, 0, 20);
	out[14] = 0x45;
	put16(out + 16, (uint16_t)(20 + paylen));
	out[22] = 64;
	out[23] = proto;
	put32(out + 26, NETSYN_GW_IP);
	put32(out + 30, dst);
	put16(out + 24, csum(out + 14, 20));
	return 34;
}

unsigned
netsyn_reply(const uint8_t *in, unsigned len, uint8_t *out, unsigned cap)
{
	unsigned ihl, iplen;

	if (len < 14 || cap < 342)
		return 0;
	if (be16(in + 12) == 0x0806) {					/* ARP: who has the gateway? */
		if (len < 42 || be16(in + 14) != 1 || be16(in + 16) != 0x0800 || in[18] != 6 || in[19] != 4 || be16(in + 20) != 1)
			return 0;
		if (be32(in + 38) != NETSYN_GW_IP)			/* not for the guest's own address: a probe for it must stay unanswered */
			return 0;
		memcpy(out, in + 6, 6);
		memcpy(out + 6, netsyn_gw_mac, 6);
		memcpy(out + 12, in + 12, 8);
		put16(out + 20, 2);
		memcpy(out + 22, netsyn_gw_mac, 6);
		put32(out + 28, NETSYN_GW_IP);
		memcpy(out + 32, in + 22, 10);				/* the asker's hardware and protocol addresses */
		memset(out + 42, 0, 18);
		return 60;
	}
	if (be16(in + 12) != 0x0800 || len < 34 || (in[14] >> 4) != 4)
		return 0;
	ihl = (in[14] & 15u) * 4;
	iplen = be16(in + 16);
	if (ihl < 20 || iplen < ihl || 14 + iplen > len)
		return 0;
#ifdef MUT_NETSYN_TRUST_IPLEN
	iplen = be16(in + 16) + 2000;
#endif
	if (be16(in + 20) & 0x3FFF)					/* a fragment: not reassembled */
		return 0;
	if (in[23] == 1) {						/* ICMP echo to the gateway */
		const uint8_t *ic = in + 14 + ihl;
		unsigned iclen = iplen - ihl, o;

		if (iclen < 8 || ic[0] != 8 || be32(in + 30) != NETSYN_GW_IP || 34 + iclen > cap)
			return 0;
		o = ip_head(out, in + 6, be32(in + 26), 1, iclen);
		memcpy(out + o, ic, iclen);
		out[o] = 0;
		out[o + 2] = out[o + 3] = 0;
		put16(out + o + 2, csum(out + o, iclen));
		if (o + iclen < 60) {
			memset(out + o + iclen, 0, 60 - (o + iclen));
			return 60;
		}
		return o + iclen;
	}
	if (in[23] == 17) {						/* UDP to port 67: DHCP */
		static const uint8_t bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
		const uint8_t *u = in + 14 + ihl, *b, *opt;
		unsigned ulen, blen, type = 0, o, k;
		uint8_t *r;

		if (iplen - ihl < 8 || be16(u + 2) != 67)
			return 0;
		ulen = be16(u + 4);
		if (ulen < 8 + 240 || ulen > iplen - ihl)
			return 0;
		b = u + 8;
		blen = ulen - 8;
		if (b[0] != 1 || b[1] != 1 || b[2] != 6 || be32(b + 236) != 0x63825363)
			return 0;
		opt = b + 240;
		for (k = 0; k < blen - 240; ) {				/* the options: find the message type */
			unsigned code = opt[k], ol;

			if (code == 255)
				break;
			if (code == 0) { k++; continue; }
			if (k + 2 > blen - 240)
				break;
			ol = opt[k + 1];
			if (k + 2 + ol > blen - 240)
				break;
			if (code == 53 && ol == 1)
				type = opt[k + 2];
			k += 2 + ol;
		}
		if (type != 1 && type != 3)				/* DISCOVER and REQUEST only */
			return 0;
		o = ip_head(out, bcast, 0xFFFFFFFFu, 17, 8 + 300);
		put16(out + o, 67); put16(out + o + 2, 68); put16(out + o + 4, 8 + 300); put16(out + o + 6, 0);	/* no UDP checksum: allowed over IPv4 */
		r = out + o + 8;
		memset(r, 0, 300);
		r[0] = 2; r[1] = 1; r[2] = 6;
		memcpy(r + 4, b + 4, 4);				/* the transaction */
		memcpy(r + 10, b + 10, 2);				/* its flags */
		put32(r + 16, NETSYN_GUEST_IP);
		put32(r + 20, NETSYN_GW_IP);
		memcpy(r + 28, b + 28, 16);				/* the client's hardware address */
		put32(r + 236, 0x63825363);
		k = 240;
		r[k++] = 53; r[k++] = 1; r[k++] = (uint8_t)(type == 1 ? 2 : 5);		/* OFFER, or ACK */
		r[k++] = 54; r[k++] = 4; put32(r + k, NETSYN_GW_IP); k += 4;
		r[k++] = 51; r[k++] = 4; put32(r + k, 86400); k += 4;
		r[k++] = 1; r[k++] = 4; put32(r + k, NETSYN_MASK); k += 4;
		r[k++] = 3; r[k++] = 4; put32(r + k, NETSYN_GW_IP); k += 4;
		r[k++] = 6; r[k++] = 4; put32(r + k, NETSYN_GW_IP); k += 4;
		r[k++] = 255;
		return o + 8 + 300;
	}
	return 0;
}
