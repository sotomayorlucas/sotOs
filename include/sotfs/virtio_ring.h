/*
 * sotOs · the receive side of a legacy split virtqueue, as arithmetic over a memory image.
 *
 * WHY THIS IS A HEADER OF ITS OWN.  The virtio-net driver used to find received frames by SCANNING its buffers for a
 * non-zero ethertype, because the first version of the queue had one page and the used ring (which sits a page or two
 * further on) was out of reach.  The queue has had its three contiguous pages for a long time; the scan stayed.  What
 * the scan cannot know is exactly what the used ring says:
 *
 *   · WHICH frame came first.  The scan walks buffers in index order, the device fills them in the order they were
 *     made available: after the first recycle those two orders differ, and two TCP segments are delivered swapped.
 *   · HOW LONG the frame is.  The length lives in the used entry.  Without it a non-IP frame was delivered as 1526
 *     bytes of mostly stale buffer.
 *   · WHETHER THE DEVICE IS DONE.  Under KVM the device writes the buffer from another thread: an ethertype can be
 *     there while the rest of the frame is not.  used.idx moves only after the whole frame is in place.
 *
 * So the driver now consumes the used ring, and the part of that which can be wrong in silence -- offsets for a
 * queue size the device chooses, 16-bit indices that wrap, an entry the device should never have written -- is here,
 * with no I/O and no kernel in it, where a host test can run it against a device model
 * (tests/host/source/test_virtio_net_rx_ring.py).
 *
 * Layout of a legacy vring of `q` entries (virtio 0.9.5 §2.3; `q` is fixed by the device, 256 under QEMU):
 *     descriptors   at 0                          16 bytes each
 *     avail ring    at 16*q                       u16 flags, u16 idx, u16 ring[q], u16 used_event
 *     used ring     at ALIGN(16*q + 6 + 2*q, 4096) u16 flags, u16 idx, { u32 id, u32 len } ring[q]
 */
#ifndef SOTFS_VIRTIO_RING_H
#define SOTFS_VIRTIO_RING_H

#include <stddef.h>
#include <stdint.h>

#define VRING_ALIGN	4096u

static inline size_t
vring_avail_off(uint16_t q)
{
	return (size_t)q * 16u;
}

static inline size_t
vring_used_off(uint16_t q)
{
	return ((size_t)q * 16u + 6u + (size_t)q * 2u + (VRING_ALIGN - 1u)) & ~(size_t)(VRING_ALIGN - 1u);
}

/* bytes of the whole ring: what must be mapped (and physically contiguous) for a queue of `q` entries */
static inline size_t
vring_bytes(uint16_t q)
{
	return vring_used_off(q) + ((6u + (size_t)q * 8u + (VRING_ALIGN - 1u)) & ~(size_t)(VRING_ALIGN - 1u));
}

/* The receive queue as the driver sees it.  `nbufs` descriptors (ids 0..nbufs-1) each own one buffer of `buf_bytes`. */
struct vring_rx {
	uint8_t	*base;		/* the ring's first byte, as mapped here */
	uint16_t qsz;		/* entries, as the device reported */
	uint16_t nbufs;
	uint32_t buf_bytes;
	uint16_t last_used;	/* used entries consumed so far (free-running, wraps at 65536) */
	uint16_t avail_pub;	/* avail entries published so far (free-running) */
	uint32_t bad;		/* used entries the device should not have written */
};

enum { VRING_RX_NONE = 0, VRING_RX_FRAME = 1, VRING_RX_BAD = 2 };

/* a read the compiler may not fold or reorder: the device writes this memory behind our back */
static inline uint16_t
vring_rd16(const uint8_t *p)
{
	return *(const volatile uint16_t *)(const void *)p;
}

static inline uint32_t
vring_rd32(const uint8_t *p)
{
	return *(const volatile uint32_t *)(const void *)p;
}

static inline void
vring_wr16(uint8_t *p, uint16_t v)
{
	*(volatile uint16_t *)(void *)p = v;
}

/* 0 = a queue this code can drive: the device's size is a power of two (the spec says so) and holds the buffers */
static inline int
vring_rx_init(struct vring_rx *r, void *base, uint16_t qsz, uint16_t nbufs, uint32_t buf_bytes)
{
	if (base == NULL || qsz == 0 || (qsz & (qsz - 1u)) != 0 || nbufs == 0 || nbufs > qsz || buf_bytes == 0)
		return -1;
	r->base = base;
	r->qsz = qsz;
	r->nbufs = nbufs;
	r->buf_bytes = buf_bytes;
	r->last_used = 0;
	r->avail_pub = 0;
	r->bad = 0;
	return 0;
}

/* how many used entries the device has written and the driver has not taken */
static inline uint16_t
vring_rx_pending(const struct vring_rx *r)
{
	return (uint16_t)(vring_rd16(r->base + vring_used_off(r->qsz) + 2) - r->last_used);
}

/*
 * Hand descriptor `id` (back) to the device: ring[avail_pub % q] = id, THEN idx.  The order is the protocol -- the
 * device reads idx first and the slots after, so a slot must hold its id before idx admits it exists.
 */
static inline void
vring_rx_give(struct vring_rx *r, uint16_t id)
{
	uint8_t *avail = r->base + vring_avail_off(r->qsz);

	vring_wr16(avail + 4 + 2u * (r->avail_pub & (r->qsz - 1u)), id);
	__asm__ volatile("" ::: "memory");
	r->avail_pub++;
	vring_wr16(avail + 2, r->avail_pub);
}

/*
 * Take the next used entry, in the order the device completed them.
 *   VRING_RX_NONE   nothing new.
 *   VRING_RX_FRAME  *id is a descriptor of ours and *len (<= buf_bytes) bytes of its buffer are the device's.
 *   VRING_RX_BAD    the entry is consumed but names a descriptor we never gave, or more bytes than its buffer has:
 *                   *id is the raw value (the caller may recycle it only if it is < nbufs) and nothing is to be read.
 * A device is not trusted to stay inside the buffer: `len` is checked here, once, before anyone copies by it.
 */
static inline int
vring_rx_take(struct vring_rx *r, uint32_t *id, uint32_t *len)
{
	const uint8_t *used = r->base + vring_used_off(r->qsz);
	const uint8_t *e;

	if (vring_rd16(used + 2) == r->last_used)
		return VRING_RX_NONE;
	e = used + 4 + 8u * (r->last_used & (r->qsz - 1u));
	*id = vring_rd32(e);
	*len = vring_rd32(e + 4);
	r->last_used++;
#ifndef MUT_VRING_TRUST_DEVICE
	if (*id >= r->nbufs || *len > r->buf_bytes) {
		r->bad++;
		return VRING_RX_BAD;
	}
#endif
	return VRING_RX_FRAME;
}

/*
 * How many bytes of a received Ethernet frame are frame: never more than the device wrote (`got`), and for the two
 * kinds the stack parses by their own length field, no more than that field says -- a short frame arrives padded to
 * the 60-byte minimum, and the layers above take the frame's length as the packet's.
 */
static inline size_t
vring_eth_frame_len(const uint8_t *eth, size_t got)
{
	uint16_t ethertype;

	if (got < 14)
		return got;
	ethertype = (uint16_t)((eth[12] << 8) | eth[13]);
	if (ethertype == 0x0806 && got > 42)
		return 42;				/* ARP over Ethernet: 14 + 28 */
	if (ethertype == 0x0800 && got >= 14 + 20) {
		size_t ip = 14u + (size_t)((eth[16] << 8) | eth[17]);

		if (ip >= 14 + 20 && ip < got)
			return ip;
	}
	return got;
}

#endif
