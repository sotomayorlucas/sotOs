/* vmm_net.h -- the guest's network card (an Intel 82574L, vmm_net.c) and what is at the other end of its cable (vmm_netsyn.c). */
#ifndef VMM_NET_H
#define VMM_NET_H
#include <stdint.h>

#define NET_FRAME_MAX	1514		/* an Ethernet frame without its CRC; no jumbo frames, and a segmentation-offload burst is dropped */
#define NET_BAR_BYTES	0x20000

struct net_stats {
	uint32_t tx_frames, tx_dropped, rx_frames, rx_dropped, rx_waiting, irqs, unsupported_rx, resets;
};

void		net_init(const uint8_t mac[6]);
uint32_t	net_read(uint32_t off);			/* a register of BAR0 */
void		net_write(uint32_t off, uint32_t v);
int		net_rx(const uint8_t *frame, unsigned len);	/* a frame for the guest: 0 taken (delivered or queued), -1 refused */
const struct net_stats *net_stats(void);
/* what the card calls: the interrupt (vmm_pc.c, MSI), and the cable (vmm_monitor.c hands the frame to netsyn_reply) */
void		net_irq(void);
void		net_backend_tx(const uint8_t *frame, unsigned len);

/* vmm_netsyn.c: a network of one gateway.  It answers ARP for its own address, DHCP (one lease: NETSYN_GUEST_IP) and ICMP echo; the
 * reply to `in`, at most `cap` bytes, is written to `out`; returns its length, 0 = nothing to say. */
#define NETSYN_GW_IP	0x0A4D0001u		/* 10.77.0.1 */
#define NETSYN_GUEST_IP	0x0A4D000Fu		/* 10.77.0.15 */
#define NETSYN_MASK	0xFFFFFF00u
unsigned	netsyn_reply(const uint8_t *in, unsigned len, uint8_t *out, unsigned cap);
extern const uint8_t netsyn_gw_mac[6];
#endif /* VMM_NET_H */
