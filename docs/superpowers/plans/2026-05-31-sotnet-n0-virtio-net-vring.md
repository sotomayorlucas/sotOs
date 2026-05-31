# N0 · virtio-net legacy vring fix — real frames egress to QEMU

> **Authored autonomously** during an operator-approved overnight "long run" (no per-step approval gates; documented for morning review). Branch `sotnet-egress-n1` (continues the N1 egress work). The N1a code (functor Tier-0e + δ-2 + carve-out + egress-probe, commits e577690..c62b956) is correct and verified-by-review; it is blocked only by this driver bug.

## Root cause (confirmed, not hypothesised)

virtio-net TX/RX frames never reach QEMU's netdev — proven by: the egress boot's pcap is **24 bytes (libpcap header, zero packets)**, DHCP times out (QEMU SLIRP always answers a DISCOVER it receives), and both the DHCP DISCOVER and the egress SYN are logged as "tx" by the driver but never egress.

The driver hardcodes **`VNET_QUEUE_SIZE = 8`** (`storage_virtio_net.c:105`) and places the available ring at `queue_base + 8*sizeof(desc) = +128`. But QEMU reports the legacy queue size as **256** (`[virtio-net] RX queue size = 256`), and in legacy virtio the queue size is **fixed by the device**. QEMU therefore reads the avail ring at `queue_base + 256*16 = +4096` (page 1) and the used ring at +8192 (page 2). The driver writes the avail ring at +128, so **QEMU never sees the published avail->idx → never consumes TX descriptors, never fills RX buffers.**

**Proof it's the queue layout:** `storage_virtio_blk.c` (which WORKS — sotfs.img I/O happens) reads the device size (`g_queue_size = io_in16(0x0C)` = 256), allocates **3 contiguous pages** for the queue, and places avail at `queue_vbase + g_queue_size*sizeof(desc)` (=+4096) and used at +8192 (its comment: "Descriptor table page 0, Available ring page 1, Used ring page 2"). virtio-net must mirror this.

## The fix (mirror the working virtio-blk pattern)

All in `src/sotfs/storage_virtio_net.c`:

1. **Read the device queue size** (don't hardcode 8). Add globals `static uint16_t g_vn_rx_qsz, g_vn_tx_qsz;` set from `vn_in16(0x0C)` after each `Queue Select`. (Sanity: bail if 0, or if `> 256` use 256 cap for the avail/used layout — but QEMU's 256 is expected.)
2. **Allocate 3 contiguous pages per queue** (desc page + avail page + used page), like virtio-blk's `QUEUE_FRAMES`. New frame layout:
   - RX queue: frames [0,1,2]
   - TX queue: frames [3,4,5]
   - TX scratch buf: frame [6]
   - RX receive buffers: frames [7,8,9,10] (`VNET_NUM_RX_BUFS=4`)
   - `VNET_TOTAL_FRAMES = 11`.
   Verify frames [0..5] are physically contiguous (Phase A) and bail with a clear log if not — exactly as virtio-blk verifies [0..2]. RX queue base = `g_vnet_paddrs[0]`/`g_vnet_vaddrs[0]`; TX queue base = `[3]`. RX buffers are `[7..10]`.
3. **Avail ring offset uses the device size**: `rx_avail = rx_queue_vaddr + g_vn_rx_qsz*sizeof(vnet_desc_t)` (=+4096 for 256). Same for TX in `virtio_net_tx`: `tx_avail = tx_queue_vaddr + g_vn_tx_qsz*sizeof(vnet_desc_t)`. The used ring lives at page 2 (+8192) — QEMU writes it; we just need the page backed (frame 2 / frame 5), which it now is. The driver does not read the used ring (RX uses the buffer-scan path; TX does not poll), so no used-ring read code is needed.
4. **Ring index modulo the device size**: in `virtio_net_tx`, change `tx_avail[2 + (idx & (VNET_QUEUE_SIZE-1))]` to `tx_avail[2 + (g_tx_avail_idx % g_vn_tx_qsz)]` (256 is a power of two so a mask also works, but `%` matches virtio-blk and is robust).
5. **PFN** unchanged in form (`paddr >> 12`) but now points at the 3-page contiguous region base (RX `[0]`, TX `[3]`).
6. Keep the RX descriptor publish loop (4 bufs) and the buffer-scan `virtio_net_rx_poll` as-is — once the avail ring is at the right offset, QEMU sees the published RX buffers, fills them on receive, and the scan path reads them.
7. Remove/replace the now-inaccurate `VNET_QUEUE_SIZE` (8) usages; either delete the macro or set it to 256 and stop using it for offsets (prefer the dynamic `g_vn_*_qsz`).

## Tasks

- **T1** — implement the vring fix in `storage_virtio_net.c` (device size + 3 contiguous pages/queue + contiguity check + correct avail offsets + `%` index). Commit.
- **T2** — build + `just run-egress 90 /tmp/n0.log`; verify: pcap is NON-empty (`tcpdump -nr /tmp/egress.pcap` shows ARP/DHCP/SYN frames), and `[dhcp]` gets a REAL lease (not the `timeout · falling back` line) — i.e., DHCP OFFER received. This proves TX+RX round-trip with QEMU.
- **T3** — confirm the N1a egress-probe now completes: `[connect] ... 1.1.1.1:80 ESTABLISHED · fd= bound` + `[egress-probe] http OK · HTTP/1.1 301 ...` + the pcap shows the SYN/SYN-ACK/GET to 1.1.1.1. This validates N0 + N1a together (real internet egress).

## Verification gate

- pcap `/tmp/egress.pcap` contains real frames to/from the gateway MAC `52:55:0a:00:02:02` (DHCP, ARP, and the 1.1.1.1 TCP exchange).
- `[dhcp]` obtains a real lease (10.0.2.15 via OFFER, not the hardcoded fallback) — independent proof RX works.
- `[egress-probe] http OK · HTTP/1.1 301` — real internet round trip.
- Deception still default-off for non-egress sotboxes; narrow root-fault gate 0; clean POWEROFF.
- Note: the connect spin in `lucas_sys_connect` is 100 ticks — if the real RTT needs more (it will: a real SYN-ACK takes ms, not µs), widen that spin for the egress/real-TCP path (the `tcp_active_open` poll loop) as part of T3. This is the second, smaller fix N1a's TIMEOUT also implicated.
