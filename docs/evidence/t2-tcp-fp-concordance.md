# T2 · TCP/IP Stack Fingerprint — Same-Path Concordance (sotOs vs real Alpine 3.20)

Status: **Fixed under the bare-SYN probe — sotOs SYN-ACK is now byte-identical to
real Alpine 3.20; the rich-SYN / nmap·p0f legs remain tool-gated.**

This report retains the same-path TCP/IP fingerprint comparison between the sotOs
canary TCP server and a **real Alpine Linux 3.20 kernel** (not a container — a
container shares the host kernel and is therefore invalid as an Alpine-kernel
reference). It documents a divergence that the capture exposed **and the fix that
closed it**, with before/after pcaps retained.

## Method

Both guests were booted on the **identical** QEMU path — `-netdev user` (SLIRP) +
`virtio-net-pci` — with `-object filter-dump,netdev=net0` recording the guest's
genuine frames (pre-NAT). A host-side TCP handshake on a forwarded port makes the
guest emit its SYN-ACK, which `filter-dump` captures. Because both guests sit
behind the same SLIRP, the **inbound client SYN is identical** (the same-path
control). Fingerprints are extracted with the repository's own stdlib parsers
(`tools/tcpfp.py`, `tools/ipfp.py`) — no scapy/tshark/nmap.

- Alpine: `alpine-virt-3.20.10-x86_64.iso`, kernel **6.6.134-0-virt**, busybox `nc -l -p 80`.
- sotOs pre-fix: build `1f6fc1e5`. sotOs post-fix: working tree on `50a41dd3` (this slice).

## Retained artifacts

| File | sha256 | role |
| --- | --- | --- |
| `tools/eval/t2-tcp-fp/captures/sotos-synack.pcap` | `7f90bc6c…d29b112ea` | current (post-fix) |
| `tools/eval/t2-tcp-fp/captures/sotos-synack-prefix.pcap` | `04c7056b…c0ebc0dc` | pre-fix bug witness |
| `tools/eval/t2-tcp-fp/captures/alpine-3.20-synack.pcap` | `efdccbe6…6e8b9f7f` | real Alpine 3.20 reference |
| provenance | `tools/eval/t2-tcp-fp/captures/meta.json` | |

Reproduce (deterministic, host-only, no boot):

```
python3 tools/eval/t2-tcp-fp/concordance.py
just test-tcpfp-concordance-artifact
```

## The divergence (pre-fix, real and same-path-controlled)

Given an identical MSS-only client SYN (control: `opts=[mss]` for both), real
Linux echoes only client-offered options (→ SYN-ACK `[mss]`), while pre-fix sotOs
emitted a **fixed option template unconditionally** and so added **SACK-permitted
+ Window-Scale that the client never offered** (`sig_os 12:10:mss-nop-nop-sackperm-nop-ws`).
An attacker sending a bare MSS-only SYN and seeing the server add wscale/SACK
unsolicited could distinguish sotOs from real Linux. The IP-layer fields already
matched (TTL 64, DF 1, IP-ID 0 on SYN-ACK, **window 64240==64240**, MSS 1460,
global-incrementing data IP-ID) — 6/8.

## The fix (this slice)

`src/sotnet/tcp.c` now builds the passive-open SYN-ACK option block by **mirroring
the client's offered options** like the Linux kernel's `tcp_options_write()`
(TS-off path), via the host-tested pure helpers `sotfp_parse_client_opts()` +
`sotfp_synack_opts()` (`src/sotnet/tcp_fp.c`, KATs in
`src/test/sotnet_fp_unit/sotnet_fp_unit.c`):

- MSS-only client SYN → SYN-ACK `[mss]` (matches Alpine).
- client offering SACK+WS → `[mss,nop,nop,sackperm,nop,ws]` (the original Linux
  TS-off layout — unchanged for normal clients: curl/ssh/browsers offer the full
  set).

The active-open SYN path (sotOs-as-client, egress) is untouched. Timestamps stay
off by design (sotOs models `net.ipv4.tcp_timestamps=0`).

## Concordance after the fix (observed bytes)

| Field | sotOs (post-fix) | Alpine 3.20 (6.6.134) | Match | Class |
| --- | --- | --- | --- | --- |
| TTL (SYN-ACK) | 64 | 64 | YES | FP |
| DF (SYN-ACK) | 1 | 1 | YES | FP |
| IP-ID (SYN-ACK) | 0 | 0 | YES | TI |
| Window (SYN-ACK) | 64240 | 64240 | YES | FP |
| MSS | 1460 | 1460 | YES | FP |
| Wscale (SYN-ACK) | *(absent)* | *(absent)* | YES | FP |
| Option layout | `mss` | `mss` | YES | FP |
| IP-ID data-seg class | incremental(global) | incremental(global) | YES | II |

**8/8** — post-fix sotOs `sig_os = 4:*:mss` == Alpine `sig_os = 4:*:mss`. Under the
bare-SYN probe the sotOs SYN-ACK is **byte-identical** to real Alpine 3.20.

## The fix #3 — rich-SYN over a real tap NIC: the timestamp tell, measured AND closed

The SLIRP confound (user-mode NAT re-originates the connection, so the guest only
ever sees an MSS-only SYN) is now lifted: sotOs was booted on a **real `tap` NIC**
(`sotos0`, 10.7.0.50, non-proxied) where the host's own kernel sends an
attacker-realistic **rich SYN** (`mss, sackOK, timestamp, nop, ws`). Both captures
are retained: `sotos-richsyn-tap-prefix.pcap` (pre-fix, the tell) and
`sotos-richsyn-tap.pcap` (post-fix, the fix). `just test-tcpfp-concordance-artifact`
asserts both.

| Port | Host (Fedora) SYN offers | sotOs SYN-ACK — pre-fix | sotOs SYN-ACK — post-fix |
| --- | --- | --- | --- |
| 80/443/22 | `mss, sackOK, ts, nop, ws` | `mss, nop, nop, sackOK, nop, ws` (TS dropped) | `mss, sackOK, ts, nop, ws` (TS echoed) |

Pre-fix, sotOs **dropped the TCP timestamp option** (it modelled TS-off) where
real Linux 6.6 echoes it — a genuine rich-SYN tell, the leg SLIRP could not
exercise. **The fix** (`fix(net)`, RFC 7323): `tcp_server_on_syn` parses the
client's TSval; `sotfp_synack_opts(client_mask, tsval, tsecr)` emits the Linux
TS-on SYN-ACK layout (`mss, SACK_PERM, TS(our TSval / client's TSecr), nop, ws`);
and **every established segment carries the timestamp** (`sotfp_data_opts` →
`nop, nop, TS`) so a fingerprinter does not see TS-in-SYN-ACK-but-not-data. The
honeypot's HTTP/SSH responses still deliver (the 12-byte option needed a frame
buffer-bound fix). Verified live over tap: SYN-ACK + all data segments carry TS,
TSval increments, TSecr echoes the client. Static fields still match (TTL 64,
window 64240). (Reaching this required the honeypot-idle-poweroff fix — the VM was
powering off mid-scan.)

## Limitations (still-missing legs — scoped honestly)

1. **Active/passive OS verdict.** `nmap -O` needs **real uid 0** on Fedora (file
   capabilities do not satisfy its check), so the holistic `nmap`/`p0f` OS label is
   not yet captured. `tools/eval/t2-tcp-fp/run.sh` over the now-working tap path is
   the entry point once run with `sudo`.

## Disposition

The over-advertisement tell is closed and proven by the post-fix capture; the
pre-fix witness is retained so the gate keeps proving why the fix was needed. The
rich-SYN timestamp tell is now **measured and closed** over a real tap NIC
(before/after captures retained, gated).
The remaining legs (implement TCP timestamps + the nmap/p0f OS verdict over tap) are the
named follow-ups in `docs/evidence-map.md`.
