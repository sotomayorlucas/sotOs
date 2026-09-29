#!/usr/bin/env python3
"""pcap_tcp_gaps — did the guest TRANSMIT every segment it sequenced, exactly once?

Reads a QEMU `filter-dump` capture of the guest NIC and, for every TCP flow the guest
sends data on from a given source port, checks the sequence space it put on the wire:

  HUECO     the next data segment starts AFTER the end of the previous one: a segment
            that was given sequence numbers never left the guest.
  REPITE    a segment starts BEFORE the end of what was already sent. Split into
            INMEDIATO (< 1 ms after the segment it repeats: the same frame put on the
            wire twice back to back, which is not a retransmission — a retransmission
            waits an RTO) and the ordinary kind, which is a real retransmit.

Why this exists: the guest's virtio-net driver reuses ONE transmit buffer and ONE
descriptor for every frame and never checks that the device consumed the previous one.
If the device processes the queue late, two kicks read the same descriptor after the
second frame overwrote the first: frame A is lost and frame B goes out twice, 10 µs
apart. TCP then cannot recover, because the stack retransmits only the LAST segment,
and the client asks for A forever until the retransmit cap resets the connection.
That surfaced as SSH sessions that "closed by remote host" mid-line — about one event
in ~550 segments, which is why it looked like a flaky gate.

Usage:  tools/pcap_tcp_gaps.py capture.pcap [--port 22]
Exit 0 = clean, 1 = at least one hole or immediate duplicate.
Needs tshark.
"""
import argparse
import collections
import subprocess
import sys


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int, default=22, help="the guest's source port (default 22)")
    ap.add_argument("-v", "--verbose", action="store_true", help="list every finding")
    args = ap.parse_args()

    r = subprocess.run(
        ["tshark", "-r", args.pcap, "-Y",
         f"tcp.srcport=={args.port} && tcp.len>0", "-T", "fields",
         "-e", "frame.number", "-e", "frame.time_relative", "-e", "tcp.dstport",
         "-e", "tcp.seq_raw", "-e", "tcp.len", "-e", "tcp.nxtseq"],
        capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"tshark failed: {r.stderr.strip()[:200]}")

    flows = collections.defaultdict(list)
    for line in r.stdout.strip().splitlines():
        try:
            f, t, port, seq, ln, _ = line.split("\t")
            flows[port].append((int(f), float(t), int(seq), int(ln)))
        except ValueError:
            continue

    bad = 0
    for port, pk in sorted(flows.items()):
        holes = imm = reps = 0
        found = []
        end = None                 # highest sequence number sent so far
        prev = None                # (time, seq) of the previous segment
        for f, t, seq, ln in pk:
            if end is not None:
                if seq > end:
                    holes += 1
                    found.append(("HUECO", f, t, end, seq))
                elif seq < end:
                    if prev and prev[1] == seq and t - prev[0] < 0.001:
                        imm += 1
                        found.append(("REPITE INMEDIATO", f, t, end, seq))
                    else:
                        reps += 1
                        found.append(("REPITE", f, t, end, seq))
            end = max(end or 0, seq + ln)
            prev = (t, seq)
        print(f"cliente:{port:<6} segmentos={len(pk):<6} huecos={holes} "
              f"repetidos-inmediatos={imm} retransmisiones={reps}")
        if args.verbose:
            for x in found:
                print("    ", x)
        bad += holes + imm
    if not flows:
        print("(no hay segmentos con datos desde ese puerto)")
        return 0
    print("RESULTADO:", "LIMPIO" if bad == 0 else f"{bad} hallazgos (hueco / doble envio)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
