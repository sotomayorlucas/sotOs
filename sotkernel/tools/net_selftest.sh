#!/bin/bash
# The virtual network card and the synthetic network (root/vmm_net.c) against a driver written the way a guest's is: built for the host with the
# real vmm_net.c and vmm_trace.c, memory and the console simulated (tools/net_selftest.c).  Also checks that every event it wrote is valid JSON.
set -e
cd "$(dirname "$0")/.."
O=$(mktemp -d); trap 'rm -rf "$O"' EXIT
gcc -std=gnu11 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined -DVMM_NET -Itools/hostinc -Iroot -Iinclude -Ilibsot \
    tools/net_selftest.c root/vmm_vnet.c root/vmm_net.c root/vmm_trace.c -o "$O/net_selftest"
gcc -std=gnu11 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined -DVMM_NET -DVMM_NET_E1000 -Itools/hostinc -Iroot -Iinclude -Ilibsot \
    -Wl,--wrap=net_backend_tx tools/net_selftest_e1000.c root/vmm_e1000.c root/vmm_net.c root/vmm_trace.c -o "$O/net_selftest_e1000"
"$O/net_selftest_e1000"
"$O/net_selftest"
python3 - <<'P'
import json
n = bad = 0
for l in open("/tmp/net_selftest.events", errors="replace"):
    l = l.strip()
    if l.startswith('{"class_uid"'):
        n += 1
        try: json.loads(l)
        except Exception as e: bad += 1; print("bad JSON:", e, l[:120])
print("events:", n, "invalid:", bad)
raise SystemExit(1 if bad or n < 8 else 0)
P
