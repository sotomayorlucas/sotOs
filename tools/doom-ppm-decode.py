#!/usr/bin/env python3
# Extract the [doom-ppm-begin]…[doom-ppm-end] base64 block from a serial log and
# write it to a .ppm. Usage: doom-ppm-decode.py SERIAL_LOG OUT.ppm
import sys, base64, re
log, out = sys.argv[1], sys.argv[2]
data = open(log, 'rb').read().decode('latin-1')
m = re.search(r'\[doom-ppm-begin\].*?\n(.*?)\[doom-ppm-end\]', data, re.S)
if not m: sys.exit("no PPM block in serial")
b64 = ''.join(l.strip() for l in m.group(1).splitlines()
              if re.fullmatch(r'[A-Za-z0-9+/=]+', l.strip()))
raw = base64.b64decode(b64)
open(out, 'wb').write(raw)
print(f"wrote {out} ({len(raw)} bytes, {len(b64)} b64 chars)")
