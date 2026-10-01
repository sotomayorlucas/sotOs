#!/usr/bin/env python3
"""Regenerate core/arch/x86_64/font8x16.h from the Linux console font Lat15-Fixed16 (PSF1, 256 glyphs, 16 rows)."""
import gzip, sys
d = gzip.open(sys.argv[1] if len(sys.argv) > 1 else '/usr/share/consolefonts/Lat15-Fixed16.psf.gz').read()
assert d[0] == 0x36 and d[1] == 0x04 and d[3] == 16, "not a 16-row PSF1 font"
g = d[4:4 + 256 * 16]
out = ["/* font8x16.h -- ASCII 32..126, 8x16, one byte per row (MSB = leftmost pixel).  Generated from the Linux console font",
       " * Lat15-Fixed16 (public domain, from the kbd package) by sotkernel/tools/gen_font.py; do not edit. */",
       "static const unsigned char font8x16[95][16] = {"]
for c in range(32, 127):
    out.append("\t{ " + ", ".join("0x%02x" % b for b in g[c * 16:(c + 1) * 16]) + " },\t/* " + ("backslash" if chr(c) == "\\" else chr(c).replace("*", "star").replace("/", "slash")) + " */")
out.append("};")
open('core/arch/x86_64/font8x16.h', 'w').write("\n".join(out) + "\n")
