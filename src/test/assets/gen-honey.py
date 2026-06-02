#!/usr/bin/env python3
"""Generate the L14a Honey Screenshot asset: a GNOME Shell + Files (Nautilus)
corporate-desktop scene, 256x192, raw BGRA (== wl_shm XRGB8888 little-endian byte
order, verified matching L13's draw: a u32 0xFFrrggbb on LE is bytes [B,G,R,X]).

Reproducible from PIL alone (no browser). Run on the host:  python3 gen-honey.py
Writes honey-gnome.rgba next to this script (commit it: git add -f).
"""
from PIL import Image, ImageDraw, ImageFont
import os

W, H = 256, 192
im = Image.new("RGBA", (W, H), (32, 32, 32, 255))   # GNOME dark desktop
d = ImageDraw.Draw(im)

def font(sz):
    for p in ("/usr/share/fonts/dejavu/DejaVuSans.ttf",
              "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
              "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf"):
        if os.path.exists(p):
            return ImageFont.truetype(p, sz)
    return ImageFont.load_default()

f8, f9, f7 = font(9), font(11), font(8)

# --- GNOME top bar (black, ~14px) ---
d.rectangle([0, 0, W, 14], fill=(0, 0, 0, 255))
d.text((6, 2), "Activities", font=f8, fill=(220, 220, 220, 255))
d.text((W//2 - 24, 2), "Tue 08:47", font=f8, fill=(240, 240, 240, 255))
d.text((W - 34, 2), "● ● ▾", font=f8, fill=(200, 200, 200, 255))

# --- Nautilus (Files) window · CSD ---
wx, wy, ww, wh = 16, 26, W - 32, 132
d.rounded_rectangle([wx, wy, wx + ww, wy + wh], radius=6, fill=(43, 43, 43, 255))
# header bar
d.rounded_rectangle([wx, wy, wx + ww, wy + 16], radius=6, fill=(53, 53, 53, 255))
d.rectangle([wx, wy + 8, wx + ww, wy + 16], fill=(53, 53, 53, 255))
d.text((wx + 6, wy + 3), "◀ ▶", font=f7, fill=(200, 200, 200, 255))
d.text((wx + ww//2 - 42, wy + 3), "CORP-FS01 — Files", font=f7, fill=(230, 230, 230, 255))
d.text((wx + ww - 30, wy + 3), "– □ ✕", font=f7, fill=(200, 200, 200, 255))
# bait file grid (2 cols)
rows = [("\U0001F4C1 HR_Confidential", "\U0001F4C1 Payroll_2026"),
        ("\U0001F4C1 Contracts",       "\U0001F511 vpn_credentials.txt"),
        ("\U0001F511 aws_keys.csv",     "\U0001F4C4 passwords.kdbx")]
y = wy + 24
for left, right in rows:
    d.text((wx + 8, y), left,  font=f7, fill=(221, 221, 221, 255))
    d.text((wx + ww//2 + 2, y), right, font=f7, fill=(221, 221, 221, 255))
    y += 18

# --- GNOME dash (bottom, translucent pill) ---
dw = 96
d.rounded_rectangle([W//2 - dw//2, H - 18, W//2 + dw//2, H - 4], radius=7, fill=(0, 0, 0, 160))
d.text((W//2 - dw//2 + 8, H - 16), "\U0001F98A \U0001F4C1 \U0001F4E7 \U0001F5A5", font=f8, fill=(230, 230, 230, 255))

# --- pack as BGRA (B,G,R,X) == XRGB8888 LE, matches L13 ---
b = bytearray()
for r, g, bl, a in im.getdata():
    b += bytes((bl, g, r, 0xFF))
assert len(b) == W * H * 4, len(b)
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "honey-gnome.rgba")
open(out, "wb").write(bytes(b))

# FNV-1a (same constants as orch_honey / the fixture) — sanity vs the boot log
h = 2166136261
for byte in b:
    h ^= byte; h = (h * 16777619) & 0xFFFFFFFF
print("wrote %s (%d bytes) fnv1a=0x%08x" % (out, len(b), h))
