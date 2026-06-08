#!/usr/bin/env bash
# v2.4 gate · GTK3 over REAL Wayland (cairo software / wl_shm, NO EGL).
#
# The auto-demo runs `gtkspike` (right after sdlspike/doomwl): a real, unmodified
# Alpine GTK3 3.24 app inits + connects to the honest compositor + renders a cairo
# window over wl_shm.  Proof = the compositor sees genuine 320x240 commits whose
# top-left pixel is the cairo fill colour (0xff7d5921 = rgb 0.49,0.35,0.13), the
# draw callback fires repeatedly, and there are no faults/EPROTO.  The window is
# undecorated (skips GTK's CSD titlebar icon-PNG path).  Cleared 9 walls to get
# here (dynamic loader, futex-wake, wl_seat completion, xkb keymap, read-only
# MAP_SHARED, statfs ABI, heavy arena).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
SLOG=/tmp/sotos-gtk-serial.log
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[gtk-gate] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[gtk-gate] missing $t · run 'just build'"; exit 2; }
done
rm -f "$SLOG"
echo "[gtk-gate] booting (auto-demo runs gtkspike early · ~160s)..."
timeout 170 qemu-system-x86_64 -m 2048 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  < /dev/null > "$SLOG" 2>&1 || true

echo "=== v2.4 · GTK3 over REAL Wayland gate ==="; fail=0
sg(){ LC_ALL=C grep -ac "$1" "$SLOG"; }

[ "$(sg '\[gtk-wl\] spawned gtkspike.bin')" -ge 1 ] \
  && echo "PASS · gtkspike.bin spawned (dynamic GTK3 fixture, heavy arena)" \
  || { echo "FAIL · gtkspike did not spawn"; fail=1; }

{ [ "$(sg '\[gtkspike\] gtk_init OK')" -ge 1 ] && [ "$(sg '\[gtkspike\] display = wayland-0')" -ge 1 ]; } \
  && echo "PASS · gtk_init OK + valid GdkDisplay on the real wayland backend" \
  || { echo "FAIL · gtk_init / display"; fail=1; }

[ "$(sg '\[gtkspike\] window shown')" -ge 1 ] \
  && echo "PASS · GtkWindow realized + shown" \
  || { echo "FAIL · window not shown"; fail=1; }

# v2.5 GTK-fidelity · gdk-pixbuf image auto-detect (the GtkImage/GtkIconTheme path)
# only works with the shared-mime-info DB shipped at /usr/share/mime (gdk-pixbuf
# 2.42 sniffs via GIO/g_content_type_guess, not loader signatures).
[ "$(sg '\[gtkspike\] PNG auto-detect load OK')" -ge 1 ] \
  && echo "PASS · gdk-pixbuf image auto-detect works (shared-mime-info DB live)" \
  || { echo "FAIL · PNG auto-detect failed (gio-mime sniffing / missing mime DB)"; fail=1; }

ndraw=$(sg '\[gtkspike\] draw callback fired')
[ "${ndraw:-0}" -ge 5 ] \
  && echo "PASS · ${ndraw} cairo draw callbacks fired (the GTK render loop ran)" \
  || { echo "FAIL · only ${ndraw:-0} draw callbacks"; fail=1; }

ncommit=$(LC_ALL=C grep -acE '\[wl-compositor\] commit .*320x240' "$SLOG")
[ "${ncommit:-0}" -ge 5 ] \
  && echo "PASS · ${ncommit} genuine 320x240 GTK commits over wl_shm" \
  || { echo "FAIL · only ${ncommit:-0} 320x240 wl_shm commits"; fail=1; }

# the compositor must see the REAL cairo fill colour (0xff7d5921), not garbage
[ "$(LC_ALL=C grep -acE '\[wl-compositor\] commit .*320x240.*px0=0xff7d5921' "$SLOG")" -ge 1 ] \
  && echo "PASS · compositor reads the real cairo pixels (px0=0xff7d5921 == the fill)" \
  || { echo "FAIL · GTK pixels not observed on the compositor"; fail=1; }

{ [ "$(sg 'Unrecognized image')" -eq 0 ] && [ "$(sg 'Bail out')" -eq 0 ] \
  && [ "$(sg 'GLib-.*ERROR')" -eq 0 ]; } \
  && echo "PASS · no fatal GLib/GTK error (no icon-PNG/OOM abort)" \
  || { echo "FAIL · fatal GLib/GTK error"; fail=1; }

{ [ "$(sg 'Invocation of invalid cap')" -eq 0 ] && [ "$(sg 'unhandled syscall')" -eq 0 ] \
  && [ "$(sg 'CapFault')" -eq 0 ] && [ "$(sg 'FAULT UserException')" -eq 0 ] \
  && [ "$(sg 'code=139')" -eq 0 ] && [ "$(sg 'EPROTO')" -eq 0 ]; } \
  && echo "PASS · no cap/syscall/VM/User fault, no EPROTO" \
  || { echo "FAIL · fault/EPROTO detected"; fail=1; }

# regression · the sibling v2.x wayland clients stay green
[ "$(sg '\[sdlspike\] quit OK · exit clean · FULL PATH GREEN')" -ge 1 ] \
  && echo "PASS · regression · sdlspike FULL PATH GREEN" \
  || echo "WARN · sdlspike marker not seen (ran later / boot window)"
[ "$(sg '\[doom-wl\] .* frames ticked')" -ge 1 ] \
  && echo "PASS · regression · doomwl ticked over wl_shm" \
  || echo "WARN · doomwl marker not seen"

echo "=== $( [ $fail -eq 0 ] && echo 'GTK-OVER-WAYLAND (v2.4): PASS' || echo 'GTK-OVER-WAYLAND (v2.4): FAIL' ) ==="
echo "(serial: $SLOG)"; exit $fail
