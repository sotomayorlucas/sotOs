#!/bin/sh
# SPDX-License-Identifier: MIT
# Materializa third_party/_cache/ desde pins.lock. Idempotente. No parchea nada.
# uso: third_party/fetch.sh
set -eu
cd "$(dirname "$0")"
mkdir -p _cache
C="$PWD/_cache"
grep -v '^[[:space:]]*#' pins.lock | grep -v '^[[:space:]]*$' | while read -r kind a b c rest; do
  case "$kind" in
    tarball)
      f="$C/$(basename "$b")"
      [ -f "$f" ] || { echo "fetch $b"; curl -fsSL -o "$f.part" "$b" && mv "$f.part" "$f"; }
      got=$(sha256sum "$f" | cut -d' ' -f1)
      [ "$got" = "$c" ] || { echo "sha256 de $f no coincide: $got != $c" >&2; exit 1; }
      [ -d "$C/$a" ] || { echo "untar $a"; tar -C "$C" -xf "$f" 2>/dev/null; }
      ;;
    git)
      [ -d "$C/$a/.git" ] || git clone -q "$b" "$C/$a"
      git -C "$C/$a" checkout -q "$c"
      [ "$(git -C "$C/$a" rev-parse HEAD)" = "$c" ] || { echo "$a no quedó en $c" >&2; exit 1; }
      [ -z "$(git -C "$C/$a" status --porcelain --untracked-files=no)" ] || { echo "$a tiene cambios locales: third_party no se parchea" >&2; exit 1; }
      # dtc es una herramienta de host: se compila en su árbol (los objetos quedan sin seguimiento de git).
      if [ "$a" = dtc ] && [ ! -x "$C/dtc/dtc" ]; then
        make -C "$C/dtc" dtc NO_PYTHON=1 NO_YAML=1 NO_VALGRIND=1 >/dev/null
      fi
      ;;
    blob)
      # como tarball, pero el nombre local lo da el registro y se extrae en <nombre>.d/
      f="$C/$a"
      [ -f "$f" ] || { echo "fetch $b"; curl -fsSL -o "$f.part" "$b" && mv "$f.part" "$f"; }
      got=$(sha256sum "$f" | cut -d' ' -f1)
      [ "$got" = "$c" ] || { echo "sha256 de $f no coincide: $got != $c" >&2; exit 1; }
      [ -d "$f.d" ] || { mkdir -p "$f.d" && tar -C "$f.d" --strip-components=1 -xf "$f"; }
      ;;
    rust)
      export RUSTUP_HOME="$C/rustup" CARGO_HOME="$C/cargo"
      if [ ! -x "$C/cargo/bin/rustc" ]; then
        curl -fsSL https://sh.rustup.rs -o "$C/rustup-init.sh"
        sh "$C/rustup-init.sh" -y --no-modify-path --profile minimal --default-toolchain "$a" -t "$b" >/dev/null
      fi
      "$C/cargo/bin/rustc" --version | grep -q "rustc $a " || { echo "rustc no es $a" >&2; exit 1; }
      # Los demás targets del registro se agregan al mismo toolchain (el primero ya vino con -t).
      for target in $b $c $rest; do
        [ -d "$C"/rustup/toolchains/"$a"-*/lib/rustlib/"$target" ] || "$C/cargo/bin/rustup" target add "$target" >/dev/null
      done
      ;;
    *) echo "pins.lock: registro desconocido '$kind'" >&2; exit 1;;
  esac
done
echo "third_party ok"
