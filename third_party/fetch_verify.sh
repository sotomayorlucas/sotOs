#!/bin/sh
# SPDX-License-Identifier: MIT
# Materializa en third_party/_cache/ las herramientas de verificación acotada de verify.lock
# (CBMC y Kani). Idempotente. No usa sudo, no instala nada en el sistema y no toca ~/.cargo,
# ~/.rustup ni ~/.kani. Solo hace descargas públicas, comprobadas contra su sha256.
# uso: third_party/fetch_verify.sh        (después de third_party/fetch.sh, que trae rustup)
set -eu
cd "$(dirname "$0")"
mkdir -p _cache
C="$PWD/_cache"

# Baja $2 a $1 si falta y comprueba su sha256 ($3).
fetch_checked() {
  [ -f "$1" ] || { echo "fetch $2"; curl -fsSL -o "$1.part" "$2" && mv "$1.part" "$1"; }
  got=$(sha256sum "$1" | cut -d' ' -f1)
  [ "$got" = "$3" ] || { echo "sha256 de $1 no coincide: $got != $3" >&2; exit 1; }
}

grep -v '^[[:space:]]*#' verify.lock | grep -v '^[[:space:]]*$' | while read -r kind a b c; do
  case "$kind" in
    deb)
      f="$C/$(basename "$b")"
      fetch_checked "$f" "$b" "$c"
      if [ ! -x "$C/$a/usr/bin/cbmc" ]; then
        echo "desarma $a"
        rm -rf "$C/$a.part" && mkdir -p "$C/$a.part"
        (cd "$C/$a.part" && ar x "$f" && tar -xf data.tar.* && rm -f control.tar.* data.tar.* debian-binary)
        rm -rf "$C/$a" && mv "$C/$a.part" "$C/$a"
      fi
      ;;
    tarball)
      f="$C/$(basename "$b")"
      fetch_checked "$f" "$b" "$c"
      [ -d "$C/$a" ] || { echo "untar $a"; tar -C "$C" -xf "$f"; }
      ;;
    kani-toolchain)
      export RUSTUP_HOME="$C/rustup" CARGO_HOME="$C/cargo"
      [ -x "$C/cargo/bin/rustup" ] || { echo "falta rustup en _cache: correr third_party/fetch.sh primero" >&2; exit 1; }
      wants=$(cat "$C/$a/rust-toolchain-version")
      [ "$wants" = "$b-x86_64-unknown-linux-gnu" ] || { echo "$a pide el toolchain $wants, no $b" >&2; exit 1; }
      [ -x "$C/rustup/toolchains/$wants/bin/rustc" ] \
        || "$C/cargo/bin/rustup" toolchain install "$wants" --profile minimal --no-self-update >/dev/null
      # Kani busca su compilador en <kani>/toolchain.
      ln -sfn "../rustup/toolchains/$wants" "$C/$a/toolchain"
      ;;
    *) echo "verify.lock: registro desconocido '$kind'" >&2; exit 1;;
  esac
done
"$C/cbmc-6.11.0/usr/bin/cbmc" --version | grep -q '^6\.11\.0 ' || { echo "cbmc no es 6.11.0" >&2; exit 1; }
echo "herramientas de verificacion ok"
