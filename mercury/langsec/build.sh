#!/bin/sh
# Compila comic-rs, regenera desde las gramáticas y compila los drivers de prueba en out/.
# Adaptado de MercuriOS v0.5 build.sh. Cambios: clang es opcional (si no está, se omite
# el segundo compilador de C y se avisa); los adaptadores de libmodbus se construyen en
# mercury/shadow_twin; no se construye `legacy/`; los sanitizadores de gcc son opcionales
# (si faltan libasan/libubsan se avisa y se compila sin ellos).
# uso: ./build.sh      Necesita rustc y gcc en el PATH.
set -eu
cd "$(dirname "$0")"
mkdir -p out
rustc -O --edition 2021 -D warnings comic-rs/src/main.rs -o out/comic-rs
COMIC=out/comic-rs
CFLAGS="-std=c11 -O2 -Wall -Wextra -Werror -pedantic"
HAVE_CLANG=0; command -v clang >/dev/null 2>&1 && HAVE_CLANG=1
[ $HAVE_CLANG = 1 ] || echo "AVISO: sin clang; no se construyen los drivers *.cdrv-clang"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"
echo 'int main(void){return 0;}' > out/san.c
gcc $SAN out/san.c -o out/san 2>/dev/null || { SAN=""; echo "AVISO: sin libasan/libubsan; los drivers de C se construyen SIN sanitizadores"; }
CONTRACTS="node_descriptor shadow_repro mcp1_envelope modbus_tcp_request modbus_tcp_response dnp3_request dnp3_response resp_request resp_reply torture torture_vm"
for n in $CONTRACTS; do
  [ -f "grammars/$n.comic" ] || continue
  $COMIC emit-c "grammars/$n.comic" > "out/$n.h"
  $COMIC emit-rs "grammars/$n.comic" > "out/$n.rs"
  P=$($COMIC prefix "grammars/$n.comic")
  PU=$(echo "$P" | tr a-z A-Z)
  gcc $CFLAGS $SAN -include "out/$n.h" -DP="$P" -DPU="$PU" tests/driver.c -o "out/$n.cdrv"
  [ $HAVE_CLANG = 1 ] && clang $CFLAGS -include "out/$n.h" -DP="$P" -DPU="$PU" tests/driver.c -o "out/$n.cdrv-clang"
  COMIC_GEN="$PWD/out/$n.rs" rustc -O -C overflow-checks=on --edition 2021 -D warnings tests/driver.rs -o "out/$n.rdrv"
  COMIC_GEN="$PWD/out/$n.rs" rustc --edition 2021 --crate-type rlib -D warnings tests/nostd.rs -o "out/$n.rlib"
  if $COMIC emit-cvm "grammars/$n.comic" > "out/$n.cvm.rs" 2> "out/$n.cvm.err"; then
    COMIC_VM="$PWD/cvm/mod.rs" COMIC_GEN="$PWD/out/$n.rs" COMIC_CVM="$PWD/out/$n.cvm.rs" rustc -O -C overflow-checks=on -C debug-assertions=on --edition 2021 tests/cvm_driver.rs -o "out/$n.vmdrv"
  else
    echo "comic-vm no puede expresar $n: $(cat "out/$n.cvm.err")"
  fi
  $COMIC emit-cvm1 "grammars/$n.comic" > "out/$n.cvm1"
  COMIC_VM="$PWD/cvm/mod.rs" COMIC_GEN="$PWD/out/$n.rs" rustc -O -C overflow-checks=on -C debug-assertions=on --edition 2021 -D warnings tests/cvm1_driver.rs -o "out/$n.cvm1drv"
done
COMIC_VM="$PWD/cvm/mod.rs" rustc -O -C overflow-checks=on -C debug-assertions=on --edition 2021 tests/reject_vm.rs -o out/reject_vm
COMIC_VM="$PWD/cvm/mod.rs" rustc --edition 2021 --crate-type rlib -D warnings tests/cvm_nostd.rs -o out/cvm_nostd.rlib
COMIC_VM_RUN="$PWD/cvm/vm_run.rs" rustc --edition 2021 --crate-type rlib -D warnings tests/cvm_run_nostd.rs -o out/cvm_run_nostd.rlib
COMIC_VM="$PWD/cvm/mod.rs" rustc -O -C overflow-checks=on -C debug-assertions=on --edition 2021 -D warnings tests/sha_driver.rs -o out/sha_driver
echo "build ok"
