#!/bin/sh
# Oraculo dual sobre ocho contratos (los seis de MercuriOS y los dos de DNP3 de Clementina v0.4): comic/comic.py contra out/comic-rs, orden por orden.
# Exige salida identica byte a byte en check (cotas y hash), canon, hash, prefix, emit-c, emit-rs,
# emit-cvm y emit-cvm1. Imprime el SHA-256 de cada artefacto para que quede en el registro.
# uso: tests/dual.sh [RUTA_A_COMIC_RS]    Sale con 1 si algo difiere.
set -u
cd "$(dirname "$0")/.."
RS=${1:-out/comic-rs}
D=out/dual; mkdir -p $D
fail=0
for n in node_descriptor mcp1_envelope shadow_repro modbus_tcp_request dnp3_request dnp3_response resp_request resp_reply torture torture_vm; do
  G=grammars/$n.comic
  line="$n:"
  for c in check canon hash prefix emit-c emit-rs emit-cvm emit-cvm1; do
    pc=$c; [ $c = emit-rs ] && pc=emit-rust
    python3 comic/comic.py $pc $G > $D/$n.$c.py 2> $D/$n.$c.py.err; prc=$?
    $RS $c $G > $D/$n.$c.rs 2> $D/$n.$c.rs.err; rrc=$?
    if [ $prc -ne 0 ] || [ $rrc -ne 0 ] || [ ! -s $D/$n.$c.py ] || ! cmp -s $D/$n.$c.py $D/$n.$c.rs; then
      line="$line $c=DIFIERE"; fail=1
    else
      line="$line $c=$(sha256sum < $D/$n.$c.rs | cut -c1-8)"
    fi
  done
  echo "$line"
  echo "  $(cat $D/$n.check.rs)"
done
[ $fail = 0 ] && echo "dual: los 8 contratos dan las 8 salidas identicas byte a byte en los dos front-ends" || echo "dual: HAY DIFERENCIAS"
exit $fail
