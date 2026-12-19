#!/usr/bin/env python3
"""sotOs · linter · un gate no puede esperar un marcador que nadie emite.

WHY THIS EXISTS
    Tres veces en dos dias aparecio la misma falla: un script del arnes grepea
    un marcador de log que el producto renombro, no matchea nada, y el
    resultado se lee como "el producto no hizo eso".

      · tools/captures/grab-inhost.sh tipeaba `sentinel-log` en la consola del
        operador.  Ese CLI se llama `anomaly-log` desde el rename registrado en
        docs/terminology.md:19.  El comando no existia, el postmortem no salia,
        y la captura igual "terminaba" -- asi que la figura del README quedo
        mostrando cosas que el producto ya no hace.
      · el mismo script grepeaba `sentinel-ext`, `ghost]`, `phantom` y
        `HONEY_READ`, cuatro nombres retirados.
      · tools/ssh-shell-gate.sh exigia una politica de auth que el producto
        elimino a proposito.

    El patron comun no es "alguien se olvido de un rename".  Es que un grep que
    no matchea NO FALLA: devuelve cero lineas, y cero lineas es exactamente lo
    que devuelve un producto que no hizo el trabajo.  Las dos causas producen
    el mismo output y el arnes no las distingue.

QUE CHEQUEA
    Por cada gate, saca los marcadores `[tag]` que grepea y verifica que ALGUN
    printf de src/ los emita.  Se chequea contra lo que el codigo EMITE, no
    contra la tabla de renames de docs/terminology.md, porque esa tabla tambien
    puede estar vieja: dice que `persona` se renombro a `response_profile`, y
    el serial de un arranque real sigue imprimiendo `[orch] ssh-shell:
    persona=alpine-edge`.  La fuente de verdad es el codigo.

    Un marcador huerfano no siempre es un bug -- puede venir de un binario
    invitado, de QEMU, o del cliente ssh.  Por eso ALLOW lista los que se
    verificaron a mano y por que.  Todo lo demas se reporta.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

# Marcadores que NO los emite src/ y esta bien.  Cada uno con su razon: sin la
# razon esto se convierte en un basurero donde se tapan hallazgos reales.
ALLOW = {
    # Sondas del host o del invitado que viven bajo tools/, no en src/.
    # Verificado uno por uno con `grep -rl` antes de listarlos aca.
    "blkprobe":        "lo imprime tools/blk-cache-probe.py (sonda QMP del host)",
    "leak-probe":      "lo imprime tools/eval/leak-probe/leak_probe.c (binario invitado)",
    "mcap-probe":      "lo imprime tools/eval/leak-probe/mcap_probe.c (binario invitado)",
    "vdso-deception":  "lo imprime tools/eval/t5-syscall/vdso_probe.c (binario invitado)",
    "vdso-probe":      "lo imprime tools/eval/t5-syscall/vdso_probe.c (binario invitado)",
    "ubench-libc":     "lo imprime tools/eval/t5-syscall/ubench_libc.c (binario invitado)",
    "fastpath-probe":  "lo imprime tools/eval/t5-syscall/fastpath_probe.c (binario invitado)",
}

TAG = re.compile(r"\\?\[([a-z][a-z0-9-]{1,24})\\?\]")


def emitted_tags():
    """Todo `[tag]` que aparezca en una cadena de src/ (o en el justfile)."""
    seen = set()
    for pat in ("src/**/*.c", "src/**/*.h", "include/**/*.h"):
        for p in ROOT.glob(pat):
            try:
                txt = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in re.finditer(r"\[([a-z][a-z0-9-]{1,24})\]", txt):
                seen.add(m.group(1))
    return seen


def main():
    emitted = emitted_tags()
    gates = sorted(set(ROOT.glob("tools/*-gate.sh")) | set(ROOT.glob("scripts/*-gate.sh")))
    if not gates:
        print("[gate-markers] FAIL - no se encontro ningun gate; patron roto")
        return 2

    findings = []
    for g in gates:
        txt = g.read_text(encoding="utf-8", errors="replace")
        rel = g.relative_to(ROOT).as_posix()
        tags = set()
        for line in txt.splitlines():
            s = line.strip()
            if s.startswith("#"):
                continue          # un comentario no grepea nada
            if "grep" not in s:
                continue
            # Mirar SOLO el argumento del grep, no la linea entera.  La primera
            # version de esto tomaba la linea completa y cosechaba el tag que el
            # propio gate imprime en su `echo` de error, porque en el idiom
            #     grep -q 'X' "$LOG" || { echo "[mi-gate] FAIL"; exit 1; }
            # las dos cosas comparten linea.  Daba 40 hallazgos de los cuales
            # casi todos eran el gate encontrandose a si mismo.
            for seg in re.split(r"\|\||&&|;", s):
                if "grep" not in seg:
                    continue
                # Y solo lo que viene DESPUES de la palabra grep.  En
                #     echo "[mi-gate] vistos: $(grep -ac 'X' "$LOG")"
                # el grep vive dentro de la cadena del echo, y la cadena que abre
                # antes que el es el mensaje del gate, no un patron.
                first = seg.index("grep")
                for q in re.finditer(r"'([^']*)'|\"([^\"]*)\"", seg):
                    if q.start() < first:
                        continue
                    pat = q.group(1) if q.group(1) is not None else q.group(2)
                    tags |= {m.group(1) for m in TAG.finditer(pat)}
        for t in sorted(tags):
            if t in ALLOW or t in emitted:
                continue
            # Clases de caracteres, no marcadores: [a-z], [rwxp-], [0-9a-f].
            if t.endswith("-") or re.fullmatch(r"(?:[a-z0-9]-[a-z0-9])+[a-z0-9]*", t):
                continue
            findings.append((rel, t))

    print(f"[gate-markers] {len(gates)} gates - {len(findings)} marcador(es) que src/ no emite")
    if findings:
        print()
        for rel, t in findings:
            print(f"  {rel}  espera [{t}]")
        print()
        print("  Un grep de un marcador que nadie emite devuelve cero lineas, y cero")
        print("  lineas es lo mismo que devuelve un producto que no hizo el trabajo.")
        print("  Apuntalo al marcador que existe, o si el marcador viene de afuera de")
        print("  src/ (invitado, QEMU, cliente ssh) agregalo a ALLOW con su razon.")
        return 1
    print("\033[1;32m[gate-markers] todo marcador esperado existe en src/\033[0m")
    return 0


if __name__ == "__main__":
    sys.exit(main())
