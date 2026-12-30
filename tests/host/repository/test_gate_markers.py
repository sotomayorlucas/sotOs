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

LAS ESPERAS Y LOS FALLOS (S-023)
    Dieciseis gates esperaban `busybox canary shell` para dar por arrancada la
    maquina.  El codigo dejo de imprimirlo el 2026-09-29 y durante tres meses
    ninguno llego a su prueba: no era un `[tag]`, asi que esto no lo veia.  Y
    cincuenta contaban "0 faults" con textos de seL4, que ya no es el kernel:
    con el orquestador muerto decian PASS.  Por eso, ademas:

      · el texto que espera un `waitfor` tiene que estar en alguna fuente;
      · un patron que cuenta fallos del nucleo tiene que incluir los de hoy,
        `PANIC: ` (panic.c) y `-> thread N ended` (idt.c).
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


# ---- las esperas ---------------------------------------------------------------

SOURCES = ("src", "include", "sotkernel", "dave", "persona", "patches", "host", "scripts/demo", "tools")
SOURCE_EXT = {".c", ".h", ".S", ".py", ".rs", ".inc", ".def", ".toml", ".cc"}
WAIT = re.compile(r"\b(?:waitfor|wait_for|wait_marker|_oc_wait|_oc_flip)\s+'([^']+)'")
# Lo que se espera y no sale de una fuente, con su razon.
ALLOW_WAIT = {
    "UPDATE_RC=":        "lo teclea el propio gate (`echo UPDATE_RC=$?`)",
    "INSTALL_RC=":       "lo teclea el propio gate (`echo INSTALL_RC=$?`)",
    "BBSH_READY_MARKER": "lo teclea el propio gate",
    "LS_CHURN_DONE":     "lo teclea el propio gate",
    "Python 3.1":        "el banner del interprete de CPython (binario invitado)",
    "hello from msvcrt printf": "lo imprime el PE que compila tools/wine-stage.sh",
}


def source_text():
    """(texto de las fuentes, cadenas largas enteras).  Solo codigo: el arbol versiona 400 MB
    de bibliotecas binarias, y leerlas como texto agota la memoria de una maquina de 16 GB."""
    parts = []
    for top in SOURCES:
        for p in (ROOT / top).rglob("*"):
            if p.suffix in SOURCE_EXT and p.is_file() and p.stat().st_size < 3_000_000:
                if top == "tools" and p.suffix == ".py":
                    continue        # del lado del host: el invitado no imprime lo que dicen
                parts.append(without_comments(p.read_bytes(), p.suffix))
    data = b"\n".join(parts)
    # "a" "b" en dos renglones es una sola cadena para el compilador
    data += re.sub(rb'"\s*\n\s*"', b"", data)
    return data, format_prefixes(data)


def without_comments(data, suffix):
    """Un comentario que nombra un texto no lo imprime: el de tools/demo/script.py explicaba por que
    `busybox canary shell` ya no servia, y con eso bastaba para darlo por vivo."""
    if suffix in {".py", ".toml"}:
        return re.sub(rb"(?m)^\s*#.*$", b"", data)
    return re.sub(rb"(?m)(?<!:)//[^\"\n]*$", b"", re.sub(rb"(?s)/\*.*?\*/", b" ", data))


def format_prefixes(data):
    """Las cadenas largas a las que el codigo les agrega algo despues, sin formato: el instalador de
    paquetes emite `Successfully installed` y a continuacion los nombres.  Las que llevan % van por composed()."""
    return {m.group(1) for m in re.finditer(rb'"([^"%\\\n]{18,})"', data)}


def literals(pattern):
    """Por alternativa, los trozos literales de una expresion regular de grep."""
    p = pattern.replace(r"\[", "\1").replace(r"\]", "\2")
    p = re.sub(r"\[\^?\]?[^\]]*\][+*?]?", "\0", p)
    out = []
    for alt in re.split(r"\\\||\|", p):
        alt = re.sub(r"\\([.()/*+?-])", r"\1", alt)
        alt = re.sub(r"\.\*|[$^\\]", "\0", alt).replace("\1", "[").replace("\2", "]")
        out.append([x.strip() for x in alt.split("\0") if len(x.strip()) >= 5 and re.search("[A-Za-z]{3}", x)])
    return out


def composed(text, data):
    """¿Hay UN renglon con formato que tenga todas las palabras fijas?  `[canary] pid=%d read %s · count=%d`
    imprime `read /etc/passwd · count=`; lo que viene de una variable (una ruta, el valor tras un `=`) no se exige."""
    if text.startswith("sotos> "):          # el eco de un paso de la demo: basta con que el paso exista
        return b'"' + text[7:].split(" ")[0].encode() in data
    words = [w.encode() for w in re.findall(r"[^\W\d][\w-]{3,}", re.sub(r"\S*/\S*|=\S+", " ", text))]
    return bool(words) and any(b"%" in line and all(w in line for w in words)
                               for line in data.split(b"\n") if words[0] in line)


def satisfiable(pattern, data, prefixes):
    def printed(text):
        t = text.encode()
        return t in data or any(t.startswith(p) for p in prefixes) or composed(text, data)
    return any(all(map(printed, alt)) for alt in literals(pattern))


SMOKE = re.compile(r'(?m)^\s*"([^":]+):(.*)"\s*$')


def orphan_smoke(text, data, prefixes):
    """Los chequeos `"nombre:patron@@precondicion"` de scripts/smoke-l1-l8.sh que nadie puede cumplir."""
    found = []
    for name, rest in SMOKE.findall(text):
        for part in rest.replace("\\\\", "\\").split("@@"):
            part = re.sub(r"(?<!\\)\([^()]*(?<!\\)\)[?*+]?", "[x]", part)      # un grupo de alternativas
            if not satisfiable(part, data, prefixes):
                found.append(f"{name}: {part}")
    return found


def orphan_waits(gate_text, data, prefixes):
    """Las esperas de un gate que ninguna fuente puede satisfacer."""
    found = []
    for line in gate_text.splitlines():
        if line.strip().startswith("#"):
            continue
        for m in WAIT.finditer(line):
            if m.group(1) not in ALLOW_WAIT and not satisfiable(m.group(1), data, prefixes):
                found.append(m.group(1))
    return found


# ---- los fallos ----------------------------------------------------------------

OLD_FAULT = re.compile(r"UserException|CapFault|root server abort")
NEW_FAULT = re.compile(r"PANIC|thread \[0-9\][+*] ended")


def stale_faults(gate_text):
    """Renglones que cuentan fallos con los textos de seL4 y sin los de sotKernel."""
    found = []
    for n, line in enumerate(gate_text.splitlines(), 1):
        code = line.strip()
        if code.startswith(("#", "echo", "ok ", "say ")) or "printf" in code:
            continue
        if "grep" in code or "sg '" in code or "FAULT_RE=" in code or "for bad in" in code:
            if OLD_FAULT.search(code) and not NEW_FAULT.search(code):
                found.append(n)
    return found


def selftest():
    """Cada regla contra el error que la motivo, y contra su version sana."""
    data = b'printf("deception session setup"); emit("Successfully installed"); puts("OPERATOR "\n   "CONSOLE"); printf("[mmap] pid=%d obsd- vaddr=%lx");'
    data += re.sub(rb'"\s*\n\s*"', b"", data)
    pre = format_prefixes(data)
    cases = [
        (orphan_waits("waitfor 'busybox canary shell' 240 || exit 1", data, pre), ["busybox canary shell"]),
        (orphan_waits("waitfor 'deception session setup' 240", data, pre), []),
        (orphan_waits("waitfor 'Successfully installed six-1' 9", data, pre), []),
        (orphan_waits("waitfor 'OPERATOR CONSOLE' 9", data, pre), []),
        (orphan_waits("waitfor 'busybox canary shell\\|deception session' 9", data, pre), []),
        (orphan_smoke('  "L1:Booting all finished"\n  "L2:deception session (setup|x)@@OPERATOR"', data, pre), ["L1: Booting all finished"]),
        (orphan_smoke('  "L7:pid=[0-9]+ read /etc/passwd · count=[0-9]+@@sotos> validate"', b'printf("pid=%d read %s \xc2\xb7 count=%d");\n "validate"', set()), []),
        (orphan_smoke('  "o:\\\\[mmap\\\\] pid=. obsd-γ vaddr="', data, pre), ["o: \\[mmap\\] pid=. obsd-γ vaddr="]),
        (orphan_smoke('  "o:\\\\[mmap\\\\] pid=[0-9]+ obsd-[^ ]* vaddr="', data, pre), []),
        (orphan_waits("# waitfor 'busybox canary shell'", data, pre), []),
        (orphan_waits("waitfor 'solo un comentario' 9", without_comments(b'/* solo un comentario */ puts("x");', ".c"), set()), ["solo un comentario"]),
        (stale_faults("nf=$(grep -acE 'CapFault|VMFault|code=139' \"$S\")"), [1]),
        (stale_faults("nf=$(grep -acE 'CapFault|PANIC: |-> thread [0-9]+ ended' \"$S\")"), []),
        (stale_faults("echo \"PASS · no CapFault (grep)\""), []),
    ]
    return [f"caso {i}: {got} en vez de {want}" for i, (got, want) in enumerate(cases) if got != want]


def main():
    broken = selftest()
    if broken:
        print("[gate-markers] FAIL - la propia comprobacion no distingue:", *broken, sep="\n  ")
        return 2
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
    data, prefixes = source_text()
    bad = 0
    for g in sorted({*ROOT.glob("tools/**/*.sh"), *ROOT.glob("scripts/*.sh")}):
        txt = g.read_text(encoding="utf-8", errors="replace")
        rel = g.relative_to(ROOT).as_posix()
        for w in orphan_waits(txt, data, prefixes):
            bad += 1
            print(f"  {rel}  espera «{w}» y ninguna fuente lo imprime: nunca llega a su prueba")
        for n in stale_faults(txt):
            bad += 1
            print(f"  {rel}:{n}  cuenta fallos sin `PANIC: ` ni `-> thread N ended`: con orch muerto da PASS")
    for w in orphan_smoke((ROOT / "scripts/smoke-l1-l8.sh").read_text(encoding="utf-8"), data, prefixes):
        bad += 1
        print(f"  scripts/smoke-l1-l8.sh  {w}  · ninguna fuente lo imprime: es rojo o «sin ejercitar» para siempre")
    if bad:
        print(f"[gate-markers] FAIL - {bad}")
        return 1
    print("\033[1;32m[gate-markers] todo marcador y toda espera existen, y los fallos son los de este kernel\033[0m")
    return 0


if __name__ == "__main__":
    sys.exit(main())
