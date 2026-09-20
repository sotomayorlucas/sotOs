#!/usr/bin/env python3
"""
daVE · genera la lista de nombres que el ORACULO resuelve por GetProcAddress.

POR QUE EXISTE

Las suites de Wine hacen `p = GetProcAddress(ntdll, "NtXxx")` y despues llaman
`p(...)` SIN comprobar el resultado.  Un nombre que el ntdll sintetizado no
exporte devuelve NULL y la llamada salta a la DIRECCION 0.

Eso no es «una funcion que falta»: es la corrida entera que se pierde, y todo
lo que venia detras que no se mide.  El sintoma —`rip=0x0`— no dice de donde
viene.  Paso TRES veces: `NtOpenKeyedEvent` en om.c, `NtWaitForKeyedEvent` en
sync.c y `NtOpenKeyEx` en reg.c.

La lista se saca de las FUENTES de las suites y no de una enumeracion a mano:
escrita a mano se separaria de las suites en cuanto alguien actualice Wine, y
la separacion se notaria como un salto a cero — que es exactamente el defecto
que esto existe para cerrar.

Uso:  tools/dave-gen-resolved.py > src/test/dave_module_unit/oracle_resolved.h
"""
import re, sys, pathlib

ROOT   = pathlib.Path(__file__).resolve().parent.parent
TESTS  = ROOT / "external/wine-tests/dlls/ntdll/tests"
SUITES = ["sync", "reg", "virtual", "om", "file", "info", "error", "large_int"]

HEADER = """/* GENERADO POR tools/dave-gen-resolved.py . NO EDITAR A MANO.
 *
 * TODO nombre que las suites del oraculo resuelven con `GetProcAddress` sobre
 * ntdll.  Las suites llaman SIN comprobar el resultado, asi que un nombre que
 * el ntdll sintetizado no exporte devuelve NULL y la llamada salta a la
 * DIRECCION 0 - no es \"una funcion que falta\", es la corrida entera que se
 * pierde.
 *
 * Paso TRES veces antes de que existiera esta lista: `NtOpenKeyedEvent`
 * (om.c), `NtWaitForKeyedEvent` (sync.c) y `NtOpenKeyEx` (reg.c).  Las tres
 * con `rip=0x0`, que es un sintoma que no dice de donde viene.
 *
 * `dave_module_unit` comprueba que las %d esten exportadas.  Que el nombre
 * exista NO quiere decir que la funcion este implementada: la mayoria resuelve
 * al stub que contesta STATUS_NOT_IMPLEMENTED, que es un hallazgo medido en su
 * linea en vez de un salto a cero.
 */
#ifndef DAVE_ORACLE_RESOLVED_H
#define DAVE_ORACLE_RESOLVED_H

static const char *const DAVE_ORACLE_RESOLVED[] = {
"""

FOOTER = """};
#define DAVE_ORACLE_RESOLVED_N \\
    (sizeof(DAVE_ORACLE_RESOLVED) / sizeof(DAVE_ORACLE_RESOLVED[0]))

#endif /* DAVE_ORACLE_RESOLVED_H */
"""

def main():
    names = set()
    for f in SUITES:
        src = (TESTS / (f + ".c")).read_text(errors="replace")
        for n in re.findall(r'GetProcAddress\s*\([^,]+,\s*"([A-Za-z0-9_]+)"', src):
            if n.startswith(("Nt", "Rtl", "Zw", "Ldr", "DbgUi")):
                names.add(n)
    names = sorted(names)
    w = sys.stdout.write
    w(HEADER % len(names))
    for n in names:
        w('    "%s",\n' % n)
    w(FOOTER)
    sys.stderr.write("resolved . %d nombres\n" % len(names))
    return 0

if __name__ == "__main__":
    sys.exit(main())
