#!/usr/bin/env python3
"""sotOs · reconstruir las lineas que el serial empalma.

POR QUE EXISTE.

El serial no tiene arbitraje (docs/known-gaps.md §9g): seL4_DebugPutChar es una
syscall POR CARACTER, sin buffer ni lock, y tres PDs la llaman por su cuenta
--orch, lucas y sotshell--. Medido, estable en cinco arranques: ~230 lineas
empalmadas sobre ~85000. Una linea puede salir cortada al medio con OTRA linea
entera metida adentro.

Eso no seria mas que feo si el log fuera para leer. Pero el log del serial es la
BASE DE EVIDENCIA de los 56 chequeos de la suite de humo, y el modo de falla que
produce es el peor de todos: una precondicion empalmada convierte un resultado
REAL en "no ejercitado", que la suite trata como benigno. Un solo
`sotos> validate` perdido apago SEIS chequeos con validate corriendo entero, y
una corrida dio 42/1/11 contra 49/0/5 con el mismo codigo y las mismas imagenes.

POR QUE SE ARREGLA ACA Y NO EN EL PRODUCTO.

Medido sobre 223 empalmes de un arranque: el 95.5% son texto DESPLAZADO, no
perdido -- la victima se corta, el intruso sale entero, y la continuacion de la
victima aparece en la linea inmediata (148) o en las cinco siguientes (65).
Solo un 4.5% no deja rastro visible.

Siendo recuperable, serializar los escritores no vale lo que cuesta: seria un
lock entre PDs sobre el camino de la consola, y un PD que muere con el lock
tomado deja la consola trabada. Una consola trabada es peor que una empalmada.

QUE HACE, Y QUE NO.

  1. PARTIR: donde aparece un marcador `[tag] ` en columna > 0 precedido por algo
     que no es espacio, corta ahi. El intruso recupera su linea entera.
  2. UNIR: pega el prefijo de la victima con su continuacion, que es la linea
     siguiente si esa linea no arranca un registro nuevo.

LO QUE NO CUBRE, medido y no supuesto.

Detecta el empalme por el marcador del INTRUSO, asi que solo ve los casos en
que el intruso arranca con `[tag] `. Es la forma dominante --185 partidos y 181
unidos en un arranque de 95640 lineas-- pero no la unica: un intruso sin
marcador pasa de largo. Caso real, con `=0x1` metido adentro de otra linea:

    [virtio-blk] read sector 57345 OK - first 16 bytes=0x1
    : 6f 2e 31 00 00 00 ...

Y queda el 4.5% cuya continuacion no aparece en ninguna linea cercana. Para
esos dos residuos la respuesta no es el normalizador sino la regla de anclaje
de scripts/smoke-l1-l8.sh: no pedir mas superficie de la necesaria.

NUNCA INVENTA TEXTO. Solo reordena bytes que ya estaban, asi que no puede hacer
pasar un chequeo cuyo marcador no se emitio: si la linea no esta, no aparece por
mucho que se reordene. Esa es la unica propiedad que lo hace seguro de usar como
entrada de los gates.

El log CRUDO se conserva siempre: la evidencia es el original, esto es una
lectura de el.

Uso:  serial-normalize.py <crudo> [salida]     (sin salida: escribe <crudo>.norm)
      serial-normalize.py <crudo> -            (a stdout)
"""
import io
import re
import sys

# Un marcador de sotOs: "[tag] " con tag en minusculas/digitos/guion. El
# lookbehind exige que lo preceda algo que NO es espacio ni principio de linea,
# que es exactamente la firma de un empalme: en una linea sana el marcador esta
# al principio, o despues del framing "|guest:N| ".
SPLICE = re.compile(r'(?<=[^\s])(\[[a-z][a-z0-9-]*\] )')

# Una linea que ARRANCA un registro nuevo no puede ser la continuacion de otra.
NEW_RECORD = re.compile(r'^\s*(\[[a-z][a-z0-9-]*\]|sotos>|[|│])')


# Un marcador DECAPITADO: la linea arranca con "tag] " y sin el "[". Solo puede
# venir de "[tag] " con el corchete comido por un empalme · ningun emisor del
# arbol imprime un "]" suelto al principio de una linea.
BEHEADED = re.compile(r'^([a-z][a-z0-9-]*\] )')


def repair_head(line):
    """Devuelve (linea, 1) si le devolvio el corchete inicial.

    ES EL UNICO LUGAR DONDE ESTE SCRIPT AGREGA UN BYTE, y por eso la condicion
    es tan estrecha. No es invencion: un "tag] " al principio de una linea
    determina univocamente el "[" que le falta, porque ningun emisor imprime un
    "]" suelto ahi. Existe porque tres veces en dos dias un chequeo se cayo por
    exactamente esto --el marcador entero presente, menos el corchete-- y
    parchear el patron de a uno no cierra la clase.
    """
    if BEHEADED.match(line):
        return "[" + line, 1
    return line, 0


def normalize(lines, lookahead=8):
    """Devuelve (lineas_normalizadas, n_partidas, n_unidas).

    La continuacion de una victima NO siempre esta en la linea inmediata: medido,
    148 de 213 lo estan y 65 aparecen dentro de las cinco siguientes, porque el
    escritor interrumpido puede quedar postergado mientras salen dos o tres
    lineas mas. Un caso real, con `alive` tres lineas abajo:

        |guest:1| [ransom][ransom] spawn OK - staging documents...
        sotos> udp-send
        [udp-send] spawned - un datagrama por la pila sotnet
         alive

    Por eso hay lookahead. Se une con la PRIMERA linea que no arranca un registro
    nuevo -- una linea asi es, por construccion, la continuacion de algo.
    """
    out = []
    split_n = 0
    joined_n = 0
    consumed = set()

    i = 0
    n = len(lines)
    while i < n:
        if i in consumed:
            i += 1
            continue
        raw = lines[i]
        m = SPLICE.search(raw)
        if not m:
            out.append(raw)
            i += 1
            continue

        prefix = raw[:m.start()]
        rest = raw[m.start():]
        split_n += 1
        out.append(rest)          # el intruso, entero

        found = -1
        j = i + 1
        while j < min(i + 1 + lookahead, n):
            if j not in consumed and lines[j] and not NEW_RECORD.match(lines[j]):
                found = j
                break
            j += 1

        if found >= 0:
            out.append(prefix + lines[found])
            consumed.add(found)
            joined_n += 1
        else:
            out.append(prefix)
        i += 1

    return out, split_n, joined_n


def main():
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else src + ".norm"

    data = io.open(src, encoding="utf-8", errors="replace").read()
    lines = data.split("\n")

    # LA REPARACION VA PRIMERO, y el orden no es cosmetico: una linea
    # decapitada (`tag] ...`) NO parece un registro nuevo, asi que el pase de
    # abajo la tomaria por la continuacion de otra y se la comeria. Repararla
    # antes la devuelve a ser lo que es. Costo de haberlo hecho al reves: el
    # chequeo que motivo esto seguia sin matchear y el contador decia 0.
    repaired = 0
    for k in range(len(lines)):
        lines[k], r = repair_head(lines[k])
        repaired += r

    out, split_n, joined_n = normalize(lines)

    text = "\n".join(out)
    if dst == "-":
        sys.stdout.write(text)
    else:
        io.open(dst, "w", encoding="utf-8", errors="replace").write(text)

    # DECIR ADONDE SE ESCRIBIO, y no es cosmetico.
    #
    # El destino por defecto es `<src>.norm`, NO stdout. Invocarla como
    #     serial-normalize.py LOG > salida
    # deja `salida` VACIA (stdout no lleva nada) mientras el resultado real
    # queda en LOG.norm. Medir sobre esa `salida` da cero para todo, y cero se
    # lee como "el normalizador borro los marcadores": me hizo publicar esa
    # conclusion falsa en known-gaps 9p antes de corregirla. Nombrar el destino
    # en la linea de stats lo habria evitado en el primer intento.
    sys.stderr.write(
        "[serial-normalize] %d lineas -> %d · %d empalme(s) partido(s) · "
        "%d continuacion(es) unida(s) · %d marcador(es) decapitado(s) · "
        "escrito en %s\n"
        % (len(lines), len(out), split_n, joined_n, repaired,
           "stdout" if dst == "-" else dst))


if __name__ == "__main__":
    main()
