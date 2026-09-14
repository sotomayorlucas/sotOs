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

TAMBIEN CUBRE intrusos con framing `sotos> ` y `|guest:N| `, aunque no
lleven [tag], y un `[` desplazado cuando tiene UNA sola continuacion `tag] `
cercana y esa continuacion tiene UN solo donante. Mueve el byte, no lo crea.

LO QUE NO CUBRE, medido y no supuesto.

Un intruso arbitrario sin framing sigue siendo ambiguo. Caso real, con
`=0x1` metido adentro de otra linea:

    [virtio-blk] read sector 57345 OK - first 16 bytes=0x1
    : 6f 2e 31 00 00 00 ...

Y queda el 4.5% medido cuya continuacion no aparece en ninguna linea cercana.
No se afirma haber recuperado ese porcentaje: falta medir un corpus de esos
casos. Si faltan bytes o la atribucion es ambigua, no hay reparacion general
sin framing en el emisor. Quitar ruido porque asi matchea un gate no es prueba.

NUNCA AGREGA TEXTO salvo separadores de linea. Conserva los bytes de contenido,
tambien los no UTF-8. Eso es necesario pero no suficiente para validar una
reconstruccion: la atribucion de continuaciones sigue siendo una heuristica.
El normalizado no reemplaza al crudo como evidencia.
tools/serial-positive.sh no acepta matches que solo aparezcan despues de esta
heuristica. Preservar bytes no impide fabricar "ALL PASS" uniendo el prefijo
"ALL P" de un escritor con el "ASS" de otro. Tampoco una precondicion ausente
prueba que el camino no corrio: el smoke ahora la reporta INCONCLUSIVE (rc=2).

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
# θ/β are real emitters (graph_curvature.c / handlers_net.c), not noise.
TAG_NAME = r'[a-z][a-z0-9θβ-]*'
TAG = r'\[' + TAG_NAME + r'\] '
FRAME = r'(?:sotos> |\|guest:[0-9]+\| )'
SPLICE = re.compile(r'(?<=[^\s])(?:' + TAG + '|' + FRAME + ')')

# Una linea que ARRANCA un registro nuevo no puede ser la continuacion de otra.
NEW_RECORD = re.compile(r'^\s*(\[' + TAG_NAME + r'\]|sotos>|[|│])')


# Un marcador DECAPITADO: la linea arranca con "tag] " y sin el "[". Solo puede
# venir de "[tag] " con el corchete comido por un empalme · ningun emisor del
# arbol imprime un "]" suelto al principio de una linea.
BEHEADED = re.compile(r'^(' + TAG_NAME + r'\] )')


def repair_displaced_heads(lines, lookahead=8):
    """Move a lone '[' to its unique nearby beheaded record, in either order.

    An intact tag or an opening bracket with a closing ']' is never a donor.
    Only tagged operator records can donate; guest output and plain text may
    legitimately contain brackets. Multiple possible pairings stay untouched.
    This is deliberately independent of gate patterns or expected verdicts.
    """
    donors = []
    heads = [i for i, line in enumerate(lines) if BEHEADED.match(line)]
    for i, line in enumerate(lines):
        tag = re.match(TAG, line)
        if not tag:
            continue
        # A nested complete tag is handled by normalize, not this pass.
        body = line[tag.end():]
        if body.count('[') == 1 and ']' not in body:
            col = line.index('[', tag.end())
            # Observed shape: `sector[ 0`. Do not steal array indices,
            # quoted brackets, a bracket at EOL, or ordinary `[ text` literals.
            if (line[col - 1].isalnum() and col + 1 < len(line)
                    and line[col + 1].isspace()):
                donors.append((i, col))

    pairs = {h: [d for d in donors if 0 < abs(d[0] - h) <= lookahead]
             for h in heads}
    out = list(lines)
    moved = 0
    for h, candidates in pairs.items():
        if len(candidates) != 1:
            continue
        donor = candidates[0]
        if sum(donor in ds for ds in pairs.values()) != 1:
            continue
        i, col = donor
        out[i] = out[i][:col] + out[i][col + 1:]
        out[h] = '[' + out[h]
        moved += 1
    return out, moved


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
            if (j not in consumed and lines[j] and
                    not NEW_RECORD.match(lines[j]) and not BEHEADED.match(lines[j])):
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

    data = io.open(src, encoding="utf-8", errors="surrogateescape").read()
    lines = data.split("\n")

    # Repair before joining; a beheaded record must not become someone else's
    # continuation. Unlike the old repair_head, no missing '[' is invented.
    lines, repaired = repair_displaced_heads(lines)
    unresolved = sum(bool(BEHEADED.match(line)) for line in lines)

    out, split_n, joined_n = normalize(lines)

    text = "\n".join(out)
    if dst == "-":
        sys.stdout.buffer.write(text.encode("utf-8", "surrogateescape"))
    else:
        io.open(dst, "w", encoding="utf-8", errors="surrogateescape", newline="").write(text)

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
        "%d continuacion(es) unida(s) · %d corchete(s) reubicado(s) · "
        "%d cabeza(s) sin resolver · "
        "escrito en %s\n"
        % (len(lines), len(out), split_n, joined_n, repaired, unresolved,
           "stdout" if dst == "-" else dst))


if __name__ == "__main__":
    main()
