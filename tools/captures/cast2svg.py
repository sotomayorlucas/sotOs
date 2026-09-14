#!/usr/bin/env python3
"""sotOs · asciicast v2 -> SVG animado autocontenido.

POR QUE ESTO Y NO UN VIDEO

    El respaldo de la demo tiene que abrir en la maquina del venue sin pedir
    nada: sin codec, sin reproductor, sin red, sin JS.  Un SVG con animacion
    SMIL abre en cualquier navegador y en muchos visores de imagenes, pesa
    kilobytes en vez de megabytes, y el texto queda seleccionable -- alguien
    puede copiar una linea del serial y buscarla en el repo ahi mismo.

    Un .mp4 necesita un reproductor y un codec; un .gif de una terminal de 100
    columnas pesa decenas de MB y el texto queda pixelado.  Para una demo que
    es TEXTO, el SVG gana en las tres cosas que importan en una mesa: abre,
    pesa poco, y se lee.

QUE ES Y QUE NO ES

    Es un REPLAY de la salida, no un video de la pantalla.  Se acumulan las
    lineas y se muestran en una ventana que scrollea, con un frame cada
    --fps segundos.  No emula un terminal completo: entiende los colores SGR
    (que en esta demo llevan significado -- verde PASS, rojo FAIL) y los
    borrados de linea, y descarta el resto de las secuencias de control.
    Para una demo de salida en su mayoria append-only eso alcanza; para algo
    con TUI o cursor addressing, no.

USO
    asciinema rec demo.cast -c 'bash tools/demo-ssh.sh'
    python3 tools/captures/cast2svg.py demo.cast -o docs/assets/captures/demo.svg
"""
import argparse
import json
import re
import sys
from pathlib import Path

# SGR -> color.  La paleta sigue la de las figuras de docs/assets/captures/ para que
# el respaldo y las figuras se vean como la misma cosa.
SGR = {
    "0":  None,
    "30": "#3b4048", "31": "#e06c75", "32": "#98c379", "33": "#e5c07b",
    "34": "#61afef", "35": "#c678dd", "36": "#56b6c2", "37": "#dcdfe4",
    "90": "#7f848e", "91": "#e06c75", "92": "#98c379", "93": "#e5c07b",
    "94": "#61afef", "95": "#c678dd", "96": "#56b6c2", "97": "#ffffff",
}
FG_DEFAULT = "#abb2bf"
BG = "#1b1f27"

ANSI = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])")
OTHER_ESC = re.compile(r"\x1b[\]P^_].*?(?:\x07|\x1b\\)", re.S)


def parse_cast(path):
    """Devuelve (width, height, [(t_absoluto, texto), ...]).

    Soporta asciicast v2 y v3, que difieren en DOS cosas y las dos muerden:

      · el tamaño. v2 lo pone en la cabecera como {"width":N,"height":M};
        v3 lo anida en {"term":{"cols":N,"rows":M}}. Leer solo v2 devolvia el
        default y el SVG salia con el ancho equivocado.
      · el tiempo. En v2 el primer campo de cada evento es el tiempo ABSOLUTO
        desde el inicio; en v3 es el INTERVALO desde el evento anterior. Tratar
        v3 como v2 comprime toda la grabacion contra el cero: la version que
        grabo esta demo (asciinema 3.x) tiene eventos de 0.03, 8.1, 2.0... que
        leidos como absolutos dan una animacion de 8 segundos en vez de dos
        minutos, y encima desordenada.
    """
    head, events = None, []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if head is None:
                head = json.loads(line)
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if len(ev) >= 3 and ev[1] == "o":
                events.append((float(ev[0]), ev[2]))
    if head is None:
        print("[cast2svg] el archivo no tiene cabecera asciicast", file=sys.stderr)
        sys.exit(2)

    ver = int(head.get("version", 2))
    if ver >= 3:
        term = head.get("term") or {}
        w = int(term.get("cols", head.get("width", 100)))
        h = int(term.get("rows", head.get("height", 30)))
        acc, abs_events = 0.0, []
        for dt, data in events:
            acc += dt
            abs_events.append((acc, data))
        events = abs_events
    else:
        w = int(head.get("width", 100))
        h = int(head.get("height", 30))
    return w, h, events


def feed(state, chunk):
    """Aplica un trozo de salida al estado (lista de lineas con color)."""
    chunk = OTHER_ESC.sub("", chunk)
    i, color = 0, state["color"]
    while i < len(chunk):
        m = ANSI.search(chunk, i)
        text = chunk[i:m.start()] if m else chunk[i:]
        for ch in text:
            if ch == "\n":
                state["lines"].append([])
            elif ch == "\r":
                state["cr"] = True
            elif ch == "\t":
                state["lines"][-1].extend([(" ", color)] * 4)
            elif ch >= " ":
                if state.pop("cr", False):
                    state["lines"][-1] = []
                state["lines"][-1].append((ch, color))
        if not m:
            break
        params, cmd = m.group(1), m.group(2)
        if cmd == "m":
            for p in (params or "0").split(";"):
                if p in ("", "0"):
                    color = None
                elif p in SGR:
                    color = SGR[p]
        elif cmd == "K":          # borrar linea
            state["lines"][-1] = []
        i = m.end()
    state["color"] = color


def esc(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def runs(line):
    """Agrupa caracteres contiguos del mismo color."""
    out, cur, curcol = [], [], object()
    for ch, col in line:
        if col != curcol:
            if cur:
                out.append(("".join(cur), curcol))
            cur, curcol = [ch], col
        else:
            cur.append(ch)
    if cur:
        out.append(("".join(cur), curcol))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cast")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--fps", type=float, default=2.0, help="frames por segundo")
    ap.add_argument("--rows", type=int, default=30, help="lineas visibles")
    ap.add_argument("--cols", type=int, default=0, help="0 = del cast")
    ap.add_argument("--speed", type=float, default=1.0, help=">1 acelera")
    args = ap.parse_args()

    width, _h, events = parse_cast(args.cast)
    cols = args.cols or width
    if not events:
        print("[cast2svg] el cast no tiene salida", file=sys.stderr)
        sys.exit(2)

    total = events[-1][0] / max(args.speed, 0.01)
    step = 1.0 / args.fps
    state = {"lines": [[]], "color": None}
    frames, next_t, ev = [], 0.0, 0
    while next_t <= total + step:
        real = next_t * args.speed
        while ev < len(events) and events[ev][0] <= real:
            feed(state, events[ev][1])
            ev += 1
        # Wrap como el de una terminal, en vez de cortar.
        #
        # Antes esto hacia `l[:cols]` y las lineas largas se perdian por el
        # borde derecho: en la demo, la de `id` termina en "...,11(f" y el
        # resto no existe. Una terminal real las envuelve, y el respaldo tiene
        # que mostrar lo mismo que vio quien grabo -- si no, es una captura que
        # miente por omision, que es justo lo que este repo viene arreglando.
        wrapped = []
        for l in state["lines"]:
            if not l:
                wrapped.append(l)
            else:
                for k in range(0, len(l), cols):
                    wrapped.append(l[k:k + cols])
        frames.append((next_t, wrapped[-args.rows:]))
        next_t += step
    # Colapsar frames identicos consecutivos: una demo de terminal pasa mucho
    # tiempo quieta, y sin esto el SVG guarda cientos de copias de lo mismo.
    dedup = []
    for t, snap in frames:
        if dedup and dedup[-1][1] == snap:
            continue
        dedup.append((t, snap))

    CW, LH, PAD = 8.0, 17.0, 18.0
    W = int(cols * CW + 2 * PAD)
    H = int(args.rows * LH + 2 * PAD)
    dur = max(total, step)

    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
         f'viewBox="0 0 {W} {H}" font-family="ui-monospace,Menlo,Consolas,monospace">',
         f'<rect width="{W}" height="{H}" fill="{BG}"/>']
    for idx, (t, snap) in enumerate(dedup):
        end = dedup[idx + 1][0] if idx + 1 < len(dedup) else dur
        last = (idx == len(dedup) - 1)
        # EL ULTIMO FRAME ES EL ESTADO BASE, y no es un detalle de estilo.
        #
        # rsvg-convert -- y cualquier visor que no corra SMIL -- renderiza el
        # estado INICIAL del SVG.  Con todos los frames en hidden eso es una
        # imagen negra: exactamente el modo de falla que un respaldo de demo no
        # puede tener, porque se descubre en la mesa.  Se probo y salia en
        # blanco.
        #
        # Asi que el ultimo frame arranca VISIBLE y se oculta con un <set> que
        # dura hasta su turno; despues de `dur` el atributo vuelve solo al valor
        # base.  Un visor con SMIL ve la animacion completa y termina en ese
        # frame; uno sin SMIL ignora el <set> y muestra el frame final -- que
        # para esta demo es el veredicto, o sea lo unico que de verdad hay que
        # mostrar si el resto falla.
        if last:
            o.append('<g visibility="visible">')
            if t > 0:
                o.append(f'<set attributeName="visibility" to="hidden" begin="0s" dur="{t:.2f}s"/>')
        else:
            o.append('<g visibility="hidden">')
            o.append(f'<set attributeName="visibility" to="visible" begin="{t:.2f}s" dur="{max(end - t, 0.05):.2f}s"/>')
        for r, line in enumerate(snap):
            y = PAD + (r + 1) * LH
            x = PAD
            for text, col in runs(line):
                if text.strip():
                    o.append(f'<text x="{x:.1f}" y="{y:.1f}" font-size="13" '
                             f'fill="{col or FG_DEFAULT}" xml:space="preserve">{esc(text)}</text>')
                x += len(text) * CW
        o.append("</g>")
    o.append("</svg>")

    Path(args.out).write_text("\n".join(o), encoding="utf-8")
    kb = Path(args.out).stat().st_size / 1024
    print(f"[cast2svg] {args.out} · {len(dedup)} frames (de {len(frames)}) · "
          f"{dur:.0f}s · {W}x{H} · {kb:.0f} KiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
