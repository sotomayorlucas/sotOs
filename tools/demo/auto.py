#!/usr/bin/env python3
"""Modo AUTOMATICO · la demo se cuenta sola y se verifica sola.

Arranca el invitado con ventana, teclea los tres actos, espera el marcador de
cada paso en el serial crudo y termina con un veredicto. Nadie toca el teclado.

Para que sirve en la mesa de Arsenal:
  · el que pasa caminando ve la historia entera sin que le expliquen nada;
  · se puede dejar en bucle mientras el operador habla con otra persona;
  · es el ensayo previo y el respaldo si el tecleo en vivo se cae.

Veredicto, con el mismo vocabulario que tools/demo-ssh.sh:
  PASS        todos los beats obligatorios mostraron su marcador, cero faults.
  INCOMPLETE  algun beat obligatorio no llego a tiempo (tipico: wifi del venue).
  FAIL        aparecio un fault del host.

Un PASS no se infiere de que el guion haya terminado: cada beat obligatorio
tiene que haber mostrado su propio marcador en el serial.
"""

import argparse
import os
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from demo import script as demo_script  # noqa: E402
from demo.stage import Stage, StageError  # noqa: E402
from run.process import stop_signals  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


class Palette:
    def __init__(self, enabled):
        self.on = enabled

    def __call__(self, code, text):
        return "\033[%sm%s\033[0m" % (code, text) if self.on else text

    def act(self, text):
        return self("1;36", text)

    def ok(self, text):
        return self("1;32", text)

    def bad(self, text):
        return self("1;31", text)

    def warn(self, text):
        return self("1;33", text)

    def dim(self, text):
        return self("2", text)


def run_beat(stage, beat, shots_dir):
    """Ejecuta un beat y devuelve su registro."""
    # El offset se toma ANTES de cambiar de vista: el marcador de la vista es
    # el mismo que verifica el beat del F12, y tiene que caer dentro de su
    # propia ventana de busqueda.
    start = stage.offset()
    view_ok = stage.ensure_view(beat.view, demo_script.VIEW_MARKERS[beat.view])

    record = {"key": beat.key, "act": beat.act, "view": beat.view,
              "send": beat.send, "keys": list(beat.keys),
              "expect": beat.expect, "required": beat.required,
              "serial_start": start, "view_reached": view_ok}

    # NO se teclea sin haber llegado a la vista.  Cuando el flip al operador
    # falla, la pantalla sigue en la shell canary del atacante — y ahi
    # `wine-crt`, `egress-pip` o `doomwl` no son texto inerte: se ejecutan en
    # el honeypot, delante del publico.  Antes esto se dejaba pasar y el
    # veredicto degradaba a INCOMPLETE por marcador faltante, que se lee como
    # "el wifi del venue" y no como "la herramienta tipeo en la vista
    # equivocada".  Cortar aca y decirlo con todas las letras.
    if not view_ok:
        record["result"] = "view"
        record["seconds"] = 0.0
        return record

    if beat.keys:
        for qkey in beat.keys:
            stage.sendkey(qkey)
            time.sleep(0.4)
    if beat.send is not None:
        stage.type_line(beat.send)

    began = time.monotonic()
    if beat.expect is None:
        record["result"] = "sent"
    else:
        at = stage.wait(beat.expect, beat.budget, start=start)
        record["result"] = "miss" if at is None else "match"
        record["serial_match"] = at
    record["seconds"] = round(time.monotonic() - began, 1)

    if shots_dir is not None:
        shot = stage.screendump(shots_dir / ("%s.ppm" % beat.key))
        record["shot"] = str(shot) if shot else None

    time.sleep(beat.settle)
    return record


def narrate(beat, index, total, paint):
    where = "attacker" if beat.view == "attacker" else "operator"
    head = "[%02d/%02d] act %d · %s" % (index, total, beat.act, where)
    print(paint.act(head))
    if beat.send:
        print("   $ " + beat.send)
    elif beat.keys:
        print("   " + paint.dim("key: " + " ".join(beat.keys)))
    print("   " + beat.say)


def report_line(record, paint):
    if record["result"] == "match":
        return "   " + paint.ok("seen") + paint.dim(" (%ss)" % record["seconds"])
    if record["result"] == "sent":
        return "   " + paint.dim("sent · this beat asserts nothing")
    if record["result"] == "view":
        return "   " + paint.bad("VIEW NOT REACHED") + paint.dim(
            " · nothing typed (the screen was not on '%s')" % record["view"])
    tag = paint.bad("NOT SEEN") if record["required"] else paint.warn("not seen")
    return "   %s %s" % (tag, paint.dim("after %ss waiting for %s"
                                        % (record["seconds"], record["expect"])))


def verdict_of(records, host_faults):
    """Solo un fallo del HOST invalida la corrida.

    Un cliente contenido (code=139) no: es la contencion funcionando. Si
    ademas rompio el guion, los beats perdidos lo dicen, y el veredicto sale
    INCOMPLETE por esa via y no por una que confunde las dos cosas.
    """
    if host_faults:
        return "FAIL"
    missed = [r for r in records
              if r["result"] in ("miss", "view") and r["required"]]
    return "INCOMPLETE" if missed else "PASS"


def play(args, out_dir, requested, paint, round_number):
    chosen = demo_script.beats(args.profile, args.acts)
    live = out_dir / "live"
    shots = (out_dir / "shots") if args.shots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)

    missing = demo_script.missing_prerequisites(chosen, ROOT)
    if missing:
        raise StageError("missing in build/: " + "; ".join(missing))
    stage = Stage(ROOT, live, display=args.display, mem=args.mem,
                  forward=not args.no_forward, key_delay=args.key_delay,
                  kvm=not args.no_kvm, res=args.res)
    records = []
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(paint.act("sotOs · AUTOMATIC DEMO") + paint.dim(
        "  profile=%s  beats=%d  bound=%d min"
        % (args.profile, len(chosen), round(demo_script.budget_seconds(chosen) / 60))))
    print(paint.dim("evidence: %s" % out_dir))
    print()

    stage.start()
    booted = None
    try:
        # Precondicion, no beat: sin esto una seleccion que no empiece en el
        # acto 1 teclea contra un invitado a medio arrancar.
        print(paint.dim("waiting for boot…"))
        booted = stage.boot(
            240, demo_script.BOOT_READY, demo_script.SETUP_LOGIN,
            demo_script.OPERATOR_PASSWORD, demo_script.OPERATOR_VIEW)
        if booted is None:
            raise StageError(
                "the guest did not finish booting in 240 s · check %s"
                % (out_dir / "serial.log"))
        print(paint.ok("booted") + paint.dim(" (byte %d)\n" % booted))
        for index, beat in enumerate(chosen, start=1):
            if requested:
                raise InterruptedError("cancelled by signal %s" % requested[0])
            narrate(beat, index, len(chosen), paint)
            record = run_beat(stage, beat, shots)
            records.append(record)
            print(report_line(record, paint))
            print()
        if args.hold:
            print(paint.dim("holding the window %ds…" % args.hold))
            time.sleep(args.hold)
    finally:
        # El serial se conserva antes de bajar QEMU: un Ctrl-C a mitad tiene
        # que dejar la misma evidencia que una corrida completa.
        raw = stage.serial_bytes()
        (out_dir / "serial.log").write_bytes(raw)
        stage.stop()

    host_faults = [p for p in demo_script.HOST_FAULTS if re.search(p.encode(), raw)]
    contained = [p for p in demo_script.CONTAINED_FAULTS if re.search(p.encode(), raw)]
    verdict = verdict_of(records, host_faults)
    report = {
        "verdict": verdict, "profile": args.profile, "round": round_number,
        "boot_ready_at": booted,
        "acts": sorted({b.act for b in chosen}), "started_utc": started,
        "display": args.display, "beats": records,
        "host_faults": host_faults, "contained_faults": contained,
        "scope": "Una corrida local con esta build; marcadores sobre el serial "
                 "crudo del invitado. No mide fidelidad ni contencion: eso lo "
                 "hacen sus gates.",
    }
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    return verdict, report


def print_verdict(verdict, report, paint):
    rule = "=" * 64
    print(rule)
    if verdict == "PASS":
        print(paint.ok("AUTOMATIC DEMO: PASS") +
              " · every required beat showed its marker, zero faults.")
    elif verdict == "INCOMPLETE":
        missed = [r["key"] for r in report["beats"]
                  if r["result"] == "miss" and r["required"]]
        unseen = [r["key"] for r in report["beats"]
                  if r["result"] == "view" and r["required"]]
        parts = []
        if missed:
            parts.append("no marker: " + ", ".join(missed))
        if unseen:
            parts.append("view not reached (nothing typed): " + ", ".join(unseen))
        print(paint.warn("AUTOMATIC DEMO: INCOMPLETE") + " · " + " · ".join(parts))
        if unseen:
            print("An F12 did not land. That is the stage, not the "
                  "tree: repeat. Nothing was typed into the wrong view.")
        missed = missed + unseen
        if any(key.startswith("a2.") or key.startswith("a3.") for key in missed):
            print("Acts 2 and 3 need network and a prepared Wine. "
                  "For the booth: --profile safe (or short), which are verified.")
        else:
            print("Repeat. If it happens again on the same beat, check the "
                  "serial left in the evidence folder.")
    else:
        print(paint.bad("AUTOMATIC DEMO: FAIL") +
              " · host fault: " + ", ".join(report["host_faults"]))
    if report["contained_faults"]:
        print(paint.dim(
            "note · a client exhausted its fault cap and was contained (%s). "
            "The host survived: that is containment working, not a failure."
            % ", ".join(report["contained_faults"])))
    print(rule)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", default=demo_script.DEFAULT_PROFILE,
                        choices=sorted(demo_script.PROFILES),
                        help="safe (defecto): acto 1 + gnu, sin red ni graficos "
                             "· short: solo acto 1 · full: los 3 actos, incluida "
                             "red real (pip desde PyPI) y graficos (wine, doom, "
                             "gtk3-demo)")
    parser.add_argument("--acts", type=lambda s: tuple(int(x) for x in s.split(",")),
                        help="recorte por acto, p. ej. --acts 1,3")
    parser.add_argument("--display", default="auto", choices=("auto", "gtk", "sdl", "none"),
                        help="auto (defecto): la ventana que mira el publico, SDL si QEMU lo tiene "
                             "(con GTK el invitado queda a 640x480) · gtk · sdl · none: ensayo headless")
    parser.add_argument("--mem", type=int, default=4096,
                        help="MiB; medido: con 2816 no arranca, con 3072 si")
    parser.add_argument("--key-delay", type=float, default=0.07,
                        help="segundos entre teclas enviadas al invitado")
    # Sin --res QEMU arranca la virtio-gpu a 640x480: a escala 2 (SOTOS_CONSOLE_SCALE,
    # la de este build) quedan 40 columnas.  1280x800 da 80; con escala 3 usar 1920x1080.
    parser.add_argument("--res", default="1280x800",
                        help="resolucion del invitado (por defecto 1280x800; el tope es 1920x1080)")
    parser.add_argument("--shots", action="store_true",
                        help="screendump del framebuffer en cada beat")
    parser.add_argument("--hold", type=int, default=0,
                        help="segundos que la ventana queda viva al final")
    parser.add_argument("--loop", type=int, default=1,
                        help="cuantas veces repetir el show (0 = hasta Ctrl-C)")
    parser.add_argument("--out", type=Path,
                        help="carpeta de evidencia nueva (por defecto evidence/demo/auto-*)")
    parser.add_argument("--no-forward", action="store_true",
                        help="no reenviar :18022/:18080/:18443")
    parser.add_argument("--no-kvm", action="store_true",
                        help="sin aceleracion; solo para probar en una maquina sin /dev/kvm")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--egress", choices=("on", "off", "guarded"),
                        help="egreso del invitado (por defecto el del arbol: sintetico); "
                             "`on` = internet de verdad")
    args = parser.parse_args()
    if args.egress:
        os.environ["SOTOS_DEMO_EGRESS"] = args.egress
    if args.hold < 0 or args.hold > 600:
        parser.error("--hold va de 0 a 600")
    if args.loop < 0:
        parser.error("--loop no puede ser negativo")

    paint = Palette(not args.no_color and sys.stdout.isatty())
    base = args.out or (ROOT / "evidence/demo" /
                        ("auto-%s" % time.strftime("%Y%m%d-%H%M%S")))
    if base.exists() and any(base.iterdir()):
        print("the evidence folder already has content: %s" % base, file=sys.stderr)
        return 2

    verdicts = []
    try:
        with stop_signals() as requested:
            round_number = 0
            while args.loop == 0 or round_number < args.loop:
                round_number += 1
                out_dir = base if args.loop == 1 else base / ("round-%02d" % round_number)
                out_dir.mkdir(parents=True, exist_ok=True)
                verdict, report = play(args, out_dir, requested, paint, round_number)
                print_verdict(verdict, report, paint)
                verdicts.append(verdict)
                if requested:
                    break
                if args.loop != 1:
                    print()
    except InterruptedError as error:
        print("\ncancelled: %s · evidence kept in %s" % (error, base))
        return 130
    except StageError as error:
        print("STAGE: %s" % error, file=sys.stderr)
        return 2

    if len(verdicts) > 1:
        print("rounds: " + " ".join(verdicts))
    if "FAIL" in verdicts:
        return 1
    return 0 if all(v == "PASS" for v in verdicts) else 2


if __name__ == "__main__":
    sys.exit(main())
