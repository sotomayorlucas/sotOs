#!/usr/bin/env python3
"""Modo INTERACTIVO · el operador maneja el ritmo, el guion no se memoriza.

Abre la misma ventana que el modo automatico y pone un apuntador en la terminal:
para cada paso dice que se tipea, que va a aparecer y que se dice mientras
aparece. El operador avanza con ENTER, y despues de cada paso ve si el marcador
realmente aparecio, antes de afirmar nada delante de gente.

Dos maneras de tipear:
  --drive  (por defecto) lo teclea la herramienta al apretar ENTER. El operador
           habla mirando al publico y no se equivoca bajo presion.
  --cue    solo apunta; teclea el operador en la ventana. Para salirse del
           guion, responder preguntas y volver.

Teclas del apuntador:
  ENTER  siguiente        r  repetir este paso       s  saltear
  b      volver uno       !  mandar un comando suelto al invitado
  a      leer el acto entero de corrido               q  terminar

La ventana reenvia :18022, asi que la variante del atacante real por SSH sigue
disponible desde otra terminal:  bash tools/demo-ssh.sh attack
"""

import argparse
from pathlib import Path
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

    def cmd(self, text):
        return self("1;97", text)

    def ok(self, text):
        return self("1;32", text)

    def warn(self, text):
        return self("1;33", text)

    def dim(self, text):
        return self("2", text)


RULE = "-" * 68


def show(beat, index, total, paint, drive):
    where = "ATACANTE (la mentira)" if beat.view == "attacker" \
        else "OPERADOR (la verdad)"
    print()
    print(paint.act("%s  paso %d/%d · acto %d" % (RULE[:28], index, total, beat.act)))
    print(paint.act("  vista: " + where))
    if beat.keys:
        print("  tecla   " + paint.cmd(" ".join(k.upper() for k in beat.keys)))
    if beat.send:
        verb = "teclea" if drive else "TIPEA VOS"
        print("  %-7s %s" % (verb, paint.cmd(beat.send)))
    if beat.expect:
        print("  aparece " + paint.dim(beat.expect))
    print()
    print("  " + paint.act("DECIR:") + " " + beat.say)
    print(RULE)


def ask(paint):
    hint = "ENTER avanza · r repetir · s saltear · b volver · ! comando · a acto · q salir"
    try:
        return input(paint.dim(hint + "\n> ")).strip().lower()
    except EOFError:
        return "q"


def perform(stage, beat, paint, drive, quiet=False):
    """Manda el beat al invitado y reporta si su marcador aparecio."""
    start = stage.offset()
    if not stage.ensure_view(beat.view, demo_script.VIEW_MARKERS[beat.view]):
        print("  " + paint.warn("no pude llegar a la vista %s." % beat.view) +
              " Proba F12 a mano en la ventana.")
    if beat.keys:
        for qkey in beat.keys:
            stage.sendkey(qkey)
            time.sleep(0.4)
    if beat.send is not None and drive:
        stage.type_line(beat.send)

    if beat.expect is None:
        if not quiet:
            print("  " + paint.dim("(este paso no afirma nada)"))
        time.sleep(beat.settle)
        return True

    if not drive and beat.send is not None:
        print("  " + paint.dim("esperando a que lo tipees…"))
    at = stage.wait(beat.expect, beat.budget, start=start)
    matched = at is not None
    if matched:
        if not quiet:
            print("  " + paint.ok("visto en el serial.") +
                  paint.dim(" (byte %d)" % at))
    else:
        print("  " + paint.warn("no aparecio en %ds." % beat.budget) +
              " No lo afirmes. 'r' reintenta, 's' sigue.")
    time.sleep(beat.settle)
    return matched


def loose_command(stage, paint):
    try:
        text = input(paint.dim("comando suelto para el invitado> ")).strip()
    except EOFError:
        return
    if not text:
        return
    try:
        stage.type_line(text)
    except ValueError as error:
        print("  " + paint.warn(str(error)))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", default=demo_script.DEFAULT_PROFILE,
                        choices=sorted(demo_script.PROFILES),
                        help="safe (defecto) · short · full (los 3 actos · red + graficos)")
    parser.add_argument("--acts", type=lambda s: tuple(int(x) for x in s.split(",")),
                        help="recorte por acto, p. ej. --acts 1,3")
    parser.add_argument("--cue", action="store_true",
                        help="solo apuntar; teclea el operador en la ventana")
    parser.add_argument("--display", default="gtk", choices=("gtk", "none"))
    parser.add_argument("--res", help="resolucion del invitado, p. ej. 1920x1080 para grabar "
                                            "(por defecto 1280x800; el tope es 1920x1080)")
    parser.add_argument("--mem", type=int, default=4096)
    parser.add_argument("--key-delay", type=float, default=0.07)
    parser.add_argument("--no-forward", action="store_true")
    parser.add_argument("--no-kvm", action="store_true")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args()

    drive = not args.cue
    paint = Palette(not args.no_color and sys.stdout.isatty())
    chosen = demo_script.beats(args.profile, args.acts)
    live = Path("/tmp") / ("sotos-demo-live-%s" % time.strftime("%Y%m%d-%H%M%S"))
    missing = demo_script.missing_prerequisites(chosen, ROOT)
    if missing:
        print("ESCENARIO: falta en build/: " + "; ".join(missing), file=sys.stderr)
        return 2
    stage = Stage(ROOT, live, display=args.display, mem=args.mem,
                  forward=not args.no_forward, key_delay=args.key_delay,
                  kvm=not args.no_kvm, res=args.res)

    print(paint.act("sotOs · DEMO INTERACTIVA") +
          paint.dim("  perfil=%s  pasos=%d  %s"
                    % (args.profile, len(chosen),
                       "la herramienta teclea" if drive else "tecleas vos")))
    print(paint.dim("serial en vivo: %s" % stage.serial))
    if not args.no_forward:
        print(paint.dim("atacante SSH real desde otra terminal: "
                        "bash tools/demo-ssh.sh attack"))

    try:
        stage.start()
    except StageError as error:
        print("ESCENARIO: %s" % error, file=sys.stderr)
        return 2

    print(paint.dim("esperando el arranque…"))
    if stage.boot(
            240, demo_script.BOOT_READY, demo_script.SETUP_LOGIN,
            demo_script.OPERATOR_PASSWORD, demo_script.OPERATOR_VIEW) is None:
        print(paint.warn("el invitado no termino de arrancar en 240 s."))
        print(paint.dim("serial: %s" % stage.serial))
        stage.stop()
        return 2
    print(paint.ok("arrancado."))

    index = 0
    try:
        with stop_signals() as requested:
            while index < len(chosen):
                if requested:
                    break
                beat = chosen[index]
                show(beat, index + 1, len(chosen), paint, drive)
                answer = ask(paint)
                if answer == "q":
                    break
                if answer == "b":
                    index = max(0, index - 1)
                    continue
                if answer == "s":
                    index += 1
                    continue
                if answer == "!":
                    loose_command(stage, paint)
                    continue
                if answer == "a":
                    act = beat.act
                    while index < len(chosen) and chosen[index].act == act:
                        current = chosen[index]
                        print(paint.act("  · " + (current.send or
                                                  " ".join(current.keys))))
                        perform(stage, current, paint, drive, quiet=True)
                        index += 1
                    continue
                performed = perform(stage, beat, paint, drive)
                if answer == "r":
                    continue
                if not performed:
                    # Un marcador ausente no avanza solo: el operador decide si
                    # reintenta o sigue, porque es el que esta hablando.
                    continue
                index += 1
    except (InterruptedError, KeyboardInterrupt):
        print("\ncortado.")
    except StageError as error:
        print("\nESCENARIO: %s" % error, file=sys.stderr)
    finally:
        print(paint.dim("\nserial conservado en %s" % stage.serial))
        faults = stage.faults(demo_script.FAULT_PATTERNS)
        if faults:
            print(paint.warn("faults en el serial: " + ", ".join(faults)))
        stage.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
