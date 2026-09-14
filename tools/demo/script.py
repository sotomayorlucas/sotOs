"""Guion de la demo de Arsenal como dato: un beat por cosa que pasa en pantalla.

Los dos ejecutores (auto.py y live.py) leen ESTA lista. Es la unica copia del
guion: si el modo automatico y el interactivo divergen, es un bug de codigo y no
dos guiones que se desincronizaron.

Cada beat declara su propia prueba. `expect` es una expresion regular sobre el
serial crudo tomada del gate que ya valida ese comando, no una frase escrita
para la demo. Un beat sin `expect` no afirma nada: solo ordena la escena.

Vistas:
  attacker  la shell canary que ve el intruso (la mentira)
  operator  la consola del operador tras F12 (la verdad)
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Beat:
    """Un paso del guion.

    key      identificador estable; lo usan la evidencia y --only/--from.
    view     donde ocurre; el ejecutor cambia de vista cuando hace falta.
    send     texto tipeado en el invitado. None si el beat no tipea.
    keys     teclas especiales de QEMU (p. ej. ("f12",)) enviadas antes de send.
    expect   regex sobre el serial que prueba que ocurrio. None = sin prueba.
    budget   segundos maximos de espera por expect.
    settle   pausa posterior para que la pantalla sea legible.
    say      la linea hablada.
    required un fallo aqui invalida el veredicto de la corrida.
    """

    key: str
    act: int
    view: str
    say: str
    send: str | None = None
    keys: tuple[str, ...] = ()
    expect: str | None = None
    budget: int = 30
    settle: float = 1.0
    required: bool = True


# Marcadores compartidos. Salen de un gate que ya los verifica o de la salida
# observada del invitado; el comentario dice de donde. No se cambian de memoria.
#
# BOOT_READY no es "busybox canary shell": ese mensaje sale cuando el arranque
# DECIDE abrir la shell, no cuando la shell acepta teclas. Medido, entre uno y
# otro hay segundos en los que las teclas se pierden. El invitado avisa que el
# contenido canary esta montado, y recien ahi tiene sentido teclear.
BOOT_READY = r"canary content active"        # observado: [vfs] TIER 2 · ...
OPERATOR_VIEW = r"OPERATOR CONSOLE"          # tools/gtk3-demo-window-gate.sh:56
# El prompt del operador es `sotos:/#`. Acepta tambien `>` por si cambia.
OPERATOR_PROMPT = r"sotos:/[^\r\n]*[#>] "    # observado

# Salidas propias de cada comando del operador, preferidas al prompt: prueban
# que el comando respondio, no solo que la consola volvio a estar lista.
LIST_ROW = r"pid=[0-9]+ tier=[0-9]+ state="  # observado: list
ANOMALY_ROW = r"\[anomaly-log\] seq="        # observado: anomaly-log
GRAPH_END = r"\[graph\] END"                 # observado: sottrace graph

# Fallos que ningun beat debe producir. Se comprueban al final sobre el serial
# entero, con el mismo modelo que usa tools/demo-ssh.sh.
FAULT_PATTERNS = (
    r"Invocation of invalid cap",
    r"CapFault",
    r"code=139",
    r"unhandled syscall",
)


ACT1 = [
    Beat(
        key="a1.frame", act=1, view="attacker",
        say="Un atacante acaba de conseguir shell en este host. "
            "Miren lo que ve el.",
        expect=BOOT_READY, budget=180, settle=2.0,
    ),
    # whoami imprime un nombre pelado y nada mas. No hay marcador que lo
    # distinga sin fijar la persona del build, asi que este beat narra y el
    # siguiente (`id`) es el que prueba.
    Beat(
        key="a1.whoami", act=1, view="attacker", send="whoami",
        say="Cree que tiene una cuenta legitima en el host.",
        expect=None, budget=30, required=False,
    ),
    Beat(
        key="a1.id", act=1, view="attacker", send="id",
        say="Y el sistema se lo confirma: uid, gid, grupos, todo coherente.",
        expect=r"uid=[0-9]+\(", budget=30,
    ),
    Beat(
        key="a1.uname", act=1, view="attacker", send="uname -a",
        say="Una persona Alpine creible. Nada le dice que esto no es Linux.",
        expect=r"Linux [^\r\n]*x86_64", budget=30,
    ),
    Beat(
        key="a1.passwd", act=1, view="attacker", send="cat /etc/passwd",
        say="Cuentas con aspecto real: un backup service, un ops engineer.",
        expect=r":/bin/", budget=30, settle=1.5,
    ),
    # La carnada: el valor exacto de la clave depende de la persona del build,
    # asi que se prueba la forma del archivo, no una clave concreta.
    Beat(
        key="a1.canary", act=1, view="attacker", send="cat /tmp/honey-aws-creds",
        say="Y muerde la carnada. Esas claves son sinteticas, y leerlas acaba "
            "de disparar un tripwire.",
        expect=r"aws_access_key_id", budget=30, settle=2.5,
    ),
    Beat(
        key="a1.persist", act=1, view="attacker",
        send="echo pwned >> /etc/passwd",
        say="Ahora intenta persistir. Fijense que no recibe ningun error: "
            "devolverle un error seria decirle que esta en un honeypot.",
        expect=None, budget=30, settle=1.5, required=False,
    ),
    Beat(
        key="a1.recheck", act=1, view="attacker", send="cat /etc/passwd",
        say="Y el archivo quedo igual. La escritura no toco el sistema base.",
        expect=r":/bin/", budget=30, settle=2.0,
    ),
    # El F12 no es instantaneo: el invitado desarma el sotBox de la shell antes
    # de dibujar la consola del operador. Medido, tarda mas de ocho segundos, y
    # con un presupuesto corto el beat parece fallar cuando en realidad llego.
    Beat(
        key="a1.flip", act=1, view="operator", keys=("f12",),
        say="Misma maquina. F12. Esta es la verdad.",
        expect=OPERATOR_VIEW, budget=90, settle=2.0,
    ),
    Beat(
        key="a1.list", act=1, view="operator", send="list",
        say="El atacante no esta en el host. Es un sotBox contenido, en Tier 2.",
        expect=LIST_ROW, budget=30, settle=2.0,
    ),
    Beat(
        key="a1.anomaly", act=1, view="operator", send="anomaly-log",
        say="Aca esta el canario que leyo, y la escritura que quedo contenida.",
        expect=ANOMALY_ROW, budget=30, settle=2.5,
    ),
    Beat(
        key="a1.graph", act=1, view="operator", send="sottrace graph",
        say="Y sus lecturas exactas como grafo de procedencia, grabado desde "
            "fuera de su espacio de direcciones. Para el proceso, ptrace "
            "devuelve cero.",
        expect=GRAPH_END, budget=40, settle=2.5,
    ),
]

ACT2 = [
    Beat(
        key="a2.frame", act=2, view="operator",
        send="banner ACTO 2 - UN HOST LINUX DE VERDAD",
        say="Un senuelo se supone hueco. Este no lo es.",
        expect=OPERATOR_PROMPT, budget=20, settle=1.5,
    ),
    Beat(
        key="a2.tls", act=2, view="operator", send="egress-python",
        say="CPython real abriendo una conexion TLS verificada a internet, con "
            "un CA bundle real. Esto solo ya prueba la pila de egreso.",
        expect=r"PYHTTPS_OK [0-9]+ True b'HTTP/1\.1 200", budget=300, settle=2.5,
    ),
    Beat(
        key="a2.pip", act=2, view="operator", send="egress-pip",
        say="Y ahora pip instalando desde PyPI, en vivo, por ese mismo egreso. "
            "Dos a tres minutos: es red de verdad.",
        expect=r"PIP_FULL_OK|Successfully installed six", budget=260, settle=2.5,
    ),
]

# El acto 2 sin red. Existe para el perfil `safe`: prueba que el senuelo no es
# hueco sin depender del wifi del venue ni de que la ventana dibuje.
#
# No usa `wine-crt`, que seria el cierre mas vistoso, porque ese comando
# necesita el sysroot de Wine preparado por tools/wine-stage.sh, y ese script
# necesita podman y red para bajar alpine:3.20. Un perfil de respaldo que
# depende de una preparacion que puede faltar no es un respaldo.
ACT2_OFFLINE = [
    Beat(
        key="a2.gnu", act=2, view="operator", send="gnu",
        say="Coreutils, grep y sed de GNU reales, no los de busybox, "
            "ejecutando sobre el microkernel. Sin red y sin graficos: esto es "
            "software de verdad corriendo, no una fachada.",
        expect=r"\[gnu\] handler DONE", budget=150, settle=2.5,
    ),
]

ACT3 = [
    Beat(
        key="a3.frame", act=3, view="operator",
        send="banner ACTO 3 - LINUX Y WINDOWS REALES",
        say="Y corre software grafico real, Linux y Windows, sobre un "
            "microkernel hecho desde cero.",
        expect=OPERATOR_PROMPT, budget=20, settle=1.5,
    ),
    # wine-crt va primero: es de consola, se verifica limpio y no bloquea.
    # Los clientes Wayland quedan al final porque siguen corriendo.
    Beat(
        key="a3.wine", act=3, view="operator", send="wine-crt",
        say="Un PE de Windows sin modificar, enlazado contra el C runtime. "
            "printf, malloc, todo. Cero faults del host.",
        expect=r"hello from msvcrt printf", budget=150, settle=3.0,
    ),
    Beat(
        key="a3.gtk", act=3, view="operator", send="gtk3-demo",
        say="El gtk3-demo de Alpine sin modificar, dibujando una ventana real "
            "sobre nuestro compositor Wayland. Sin EGL.",
        expect=r"spawned gtk3-demo", budget=90, settle=4.0,
    ),
    Beat(
        key="a3.doom", act=3, view="operator", send="doomwl",
        say="Y DOOM sobre Wayland real. Una maquina: contuvo a un atacante, "
            "instalo desde internet, y corre Linux y Windows. Todo dentro de "
            "una realidad controlada sobre seL4.",
        expect=r"\[doom-wl\] SDL_Init OK", budget=120, settle=6.0,
    ),
]


# Perfiles con una corrida propia detras, en esta maquina y sobre el arbol que
# arranca. Es una lista de hechos, no de intenciones: se agrega un perfil aca
# cuando existe la evidencia, y se saca en cuanto deja de existir.
# Medido el 2026-09-14 sobre v1.5.0-24h-real-KVM · docs/operations/arsenal-demo.md
VERIFIED = ("short", "safe")

# El perfil que corre quien escribe el comando sin pensar. Tiene que ser uno
# verificado: en una mesa de Arsenal, que el comando obvio tarde media hora en
# fallar es peor que no tener comando obvio.
DEFAULT_PROFILE = "safe"

PROFILES = {
    # El show completo del CFP: tres actos, ~10-12 min.
    "full": ACT1 + ACT2 + ACT3,
    # Para el que pasa caminando: solo la asimetria. ~3 min.
    "short": ACT1,
    # Sin red y sin graficos: si el wifi del venue no coopera o la ventana no
    # dibuja, esto cuenta la historia y termina en verde igual. Tampoco pide
    # preparacion previa mas alla del build.
    "safe": ACT1 + ACT2_OFFLINE,
}


def beats(profile, acts=None):
    """Los beats del perfil, opcionalmente recortados a ciertos actos."""
    if profile not in PROFILES:
        raise ValueError(
            "perfil desconocido: %s (hay: %s)" % (profile, ", ".join(PROFILES)))
    selected = PROFILES[profile]
    if acts:
        selected = [b for b in selected if b.act in acts]
    if not selected:
        raise ValueError("la seleccion de actos no deja ningun beat")
    return selected


def budget_seconds(chosen):
    """Cota superior de la corrida: presupuesto de espera mas pausas."""
    return sum(b.budget + int(b.settle) for b in chosen)
