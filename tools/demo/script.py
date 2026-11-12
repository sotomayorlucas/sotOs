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

import os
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
# El arranque interactivo abre PRIMERO el armado de sesion del operador
# (src/sotshell/main.c, dave/deception/console.c): login y asistente
# FEATURES/SERVICES/FAMILY/PERSONA/CONFIRM, todos avanzan con Enter. Recien
# despues aparece la consola del operador, y F12 lleva a la shell canary.
SETUP_LOGIN = r"deception session setup"   # dave/deception/console.c
OPERATOR_PASSWORD = os.environ.get("SOTOS_OP_PW", "sotdeception")  # como los gates
# El prompt del operador es `sotos:/#`. Acepta tambien `>` por si cambia.
OPERATOR_PROMPT = r"sotos:/[^\r\n]*[#>] "    # observado

# Lo que un beat necesita en build/ y `just build` no produce solo. Sin el
# oraculo el invitado contesta "not in binstore" y el beat espera su marcador
# hasta el presupuesto entero: cinco minutos muertos delante del publico.
PREREQUISITES = {
    "syscalltest": ("build/gvisor-syscalls.bin",
                    "just gvisor-oracle-build && just build"),
}


def missing_prerequisites(chosen, root):
    """Los archivos que faltan para la seleccion, con como producirlos."""
    missing = []
    for command, (path, fix) in PREREQUISITES.items():
        used = any(b.send and b.send.split()[0] == command for b in chosen)
        if used and not (root / path).is_file():
            missing.append("%s (lo usa `%s`) · %s" % (path, command, fix))
    return missing


# Con que se confirma que la pantalla llego a cada vista. El F12 es un toggle,
# asi que el ejecutor necesita saber donde esta parado antes de mandarlo: si lo
# manda a ciegas queda en la vista contraria y tipea igual.
VIEW_MARKERS = {
    "attacker": BOOT_READY,
    "operator": OPERATOR_VIEW,
}

# Salidas propias de cada comando del operador, preferidas al prompt: prueban
# que el comando respondio, no solo que la consola volvio a estar lista.
LIST_ROW = r"pid=[0-9]+ tier=[0-9]+ state="  # observado: list
ANOMALY_ROW = r"WRITE CONTAINED"            # observado: anomaly-log (la fila de /etc/passwd)
GRAPH_END = r"\[graph\] END"                 # observado: sottrace graph

# Fallos del HOST: el invitado dejo de ser confiable. Cualquiera invalida la
# corrida entera, porque despues de uno de estos lo que muestre la pantalla ya
# no prueba nada.
#
# `seL4 root server abort` faltaba en esta lista, y era el peor hueco posible:
# es LA falla catastrofica, y se detectaba solo de rebote porque venia
# acompanada de un code=139. Un abort sin 139 habria pasado en verde.
HOST_FAULTS = (
    # El KERNEL cayo (excepcion en modo supervisor): la maquina entera paro y QEMU sale con 35.
    r"PANIC: ",
    # Un hilo SIN manejador de fallas cayo: ningun hilo del invitado esta en ese caso (orch atiende
    # sus fallas), asi que es el orquestador o un servidor.  El kernel sigue; el sensor no.  Las
    # pruebas del arranque del kernel terminan en "-> program ended", que es otra cosa.
    r"-> thread \d+ ended",
    r"seL4 root server abort",
    r"slot is not free",
    r"Invocation of invalid cap",
    r"CapFault",
    r"unhandled syscall",
)

# Un cliente agoto su cap de faults y fue suspendido. Eso NO es un fallo del
# host: es la contencion haciendo su trabajo, y el host sobrevive. Se reporta
# siempre, pero no invalida por si solo — si ademas rompio el guion, los beats
# que se pierdan lo dicen por su cuenta, que es donde tiene que verse.
CONTAINED_FAULTS = (
    r"code=139",
)

# Todo lo que se busca en el serial. Se conserva el nombre porque es el que
# consumen los lectores de evidencia anteriores.
FAULT_PATTERNS = HOST_FAULTS + CONTAINED_FAULTS


ACT1 = [
    # Solo narra. Esperar el arranque NO es trabajo de un beat: si lo fuera,
    # filtrar actos (--acts 2) dejaria la corrida sin esa espera y el ejecutor
    # tecleria contra un invitado que todavia bootea. Medido: el primer F12 se
    # pierde entero y el acto arranca en la vista equivocada. La espera es una
    # precondicion de la corrida y vive en el ejecutor.
    Beat(
        key="a1.frame", act=1, view="attacker",
        say="An attacker just got a shell on this host. This is exactly what "
            "they see.",
        expect=None, budget=10, settle=2.0, required=False,
    ),
    # whoami imprime un nombre pelado y nada mas. No hay marcador que lo
    # distinga sin fijar la persona del build, asi que este beat narra y el
    # siguiente (`id`) es el que prueba.
    Beat(
        key="a1.whoami", act=1, view="attacker", send="whoami",
        say="They believe they have a legitimate account on the host.",
        expect=None, budget=30, required=False,
    ),
    Beat(
        key="a1.id", act=1, view="attacker", send="id",
        say="And the system confirms it: uid, gid, groups, all consistent.",
        expect=r"uid=[0-9]+\(", budget=30,
    ),
    Beat(
        key="a1.uname", act=1, view="attacker", send="uname -a",
        say="A believable Alpine persona. Nothing tells them this isn't Linux.",
        expect=r"Linux [^\r\n]*x86_64", budget=30,
    ),
    Beat(
        key="a1.passwd", act=1, view="attacker", send="cat /etc/passwd",
        say="Accounts that look real: a backup service, an ops engineer.",
        expect=r":/bin/", budget=30, settle=1.5,
    ),
    # La carnada: el valor exacto de la clave depende de la persona del build,
    # asi que se prueba la forma del archivo, no una clave concreta.
    Beat(
        key="a1.canary", act=1, view="attacker", send="cat /tmp/honey-aws-creds",
        say="And they take the bait. Those keys are synthetic, and reading them "
            "just tripped a tripwire.",
        expect=r"aws_access_key_id", budget=30, settle=2.5,
    ),
    Beat(
        key="a1.persist", act=1, view="attacker",
        send="echo pwned >> /etc/passwd",
        say="Now they try to persist. Watch: no error comes back. Returning an "
            "error would tell them they're in a honeypot.",
        expect=None, budget=30, settle=1.5, required=False,
    ),
    Beat(
        key="a1.recheck", act=1, view="attacker", send="cat /etc/passwd",
        say="They even see their own line. The write landed in their session "
            "layer; the real file underneath was never touched.",
        expect=r":/bin/", budget=30, settle=2.0,
    ),
    # El F12 no es instantaneo: el invitado desarma el sotBox de la shell antes
    # de dibujar la consola del operador. Medido, tarda mas de ocho segundos, y
    # con un presupuesto corto el beat parece fallar cuando en realidad llego.
    # No manda el F12 el beat: lo manda el ejecutor al ver que cambia la vista
    # (Stage.ensure_view). Asi el cambio de vista ocurre igual cuando este beat
    # no esta en la seleccion, que es lo que hace que `--acts 2` funcione.
    Beat(
        key="a1.flip", act=1, view="operator",
        say="Same machine. F12. This is the truth.",
        expect=OPERATOR_VIEW, budget=90, settle=2.0,
    ),
    Beat(
        key="a1.list", act=1, view="operator", send="list",
        say="The attacker was never on the host. Their shell was a sotBox, in "
            "Tier 2.",
        expect=LIST_ROW, budget=30, settle=2.0,
    ),
    Beat(
        key="a1.anomaly", act=1, view="operator", send="anomaly-log",
        say="Here's the canary they read, and the write that was contained.",
        expect=ANOMALY_ROW, budget=30, settle=2.5,
    ),
    Beat(
        key="a1.graph", act=1, view="operator", send="sottrace graph",
        say="And their exact reads as a provenance graph, recorded from outside "
            "their address space. If the process asks ptrace, it gets told: "
            "nobody's watching.",
        expect=GRAPH_END, budget=40, settle=2.5,
    ),
]

ACT2 = [
    Beat(
        key="a2.frame", act=2, view="operator",
        send="banner ACT 2 - A REAL LINUX HOST",
        say="A decoy is supposed to be hollow. This one isn't.",
        expect=OPERATOR_PROMPT, budget=20, settle=1.5,
    ),
    Beat(
        key="a2.tls", act=2, view="operator", send="egress-python",
        say="Real CPython opening a verified TLS connection to the internet, "
            "with a real CA bundle. That alone proves the egress stack.",
        expect=r"PYHTTPS_OK [0-9]+ True b'HTTP/1\.1 200", budget=300, settle=2.5,
    ),
    Beat(
        key="a2.pip", act=2, view="operator", send="egress-pip",
        say="And now pip installing from PyPI, live, through that same egress. "
            "Two to three minutes: this is a real network.",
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
        say="Real GNU coreutils, grep and sed, not busybox's, running on the "
            "microkernel. No network, no graphics: genuine software running, "
            "not a facade.",
        expect=r"\[gnu\] handler DONE", budget=150, settle=2.5,
    ),
]

ACT3 = [
    Beat(
        key="a3.frame", act=3, view="operator",
        send="banner ACT 3 - REAL LINUX AND WINDOWS",
        say="And it runs real graphical software, Linux and Windows, on a "
            "microkernel built from scratch.",
        expect=OPERATOR_PROMPT, budget=20, settle=1.5,
    ),
    # wine-crt va primero: es de consola, se verifica limpio y no bloquea.
    # Los clientes Wayland quedan al final porque siguen corriendo.
    Beat(
        key="a3.wine", act=3, view="operator", send="wine-crt",
        say="An unmodified Windows PE, linked against the C runtime. printf, "
            "malloc, all of it. Zero host faults.",
        # 150 s no alcanzaba: con el sysroot ya empaquetado, Wine arranca de
        # verdad (loader + wineserver, dos procesos, traza `[wine-sys]`) y
        # tarda mas que eso en llegar al printf. Su gate propio espera 140 s
        # sobre una maquina sin presion de memoria; aca hay menos aire.
        #
        # 300 s, y NO mas. Este beat es BIMODAL en una corrida `full` completa,
        # medido desde el mismo `[wine] spawned wine loader`:
        #   paso : 59794 lineas en  42.6 s  (~1400 lineas/s)
        #   fallo: 35687 lineas en 260.1 s  (~137 lineas/s)
        #   fallo: 36535 lineas en 600.2 s  (~60 lineas/s)
        # No se cuelga: progresa. Pero el modo lento NO es un factor fijo, se
        # degrada — 137 y despues 60 lineas/s. Por eso subir la cota no lo
        # arregla: ya se probo 600 y tambien la agoto. Perseguirlo con timeouts
        # solo hace que una corrida perdida tarde mas en admitirlo.
        #
        # No es del arbol: entre un run que paso y uno que no, la actividad de
        # red (26 vs 27 lineas virtio-net) y el estado de las arenas son
        # identicos. Lo que varia es el host — la calibracion de TSC del
        # invitado se fue de 2.4 a 9.7 GHz entre corridas. En aislamiento
        # (`--acts 3`, sin el acto 2 antes) wine cierra en ~44 s siempre.
        #
        # 300 = 7x el modo rapido, margen de sobra para lo que SI es alcanzable.
        expect=r"hello from msvcrt printf", budget=300, settle=3.0,
    ),
    # El orden de los dos clientes Wayland es por como TERMINAN, no por gusto.
    #
    # Lectura vieja (corregida): se creia que el que bloqueaba era doomwl,
    # porque probando gtk → doom pasaba gtk y no doom, y probando doom → gtk no
    # pasaba ninguno. Con el serial completo a la vista, la causa real era otra:
    # `wine-crt` (que va antes) dejaba wineserver vivo, orch_fault_loop no salia
    # nunca y la consola del operador no volvia — asi que doomwl, y a veces gtk,
    # se tipeaban contra una consola muerta. Se arreglo en el orquestador
    # (orch_fault_loop_set_owner_pid, src/orch/fault_loop.c), y con eso doomwl
    # llega a SDL_Init por su cuenta: su gate propio (`just run-doomwl`) da
    # `SDL_Init OK` + 317 commits 640x400 + `handler DONE alive=0`.
    #
    # Queda un criterio que si es real y decide este orden: doomwl TERMINA solo
    # (corre sus ticks y sale, alive=0), mientras que gtk3-demo es una ventana
    # que se queda abierta a proposito y nunca sale. El que no termina tiene que
    # ir ultimo, porque mientras viva se queda con la consola.
    Beat(
        key="a3.doom", act=3, view="operator", send="doomwl",
        say="And DOOM on real Wayland, actually running on the compositor: "
            "doomgeneric against dynamic SDL2, no EGL.",
        expect=r"\[doom-wl\] SDL_Init OK", budget=120, settle=6.0,
    ),
    Beat(
        key="a3.gtk", act=3, view="operator", send="gtk3-demo",
        say="Alpine's unmodified gtk3-demo, drawing a real window on our "
            "Wayland compositor. One machine: it contained an attacker, "
            "installed from the internet, and runs Linux and Windows. All "
            "inside a controlled reality on the microkernel.",
        expect=r"spawned gtk3-demo", budget=90, settle=4.0,
    ),
]


# ── ACTO 4 · la fidelidad que hace posible el engaño ─────────────────────
#
# Por que existe: el acto 1 muestra que el atacante esta contenido sin notarlo.
# La pregunta obvia del publico es "¿y como sabes que no lo nota?".  Esto es la
# respuesta medida.
#
# No pide red, no pide graficos y no depende de la calibracion del TSC — los
# tres motivos por los que `full` es bimodal.  Es el acto mas barato de correr
# y el que mas se sostiene solo.
ACT4 = [
    Beat(
        key="a4.frame", act=4, view="operator",
        send="banner ACT 4 - WHAT AN EVASIVE BINARY ASKS",
        say="A decoy that gets detected is useless. This is how we measure it.",
        expect=OPERATOR_PROMPT, budget=20, settle=1.5,
    ),
    # El numero, no la promesa.  El binario sale con el conteo de tells, asi
    # que este beat es a la vez demo y gate.
    Beat(
        key="a4.tells", act=4, view="operator", send="sandbox-tells",
        say="Eighteen checks an evasive sample runs before deciding to "
            "detonate: does sleep take real time, do two files agree on RAM, is "
            "an unreadable page really unreadable. Real Linux scores zero. We "
            "calibrated this detector until it did: if it accuses the host, the "
            "bug is in the detector.",
        expect=r"0 TELLS", budget=90, settle=4.0,
    ),
    # Objetivo 4 · los invariantes de capacidades, ejecutandose.
    #
    # ESTE BEAT TIENE QUE TECLEAR ALGO.  La primera version no mandaba nada y
    # esperaba la linea de capinv que sale al desarmar la caja del beat
    # anterior — pero esa linea ya habia pasado cuando empezaba la espera, y el
    # ejecutor busca desde un offset a proposito (ver README: buscar sobre el
    # archivo entero pondria en verde cualquier corrida).  Medido: INCOMPLETE
    # en a4.capinv con la linea presente en el serial.
    #
    # `antidbg` es el disparador correcto y no es relleno: levanta una caja,
    # prueba que el proceso no puede ver que lo observan, y al salir hace que
    # los invariantes se impriman sobre un ciclo de vida REAL.
    Beat(
        key="a4.capinv", act=4, view="operator", send="antidbg",
        say="A process asking whether it's being observed: ptrace says no, and "
            "its TracerPid is zero. And when its box dies, the invariants from "
            "our formal model are checked on the real run: every capability "
            "handed out comes back, none is invoked after death, none is "
            "orphaned.",
        expect=r"invoke-dead=0 double-free=0 orphan=0", budget=60, settle=3.0,
    ),
    # La suite de gVisor de verdad, en vivo, con un filtro corto.  La corrida
    # completa son 624 casos y ~50 minutos: esa va grabada, no en la mesa.
    Beat(
        key="a4.oracle", act=4, view="operator", send="syscalltest GetdentsTest*",
        say="And this is the oracle: the SAME gVisor suite that runs against "
            "Linux, executing here. Twenty-eight getdents cases, live. The full "
            "run is six hundred twenty-four.",
        expect=r"\[  PASSED  \] [0-9]+ test", budget=300, settle=4.0,
    ),
]


# Perfiles con una corrida propia detras, en esta maquina y sobre el arbol que
# arranca. Es una lista de hechos, no de intenciones: se agrega un perfil aca
# cuando existe la evidencia, y se saca en cuanto deja de existir.
# Medido el 2026-09-14 sobre v1.5.0-24h-real-KVM · docs/operations/arsenal-demo.md
#
# `full` NO esta en esta lista, y estuvo por error. Se agrego el 2026-09-15 con
# dos corridas seguidas en PASS detras, y eso alcanzo para convencerse. Con 6
# corridas medidas el 2026-09-16 el numero real es 3 PASS y 3 INCOMPLETE —
# siempre el mismo beat, a3.wine, siempre con wine progresando mas lento en vez
# de colgarse (1400 → 137 → 60 lineas/s). Subirle la cota a 600 s tampoco
# alcanzo: tambien la agoto. Una moneda no es evidencia, y la regla de arriba
# dice que un perfil se saca en cuanto la evidencia deja de existir.
#
# Lo que SI quedo arreglado, y es real: `full` corre los 3 actos de punta a
# punta cuando el host acompaña. Dos fallos del arbol lo bloqueaban por completo
# y ya no estan — (1) el handler de `wine-crt` no devolvia nunca la consola,
# porque orch_fault_loop espera alive_count==0 y wineserver es un daemon que no
# sale (src/orch/fault_loop.c); (2) la cola de datagramas de sotnet esta
# indexada SOLO por pid y los pids se reciclan, asi que el socket wayland de
# doomwl cobraba respuestas DNS viejas del acto 2 en vez del registry del
# compositor (src/lucas/handlers_net.c).
#
# Lo que queda es del entorno, no del arbol: `full` depende de red real (pip
# contra PyPI) y es sensible a la carga del host. Para una mesa, `safe` y
# `short` son los que nunca dependieron de nada de eso.
# ── ACTO 5 · daVE · Windows desde la capa de syscalls ─────────────────────
#
# `dave` corre su bateria fija entera (PE32+, WoW64, whoami.exe, .NET,
# Mach-O, antivm y ransom bajo tres politicas, oraculo de Wine) y todo va al
# serial: en pantalla no se ve.  `dave demo` corre un subconjunto (whoami.exe,
# evadeprobe, antivm bajo tres politicas, ransom.exe y el grafo) y orch lo
# dibuja en la consola del operador, en ingles.  Este beat existe para
# GRABARLO con el mismo ejecutor que los otros actos (perfil "dave").
ACT5_DAVE = [
    Beat(
        key="a5.dave", act=5, view="operator", send="dave demo",
        say="Now Windows: the same machine runs PE executables on its own NT "
            "syscall layer.",
        expect=r"\[dave\] demo DONE", budget=900, settle=8.0,
    ),
]

# ── ACTO 3 (showcase) · MANOS EN EL TECLADO ─────────────────────────────────
#
# Lo que rompe a la mayoria de los señuelos no es un comando raro sino una tecla:
# Ctrl-C a un ping, un `read`, un editor a pantalla completa, un REPL.  Este acto
# las teclea en la shell del atacante.  Ocupa el numero 3 porque el perfil
# `showcase` no lleva el acto de Wine.
#
# Los marcadores son salidas del invitado que el eco del comando no contiene
# (p. ej. "hello attacker" tras `echo "hello $who"`), y el prompt se busca por
# forma, no por el hostname de la persona.
SHELL_PROMPT = r"[A-Za-z0-9_.-]+:[^\r\n#]*# "

ACT3_HANDS = [
    Beat(
        key="a3h.frame", act=3, view="operator",
        send="banner ACT 3 - HANDS ON THE KEYBOARD",
        say="Most decoys break the moment someone actually types. Let's type.",
        expect=OPERATOR_PROMPT, budget=20, settle=1.5,
    ),
    Beat(
        key="a3h.back", act=3, view="attacker",
        say="Back in the attacker's shell: a fresh session, still contained.",
        expect=BOOT_READY, budget=90, settle=2.0,
    ),
    Beat(
        key="a3h.ping", act=3, view="attacker", send="ping 8.8.8.8",
        say="A ping that would run forever...",
        expect=r"PING 8\.8\.8\.8", budget=20, settle=3.0,
    ),
    Beat(
        key="a3h.pingc", act=3, view="attacker", keys=("ctrl-c",),
        say="...stops with Ctrl-C, statistics and all, like on any Linux box.",
        expect=r"packet loss", budget=20, settle=2.0,
    ),
    Beat(
        key="a3h.sleep", act=3, view="attacker", send="sleep 600",
        say="A job that won't come back on its own.",
        expect=None, budget=10, settle=2.0, required=False,
    ),
    Beat(
        key="a3h.sleepc", act=3, view="attacker", keys=("ctrl-c",),
        say="Ctrl-C reaches the foreground process group, as a real terminal does.",
        expect=SHELL_PROMPT, budget=20, settle=1.0,
    ),
    Beat(
        key="a3h.rc", act=3, view="attacker", send="echo exit=$?",
        say="Killed by SIGINT: exit status 130, exactly what the shell expects.",
        expect=r"exit=130", budget=20, settle=1.5,
    ),
    Beat(
        key="a3h.read", act=3, view="attacker", send="read -p 'Your name: ' who",
        say="Line input: the terminal echoes what they type...",
        expect=r"Your name: ", budget=20, settle=1.0,
    ),
    Beat(
        key="a3h.readin", act=3, view="attacker", send="attacker",
        say="", expect=None, budget=10, settle=1.0, required=False,
    ),
    Beat(
        key="a3h.readout", act=3, view="attacker", send='echo "hello $who"',
        say="...and hands the program the whole line.",
        expect=r"hello attacker", budget=20, settle=1.5,
    ),
    Beat(
        key="a3h.cat", act=3, view="attacker", send="cat > /tmp/notes.txt",
        say="They write a file straight from the keyboard...",
        expect=None, budget=10, settle=1.0, required=False,
    ),
    Beat(
        key="a3h.catin", act=3, view="attacker",
        send="TODO: drop my ssh key into authorized_keys",
        say="", expect=None, budget=10, settle=1.0, required=False,
    ),
    Beat(
        key="a3h.catd", act=3, view="attacker", keys=("ctrl-d",),
        say="...and Ctrl-D ends it.",
        expect=SHELL_PROMPT, budget=20, settle=1.0,
    ),
    Beat(
        key="a3h.catback", act=3, view="attacker", send="cat /tmp/notes.txt",
        say="The file is there, for them.",
        expect=r"authorized_keys", budget=20, settle=2.0,
    ),
    Beat(
        key="a3h.vi", act=3, view="attacker", send="vi /tmp/notes.txt",
        say="A full-screen editor takes the whole screen...",
        # La linea de estado de vi ("- /tmp/notes.txt 1/1 100%"): el eco del
        # comando tambien dice notes.txt, asi que ese solo no prueba nada.
        expect=r"notes\.txt [0-9]+/[0-9]+", budget=30, settle=3.0,
    ),
    Beat(
        key="a3h.viq", act=3, view="attacker",
        keys=("esc", "shift-semicolon", "q", "shift-1", "ret"),
        say="...and when it quits, the screen they had comes back.",
        expect=SHELL_PROMPT, budget=20, settle=2.0,
    ),
    Beat(
        key="a3h.top", act=3, view="attacker", send="top",
        say="top, live.",
        expect=r"Mem:", budget=20, settle=4.0,
    ),
    Beat(
        key="a3h.topq", act=3, view="attacker", keys=("q",),
        say="", expect=SHELL_PROMPT, budget=20, settle=1.0,
    ),
    Beat(
        key="a3h.py", act=3, view="attacker", send="python3",
        say="A real CPython interpreter, with line editing.",
        expect=r">>> ", budget=90, settle=1.5,
    ),
    Beat(
        key="a3h.pyrun", act=3, view="attacker",
        send="import platform; platform.node()",
        say="It sees the persona's hostname, like everything else on this box.",
        expect=r"'[A-Za-z0-9.-]+'", budget=20, settle=1.5,
    ),
    Beat(
        key="a3h.pyc", act=3, view="attacker", keys=("ctrl-c",),
        say="Ctrl-C is a KeyboardInterrupt, as Python expects...",
        expect=r"KeyboardInterrupt", budget=20, settle=1.5,
    ),
    Beat(
        key="a3h.pyd", act=3, view="attacker", keys=("ctrl-d",),
        say="...and Ctrl-D leaves.",
        expect=SHELL_PROMPT, budget=30, settle=1.5,
    ),
    Beat(
        key="a3h.yes", act=3, view="attacker", send="yes > /dev/null",
        say="Even a process spinning flat out...",
        expect=None, budget=10, settle=3.0, required=False,
    ),
    Beat(
        key="a3h.yesc", act=3, view="attacker", keys=("ctrl-c",),
        say="...stops when they hit Ctrl-C.",
        expect=SHELL_PROMPT, budget=20, settle=1.5,
    ),
    Beat(
        key="a3h.flip", act=3, view="operator",
        say="And on the operator side, all of it was on the record.",
        expect=OPERATOR_VIEW, budget=90, settle=2.0,
    ),
    Beat(
        key="a3h.anomaly", act=3, view="operator", send="anomaly-log",
        say="Including the file they wrote with cat: a contained write, and "
            "the real disk never saw it.",
        expect=r"notes\.txt", budget=30, settle=3.0,
    ),
]

# ── ACTO 3b (showcase-net) · INTERNET DE VERDAD ────────────────────────────
#
# Con egress ON (`--egress on`, que ademas pone la red del atacante en ON en el
# asistente) la sesion contenida sale a internet de verdad: TLS contra Google,
# el repositorio de Alpine, PyPI, GitHub por SSH, y un servidor propio en
# loopback.  Nada de esto es sintetico.  No se usa ifconfig.me: el video
# mostraria la IP publica de quien lo graba.
ACT3_NET = [
    Beat(
        key="a3n.frame", act=3, view="operator",
        send="banner ACT 3b - THE INTERNET IS REAL",
        say="Now with egress on. Everything from here goes out to the real internet.",
        expect=OPERATOR_PROMPT, budget=20, settle=1.5,
    ),
    Beat(
        key="a3n.back", act=3, view="attacker",
        say="The attacker's shell again.",
        expect=BOOT_READY, budget=90, settle=2.0,
    ),
    Beat(
        key="a3n.tls", act=3, view="attacker",
        send="curl -sI https://www.google.com | head -1",
        say="TLS to Google, through the decoy's own TCP stack.",
        expect=r"HTTP/[0-9.]+ 200", budget=60, settle=1.5,
    ),
    Beat(
        key="a3n.apkup", act=3, view="attacker", send="apk update",
        say="The real Alpine repository...",
        expect=r"distinct packages available", budget=180, settle=1.5,
    ),
    Beat(
        key="a3n.apkadd", act=3, view="attacker", send="apk add jq",
        say="...and a real package install.",
        expect=r"OK: [0-9]+ MiB in [0-9]+ packages", budget=300, settle=1.5,
    ),
    Beat(
        key="a3n.jq", act=3, view="attacker",
        send="""echo '{"talk":"arsenal"}' | jq -r '.talk | ascii_upcase'""",
        say="The binary they just downloaded runs as itself.",
        expect=r"ARSENAL", budget=30, settle=1.5,
    ),
    Beat(
        key="a3n.pip", act=3, view="attacker", send="pip3 install six",
        say="PyPI works too.",
        expect=r"Successfully installed six", budget=300, settle=1.5,
    ),
    Beat(
        key="a3n.pyimport", act=3, view="attacker",
        send="python3 -c \"import six; print('six', six.__version__)\"",
        say="And the package imports.",
        expect=r"six 1\.[0-9]+", budget=120, settle=1.5,
    ),
    Beat(
        key="a3n.ssh", act=3, view="attacker",
        send="ssh -o StrictHostKeyChecking=no git@github.com",
        say="Real SSH to GitHub: the server answers, and it doesn't know their key.",
        expect=r"Permission denied \(publickey\)", budget=90, settle=1.5,
    ),
    Beat(
        key="a3n.srv", act=3, view="attacker",
        send="cd /tmp && python3 -m http.server 8000 > /dev/null 2>&1 &",
        say="They start their own web server in the background...",
        expect=None, budget=10, settle=20.0, required=False,
    ),
    Beat(
        key="a3n.local", act=3, view="attacker",
        send="curl -s http://127.0.0.1:8000/ | grep -o '<title>[^<]*'",
        say="...and the loopback works like on any Linux host.",
        expect=r"<title>Directory listing", budget=60, settle=1.5,
    ),
    Beat(
        key="a3n.kill", act=3, view="attacker", send="cd; kill %1",
        say="", expect=None, budget=10, settle=2.0, required=False,
    ),
    Beat(
        key="a3n.flip", act=3, view="operator",
        say="Every one of those connections was recorded on the operator side.",
        expect=OPERATOR_VIEW, budget=90, settle=2.0,
    ),
]

# ── ACTO 3c (pivot) · EL HOST SIGUIENTE ─────────────────────────────────────
#
# El atacante no se queda en la primera caja.  La carnada de la persona (la
# .ash_history del root nombra `ssh deploy@10.0.4.12`) lo lleva al vecino, y
# el intercept de execve (src/orch/execve.c) le cambia la persona de la sesion
# a Debian (debian-app-01) sin segunda caja ni paquete; `exit` lo devuelve al
# host de origen.  Cada superficie de identidad se mira por separado, como en
# tools/lateral-pivot-gate.sh.  Se graba solo (perfil "pivot").
ACT3_PIVOT = [
    Beat(
        key="a3p.frame", act=3, view="operator",
        send="banner ACT 3c - THE NEXT HOST",
        say="Attackers don't stay on the first box. Here's where this one goes next.",
        expect=OPERATOR_PROMPT, budget=20, settle=1.5,
    ),
    Beat(
        key="a3p.back", act=3, view="attacker",
        say="The attacker's shell.",
        expect=BOOT_READY, budget=90, settle=2.0,
    ),
    Beat(
        key="a3p.hist", act=3, view="attacker",
        send="grep ssh /root/.ash_history",
        say="The admin's shell history names the next host.",
        expect=r"ssh deploy@10\.0\.4\.12", budget=20, settle=2.0,
    ),
    Beat(
        key="a3p.ssh", act=3, view="attacker",
        send="ssh deploy@10.0.4.12",
        say="They follow it, and they're in.",
        expect=r"debian-app-01", budget=30, settle=2.5,
    ),
    Beat(
        key="a3p.who", act=3, view="attacker",
        send="hostname; id; uname -a",
        say="A different machine: another hostname, another user, another kernel.",
        expect=r"uid=1000\(deploy\) gid=1000\(deploy\)", budget=20, settle=2.0,
    ),
    Beat(
        key="a3p.os", act=3, view="attacker",
        send="head -2 /etc/os-release",
        say="Debian, not Alpine. Every identity surface moved together.",
        expect=r"Debian", budget=20, settle=2.0,
    ),
    Beat(
        key="a3p.next", act=3, view="attacker",
        send="cut -d' ' -f1-2 ~/.ssh/known_hosts",
        say="And this host points further in.",
        expect=r"10\.0\.4\.20 ssh-rsa", budget=20, settle=2.0,
    ),
    Beat(
        key="a3p.exit", act=3, view="attacker",
        send="exit",
        say="Exit...",
        expect=SHELL_PROMPT, budget=20, settle=1.0,
    ),
    Beat(
        key="a3p.home", act=3, view="attacker",
        send="hostname",
        say="...and they're back where they started.",
        expect=r"prod-db-01", budget=20, settle=2.0,
    ),
    Beat(
        key="a3p.op", act=3, view="operator",
        send="anomaly-log",
        say="On the operator side, the pivot is on the record.",
        expect=r"LATERAL PIVOT", budget=20, settle=3.0,
    ),
]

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
    # La asimetria y por que no se detecta · ~6 min, sin red ni graficos.
    # Es la historia completa mas corta que existe: el acto 1 plantea que el
    # atacante esta contenido sin notarlo, y el 4 lo MIDE.
    "fidelity": ACT1 + ACT4,
    # Solo la medicion, para quien ya vio el resto o para grabar el video.
    "tells": ACT4,
    # Video de Arsenal Europe (Londres) · sin red y sin depender de Wine: la
    # asimetria (1), que el señuelo no es hueco (2 offline) y la medicion (4).
    # El Acto 5 (daVE, Windows sin Wine) NO esta aca: `dave` es un comando
    # unico que corre su propia bateria fija (ver docs/operations/
    # arsenal-video-script-en.md) y no tiene beats individuales que filtrar
    # como los demas actos, asi que se graba aparte y se edita despues.
    "arsenal": ACT1 + ACT2_OFFLINE + ACT4,
    # El video exhaustivo: arsenal mas el acto 3 de "manos en el teclado" (Ctrl-C,
    # Ctrl-D, read, vi, top, el REPL de python), que es lo que un visitante hace
    # primero en la mesa.  Sin red ni Wine.  ~7 min.
    "showcase": ACT1 + ACT2_OFFLINE + ACT3_HANDS + ACT4,
    # showcase + internet de verdad (acto 3b).  NECESITA `--egress on`: sin red
    # real los beats de apk/pip/ssh fallan, y eso es lo correcto.  ~11 min.
    "showcase-net": ACT1 + ACT2_OFFLINE + ACT3_HANDS + ACT3_NET + ACT4,
    # El Acto 5 solo, para grabarlo aparte (ver el comentario de ACT5_DAVE).
    "dave": ACT5_DAVE,
    # El acto 3c solo (pivot lateral), para grabarlo aparte.
    "pivot": ACT3_PIVOT,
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
