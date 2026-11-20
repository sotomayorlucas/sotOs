"""El escenario: un QEMU con ventana, tecleado por el monitor y leido por serial.

Por que se teclea por el monitor y no por el serial. En la demo con ventana las
dos vistas del guion (la shell canary y, tras F12, la consola del operador) son
la MISMA consola en pantalla, alimentada por el teclado virtio. El serial es
otra consola distinta. Para que el publico vea el F12 hay que escribir donde
mira el publico, y eso es `sendkey` por el monitor de QEMU.

El serial se usa solo para LEER: la salida de la consola en pantalla tambien
sale por el UART, asi que cada beat puede esperar su marcador en el log crudo en
vez de dormir un tiempo fijo. Es el mismo par (sendkey para escribir, grep del
serial para sincronizar) que ya usa tools/cine-capture.sh.
"""

from pathlib import Path
import os
import re
import socket
import subprocess
import time

# tools/ en el path: `run` es hermano de `demo`.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run.process import OwnedProcess  # noqa: E402


IMAGES = ("kernel-x86_64-pc99", "sotOs-root-image-x86_64-pc99", "sotfs.img")

# Nombres QKeyCode de QEMU para los caracteres que aparecen en el guion.
_PUNCT = {
    " ": "spc", "-": "minus", "=": "equal", "[": "bracket_left",
    "]": "bracket_right", ";": "semicolon", "'": "apostrophe",
    "`": "grave_accent", "\\": "backslash", ",": "comma", ".": "dot",
    "/": "slash",
}
_SHIFTED = {
    "_": "minus", "+": "equal", "{": "bracket_left", "}": "bracket_right",
    ":": "semicolon", '"': "apostrophe", "~": "grave_accent", "|": "backslash",
    "<": "comma", ">": "dot", "?": "slash", "!": "1", "@": "2", "#": "3",
    "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
}


def keystrokes(text):
    """Los QKeyCode de una linea, o un error si algo no es tecleable.

    Falla fuerte en vez de saltarse el caracter: un comando tecleado a medias
    en el invitado es peor que no arrancar, porque el fallo aparece recien en
    pantalla y delante de gente.
    """
    keys = []
    for char in text:
        if char.islower() and char.isalpha() and char.isascii():
            keys.append(char)
        elif char.isdigit() and char.isascii():
            keys.append(char)
        elif char.isupper() and char.isalpha() and char.isascii():
            keys.append("shift-" + char.lower())
        elif char in _PUNCT:
            keys.append(_PUNCT[char])
        elif char in _SHIFTED:
            keys.append("shift-" + _SHIFTED[char])
        else:
            raise ValueError(
                "untypeable character in %r: %r (add it to stage._PUNCT/_SHIFTED)"
                % (text, char))
    return keys


class StageError(RuntimeError):
    pass


def choose_display(requested, qemu_display_help=None):
    """Que ventana de QEMU usar: 'auto' elige SDL si QEMU lo tiene, y si no GTK.

    Con la ventana GTK, QEMU le contesta al invitado (GET_DISPLAY_INFO) el
    tamano de la ventana en vez del xres/yres pedido: medido el 2026-11-20 con
    QEMU 10.2.1 en GNOME/Wayland, el invitado queda en 640x480 aunque se pida
    1920x1080 (con zoom-to-fit=off, con GDK_BACKEND=x11 y con edid=off tambien),
    y con la consola a escala 3 eso son 26 columnas: lineas partidas y texto
    enorme. Con -display sdl el invitado recibe 1920x1080.  none y los nombres
    explicitos se respetan tal cual.
    """
    if requested != "auto":
        return requested
    if qemu_display_help is None:
        try:
            qemu_display_help = subprocess.run(
                ["qemu-system-x86_64", "-display", "help"], capture_output=True,
                text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            qemu_display_help = ""
    return "sdl" if re.search(r"^sdl\s*$", qemu_display_help, re.M) else "gtk"


def parse_resolution(text):
    """'1920x1080' -> (1920, 1080). Rechaza lo que el invitado no puede mapear.

    El limite sale de GPU_MAX_FB_PAGES en src/orch/virtio_gpu.c: 8 MiB de
    framebuffer. Se comprueba aca y no en el invitado porque alla el sintoma
    seria un arranque a medias, sin decir que la resolucion era el problema.
    """
    try:
        width, height = (int(part) for part in text.lower().split("x", 1))
    except ValueError:
        raise ValueError("invalid resolution: %r (expected WIDTHxHEIGHT)" % text)
    if width <= 0 or height <= 0:
        raise ValueError("invalid resolution: %r" % text)
    if width * height * 4 > Stage.MAX_FB_BYTES:
        raise ValueError(
            "%dx%d does not fit the guest framebuffer (8 MiB at 4 B/pixel); "
            "1920x1080 is the largest that fits" % (width, height))
    return width, height


class Stage:
    """Un invitado vivo: arranque, tecleo y lectura del serial."""

    # El invitado toma la resolucion que QEMU reporta en GET_DISPLAY_INFO y
    # fija su scanout ahi. Medido: sin pedir nada usa 1280x800, y con
    # xres/yres sigue lo que se le pida (`[gpu] set_scanout ... 1920x1080`,
    # arranque limpio, cero faults).
    #
    # El techo es del invitado, no de QEMU: GPU_MAX_FB_PAGES son 2048 paginas
    # de 4 KiB, o sea 8 MiB de framebuffer. A 4 bytes por pixel eso da poco mas
    # de 2 millones de pixeles: 1920x1080 entra (2025 paginas), 2560x1440 no.
    MAX_FB_BYTES = 2048 * 4096

    def __init__(self, root, live_dir, display="auto", mem=4096,
                 forward=True, key_delay=0.07, kvm=True, res=None):
        # El arranque cae siempre en la shell canary. Se lleva la cuenta aca
        # porque el F12 es un TOGGLE: mandarlo sin saber donde estas te deja en
        # la vista contraria a la que pediste, y el guion tipea igual.
        self.view = "attacker"
        self._flip_start = None   # offset del ultimo F12 cuyo marcador no llego
        self.root = Path(root)
        self.live = Path(live_dir)
        self.display = choose_display(display)
        self.mem = int(mem)
        self.forward = forward
        self.key_delay = float(key_delay)
        self.kvm = kvm
        self.res = parse_resolution(res) if res else None
        self.serial = self.live / "serial.log"
        self.monitor_path = self.live / "monitor.sock"
        self.owner = None
        self._mon = None

    # ---- arranque y parada ------------------------------------------------

    def argv(self):
        images = {name: self.root / "build/images" / name for name in IMAGES}
        missing = [str(p) for p in images.values() if not p.is_file()]
        if missing:
            raise StageError(
                "missing images: %s · run 'just build-lean'" % ", ".join(missing))
        net = "user,id=net0"
        if self.forward:
            net += ",hostfwd=tcp::18022-:22,hostfwd=tcp::18080-:80,hostfwd=tcp::18443-:443"
        args = [
            "qemu-system-x86_64", "-m", str(self.mem),
            "-display", self.display,
            # -vga none: virtio-gpu tiene que ser el UNICO scanout. Sin esto
            # QEMU agrega una VGA por defecto y la ventana muestra esa, no la
            # que dibuja el invitado.
            "-vga", "none",
            "-serial", "file:%s" % self.serial,
            "-monitor", "unix:%s,server,nowait" % self.monitor_path,
            "-kernel", str(images["kernel-x86_64-pc99"]),
            "-initrd", str(images["sotOs-root-image-x86_64-pc99"]),
            "-drive", "file=%s,format=raw,if=none,id=sd0" % images["sotfs.img"],
            "-device", "virtio-blk-pci,drive=sd0",
            "-netdev", net,
            "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56",
            "-device", ("virtio-gpu-pci,xres=%d,yres=%d" % self.res
                        if self.res else "virtio-gpu-pci"),
            "-device", "virtio-keyboard-pci",
            "-device", "virtio-tablet-pci",
        ]
        if self.kvm:
            # CPUID tiene que nombrar el procesador de la persona, el mismo que
            # dicen /proc/cpuinfo, dmesg y SMBIOS: en seL4 cpuid lo contesta el
            # hipervisor, no el orquestador (ver tools/persona_cpu.py).
            sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
            from persona_cpu import cpu_arg
            args[1:1] = ["-enable-kvm", "-cpu", cpu_arg()]
        # Para GRABAR sin servidor X: la pantalla del invitado tambien sale por
        # VNC (solo localhost) y tools/demo/record.sh la toma con gstreamer.
        vnc = os.environ.get("SOTOS_DEMO_VNC")
        if vnc:
            args += ["-vnc", "127.0.0.1:%s" % vnc]
        # Y un QMP aparte para tools/demo/screencap.py: el monitor de texto ya
        # lo tiene tomado este Stage para las teclas.
        qmp = os.environ.get("SOTOS_DEMO_QMP")
        if qmp:
            args += ["-qmp", "unix:%s,server,nowait" % qmp]
        # El egreso es una decision de despliegue (ver `just sensor`): sin la
        # clave, el arbol usa su default (sintetico).  `on` deja salir a internet
        # de verdad (apk, pip, curl); `guarded` lo deja salir con resguardos.
        egress = os.environ.get("SOTOS_DEMO_EGRESS", "")
        if egress:
            if egress not in ("on", "off", "guarded"):
                raise StageError("SOTOS_DEMO_EGRESS must be on|off|guarded (got %r)" % egress)
            args += ["-fw_cfg", "name=opt/sotos/egress,string=%s" % egress]
            if egress != "off":
                # Con red real el reloj tiene que ser el de verdad: TLS valida
                # certificados de vida corta contra el.
                import time as _time
                args += ["-fw_cfg", "name=opt/sotos/epoch,string=%d" % int(_time.time())]
        return args

    def start(self):
        """Arranca QEMU. No mata ningun QEMU ajeno: solo se niega a competir."""
        probe = subprocess.run(["ps", "-C", "qemu-system-x86_64", "--no-headers"],
                               capture_output=True)
        if probe.returncode == 0:
            raise StageError(
                "a QEMU is already running · close it (Ctrl-A X) before starting; "
                "it holds sotfs.img")
        self.live.mkdir(parents=True, exist_ok=True)
        self.serial.write_bytes(b"")
        argv = self.argv()
        (self.live / "qemu-argv.txt").write_text(" ".join(argv) + "\n")
        self.owner = OwnedProcess(
            argv, cwd=str(self.root), stdin=subprocess.DEVNULL,
            stdout=(self.live / "qemu-stdout.log").open("ab", buffering=0),
            stderr=subprocess.STDOUT)
        return self.owner

    def alive(self):
        return self.owner is not None and self.owner.process.poll() is None

    def stop(self, grace=8):
        if self._mon is not None:
            try:
                self._mon.close()
            except OSError:
                pass
            self._mon = None
        if self.owner is not None:
            self.owner.stop(grace=grace)

    # ---- monitor ----------------------------------------------------------

    def _monitor_socket(self, timeout=30):
        """Una sola conexion al monitor, reabierta si QEMU la cerro."""
        if self._mon is not None:
            return self._mon
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            if not self.alive():
                raise StageError("QEMU died before exposing the monitor")
            try:
                sock = socket.socket(socket.AF_UNIX)
                sock.settimeout(5)
                sock.connect(str(self.monitor_path))
                sock.recv(4096)  # saludo del monitor
                # A partir de aca solo se drena el eco. Un plazo corto: si el
                # monitor se quedara callado, cada tecla costaria el timeout y
                # tipear un comando tardaria un minuto.
                sock.settimeout(0.2)
                self._mon = sock
                return sock
            except (OSError, socket.timeout) as error:
                last = error
                time.sleep(0.3)
        raise StageError("could not open the QEMU monitor: %s" % last)

    def monitor(self, command):
        sock = self._monitor_socket()
        try:
            sock.sendall((command + "\n").encode())
        except OSError:
            self._mon = None
            sock = self._monitor_socket()
            sock.sendall((command + "\n").encode())
        time.sleep(0.05)
        try:
            sock.recv(8192)  # vacia el eco para que no crezca el buffer
        except (OSError, socket.timeout):
            pass

    def sendkey(self, qkey):
        self.monitor("sendkey " + qkey)

    def type_line(self, text, enter=True):
        """Teclea una linea en el invitado, caracter por caracter."""
        for qkey in keystrokes(text):
            self.sendkey(qkey)
            time.sleep(self.key_delay)
        if enter:
            self.sendkey("ret")

    # Ventana extra para un F12 que se entrego pero cuyo marcador venia lento.
    # El comentario de `a1.flip` ya deja constancia de que el flip puede tardar
    # mas de 8 s en una maquina cargada.
    RESYNC_BUDGET = 25

    def ensure_view(self, want, marker, budget=90):
        """Deja la pantalla en la vista pedida. True si ya estaba o si llego.

        Existe para que un acto se pueda correr solo. Antes el F12 vivia dentro
        de un beat del acto 1, asi que `--acts 2` tipeaba comandos del operador
        contra la shell canary, que no los conoce, y todo el acto fallaba sin
        decir por que.

        `self.view` vale None cuando NO se sabe donde quedo la pantalla. Eso
        pasa despues de un flip fallido: el `sendkey` ya salio, asi que el
        invitado puede estar tanto en la vista vieja (el F12 no se proceso)
        como en la pedida (se proceso y el marcador llego tarde). Dejar el
        valor viejo en ese caso era peor que no saber: la llamada siguiente
        mandaba un SEGUNDO F12 y sacaba la pantalla de la vista pedida, que es
        exactamente el toggle a ciegas que este metodo existe para evitar.
        """
        if self.view == want:
            return True

        # Vista desconocida · antes de togglear otra vez, darle su ventana al
        # marcador del F12 anterior, buscando desde donde se mando (no desde
        # ahora: si ya se escribio, tiene que contar).
        if self.view is None and self._flip_start is not None:
            if self.wait(marker, self.RESYNC_BUDGET, start=self._flip_start) is not None:
                self.view = want
                self._flip_start = None
                return True

        start = self.offset()
        self._flip_start = start
        self.sendkey("f12")
        if self.wait(marker, budget, start=start) is None:
            self.view = None       # desconocido, NO la vista vieja
            return False
        self.view = want
        self._flip_start = None
        return True

    def boot(self, budget, ready, login, password, operator_marker):
        """Espera el arranque y deja la pantalla lista para el primer beat.

        Dos arranques posibles. El viejo abria directo la shell canary
        (`ready`). El actual abre antes el armado de sesion del operador
        (`login`): se teclea la contrasena, se avanza el asistente con Enter
        hasta que aparece la consola del operador, y la vista queda en
        "operator"; el F12 a la shell canary lo manda despues ensure_view, como
        cualquier otro cambio de vista. Devuelve el offset del marcador final, o
        None si no se llego.
        """
        either = "(?:%s)|(?:%s)" % (ready, login)
        at = self.wait(either, budget)
        if at is None:
            return None
        if re.search(ready.encode(), self.serial_bytes()[at:at + 200]):
            self.view = "attacker"
            return at
        time.sleep(1.0)               # el prompt ya se dibujo; la tecla no se pierde
        base = self.offset()
        self.type_line(password)
        if os.environ.get("SOTOS_DEMO_EGRESS") == "on":
            # Con internet de verdad la red del ATACANTE tambien tiene que estar
            # en ON: el asistente la arranca en GUARDED (sinkhole del TCP).  En
            # la pantalla de servicios es la tercera opcion y espacio la rota
            # GUARDED -> OFF -> ON.
            # Cada paso tiene que verse: si el asistente cambia, mejor fallar aca
            # que grabar una demo "con internet" con la red del atacante en GUARDED.
            if self.wait(r"Deception features", 20, start=base) is None:
                raise StageError("the session wizard never showed 'Deception features'")
            time.sleep(0.5)
            self.sendkey("ret")
            if self.wait(r"Session services", 20, start=base) is None:
                raise StageError("the session wizard never showed 'Session services'")
            time.sleep(0.5)
            for k in ("j", "j", "spc", "spc"):
                self.sendkey(k)
                time.sleep(0.4)
            if self.wait(r"Attacker network: ON", 10, start=base) is None:
                raise StageError("could not set the attacker network to ON")
        # Cada etapa del asistente avanza con Enter; un Enter de mas en la
        # consola del operador es una linea vacia, inofensivo.
        for _ in range(10):
            found = self.wait(operator_marker, 3, start=base)
            if found is not None:
                self.view = "operator"
                return found
            if b"Wrong password" in self.serial_bytes()[base:]:
                raise StageError("the operator login rejected the password "
                                 "(SOTOS_OP_PW)")
            self.sendkey("ret")
        found = self.wait(operator_marker, 20)
        if found is not None:
            self.view = "operator"
        return found

    def screendump(self, path):
        """Captura el framebuffer. Devuelve el destino o None si no salio."""
        target = Path(path)
        self.monitor("screendump %s" % target)
        for _ in range(20):
            if target.is_file() and target.stat().st_size > 0:
                return target
            time.sleep(0.25)
        return None

    # ---- serial -----------------------------------------------------------

    def serial_bytes(self):
        try:
            return self.serial.read_bytes()
        except FileNotFoundError:
            return b""

    def offset(self):
        return len(self.serial_bytes())

    def wait(self, pattern, budget, start=0, requested=()):
        """Espera un marcador en el serial desde `start`.

        Devuelve el offset absoluto donde aparecio, o None si no aparecio.
        Devolver el offset y no un booleano es lo que hace auditable el
        veredicto: con el offset guardado, cualquiera puede abrir el serial y
        comprobar que el marcador se escribio DESPUES del beat, en vez de
        creerle al reporte que lo vio.

        Busca solo desde `start` para que el marcador de un beat anterior no
        valide el siguiente: repetir ':/bin/' en dos beats es normal.
        """
        needle = re.compile(pattern.encode(), re.MULTILINE)
        deadline = time.monotonic() + budget
        while True:
            if requested:
                raise InterruptedError("cancelled by signal %s" % requested[0])
            found = needle.search(self.serial_bytes()[start:])
            if found:
                return start + found.start()
            if not self.alive():
                raise StageError("QEMU exited before this appeared: %s" % pattern)
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.25)

    def faults(self, patterns):
        """Los patrones de fallo presentes en el serial entero."""
        data = self.serial_bytes()
        return [p for p in patterns if re.search(p.encode(), data)]
