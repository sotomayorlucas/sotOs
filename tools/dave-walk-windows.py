#!/usr/bin/env python3
r"""daVE · MEDIR el arbol de archivos de una instalacion de Windows · produce la especificacion que tools/dave-gen-wintree.py convierte en dato.

De donde sale cada columna del TSV (la procedencia esta aqui y no en un README: un tamaño sin la instalacion de la que salio no significa nada):
  ruta, tipo, tamaño   lo que el sistema de archivos de esa instalacion dice, tal cual
  atributos            los de NTFS si el montaje los expone (`system.ntfs_attrib_be` de ntfs-3g); si no, una HEURISTICA que esta dicha en la cabecera del TSV
  mtime, ctime         la ultima escritura y la creacion que el volumen informa (ctime = nacimiento si el montaje lo da, y si no, mtime)
  contenido            INFERIDO, no copiado: se lee la cabecera de cada archivo para saber si es un PE (DLL/EXE/GUI/driver, de 32 o 64 bits) y de que
                       subsistema; lo demas es opaco.  NINGUN BYTE DE CONTENIDO sale de la instalacion: lo que daVE sirve al leer es generado.

LO QUE SE CAMINA Y LO QUE NO (y por que)
  · `Windows` (el arbol del sistema), `Program Files*` y `ProgramData` SOLO con lo que trae Microsoft (lista blanca): la instalacion de una persona
    lleva el nombre de lo que instalo, y eso no es de este repositorio.  Lo que se deja afuera se CUENTA en el informe.
  · `Users`: el perfil real NO se camina.  Se arma uno `user` con las carpetas estandar vacias (Desktop, Documents, AppData\Local\Temp...) y los
    `desktop.ini` que Windows pone; `Public` y `Default` si se caminan, porque son del sistema.
  · la raiz del volumen: solo los nombres estandar (lo que el usuario puso ahi no se publica).
  · directorios inmensos que no cambian lo que se ve (`WinSxS`, `DriverStore`, `servicing`...) entran como directorio SIN hijos, con el tope de entradas dicho.

USO
    tools/dave-walk-windows.py /mnt/windows [--out tools/data/wintree.tsv] [--max-entries 30000] [--user <el de la persona Windows>]
"""
import argparse, hashlib, os, struct, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))

# ── politica ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
ROOT_KEEP = {          # nombre (minusculas) -> modo
    "windows": "tree", "program files": "ms", "program files (x86)": "ms", "programdata": "ms", "users": "users",
    "perflogs": "dir", "$recycle.bin": "dir", "recovery": "dir", "system volume information": "dir",
    "pagefile.sys": "file", "swapfile.sys": "file", "hiberfil.sys": "file", "dumpstack.log.tmp": "file", "bootmgr": "file", "bootnxt": "file",
}
# Dentro de Program Files / ProgramData solo esto (lo que trae Microsoft).
MS_KEEP = {"common files", "windows defender", "windows defender advanced threat protection", "windows nt", "internet explorer", "microsoft",
           "windows mail", "windows media player", "windows photo viewer", "windows sidebar", "windowspowershell", "windowsapps", "dotnet",
           "reference assemblies", "msbuild", "modifiablewindowsapps", "windows security", "microsoft update health tools", "uus", "usoshared",
           "usoprivate", "ssh", "regid.1991-06.com.microsoft", "edge", "edgecore"}
# Se incluyen como directorio vacio · su contenido es enorme y no cambia lo que se ve.
STUB_DIRS = {"winsxs", "driverstore", "servicing", "installer", "softwaredistribution", "assembly", "csc", "prefetch", "minidump", "temp",
             "catroot2", "rescache", "diagerrors", "logs", "livekernelreports", "panther", "inbox", "systemapps", "winevt",
             "microsoft.net", "downloaded program files", "syswow64\\driverstore"}
MAX_DEPTH = 3                              # profundidad bajo Windows para lo que no es prioritario
# IDIOMAS · System32 y SysWOW64 tienen un directorio por idioma (≈70, ~850 archivos cada uno: mas que el tope entero del arbol).  Los
# de la PERSONA entran completos (alli estan los .mui que sus programas cargan: es-ES\whoami.exe.mui); los demas, como directorio sin
# hijos (stub, contado).  Medido: con el tope global, solo entraban 34 de los 196 subdirectorios de System32 y ningun idioma.
PERSONA_LANGS = {"es-mx", "es-es", "en-us"}
import re as _re
LANG_DIR = _re.compile(r"^[a-z]{2,3}(-[a-z0-9]{2,4}){1,2}$", _re.I)
BIG_DIRS = {"system32": 7000, "syswow64": 5000}   # topes de archivos directos
DEFAULT_CAP = 1800
SYSTEM_USERS = {"public", "default", "all users", "default user", "desktop.ini"}

PE_SUB = {1: "sys", 2: "gui", 3: "exe", 9: "gui"}



def persona_user():
    """El perfil que se arma es el del usuario de la persona Windows (persona/*.toml con os = "windows"): el mismo nombre que dan
    USERNAME, USERPROFILE y LookupAccountSidW en daVE.  Un solo lugar para el hecho."""
    import glob
    here = os.path.dirname(os.path.abspath(__file__))
    for f in sorted(glob.glob(os.path.join(here, "..", "persona", "*.toml"))):
        kv = dict(_re.findall(r'^(\w+)\s*=\s*"([^"]*)"', open(f, encoding="utf-8").read(), _re.M))
        if kv.get("os") == "windows" and kv.get("user"):
            return kv["user"]
    return "user"

def pe_kind(path):
    try:
        with open(path, "rb") as f:
            h = f.read(0x400)
    except OSError:
        return None
    if len(h) < 0x40 or h[:2] != b"MZ":
        return None
    lf = struct.unpack_from("<I", h, 0x3C)[0]
    if lf + 0x60 > len(h) or h[lf:lf + 4] != b"PE\0\0":
        return None
    machine, nsec, _, _, _, osz, chars = struct.unpack_from("<HHIIIHH", h, lf + 4)
    magic = struct.unpack_from("<H", h, lf + 24)[0]
    sub = struct.unpack_from("<H", h, lf + 24 + 68)[0] if lf + 24 + 70 <= len(h) else 3
    dll = bool(chars & 0x2000)
    is32 = magic == 0x10B or machine == 0x14C
    if dll:
        k = "dll"
    elif sub == 1:
        k = "sys"
    else:
        k = PE_SUB.get(sub, "exe")
    if is32 and k in ("dll", "exe", "gui"):
        k += "32"
    return k


def ntfs_attrs(path):
    try:
        v = os.getxattr(path, "system.ntfs_attrib_be")
        return struct.unpack(">I", v[:4])[0] & ~0x10 & 0xFFFF, True
    except OSError:
        return None, False


def heur_attrs(name, is_dir):
    ln = name.lower()
    a = 0
    if ln in ("desktop.ini", "thumbs.db", "ntuser.dat", "pagefile.sys", "swapfile.sys", "hiberfil.sys", "dumpstack.log.tmp", "bootmgr", "bootnxt") or ln.startswith("$") or ln.startswith("ntuser.dat"):
        a |= 0x6
    if ln in ("programdata", "appdata", "recovery", "system volume information", "default", "$recycle.bin", "perflogs") and not ln == "perflogs":
        a |= 0x2 | (0x4 if ln in ("recovery", "system volume information", "$recycle.bin") else 0)
    if not is_dir and a == 0:
        a = 0x20
    return a


def times(path, st):
    mt = int(st.st_mtime)
    ct = int(getattr(st, "st_birthtime", 0) or 0) or mt
    return mt, min(ct, mt) if ct > mt else ct


# ── LO QUE DELATA A ESTA MAQUINA (y no a «una» maquina con Windows) ────────────────────────────────────────────────────────────
# Aunque este dentro de `Windows` o de las carpetas de Microsoft, hay nombres que son el inventario de la instalacion medida: el
# fabricante del equipo, sus drivers, lo que la persona instalo desde la tienda.  No van al repositorio (son de la persona) ni al
# señuelo (no son de una maquina generica), y uno es peor que un dato personal: VMware deja `Windows\INF\VMware` y
# `Common Files\VMware` — un ARTEFACTO DE MAQUINA VIRTUAL en un arbol que tiene que parecer una maquina real.  Se miden por
# componente de la ruta, sin distinguir mayusculas, y lo que se saca se CUENTA.  Medido en la primera corrida sobre una instalacion
# real: WhatsApp, ProtonPass, Codex, Adobe, Python Manager, once paquetes de Samsung, Intel, VMware.
VENDOR_WORDS = ("vmware", "virtualbox", "vbox", "qemu", "parallels", "hyper-v guest", "samsung", "intel", "realtek", "nvidia",
                "amd", "ati technologies", "qualcomm", "broadcom", "synaptics", "elan", "dolby", "waves", "conexant", "adobe",
                "proton", "openai", "whatsapp", "python", "google", "mozilla", "oracle", "java", "zoom", "discord", "spotify",
                "dropbox", "steam", "epic games", "logitech", "dell", "lenovo", "hewlett", "asus", "acer",
                "docker", "github", "jetbrains", "anaconda", "vmnet", "ubuntu", "debian", "canonical")
# Nombres DE SERIE de Windows que contienen una de esas palabras · sacarlos seria una marca (medido: «.NET Data Provider for
# Oracle» en Windows\INF, que viene en toda instalacion).
INBOX_ALLOW = {".net data provider for oracle", ".net data provider for sqlserver"}
# Los publishers de Microsoft en el nombre de un paquete de la tienda (`Nombre_Version_Arq__PUBLISHERID`).
MS_PUBLISHERS = ("8wekyb3d8bbwe", "cw5n1h2txyewy")


# Archivos que instala el DRIVER del hardware medido (video, camara, telemetria del fabricante) y quedan sueltos en System32 con
# nombres que no son de una palabra de fabricante sola.  Son la huella de ESA notebook, no de «un» Windows.  Los de serie con
# palabras parecidas (mcupdate_GenuineIntel.dll, KBDINTEL.DLL, ThreatIntelligence.dll, intelpep.inf) NO estan aca.
OEM_FILE_PREFIXES = ("ze_intel_", "intel_gfx_", "intelic", "inteldevicemft", "intelcontrollib", "tpg1_intel", "tpg2_intel",
                     "nt service+inteltelemetry")


def foreign(winpath, is_dir=True):
    """El motivo por el que esta ruta delata a la maquina medida, o None.  El fabricante se busca SOLO en directorios: hay
    archivos de serie con esos nombres en todo Windows (intelppm.sys, amdppm.sys, msi.dll, wsl.exe) y sacarlos seria otra marca."""
    low = winpath.lower()
    parts = low.split("\\")
    if not is_dir and parts[-1].startswith(OEM_FILE_PREFIXES):
        return "fabricante o software de la maquina medida|archivos del driver de la maquina"
    if "windowsapps" in parts:
        i = parts.index("windowsapps")
        if i + 1 < len(parts) and "__" in parts[i + 1]:
            if parts[i + 1].rsplit("__", 1)[-1] not in MS_PUBLISHERS:
                return "WindowsApps: paquetes que no son de Microsoft"
    # Un acceso directo NOMBRA un producto instalado (Users\Public\Desktop\Proton VPN.lnk) · su nombre si se mira.
    # …y los nombres de archivo que NOMBRAN software instalado: las tareas programadas (System32\Tasks\Adobe Acrobat Update Task) y
    # los drivers (drivers\SamsungEventController.sys).  Medido al completar el arbol: los tres aparecieron por ahi.
    shortcut = (not is_dir) and (low.endswith(".lnk") or low.endswith(".url") or
                                 (len(parts) > 1 and parts[-2] in ("tasks", "drivers")))
    for comp in (parts[1:] if (is_dir or shortcut) else parts[1:-1]):
        if comp in INBOX_ALLOW:
            continue
        for w in VENDOR_WORDS:
            if (comp == w or comp.startswith(w + " ") or comp.startswith(w + ".") or comp.startswith(w + "_")
                    or comp.startswith(w + "-") or comp.endswith(" " + w) or (w in comp and len(w) >= 5)):
                return "fabricante o software de la maquina medida|%s" % w
    return None


class Walker:
    def __init__(self, root, user, cap):
        self.root, self.user, self.cap = root, user, cap
        self.rows, self.excluded, self.stub, self.trunc = [], {}, [], []
        self.samples = {}
        self.xattr_ok = 0
        self.xattr_miss = 0
        self.newest = 0

    def full(self):
        return len(self.rows) >= self.cap

    def excl(self, why, n=1, sample=None):
        # «motivo|detalle»: en el TSV va solo el motivo (la palabra ya seria inventario de la maquina medida); el detalle, en consola
        self.detail = getattr(self, "detail", {})
        if "|" in why:
            gen, det = why.split("|", 1)
            self.detail[gen + " (" + det + ")"] = self.detail.get(gen + " (" + det + ")", 0) + n
            why = gen
        self.excluded[why] = self.excluded.get(why, 0) + n
        if sample:
            self.samples.setdefault(why, [])
            if len(self.samples[why]) < 6: self.samples[why].append(sample)

    def add(self, winpath, abspath, is_dir, force_attrs=None, kind=None):
        try:
            st = os.lstat(abspath)
        except OSError:
            return None
        mt, ct = times(abspath, st)
        self.newest = max(self.newest, mt, ct)
        a, ok = ntfs_attrs(abspath)
        if a is None:
            a = heur_attrs(os.path.basename(abspath), is_dir) if force_attrs is None else force_attrs
            self.xattr_miss += 1
        else:
            self.xattr_ok += 1
        size = 0 if is_dir else st.st_size
        if is_dir:
            self.rows.append((winpath, "d", 0, a & ~0x20 if is_dir else a, mt, ct, "zero"))
        else:
            k = kind or ("zero" if size == 0 else (("pe:" + pe_kind(abspath)) if pe_kind(abspath) else "rand"))
            self.rows.append((winpath, "f", size, a, mt, ct, k))
        return st

    def listdir(self, d):
        try:
            return sorted(os.listdir(d), key=lambda n: n.upper())
        except OSError:
            return []

    # modo `tree`: el arbol del sistema
    def tree(self, abs_dir, win_dir, depth):
        names = self.listdir(abs_dir)
        base = os.path.basename(abs_dir).lower()
        capn = BIG_DIRS.get(base, DEFAULT_CAP)
        files = [n for n in names if not os.path.isdir(os.path.join(abs_dir, n)) or os.path.islink(os.path.join(abs_dir, n))]
        dirs = [n for n in names if n not in files]
        if len(files) > capn:
            self.trunc.append((win_dir, len(files), capn))
            self.excl("archivos de %s por encima del tope" % win_dir, len(files) - capn)
            files = files[:capn]
        for n in files:
            if self.full():
                self.excl("tope global de entradas"); return
            why = foreign(win_dir + "\\" + n, False)
            if why:
                self.excl(why, 1, win_dir + "\\" + n); continue
            self.add(win_dir + "\\" + n, os.path.join(abs_dir, n), False)
        for n in dirs:
            if self.full():
                self.excl("tope global de entradas"); return
            ap, wp = os.path.join(abs_dir, n), win_dir + "\\" + n
            why = foreign(wp, True)
            if why:
                self.excl(why, 1 + len(self.listdir(ap)), wp); continue
            self.add(wp, ap, True)
            rel = wp[len("C:\\Windows\\"):].lower() if wp.lower().startswith("c:\\windows\\") else wp.lower()
            if base in ("system32", "syswow64") and LANG_DIR.match(n) and n.lower() not in PERSONA_LANGS:
                self.stub.append(wp)
                self.excl("idiomas que no son los de la persona (stub)", len(self.listdir(ap)))
                continue
            if n.lower() in STUB_DIRS or rel in STUB_DIRS:
                self.stub.append(wp)
                self.excl("contenido de directorios enormes (stub)", len(self.listdir(ap)))
                continue
            if depth + 1 > MAX_DEPTH and base not in ("system32", "syswow64"):
                self.excl("mas hondo que %d niveles" % MAX_DEPTH, len(self.listdir(ap)))
                continue
            self.tree(ap, wp, depth + 1)

    # modo `ms`: solo lo de Microsoft
    def ms(self, abs_dir, win_dir, depth, top=True):
        for n in self.listdir(abs_dir):
            ap, wp = os.path.join(abs_dir, n), win_dir + "\\" + n
            isd = os.path.isdir(ap) and not os.path.islink(ap)
            if top and n.lower() not in MS_KEEP:
                self.excl("%s: lo que no es de Microsoft" % win_dir)
                continue
            why = foreign(wp, isd)
            if why:
                self.excl(why, 1, wp); continue
            if self.full():
                self.excl("tope global de entradas"); return
            self.add(wp, ap, isd)
            if isd and depth < 3:
                self.ms(ap, wp, depth + 1, top=False)

    def users(self, abs_dir, win_dir):
        entries = self.listdir(abs_dir)
        real = [n for n in entries if n.lower() not in SYSTEM_USERS and os.path.isdir(os.path.join(abs_dir, n))]
        self.excl("perfiles de usuario reales (no se caminan)", len(real))
        for n in entries:
            ap, wp = os.path.join(abs_dir, n), win_dir + "\\" + n
            if n.lower() in ("public", "default") and os.path.isdir(ap):
                self.add(wp, ap, True)
                self.tree(ap, wp, 1)
            elif n.lower() == "desktop.ini":
                self.add(wp, ap, False)
        # el perfil de `user` · carpetas estandar vacias, y los desktop.ini que Windows pone en ellas
        prof = win_dir + "\\" + self.user
        ref = os.path.join(abs_dir, real[0]) if real else None
        mt = ct = 0
        if ref:
            st = os.lstat(ref); mt, ct = times(ref, st)
        mt = mt or int(time.time()); ct = ct or mt
        std = ["", "Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "Favorites", "Links", "Contacts", "Searches", "Saved Games",
               "AppData", "AppData\\Local", "AppData\\Local\\Temp", "AppData\\Local\\Microsoft", "AppData\\Local\\Microsoft\\Windows",
               "AppData\\Local\\Packages", "AppData\\LocalLow", "AppData\\Roaming", "AppData\\Roaming\\Microsoft", "AppData\\Roaming\\Microsoft\\Windows",
               "AppData\\Roaming\\Microsoft\\Windows\\Recent", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"]
        for sub in std:
            p = prof + ("\\" + sub if sub else "")
            hidden = 0x2 if sub == "AppData" else 0
            self.rows.append((p, "d", 0, hidden, mt, ct, "zero"))
        for sub in ("Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos"):
            self.rows.append((prof + "\\" + sub + "\\desktop.ini", "f", 282 if sub != "Documents" else 402, 0x6, mt, ct, "zero"))
        self.rows.append((prof + "\\NTUSER.DAT", "f", 3 * 1048576, 0x6, mt, ct, "rand"))
        self.rows.append((prof + "\\NTUSER.DAT.LOG1", "f", 262144, 0x6, mt, ct, "rand"))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--out", default=os.path.join(HERE, "data", "wintree.tsv"))
    ap.add_argument("--max-entries", type=int, default=30000)
    ap.add_argument("--user", default=persona_user())
    a = ap.parse_args()
    root = a.root.rstrip("/")
    if not os.path.isdir(os.path.join(root, "Windows")) and not os.path.isdir(os.path.join(root, "windows")):
        sys.exit("%s no parece un volumen de Windows (no hay `Windows`)" % root)
    w = Walker(root, a.user, a.max_entries)
    by_lower = {n.lower(): n for n in os.listdir(root)}
    skipped_root = []
    for n in sorted(os.listdir(root), key=str.upper):
        mode = ROOT_KEEP.get(n.lower())
        ap_, wp = os.path.join(root, n), "C:\\" + n
        if mode is None:
            skipped_root.append(n)
            continue
        isd = os.path.isdir(ap_) and not os.path.islink(ap_)
        w.add(wp, ap_, isd)
        if mode == "tree": w.tree(ap_, wp, 1)
        elif mode == "ms": w.ms(ap_, wp, 1)
        elif mode == "users": w.users(ap_, wp)
    # procedencia
    ntdll = None
    for cand in ("Windows/System32/ntdll.dll", "windows/system32/ntdll.dll"):
        p = os.path.join(root, cand)
        if os.path.exists(p):
            with open(p, "rb") as f:
                b = f.read()
            ntdll = (hashlib.sha256(b).hexdigest(), len(b))
    pe_n = sum(1 for r in w.rows if r[6].startswith("pe:"))
    hdr = ["# MEDIDO por tools/dave-walk-windows.py · NO se edita a mano (se regenera).",
           "# origen       : %s" % a.root,
           "# ntdll.dll    : %s" % (("%s · %d bytes" % ntdll) if ntdll else "(no encontrado)"),
           "# entradas     : %d (%d directorios, %d archivos, %d imagenes PE)" % (len(w.rows), sum(1 for r in w.rows if r[1] == "d"), sum(1 for r in w.rows if r[1] == "f"), pe_n),
           "# atributos    : %d de NTFS (system.ntfs_attrib_be) · %d por heuristica (el montaje no los expone)" % (w.xattr_ok, w.xattr_miss),
           "# lo mas nuevo  : %d (segundos desde 1970) · el reloj de la caja tiene que ser POSTERIOR" % w.newest,
           "# dejado afuera : " + "; ".join("%s=%d" % (k, v) for k, v in sorted(w.excluded.items())),
           "# raiz omitida  : %d nombres de la raiz del volumen que no son estandar (no se publican)" % len(skipped_root),
           "# directorios sin hijos (stub): %d" % len(w.stub),
           "# ruta<TAB>tipo<TAB>tamaño<TAB>atributos<TAB>mtime<TAB>ctime<TAB>contenido"]
    with open(a.out, "w") as f:
        f.write("\n".join(hdr) + "\n")
        for r in w.rows:
            f.write("\t".join(str(x) for x in (r[0], r[1], r[2], "0x%X" % r[3], r[4], r[5], r[6])) + "\n")
    print("OK · %s · %d entradas · %d PE · atributos NTFS %d/heuristica %d · afuera %d · stub %d · mas nuevo %s" %
          (a.out, len(w.rows), pe_n, w.xattr_ok, w.xattr_miss, sum(w.excluded.values()), len(w.stub), time.strftime("%Y-%m-%d", time.gmtime(w.newest))))
    for k, v in sorted(w.excluded.items(), key=lambda kv: -kv[1])[:10]:
        print("   afuera: %-70s %d" % (k, v))
        for x in w.samples.get(k, []): print("            p.ej. %s" % x)
    for k, v in sorted(getattr(w, "detail", {}).items(), key=lambda kv: -kv[1]):
        print("   detalle (solo en consola): %-56s %d" % (k, v))
    for p, n, c in w.trunc:
        print("   TRUNCADO: %s tenia %d archivos, tope %d" % (p, n, c))


if __name__ == "__main__":
    main()
