# sotOs · shells y binarios · el mapa

Última actualización: sesión del 2026 (con `dave <nombre.exe>` / `dave list` / `linux-bins`).

Este documento responde las dos preguntas que más confunden cuando uno entra al
árbol por primera vez:

1. **¿Qué shells hay y para qué son?**
2. **¿Dónde vive cada binario, y cómo se corre desde cada shell?**

La regla de oro, en una línea: **todo binario vive en el `binstore` (una región
del `sotfs.img`), y lo que cambia es *cómo se llega a él* según el shell en el
que estés.** Windows (`.exe`/`.macho`) se corre desde la consola del operador
con `dave`; Linux se corre desde el busybox del atacante o desde los comandos
fijos del operador.

---

## 1 · Las dos shells

| | Consola del operador | Shell del atacante |
|---|---|---|
| prompt | `sotos:/>` | el prompt de la persona (`root@host:~#` …) |
| qué es | **sotShell**, proceso guest en COM1 | **busybox `sh -i`** real, Tier-2 (canary) |
| cómo se entra | `F12` (o arranque con UART auxiliar) | `ssh -p 18022 root@localhost` · o `bbsh`/`shell` en el operador |
| qué ve | el **plano de la verdad** (`sotctl`, `list`, `anomaly-log`, `sottrace`) | una caja que *cree* haber roto (`/etc/passwd` canary, etc.) |
| cómo corre binarios | comandos **fijos** + fall-through a `busybox sh -c` | busybox + **intercepción de `execve`** |

**Una imagen**: el atacante está *dentro* del busybox; el operador está *detrás*,
mirando desde `sotos:/>`. Son dos ventanas a la misma caja, con binarios
distintos al alcance.

---

## 2 · Dónde vive cada binario

Hay **un solo almacén real** (`binstore`, región `[28 MiB, 116 MiB)` de
`sotfs.img`) y **tres fuentes auxiliares**. La convención de nombres es la que
hace evidente de qué tipo es cada cosa:

| Sufijo / prefijo | Qué es | Quién lo corre | Ejemplos |
|---|---|---|---|
| `.exe` | binario Windows (PE) | operador · `dave <nombre>` | `hello_syscall.exe`, `whoami.exe`, `antivm.exe`, `ntdll_*.exe` |
| `.macho` | binario macOS (Mach-O) | operador · `dave <nombre>` | `hello.macho` (se reconoce y se rechaza) |
| `.bin` / `.static` | binario Linux que se *spawnea* como sotbox | operador (comando fijo) o `run /tmp/<elf>` | `chocodoom.bin`, `python3.12-static`, `tcc.bin`, `gvisor-syscalls.bin` |
| `<distro>-<nombre>` | coreutil REAL de una persona | atacante, por `execve` | `fedora-curl`, `debian-ls`, `suse-ss`, `fedora-rpm` |
| nombre plano | binario Linux del binstore | operador (comando fijo) y atacante | `git`, `busybox`, `dnsprobe`, `glibc-probe` |

Las otras tres fuentes:

- **`rwbinstore`** — copia *escribible* que sombrea al binstore (lo que deja un
  `apk add`/`dpkg -x`). Es el binario "instalado por el atacante" y gana.
- **sysroot / VFS fusionado** — la vista de archivos que el atacante ve:
  `/etc`/`/bin` sintéticos + `/usr`/`/lib` reales de Alpine + `/tmp` escribible.
- **CPIO** — fallback viejo de algunos binarios del arranque.

Los **fixtures de persona** (`src/test/personas/*.manifest`) son binarios REALES
importados de cada distro (`tools/persona-import.sh`); el manifiesto no viaja en
la imagen (sería el tell más caro de todos), solo da procedencia.

---

## 3 · El inventario vivo

Para no tener que saberse los nombres, hay dos comandos (en la consola del
operador):

```sh
dave list     # los .exe/.macho que podés correr con `dave <nombre>`
linux-bins    # los binarios Linux del binstore (coreutils por persona con prefijo <distro>-)
```

Ambos enumeran el `binstore` en vivo (`binstore_list_names`), así que **no se
desincronizan** de lo que de verdad está empaquetado. La salida sale por el
**firehose** (el serial de orch), no por la consola del operador: en
`just run-4pane` es el panel 3; en `just run-interactive` va intercalado.

---

## 4 · Correr un binario, de cada tipo

| Querés correr | Comando | Dónde |
|---|---|---|
| un `.exe` suelto | `dave hello_syscall.exe` | consola del operador |
| la batería Windows entera | `dave` | consola del operador |
| un ELF Linux suelto | `run /tmp/<elf>` | consola del operador |
| `ls`/`cat`/`ps`/`curl`/`openssl`/`rpm`… | tipealos a secas | shell del atacante (busybox) |
| Python / DOOM / GTK3 / GNU | `python "…"` / `doom` / `gtk3-demo` / `gnu` | consola del operador |
| C freestanding | `tcc /tmp/x.c` | consola del operador |

---

## 5 · El orden de resolución del `execve` (shell del atacante)

`src/orch/execve.c` `resolve_path`, de mayor a menor prioridad:

1. **applet busybox** (si la persona es `musl`).
2. **VFS upper** — un binario que la propia sesión escribió (p. ej. un `apk add`).
3. **`<os_id>-<nombre>`** — el coreutil real de ESA persona.
4. **`debian-<nombre>`** — fallback solo si la persona es `glibc`.
5. **applet busybox** (fallback).
6. **VFS upper** (fallback final).

La idea: un `ls --version` en Fedora dice "GNU coreutils 9.6" (no "BusyBox"),
porque el `fedora-ls` gana por el paso 3.

---

## 6 · Agregar un binario nuevo (receta)

- **Windows (`.exe`/`.macho`)**: poné el archivo en `src/test/dave-pe/` (o
  `dave-mach/`, `dave-clr/`), agregá la variable `SOTFS_DAVE_*` en
  `src/CMakeLists.txt`, y corré `just build`. Ya queda disponible en `dave list`
  y `dave <nombre>`.
- **Linux spawn (comando fijo del operador)**: binario en `src/test/sotOs-*/`,
  variable en `src/CMakeLists.txt`, y un `cmd_*` + su `case` en
  `src/sotshell/main.c`.
- **Coreutil por persona**: `tools/persona-import.sh <distro> <comando>:<paquete> …`
  y agregar el nombre a la lista `cu[]` de `src/orch/execve.c` (ver
  `docs/agregar-una-distro.md`).

---

## 7 · Dónde está el código (para navegar)

- `include/sotfs/binstore.h` + `src/lucas/backends_binstore.c` — el almacén + `binstore_list_names`.
- `scripts/build-binstore.sh` — el empaquetador (nombre = basename, NUL-padded a 64).
- `src/orch/main.c` — `dave_run`, `orch_handle_dave`, `orch_handle_dave_run/_list/_linux_bins`, y los dos puntos de despacho (`listen_ep` y `shell_ep`).
- `src/sotshell/main.c` — `cmd_dave`, `cmd_dave_run`, `cmd_dave_list`, `cmd_linux_bins`, y el dispatch.
- `src/orch/execve.c` — `resolve_path` (el orden de §5).
- `include/orch/proto.h` — `ORCH_OP_DAVE_RUN`(73), `ORCH_OP_DAVE_LIST`(74), `ORCH_OP_LINUX_BINS`(75).
