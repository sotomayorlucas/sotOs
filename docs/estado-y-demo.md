# sotOs · estado, qué falta, y cómo correrlo interactivo

Última actualización: sesión del 2026 (frente NT/daVE al día, 37 stubs de syscall; kernel: sotKernel).

Este documento responde tres preguntas de una:

1. **Qué corre hoy** (Windows por daVE, Linux por lucAs) y **dónde**.
2. **Qué falta y por qué**.
3. **Cómo verlo** interactivamente, incluida la demo de **visión atacante vs. visión defensor**.

---

## 0 · El mapa de una frase

- **sotOs** es un host de engaño sobre **sotKernel** (microkernel propio, de ≤ 10 000 líneas de núcleo; verificación por módulo y con nivel, ver `sotkernel/docs/tcb-budget.md`). Cada
  programa corre en un **sotBox** (arena aislada con 3 *tiers*), y el host
  puede moverlo de tier sin que el programa lo note.
- **Linux** corre software **real sin modificar** (busybox, CPython 3.12, DOOM,
  OpenSSL, GNU coreutils, systemd/curl/rpm/tar) dentro de **4 personas**
  (Alpine/Debian/Fedora/openSUSE) indistinguibles de cajas de producción.
- **Windows** corre por **daVE** (la capa de ABI NT que corre como una caja de
  ABI NT dentro de un sotBox): PE32+/PE32/WoW64/.NET/Mach-O + la suite de
  conformidad ntdll de Wine como oráculo.
- Todo arranca en **QEMU/KVM** (`-enable-kvm`); los binarios Windows corren
  *sin Wine debajo* — es daVE quien implementa ntdll/win32k.

---

## 1 · Qué corre y dónde

### 1.1 Linux (frente lucAs)

Corre **real, sin modificar**, y con **0 ENOSYS** en la batería de 68 usos por
persona. Binarios traídos de los repos oficiales con procedencia.

| Qué | Dónde / cómo |
|---|---|
| `busybox sh` (interactivo) | shell miel en consola, y **por SSH** (RFC 4254 canal + pty) |
| CPython 3.12 | consola del operador (`python "…"`) y shell miel del atacante (Tier-2) |
| DOOM | `doomgeneric` headless + **Chocolate Doom 3.1.1** (SDL2 + virtio-gpu, jugable) |
| TCC | compila y enlaza C contra el sysroot musl, *dentro* del OS |
| OpenSSL real | `libcrypto.so.3` dinámico (4.5 MB) por mmap perezoso |
| GNU coreutils / grep / sed / gawk | Tier-0, no busybox |
| glibc (estático y dinámico) | `ld-linux-x86-64.so.2` real carga PIE |
| `curl`, `systemctl`, `openssl`, `rpm`, `tar`, `ls` | en las 4 personas, binarios de repo |
| GTK3 / SDL2 / Wayland | `gtk3-demo` y doomwl sobre compositor honesto (`wl_shm`) |
| git (musl-dynamic real) | `init → commit → log` dentro del guest |

Superficie de red: **SSH-2.0** completo, **HTTP**, **TLS 1.2/1.3** con JA3S/JA4S
**byte-exacto a `nginx:alpine`** (`1af33e16`).

### 1.2 Windows (frente daVE) — la batería `dave`, todos PASS

El comando `dave` en la consola del operador corre esta batería fija, en orden
(~1 min 30 s de reloj de pared, porque las aserciones que pasan no imprimen):

1. `hello_syscall.exe` — Hito 1a · PE32+ x64, `syscall` crudo → `NtWriteFile`.
2. `wow32.exe` + `wow32i.exe` — Hito 7 · PE32 de 32 bits, WoW64, `int 0x2E`, TEB/PEB32.
3. `whoami.exe` — **binario real de Windows 11**, sin tocar (carga y registra qué pide).
4. `dotnet64.exe` / `InstallUtil.exe` — Hito 8 · metadatos .NET, IL decoder/evaluator, token resolution.
5. `hello.macho` — Hito 9 · Mach-O reconocido, rechazo deliberado con motivo.
6. `antivm.exe` ×3 — Hito 5 · la misma muestra evasiva bajo **3 realidades** (verdad / limpia / honey).
7. `ransom.exe` ×2 — el criterio global (cifrado + grafo de procedencia + deception auditada).
8. La **suite de conformidad ntdll de Wine** (14 archivos): `sync virtual info reg om file
   error large_int string rtlstr path env time directory`. Miles de aserciones, casi todas
   llegan al resumen (`error.c` con **0 fallos**, `large_int` con 5).
9. `gui.exe` (Hito 6 · ventana win32k), `seh.exe` (sobrevive a su propio `int3`),
   `inject.exe` (hilo + APC fuera de módulo), `recon_dave.exe`, `banner.exe`.

Cobertura NT: **140 syscalls implementadas, 37 stub** (de 177).

---

## 2 · Qué falta y por qué

### 2.1 Windows / daVE

**37 syscalls Nt\* sin handler**, en tres causas:

1. **Depuración de procesos** — `NtDebugActiveProcess`, `NtRemoveProcessDebug`,
   `NtWaitForDebugEvent`, `NtGetContextThread`/`NtSetContextThread`/`NtGetNextThread`.
   Es la superficie de un depurador, y daVE **deliberadamente no es uno** (decir
   "sí" falsificaría la detección anti-debug que el Hito 5 mide).
2. **Kernel pesado / almacenamiento** — `NtLoadKeyEx`, `NtDuplicateObject` (cross-proceso
   real), `NtPowerInformation`, `NtDeviceIoControlFile`, `NtFsControlFile`,
   `NtSetSystemInformation`, `NtQueryVolumeInformationFile`. Son "hacer cosas que
   no existen en esta caja" (hibernación, volumen físico, E/S de dispositivo).
3. **Finas pero no bloqueantes** — `NtLockFile`/`NtUnlockFile`, `NtQueryEaFile`,
   `NtNotifyChangeKey`, `NtSetIoCompletionEx`, `NtSetTimer`/`NtQueryTimer`/`NtCancelTimer`,
   `NtAlertThread`, `NtSignalAndWaitForSingleObject`. Semántica NT sutil que ningún
   binario de los que corren hoy pide; quedan como stub **honesto** (NOT_IMPLEMENTED + contado).

**`virtual.c` (91 fallos)** se descompone en: ~24 `todo_wine` (marcados *en el propio
oráculo* como "se sabe que falla en Wine"), ~34 `version.dll`/`kernel32.dll` (el test
abre esas DLLs para mapearlas `SEC_IMAGE`, y **daVE solo tiene ntdll** — sembrar un
`kernel32.dll` falso sería mentir, lo documenta el gate), ~8 coalesce de placeholders,
y ~25 misc (`AT_ROUND_TO_PAGE`, XState, detalles de `SEC_IMAGE`).

**Resumen Windows**: todo lo que es genuinamente "un stub o una validación faltante"
ya está implementado. Lo que queda es (a) elegido, (b) esperado por el oráculo, o
(c) semántica NT de borde.

### 2.2 Linux / lucAs (medido con binarios reales)

Del `docs/linux-boxes-status.md`:

- **`ss -tln` falla**: `Cannot open netlink socket` — falta **AF_NETLINK**. El binario
  real pide superficie que no se modela; falla *como debe*, con errno plausible.
- **`rpm -qa`** (Fedora) pide `/usr/lib/rpm/rpmrc` + su base de datos; no está empaquetado.
- **`python3` en Fedora** arranca pero su salida va a otra sotbox y no vuelve a la terminal.
- *(El `crontab -l` que mataba la sesión en Alpine ya se arregló en esta sesión.)*

---

## 3 · Cómo correrlo interactivamente

### 3.1 Prerequisitos (una vez)

```sh
just build          # o: just build-lean  (el default rápido)
just doctor         # toolchain · /dev/kvm · filesystem
```

Para los paneles múltiples hacen falta `tmux` y `socat` (`apt install tmux socat`).
Para la ventana GTK hace falta display (X11/Wayland) y `/dev/kvm`.

### 3.2 Una sola ventana (lo más simple)

```sh
just run-interactive
```

Abre una ventana GTK (1280×800) con la máquina. **`F12`** alterna entre la
**consola del operador** (el plano de la verdad) y el **shell canary** (lo que ve
el atacante).

**Cómo se lanzan los binarios (mecanismo, no un shell unificado):**

- **Windows `.exe`**: `dave <nombre.exe>` corre UN `.exe` suelto por nombre;
  `dave` solo corre la batería fija; `dave list` lista los `.exe`/`.macho`
  disponibles. La salida va al firehose (panel 3 en `run-4pane`). Ver
  `docs/shells-y-binarios.md`.
- **Linux**: corre dentro del guest, por DOS shells:
  - el **busybox del atacante** (Tier-2 canary), vía SSH o `bbsh`/`shell` — ahí
    tipeás `ls`, `cat`, `ps`, `curl`, `openssl`, `rpm`, `python3`… reales;
  - la **consola del operador**, con comandos fijos que cada uno dispara un
    binario concreto (`python "…"`, `doom`, `gnu`, `gtk3-demo`, `tcc`, `run <elf>`),
    y `linux-bins` para listar los binarios Linux del binstore.

En la consola del operador:

```
sotos:/> persona                  # catálogo + política vigente
sotos:/> dave                     # la batería Windows/daVE completa (ver §1.2)
sotos:/> gnu                      # GNU coreutils/grep/sed reales, no busybox
sotos:/> doom                     # Chocolate Doom jugable en la ventana
sotos:/> python "print(2+2)"      # CPython 3.12 real
sotos:/> gtk3-demo                # GTK3 real sobre Wayland honesto
sotos:/> tcc /tmp/foo.c           # compila y corre C freestanding
sotos:/> run /tmp/<elf>           # carga+ejecuta un ELF suelto desde sotfs
sotos:/> bbsh                     # tirarte al busybox del atacante (Tier-2)
sotos:/> shell --trusted          # busybox Tier-0e con egress REAL
sotos:/> sotctl sessions          # quién está adentro y con qué persona
sotos:/> list                     # lista de sotBoxes (la verdad, no /proc)
sotos:/> anomaly-log              # anillo de eventos de seguridad
sotos:/> sottrace graph           # grafo de procedencia (proceso→archivo)
sotos:/> watch                    # monitor de deception en vivo
```

### 3.3 Tres/cuatro paneles (atacante + defensor + traza a la vez)

```sh
just run-3pane     # operador (izq) + atacante SSH (arriba der) + sottrace (abajo der)
just run-4pane     # igual, pero con la consola del operador LIMPIA (orch en su propio UART)
```

Dentro de tmux: `Ctrl-b o` cambia de panel, `Ctrl-b z` agranda, y en el panel del
operador `Ctrl-a x` apaga QEMU.

### 3.4 El panel del atacante, a mano

```sh
ssh -p 18022 -o StrictHostKeyChecking=no root@localhost
```

Cualquier usuario/contraseña: **el tercer intento entra** (parece bruteforce
exitoso, `auth_fails >= 2` en `src/net-synth/ssh_transport.c`). Adentro sos un
atacante en un prod box. Tipeá lo que haría alguien de verdad:

```sh
id; uname -a; cat /etc/os-release          # dónde caí
ps aux; top -bn1; free -m; df -h           # qué corre
cat /etc/passwd; ls -la /home/*            # a quién tengo
ip addr; mount; crontab -l                 # cómo salgo
rpm -qa | head   # o dpkg -l               # qué hay instalado
cat /home/*/.ssh/id_rsa                    # el cebo · DEJA RASTRO
echo BACKDOOR >> /root/.ssh/authorized_keys  # persistencia · contenida
```

### 3.5 La demo autoverificada (arsenal)

```sh
just demo-auto            # ~5 min · perfil safe · VERIFICADO
just demo-auto short      # solo acto 1 · ~3 min
just demo-live            # apuntador: avanzás con ENTER, teclea por vos
just demo-live-cue        # te dice qué decir, tecleás vos en la ventana
just demo-ssh             # demo SSH standalone (deception narrada)
```

`demo-auto` narra en la terminal mientras la ventana muestra lo que ve el público,
y cierra con **PASS / INCOMPLETE / FAIL** (cada beat obligatorio verificado por su
marcador en el serial). Para dejarla en bucle: `just demo-auto short --loop 0`.

### 3.6 El lado Windows, aislado

```sh
bash tools/dave-gate.sh     # el gate del oráculo (900 s) · Hitos + suite Wine + criterio global
```

O interactivo: `just run-interactive` → `F12` → `dave` → mirás correr la batería entera.

---

## 4 · La demo de visión atacante vs. visión defensor

La forma completa es `just run-4pane` (o `run-3pane`): **cuatro paneles** que son
exactamente las dos mitades de la historia.

| Panel | Quién | Qué muestra |
|---|---|---|
| 0 | **Defensor** (operador) | la consola `sotos:/>` — el plano de la verdad |
| 1 | **Atacante** | `ssh` a la caja, el prod box que *cree* haber roto |
| 2 | sottrace (COM2) | la traza de auditoría en vivo, fuera del espacio del atacante |
| 3 | orch (COM3) | el firehose de diagnóstico (solo `run-4pane`) |

### El guion (acto 1 — el engaño contenido)

1. **Elegí la identidad** (panel defensor, antes de que entre nadie):

   ```
   sotos:/> persona fedora
   ```

2. **Entrá como atacante** (panel 1): `ssh -p 18022 root@localhost`, tercer intento.

3. **El atacante reconoce y toca el cebo** (panel 1):

   ```sh
   cat /etc/passwd                          # ve las credenciales canary
   cat /home/*/.ssh/id_rsa                  # lee el cebo
   echo BACKDOOR >> /root/.ssh/authorized_keys   # intenta persistir
   ```

   El atacante ve un Fedora plausible: `uname -a`, `/etc/os-release`, `ps`, `mount`
   — todo coherente, **cero tells**.

4. **El defensor mira desde atrás, en vivo** (panel 0, `F12` si estás en ventana):

   ```
   sotos:/> sotctl sessions    # quién está adentro · fedora-42
   sotos:/> list               # la lista de procesos VERDADERA (no /proc)
   sotos:/> sotctl canary list # qué cebos tocó
   sotos:/> anomaly-log        # la escritura contenida, anotada al instante
   sotos:/> sottrace graph     # sus lecturas/escrituras como grafo de procedencia
   ```

   **La diferencia que hay que ver**: `sotctl process` lee el plano de la verdad,
   no el `/proc` que el atacante ve. **No coinciden.** Esa es toda la idea.

5. **El defensor interviene sin que se note** (panel 0):

   ```
   sotos:/> sotctl promote <pid>      # subirle el tier
   sotos:/> sotctl quarantine <pid>   # contención máxima
   sotos:/> sotctl reap <sesion>      # soltar su overlay
   ```

### La narrativa, en dos líneas por lado

- **Atacante**: "Estoy en un Fedora real, con credenciales, y escribo mi persistencia."
- **Defensor**: "Estás en un sotBox Tier-2; tu `passwd` es un canary, tu escritura
  se descartó, y todo quedó en el grafo — ni siquiera `ptrace` te dice que te miran."

### La versión Windows de la misma historia (acto 4)

Dentro de la consola del operador, `dave` muestra la analogía Windows:

- `antivm.exe` **sin política** → la caja dice la VERDAD (1 núcleo) y la muestra **evade**.
- `antivm.exe` **política limpia** → la caja miente y la muestra **detona el payload**.
- `antivm.exe` **honey** → vuelve a evadir; la rama es observable.
- `ransom.exe` → sin política detecta el sandbox y **no cifra**; con política limpia
  cifra 4 documentos y el **grafo detecta el patrón** (lectura-y-sobreescritura).

La batería completa corre en ~1 min 30 s (`dave-serial.log` junto al footage para
pausar y narrar sobre cada cabecera `══ … ══`).

---

## 5 · Referencias

- `docs/jugar-una-sesion.md` — la sesión 3 paneles, paso a paso.
- `docs/operations/arsenal-demo.md` — las dos formas de dar la demo (auto / live).
- `docs/operations/arsenal-video-script-en.md` — el guion narrado, acto por acto.
- `docs/v1.0-compatibility-matrix.md` — protocolos + workloads soportados.
- `docs/linux-boxes-status.md` — las 4 personas y lo que les falta, medido.
- `docs/dave-oracle.md` — el oráculo Wine y su cadena de compilación.
- `tools/dave-gate.sh` — el gate del oráculo NT (Hitos + suite + criterio global).
