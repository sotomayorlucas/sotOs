# Las cajas Linux · estado medido

Tres personas —Alpine (apk/musl), Debian (apt/glibc) y Fedora (dnf/rpm/glibc)—
elegibles desde la consola del operador con `persona <nombre>`.

Reproducir cualquiera: `persona fedora` en la sotshell, o
`ORCH_PERSONA_PIN_DEFAULT` en `src/orch/main.c` para cambiar el despliegue.
El portin acepta la persona esperada como argumento:
`tools/persona-coherence-gate.sh fedora`.

## Marcador

    tools/persona-coherence-gate.sh alpine         →  PASS · 0 tells
    tools/persona-coherence-gate.sh debian         →  PASS · 0 tells
    tools/persona-coherence-gate.sh fedora         →  PASS · 0 tells
    tools/persona-coherence-gate.sh opensuse-leap  →  PASS · 0 tells

| | alpine | debian | fedora | opensuse |
|---|---|---|---|---|
| distro | Alpine 3.20.10 | Debian 13 trixie | Fedora 42 Server | Leap 15.6 |
| kernel | 6.6.30-0-lts | 6.12.43+deb13 | 6.19.14-108.fc42 | 6.4.0-150600.23.103 |
| libc / gestor | musl / apk | glibc / apt | glibc / dnf+rpm | glibc / zypper+rpm |
| userland | busybox | GNU coreutils | GNU coreutils | GNU coreutils |
| host | prod-db-01 | debian-app-01 | rhel-web-01 | suse-ci-01 |
| prompt | `\h:\w\$` | `\u@\h:\w\$` | `[\u@\h \W]\$` | `\u@\h:\w>` |

Cada una cuenta UNA historia: identidad de kernel coherente por las seis
puertas, su archivo de version sin los de las otras familias, su libc, su gestor
contestando su version y los ajenos ocultos, su userland, su `$SHELL`, su prompt
de fabrica y cero comandos que crashean.

Entre las cuatro quedan cubiertos los cuatro gestores de paquetes y las dos
libc con las que se construye practicamente todo Linux — y con Fedora y
openSUSE, las dos ramas del mundo rpm.

Para agregar otra: **docs/agregar-una-distro.md**.

## Lo que falta · medido con la bateria de 68 usos reales

`tools/syscall-coverage.sh <persona>...` corre binarios REALES y mide dos cosas:
los syscalls que el userland pide y no tenemos, y —desde que el medidor mintio
tres veces— CUANTOS comandos llego a ejecutar.  Un instrumento que no dice
cuanto midio puede decir que todo esta bien sobre la nada.

Estado: **0 ENOSYS** en las tres personas, bateria completa, en un mismo
arranque.  Lo que falta ya no son syscalls sino USERLAND que la distro tiene y
nosotros no:

| comando | fedora | por que importa |
|---|---|---|
| `systemctl` | ausente | Fedora ES systemd · un Fedora Server sin systemctl es imposible |
| `ss` | ausente | pero `ip addr` SI contesta, y son el MISMO paquete (iproute2) |
| `curl` `openssl` `python3` | ausentes | stock en cualquier Fedora Server |
| `top -bn1` | formato busybox | `Mem: 655360K used` · procps encabeza distinto |
| `crontab -l` | `/var/spool/cron/crontabs` | esa ruta es de Alpine · Fedora usa `/var/spool/cron` |

Los dos ultimos son peores que una ausencia: un comando que contesta con el
formato de OTRA distro dice mas que uno que no esta.  `ip` sin `ss` es la misma
clase de incoherencia — un paquete instalado a medias no existe.

Se traen con `tools/persona-import.sh` (procedencia incluida); `systemctl` y
`python3` son los caros por su cierre.

## Lo que falta para que las cajas sean COMPLETAS

`dnf` y `rpm` de Fedora son una FACHADA, igual que `dpkg` lo es para el canario
Debian: contestan el recon (`--version`, `-qa`, `-q <pkg>`, `-qi`, `repolist`)
con datos de una Fedora 42 real, pero no instalan.  Traer `dnf5` de verdad es
C++ con libdnf5, librepo, libsolv, las libs de rpm, sqlite y openssl — decenas
de MB sobre un binstore casi lleno.  Es el arco que sigue, el mismo que `apt`
fue para Debian.

El `bash` que sirven Debian y Fedora es el mismo binario de Debian, asi que
`bash --version` dice `x86_64-pc-linux-gnu` donde una Fedora dice
`x86_64-redhat-linux-gnu`.

El cuerpo del log de arranque (`/var/log/dmesg` y `dmesg`) es el de Alpine para
toda persona: la LINEA 0 sale de la persona y es coherente, pero el cuerpo
habla de `BOOT_IMAGE=vmlinuz-lts`.

Ocultarle a Fedora el directorio multiarch de Debian —que seria lo coherente,
porque una Fedora no lo tiene— le saca las bibliotecas al propio shell: el
`ld-linux` que corre la sesion es el de Debian con su ruta compilada adentro.
Se cierra con un ld-linux de Fedora en el binstore.

## El hallazgo que desbloqueo las dos cajas glibc

TODO binario dinamico moria con `Segmentation fault` antes de su primera
instruccion util, en Debian y en Fedora por igual.  26 comandos de la bateria.

    [lucas] FAULT VMFault addr=0x180000008 fsr=0x6
    [lucas] non-syscall fault cap reached · suspending client

`brk_mapped_top` —el registro de hasta donde llega la memoria del heap, que
existe para que un programa que achica y vuelve a crecer no pida un rango que
ya tiene— NO se reiniciaba en `execve`, tres lineas debajo de donde se reclama
el vspace entero.  `brk_base`, `brk_top` y `mmap_high_water` si.  Asi que el
primer `brk()` del programa nuevo calculaba `bytes_needed = 0` sobre paginas
que acababan de dejar de existir, contestaba exito, y el programa escribia en
`brk_base + 8` sobre nada.

Dos registros del mismo hecho, uno se invalida y el otro no.  El mismo defecto
que este arco lleva sacando en seis sitios distintos, esta vez en el corazon
del cargador.

ATRIBUCION VERIFICADA: se revirtieron los tres archivos tocados al commit
anterior al arco y se forzo la persona Debian — resultado identico.  No se
notaba porque la persona por omision es Alpine desde `e7667b5` y su busybox es
estatico.

## Lo que YA funciona

    OK · la sesion se identifica como ID=fedora
    OK · $SHELL=/bin/bash, coherente con fedora
    OK · dmesg line 0 == /proc/version (el mismo linux_banner)
    OK · uname -r y uname -v son subcadenas de /proc/version
    OK · /proc/sys/kernel/{osrelease,version,hostname} == uname
    OK · /sys/kernel/ no inventa archivos

La identidad —que es la etapa 1— esta cerrada para las tres distros.

## Los seis hallazgos, y que los causa

### 1 · RESUELTO — y era un ARTEFACTO de la medicion

El portin decia que `/etc/alpine-release` y `/etc/debian_version` existian en
una sesion Fedora.  No existian: la sonda `cat` CRASHEABA y el portin leia su
`Segmentation fault` como si fuera el contenido del archivo.

Un medidor que toma un mensaje de error por dato inventa hallazgos ademas de
tapar los de verdad.  Se arreglo en el portin (exige la forma de un hostname,
cuenta los crashes como tell propio) y despues del arreglo del `brk` los tres
archivos de version contestan lo que deben en las tres personas.

### 2 · RESUELTO · el cargador no era un archivo

`ld-linux-x86-64.so.2` se inyectaba desde el binstore al cargar un ELF
dinamico, asi que FUNCIONABA — pero no existia en el arbol.  Un
`ls /lib64/ld-linux-x86-64.so.2` no contestaba nada, y ese es el path que TODO
binario dinamico lleva escrito en su PT_INTERP: un box cuyo cargador no esta
donde sus propios binarios dicen se cae con un `ls`.

Tres piezas:
  · se publica en el sysroot como archivo (src/CMakeLists.txt).
  · `/lib64/*` y `/usr/lib64/*` se reescriben al multiarch para TODA persona
    glibc — no solo la familia RHEL: Debian tambien tiene ese enlace.
  · la regla vivia en `open(2)` y en el `stat(2)` clasico y NO en `statx`, que
    es el que usan los coreutils de glibc.  Una regla que vive en dos de las
    tres puertas no es una regla.

Queda escrito lo que NO se hace: ocultarle ademas el multiarch a Fedora —que
seria lo coherente, porque una Fedora no tiene ese directorio— le saca las
bibliotecas al propio shell, ya que el `ld-linux` que corre la sesion es el de
Debian con su ruta de busqueda compilada adentro.  Se cierra con un ld-linux de
Fedora en el binstore.

### 3 · no hay `dnf` · lo de `dpkg` YA ESTA ARREGLADO

    TELL · fedora no tiene dnf en el PATH
    (el tell de `dpkg` ya no aparece · ver abajo)

`dnf5` (C++, Fedora 40+) y `rpm` son binarios reales que todavia no estan en el
binstore.  `dpkg` en cambio esta en el PATH de TODAS las sesiones.
`lucas_persona_hides` ahora oculta los gestores de las OTRAS familias por
persona —comparando el nombre de archivo entero, no una subcadena, para no
tapar `/usr/bin/adapter`—, asi que `dpkg` ya no contesta en una sesion Fedora.
Lo que falta es el binario propio.

Traer `dnf5` + `rpm` con su closure es la pieza cara y necesita el bump de la
region del binstore (68 MiB, casi llena).

### 4 · un defecto DEL PORTIN que la medicion expuso (arreglado)

El portin tomo `Segmentation fault` como si fuera el hostname y lo dio por
bueno.  Una asercion que acepta un mensaje de error como dato no mide nada — el
mismo defecto que este arco viene sacando, escrito en el medidor.  Ahora exige
la forma de un hostname (RFC 1123) y cuenta los crashes de toda la bateria como
un tell propio.

## El residuo conocido

El bash que sirve una sesion Fedora es el binario de Debian
(`debian-bash`): `bash --version` dice `x86_64-pc-linux-gnu` donde una Fedora
dice `x86_64-redhat-linux-gnu`.  Queda escrito porque un binario compilado para
Fedora es la unica forma de cerrarlo, y porque un residuo que no esta escrito se
lee despues como que no existe.
