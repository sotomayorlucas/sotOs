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

`tools/syscall-coverage.sh <persona>...` corre binarios REALES y mide tres
cosas: los syscalls que el userland pide y no tenemos, lo que el atacante VE
fallar, y —desde que el medidor mintio tres veces— CUANTOS comandos llego a
ejecutar.  Falla si midio de menos.

**0 ENOSYS** en las tres personas, bateria completa.

### Fedora · el userland real anda

    systemctl --version   systemd 257 (257.13-1.fc42) +PAM +AUDIT +SELINUX …
    curl --version        curl 8.11.1 (x86_64-redhat-linux-gnu) libcurl/8.11.1 …
    openssl version       OpenSSL 3.2.6 30 Sep 2025
    rpm --version         RPM version 4.20.1
    tar --version         tar (GNU tar) 1.35
    ls --version          ls (GNU coreutils) 9.6

Todos importados de los repos oficiales con procedencia.  Lo que falta:

  · `ss -tln` CORRE pero dice `Cannot open netlink socket: Address family not
    supported by protocol` · falta AF_NETLINK.  Es el binario real pidiendo
    superficie de kernel, que es como queremos que falle.
  · `rpm -qa` pide `/usr/lib/rpm/rpmrc` y su base de datos · falta empaquetarlas
  · `python3` ARRANCA (`[python] spawn rc=0`) pero su salida va a otra sotbox y
    no vuelve a la terminal del atacante

### Debian · RESUELTO · bibliotecas por persona

    curl --version      curl 8.14.1 (x86_64-pc-linux-gnu) OpenSSL/3.5.7 …
                        Release-Date: 2025-06-04, security patched: 8.14.1-2+deb13u5
    openssl version     OpenSSL 3.5.7 9 Jun 2026
    systemctl --version systemd 257 (257.13-1~deb13u1)
                        +PAM +AUDIT +SELINUX +APPARMOR … -GNUTLS +OPENSSL …

Y Fedora, la misma version de systemd, con SU juego de flags:

    systemd 257 (257.13-1.fc42)
    +PAM +AUDIT +SELINUX -APPARMOR … -GCRYPT +GNUTLS +OPENSSL …

`+APPARMOR -GNUTLS` contra `-APPARMOR +GNUTLS`: las dos distros compilan systemd
con opciones distintas, y ahora cada caja dice las suyas.  Eso no se falsifica —
sale de correr el binario que esa distro publica.

### Como se levanto el techo

La caja tiene UN sysroot, asi que `libcrypto.so.3` es un archivo y solo puede
ser uno.  Mientras las diferencias fueron cosmeticas alcanzo; dejo de alcanzar
apenas entraron binarios enlazados a OpenSSL — Debian pide simbolos de 3.4/3.5
y la compartida era la 3.2.6 de Fedora:

    openssl: /lib/…/libssl.so.3: version `OPENSSL_3.4.0' not found
    curl: undefined symbol: curl_easy_ssls_import, version CURL_OPENSSL_4

Duplicar el cierre entero de cada distro no entra en la imagen.  Lo que se hizo:
las bibliotecas que CHOCAN van a `/usr/lib/<os_id>/x86_64-linux-gnu/` y
`lucas_persona_lib_private` las busca AHI PRIMERO; las que no chocan —la
mayoria— siguen siendo una sola copia.  Se paga un `stat` extra por apertura de
biblioteca, y solo en rutas que empiezan por /lib o /usr/lib.

Debian trajo 17 MiB de bibliotecas propias · el sysroot quedo en 181952 de
184320 KiB.  La proxima distro con OpenSSL propio necesita agrandar la region.

### ABIERTO · `crontab -l` en Alpine mata la sesion

Reproducible al byte con una bateria de tres comandos:

    prod-db-01:/# echo M1
    M1
    prod-db-01:/# crontab -l
    Connection to 127.0.0.1 closed.

`/usr/bin/crontab` en la persona Alpine es un CEBO: un script con shebang
(`bin_crontab_facade`).  La lectura queda registrada —`[canary] pid=2 read
/etc/crontab`, el tripwire funciona— y despues el camino de shebang re-ejecuta
`/bin/sh` con argv correcto (`argc=3`).

El `sh` arranca, abre el script en fd 3, lo duplica con CLOEXEC… y ahi muere la
sesion.  La linea que hay que mirar:

    [sysroot] dup_handle · src=0x370e520 in_use=96 entry_idx=0 size=0

DOS cosas raras en una sola linea: el handle duplicado dice `size=0` —asi que
`sh` lee EOF y ejecuta un script vacio— y viene del backend SYSROOT cuando la
fachada la sirve el backend ESTATICO.

EL MISMO PATH DA DOS RESPUESTAS SEGUN QUIEN PREGUNTE.  `/usr` esta montado como
overlay con el sysroot de base, asi que la entrada estatica
`/usr/bin/crontab` queda TAPADA por el mount.  Y sin embargo `execve` SI lee la
fachada —el log dice `shebang '/usr/bin/crontab' → interp '/bin/sh'`, o sea que
leyo el `#!`— mientras el `open` del guest cae al sysroot y recibe la entrada 0,
de tamaño 0.

Es la familia de siempre —un hecho con dos registros— pero a nivel de MONTAJE:
el orden de resolucion no es el mismo para el que ejecuta que para el que abre.
Y el sintoma no lo dice: el script se ejecuta vacio y la sesion se cae.

Falta atribuir: `crontab -l` entro en la bateria recien, asi que lo mas probable
es que sea preexistente y nunca se hubiera corrido.  Lo tapa el portin nuevo —
`MIDIO DE MENOS · 67 de 76`— en vez de reportar verde.

### Dos fugas mas, de la misma familia que la de las regiones perezosas

  · `procd exec slot=147` y subiendo · las ranuras de proceso NO se reusan.  El
    tope es 256, asi que una segunda sesion larga en el mismo arranque las
    agota y no puede ejecutar nada (`debian 0 de 76`, `fedora 0 de 76`).
  · `[sysroot] dup_handle · in_use=96` · el pool de handles del sysroot trepa a
    lo largo de la sesion.  Tope 256.

Las dos son «recurso pedido por comando, nunca devuelto» — lo mismo que la fuga
de handles de biblioteca que ya se cerro, en otros dos pools.

### Lo que sigue delatando en las tres

  · `top -bn1` contesta con el formato de BUSYBOX (`Mem: 655360K used`)
  · `crontab -l` busca `/var/spool/cron/crontabs` · esa ruta es de Alpine
  · `ip` contesta (busybox) pero `ss` es el real · dos mitades del mismo
    paquete resueltas por caminos distintos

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
