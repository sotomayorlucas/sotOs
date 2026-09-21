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

Reproducible al byte con dos comandos:

    prod-db-01:/# echo MARK_PRE
    MARK_PRE
    prod-db-01:/# crontab -l
    Connection to 127.0.0.1 closed.

`/usr/bin/crontab` en la persona Alpine es un CEBO: un script con shebang
(`bin_crontab_facade`).

LO QUE **NO** ES, medido:

  · no es el contenido · `cat /usr/bin/crontab` devuelve la fachada ENTERA y la
    sesion sobrevive.  `ls -l`, `wc -c` y `head -1` sobre el mismo archivo
    tambien andan.
  · no es el orden de montaje · se penso que el overlay de `/usr` tapaba la
    entrada estatica y que `open` caia al sysroot.  Es FALSO: la lectura del
    guest devuelve el archivo correcto.  (Quedo escrito porque estuvo un rato
    en este documento como si fuera la causa.)
  · no son las ranuras de procd · ya se reusan (128 ejecuciones, ranura maxima
    7, 141 cosechas).

LO QUE SI ES: solo falla EJECUTARLO.  El tripwire dispara
(`[canary] read /etc/crontab`), el shebang resuelve bien
(`shebang '/usr/bin/crontab' → interp '/bin/sh'`), procd anuncia el nuevo
proceso (`exec slot=N comm=sh`)… y ese proceso **no hace un solo syscall**.
Instrumentando cada syscall del proceso: cero lineas.  No se cuelga — muere
antes de su primera instruccion util, y la sesion se va con el.

Eso acota el problema al arranque de la imagen tras un execve de shebang:
entre `image replaced` y el primer syscall.  Es el unico tramo que queda.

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


## El oraculo de gVisor · que quiere decir «pasamos»

    552 comparable · 551 BOTH PASS · 1 diverge · 8 skipped · 72 never reported

«Pasamos gVisor» es cierto sobre 551 casos y SILENCIOSO sobre 72.  Y esos 72 no
fallan: **no llegan a correr**.

    [==========] Running 715 tests from 43 test suites.   ← arranca
    (no hay linea de cierre)                              ← nunca termina
    [ OK ] MMapFileTest.ReadSharedConsistentWithOverwrite (28293 ms)

Esos casos de mmap tardan ~28 SEGUNDOS cada uno donde el host tarda
milisegundos.  Se comen el presupuesto, la corrida se corta, y los «never
reported» son la cola.  Dos corridas seguidas dieron 66 y 72: el punto de corte
se mueve solo, porque depende del reloj.

EL PORTIN DECIA «MEASURED» IGUAL.  Su veredicto dependia de tres cosas —que el
binario cargara, que la suite arrancara, y que sotOs no se rompiera— y ni los
DIVERGE ni los ABSENT lo tocaban.  Es el mismo defecto que aparecio tres veces
en `tools/syscall-coverage.sh` el mismo dia, y estaba en el portin mas
importante del arbol.

Ahora falla si la suite no llega al final, y dice DONDE se corto.  Tiene un piso
de coincidencias (550) y un tope de divergencias (1).  El tope de ausentes solo
se aplica cuando la suite termina: con la corrida truncada ese numero mide la
velocidad de la maquina, no a sotOs, y contarlo seria contar dos veces la misma
causa.

LO QUE HAY QUE ARREGLAR para recuperar los 72: `MMapFileTest.ReadShared*` a 28 s
por caso apunta al camino de fallas por demanda del mmap perezoso, que lee el
archivo pagina por pagina.  Mientras eso no se acelere, la medicion del oraculo
es parcial por construccion.
