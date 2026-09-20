# La caja Fedora · lo que mide el portin hoy

Estado: la persona Fedora existe, se fija, y su sesion **abre un bash de verdad**
con identidad de kernel completamente coherente.  Lo que falta esta medido, no
supuesto: son las seis lineas que `tools/persona-coherence-gate.sh fedora`
reporta hoy.

Para reproducirlo: poner `ORCH_PERSONA_PIN_DEFAULT 2` en `src/orch/main.c`,
`just build`, y correr el portin con el argumento `fedora`.

## Lo que YA funciona

    OK · la sesion se identifica como ID=fedora
    OK · $SHELL=/bin/bash, coherente con fedora
    OK · dmesg line 0 == /proc/version (el mismo linux_banner)
    OK · uname -r y uname -v son subcadenas de /proc/version
    OK · /proc/sys/kernel/{osrelease,version,hostname} == uname
    OK · /sys/kernel/ no inventa archivos

La identidad —que es la etapa 1— esta cerrada para las tres distros.

## Los seis hallazgos, y que los causa

### 1 · `/etc` trae los archivos de version de las OTRAS dos familias

    TELL · /etc/redhat-release ausente o mal formado
    TELL · /etc/alpine-release EXISTE en un box que dice ser fedora
    TELL · /etc/debian_version EXISTE en un box que dice ser fedora

`/etc` NO se sirve desde la tabla estatica: es un **overlay** cuyo upper es el
sotfs (`[vfs] /etc OVERLAY mount · upper=sotfs(etc root_id=27) base=static-honey`).
El upper esta sembrado con los archivos de Alpine y de Debian a la vez, y el
upper gana.  Es el mismo defecto de siempre —dos registros del mismo hecho— pero
un nivel mas abajo: la tabla por persona dice una cosa y el overlay sirve otra.

El arreglo no es agregar `redhat-release` al upper: es que el SEMBRADO del
upper salga de la persona, como ya sale la tabla estatica.  Mientras el upper
sea comun a las tres, `cat /etc/*-release` delata al box en un comando.

### 2 · el cargador de glibc no esta donde Fedora lo busca

    TELL · fedora dice ser glibc y no hay ld-linux-x86-64.so.2

Todo el closure de glibc se instala en el multiarch de Debian
(`/usr/lib/x86_64-linux-gnu/`, ver `src/CMakeLists.txt:380-395`).  Fedora busca
en `/lib64` y `/usr/lib64`.  Hace falta que una sesion glibc NO-Debian vea esas
bibliotecas por su camino canonico — y que el directorio multiarch quede
oculto, porque un `/lib/x86_64-linux-gnu` en una Fedora es un tell por si solo.

Hoy el portin lo deja pasar con un INFO ("Fedora usa /lib64 · no es un tell"),
que es correcto pero incompleto: falta la asercion de que /lib64 SI conteste.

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

### 4 · TODO binario dinamico crashea · PREEXISTENTE, medido

Es el hallazgo grande, y no es de Fedora: **una sesion Debian crashea igual**.

    root@debian-app-01:/# uname -a
    Segmentation fault

26 comandos de la bateria crashean.  El cargador entra —`[execve] slot=1
dynamic image · entry=0x14001d2c0 (interp) brk_base=0x180000000`— y despues:

    [lucas] FAULT VMFault (slot=1) faultIP=0x400a6b98 addr=0x180000008 fsr=0x6
    [lucas] non-syscall fault cap reached (slot=1) · suspending client

`faultIP` cae en el ejecutable (cargado en 0x400000) y `addr` es
`brk_base + 8`: el programa escribe en la primera pagina del heap y esa pagina
no esta.  O `brk()` contesta exito sin mapear, o el manejador de fallos de VM
no la puede traer (llega al tope de fallos y suspende al cliente).

ATRIBUCION VERIFICADA, no supuesta.  Se revirtieron `orch/main.c`,
`handlers_fs.c` y `orch/execve.c` al commit anterior a este arco, se forzo la
persona Debian —hizo falta parchear TAMBIEN la linea de limpieza del self-test,
que es el defecto del pin descrito arriba— y el resultado fue identico: 26
crashes, mismo fallo.  El camino glibc de una sesion ya estaba roto; no se
notaba porque el pin por omision es Alpine desde `e7667b5` y Alpine corre
busybox estatico, que no usa brk de la misma forma.

La medicion tambien confirmo el prompt: el arbol viejo contestaba `bash-5.2#`.

Los puntos 2 y 3 no se pueden cerrar del todo hasta que esto se arregle,
porque toda sonda que use un binario dinamico devuelve `Segmentation fault` en
lugar de un dato.

### 5 · un defecto DEL PORTIN que la medicion expuso (arreglado)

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
