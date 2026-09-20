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

### 3 · no hay `dnf`, y si hay `dpkg`

    TELL · fedora no tiene dnf en el PATH
    TELL · un box fedora expone gestores de otra familia: dpkg

`dnf5` (C++, Fedora 40+) y `rpm` son binarios reales que todavia no estan en el
binstore.  `dpkg` en cambio esta en el PATH de TODAS las sesiones.
`lucas_persona_hides` ya oculta `ld-musl` y `/lib/apk` a las personas glibc; le
falta ocultar los gestores de las otras familias por persona: `dpkg`/`apt` a
Fedora, `dnf`/`rpm` a Debian.  Eso es barato y no depende de traer binarios.

Traer `dnf5` + `rpm` con su closure es la pieza cara y necesita el bump de la
region del binstore (68 MiB, casi llena).

### 4 · los coreutils de Debian rompen en la sesion Fedora

    INFO · `ls --version` no contesto nada reconocible: Segmentation fault
    OK   · hostname «Segmentation fault»   ← el portin se comio el fallo

Muy probablemente sea consecuencia del punto 2 (el binario carga pero su
closure resuelve a medias).  Hay que medirlo DESPUES de arreglar /lib64, no
antes.

Y hay un defecto del portin a la vista en esa segunda linea: tomo
`Segmentation fault` como si fuera el hostname y lo dio por bueno.  Una
asercion que acepta un mensaje de error como dato es una asercion que no mide
nada — el mismo defecto que este arco viene sacando, escrito en el medidor.

## El residuo conocido

El bash que sirve una sesion Fedora es el binario de Debian
(`debian-bash`): `bash --version` dice `x86_64-pc-linux-gnu` donde una Fedora
dice `x86_64-redhat-linux-gnu`.  Queda escrito porque un binario compilado para
Fedora es la unica forma de cerrarlo, y porque un residuo que no esta escrito se
lee despues como que no existe.
