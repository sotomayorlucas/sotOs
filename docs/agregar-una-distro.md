# Agregar una distro a lucAs

Un box de deception es una PERSONA: una historia coherente que la caja cuenta
por todas sus puertas a la vez.  Agregar una distro es escribir esa historia en
los sitios donde vive, y nada mas — ni tocar el shell, ni el ocultamiento de
gestores, ni la seleccion de binarios, ni la ayuda del operador.

Esto se midio: openSUSE Leap 15.6 se agrego DESPUES de que todo pasara a salir
del catalogo, y fueron cinco pasos.  Lo que sigue es esa receta.

## Los binarios: `tools/persona-import.sh`

Los ejecutables que corren dentro de una persona son los REALES de esa distro,
traidos de sus repos oficiales:

```sh
tools/persona-import.sh debian        ps:procps free:procps df:coreutils
tools/persona-import.sh fedora        ls:coreutils grep:grep
tools/persona-import.sh opensuse-leap ls:coreutils cat:coreutils
cmake build && just build     # el glob de fixtures se evalua al CONFIGURAR
```

La descarga la hace el gestor de la propia distro dentro de su imagen oficial,
asi que valida la firma GPG como en cualquier maquina; despues se verifica el
archivo contra las sumas del paquete (`dpkg -V` / `rpm -V`, POR ARCHIVO — por
paquete da falso en las imagenes `slim`, que borran documentacion).  El host no
descarga ni ejecuta nada: del contenedor salen archivos y lineas de texto.

Queda en `src/test/personas/<os_id>.manifest`: imagen con digest, paquete,
version, resultado del verificador y sha256 de cada archivo.  Ese manifiesto NO
se empaqueta en la imagen — un inventario de lo que se falsifico, viajando
dentro de la caja, seria el tell mas caro de todos.

`tools/persona-provenance-gate.sh` lo comprueba: integridad byte a byte, que
nadie entro con el verificador en rojo, y cuantos fixtures siguen sin
procedencia (contra un tope que solo puede bajar).

POR QUE IMPORTA LA VERSION.  Leap 15.6 trae `coreutils 8.32`, de 2020; Fedora
42 trae 9.6 y Debian 13 trae 9.7.  Servirle a un SUSE el coreutils de Debian es
un tell para cualquiera que administre SUSE — y es lo que pasaba, porque el
empaquetador recogia solo `bin/debian-*`.

UNA SOLA BIBLIOTECA PARA TODAS.  La caja tiene UN sysroot, asi que `libc.so.6`
es un archivo y solo puede ser uno.  El importador NO pisa la biblioteca que ya
reclamo otra persona: conserva la que hay y lo anota en el manifiesto
(`#shared`).  Hoy la glibc de todas es la de Debian, y esta escrito.

## Antes de escribir una linea: traer los datos de la distro REAL

No se inventa una cadena.  Un numero de version redondeado, un compilador sin
version o un archivo que la distro borro hace tres releases son tells de una
linea, y son exactamente los que un analista busca primero.

```sh
# la identidad que la distro declara
podman run --rm <imagen> cat /etc/os-release

# los archivos de version de su familia, su passwd/group/shells, su gestor
podman run --rm <imagen> sh -c 'cat /etc/os-release /etc/shells; \
    cat /etc/passwd; <gestor> --version'
```

El banner del kernel sale del `vmlinuz` del paquete oficial — la cadena esta
compilada adentro, asi que es la de verdad al byte:

```sh
podman run --rm <imagen> bash -c '
  <gestor> download kernel-<paquete>            # o dnf download / apt download
  rpm2cpio kernel-*.rpm | cpio -idm --quiet     # o dpkg-deb -x
  VM=$(find . -name "vmlinuz*" -type f | head -1)
  for pos in $(grep -abo "$(printf "\037\213\010")" "$VM" | cut -d: -f1); do
    tail -c +$((pos+1)) "$VM" | gunzip 2>/dev/null > /tmp/v
    [ -s /tmp/v ] && strings /tmp/v | grep -q "^Linux version" && break
  done
  strings -n 20 /tmp/v | grep "^Linux version" | tail -1'
```

(Si la imagen comprime con zstd o xz, cambiar el magic y el descompresor:
`(\265/\375` + `unzstd`, `\3757zXZ\000` + `unxz`.)

Ese banner se parte en cuatro: release (`uname -r`), version (`uname -v`), quien
lo compilo y con que.  **No se guarda el banner armado** — se guardan las cuatro
piezas y el banner se compone, para que `uname -r` y `/proc/version` no se
puedan contradecir nunca.

## 1 · las cuatro piezas del kernel

`include/lucas/distro_identity.h`:

```c
#define LUCAS_SUSE_KREL     "6.4.0-150600.23.103-default"
#define LUCAS_SUSE_KVER     "#1 SMP PREEMPT_DYNAMIC Fri May  8 13:08:22 UTC 2026 (52e00eb)"
#define LUCAS_SUSE_KBUILDER "geeko@buildhost"
#define LUCAS_SUSE_KCC      "gcc (SUSE Linux) 7.5.0, GNU ld (...) 2.45.0..."
#define LUCAS_SUSE_BANNER \
    LUCAS_KERNEL_BANNER(LUCAS_SUSE_KREL, LUCAS_SUSE_KBUILDER, \
                        LUCAS_SUSE_KCC,  LUCAS_SUSE_KVER)
```

Con eso ya contestan `uname -r`, `uname -v`, `/proc/version`, la primera linea
de `dmesg` y los sysctl `/proc/sys/kernel/{osrelease,version}`.  Seis puertas,
una definicion.

## 2 · la fila del catalogo

`include/lucas/persona_session.h` (dos constantes) y `include/lucas/vfs.h` (una):

```c
#define LUCAS_PERSONA_SUSE     3          /* persona_session.h */
    LUCAS_PROFILE_SUSE   = 3,             /* vfs.h · mismo numero */
```

y la fila en `src/lucas/persona_session.c`:

```c
{ LUCAS_PERSONA_SUSE, 2, LUCAS_PERSONA_FAM_LINUX, "suse-leap", "suse-ci-01",
  "opensuse-leap", "openSUSE Leap", "15.6",
  LUCAS_SUSE_KREL, LUCAS_SUSE_KVER, LUCAS_SUSE_KBUILDER, LUCAS_SUSE_KCC,
  "glibc", "zypper", "zypper zypp-refresh rpm rpm2cpio",
  "/bin/bash", "\\u@\\h:\\w> " },
```

Esa fila sola ya decide: que shell se sirve (musl → busybox, glibc → bash), que
prompt se ve en cada linea, que binarios del binstore se resuelven
(`<os_id>-<nombre>`), que gestor se muestra y —por diferencia con las otras
filas— cuales se ocultan.  `pkg_bins` es el unico campo que hay que pensar: son
los ejecutables de ESE gestor, y sirven para las dos cosas a la vez.

El `host` no puede ser un nombre de laboratorio.  El portin rechaza `localhost`,
`ubuntu`, `test`, `sandbox`, `vagrant` y parientes: ningun servidor de
produccion se llama asi, y el nombre es lo primero que se ve en el prompt.

## 3 · la tabla de contenido

`src/lucas/backends_static.c`: un `<distro>_entries[]` con sus directorios, su
`/etc` y los stubs del PATH.  Los stubs son archivos vacios: hacen que la
busqueda del PATH acierte y despues la intercepcion de `execve` resuelve el
binario real del binstore por nombre.

Dos lineas de selector, en `vfs_set_profile` y en `persona_table`.

**Si te olvidas de la tabla, el self-test de arranque te lo dice.**  Verifica
que el `/etc/os-release` que cada fila sirve lleve SU `ID=` — una persona sin
tabla sirve la de otra distro, en silencio, y eso es exactamente el tipo de
incoherencia que todo esto existe para evitar.

## 4 · el gestor de paquetes

Si es uno que ya existe (`apt`, `dnf`, `zypper`), la fachada de
`src/orch/execve.c` ya lo sirve.  Si es nuevo (`emerge`, `pacman`, `xbps`),
agregar su rama ahi con la salida REAL de `--version` y de listar instalados.

Una fachada es deliberada y esta escrita como tal: contesta el recon, no
instala.  Traer el gestor de verdad es un arco aparte — `apt` lo fue para
Debian, y `dnf5` lo sera para Fedora.

## 5 · medir

```sh
tools/persona-coherence-gate.sh <id>       # el ID= de su /etc/os-release
```

Si el ID no esta en la matriz del portin, lo dice en vez de darlo por bueno:
hay que agregarle el caso (su archivo de version, su libc, su gestor, y cuales
son los de las OTRAS familias que no pueden aparecer).

Cambiar la persona del despliegue para probar: `persona <nombre>` en la consola
del operador, o `ORCH_PERSONA_PIN_DEFAULT` en `src/orch/main.c`.

## Lo que NO hay que tocar

Nada de esto se toca al agregar una distro, y esa es la unica medida que
importa de si la receta funciona:

  · la eleccion de shell y del prompt — salen de `libc` y de `ps1`
  · el ocultamiento de la libc y del gestor de las otras familias — sale de
    comparar `pkg_bins` contra las demas filas del catalogo
  · la resolucion de binarios en `execve` — usa `<os_id>-<nombre>`
  · `persona <nombre>` en la sotshell y su ayuda — recorren el catalogo
  · el round-robin, el tope del pin y `sotctl persona list` — idem

## El coste real, medido

openSUSE Leap 15.6, contando solo lo que es de la distro (el resto del diff fue
mejorar el catalogo para que esto fuera cierto):

| archivo | lineas |
|---|---|
| `distro_identity.h` · las cuatro macros | 15 |
| `persona_session.{h,c}` · la fila + constante | ~15 |
| `vfs.h` · una constante | 1 |
| `backends_static.c` · la tabla + 2 de selector | ~170 |
| `execve.c` · la rama de zypper en la fachada | ~25 |
| `persona-coherence-gate.sh` · su caso en la matriz | ~10 |

De las ~170 de la tabla, 41 son los stubs del PATH (una linea por comando) y el
resto es `/etc`: `os-release`, `passwd`, `group`, `shells`, `hosts` y los repos
del gestor.  Es contenido copiado de la distro real, no logica.

## Para distros que no son Linux

El campo `family` del catalogo (`LUCAS_PERSONA_FAM_{LINUX,WINDOWS,MACOS}`) ya
esta.  Hoy las cuatro filas son Linux y nadie lo lee todavia; existe para que el
dia que entre una fila de Windows, los caminos que hoy dan por sentado `uname`,
`/proc` y una libc se puedan PREGUNTAR en voz alta en vez de contestar que si.

Todo este arco fue sacar booleanos de dos valores que decidian sobre hechos de
tres — `want_debian`, `es_debian`, `pin > 1`, un `arg` que era indice y politica
a la vez.  Un `es_linux` implicito es el mismo defecto esperando turno.
