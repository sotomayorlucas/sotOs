#ifndef LUCAS_DISTRO_IDENTITY_H
#define LUCAS_DISTRO_IDENTITY_H

/*
 * LA IDENTIDAD DEL KERNEL DE CADA DISTRO · UNA SOLA DEFINICION
 *
 * Un Linux real tiene UN `linux_banner`: la cadena que el kernel se compila
 * adentro.  `/proc/version` es ese banner literal, la primera linea de `dmesg`
 * es ese banner con un sello de tiempo delante, `uname -r` es un pedazo de el,
 * `uname -v` es otro pedazo, `/sys/kernel/osrelease` y `/sys/kernel/version`
 * son esos dos pedazos otra vez.  No es que «coincidan»: es que SON el mismo
 * dato leido por seis puertas distintas.
 *
 * En lucAs estaban escritos a mano nueve veces, y —como pasa siempre— ya
 * habian divergido.  Las tres copias del banner de Alpine que habia en el
 * arbol decian tres cosas distintas:
 *
 *   backends_proc.c   …(gcc (Alpine 13.2.1_git20240309) 13.2.1 20240309, …) … 10:00:00
 *   backends_static.c …(gcc)                                               … 10:00:00
 *   dmesg             …(gcc (Alpine 13.2.1_git20240309) 13.2.1, …)         … 14:03:00
 *
 * Un atacante no necesita ser sutil para encontrar eso: `cat /proc/version;
 * dmesg | head -1` y las dos lineas, que en cualquier maquina del mundo son
 * identicas, no lo son.  Y la de en medio decia que el kernel se construyo con
 * un compilador sin version — algo que ningun kernel dice nunca.
 *
 * ASI QUE EL BANNER NO SE ESCRIBE: SE DERIVA.
 *
 * Aqui estan las CUATRO piezas que un kernel realmente tiene —release,
 * version, quien lo construyo, con que— y el banner se arma concatenando.  Que
 * sean macros de cadena y no variables es lo que hace que siga siendo todo de
 * tiempo de compilacion: `sizeof(X) - 1` en las tablas de ENTRY sigue
 * funcionando, y no hace falta ni un `strcpy` ni un `static char[]` de mas.
 *
 * El efecto que importa no es que haya menos copias.  Es que `uname -r` y
 * `/proc/version` YA NO PUEDEN contradecirse, porque el segundo esta hecho del
 * primero.  Agregar Fedora es escribir estas cuatro lineas una vez.
 *
 * De donde salen los valores: de la distro de verdad.  Alpine 3.20 con
 * linux-lts 6.6.30 (el builder `buildozer@build-3-20-x86_64` es el de los
 * paquetes oficiales de aports); Debian 13 «trixie» con 6.12.43+deb13-amd64.
 * `tools/fidelity/fidelity-diff.sh` los contrasta contra un contenedor real.
 */

/* La forma del banner · `linux_banner` en init/version.c del kernel:
 *
 *   "Linux version " UTS_RELEASE " (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ")"
 *   " (" LINUX_COMPILER ") " UTS_VERSION "\n"
 *
 * Se respeta al byte, incluido el "\n" final, porque `/proc/version` de verdad
 * lo lleva y su ausencia es un tell de una linea. */
#define LUCAS_KERNEL_BANNER(krel, builder, cc, kver) \
    "Linux version " krel " (" builder ") (" cc ") " kver "\n"

/* La primera linea de `dmesg` es el banner con el sello de tiempo del arranque.
 * Se deriva del banner a proposito: eran dos cadenas escritas a mano y por eso
 * se separaron. */
#define LUCAS_KERNEL_DMESG0(banner)  "[    0.000000] " banner

/* `uname -a` · lo que imprime `uname -a` y lo que un motd de Debian repite
 * arriba de todo.  Mismo argumento: derivado, no transcrito. */
#define LUCAS_KERNEL_UNAME_A(host, krel, kver)  "Linux " host " " krel " " kver " x86_64\n"

/* ── Alpine 3.20 · linux-lts ─────────────────────────────────────────────── */
#define LUCAS_ALPINE_KREL     "6.6.30-0-lts"
#define LUCAS_ALPINE_KVER     "#1-Alpine SMP PREEMPT_DYNAMIC 2024-05-22 10:00:00"
#define LUCAS_ALPINE_KBUILDER "buildozer@build-3-20-x86_64"
#define LUCAS_ALPINE_KCC      "gcc (Alpine 13.2.1_git20240309) 13.2.1 20240309, GNU ld (GNU Binutils) 2.42"
#define LUCAS_ALPINE_BANNER \
    LUCAS_KERNEL_BANNER(LUCAS_ALPINE_KREL, LUCAS_ALPINE_KBUILDER, \
                        LUCAS_ALPINE_KCC,  LUCAS_ALPINE_KVER)

/* ── Debian 13 «trixie» ──────────────────────────────────────────────────── */
#define LUCAS_DEBIAN_KREL     "6.12.43+deb13-amd64"
#define LUCAS_DEBIAN_KVER     "#1 SMP PREEMPT_DYNAMIC Debian 6.12.43-1 (2025-08-21)"
#define LUCAS_DEBIAN_KBUILDER "debian-kernel@lists.debian.org"
#define LUCAS_DEBIAN_KCC      "gcc-14 (Debian 14.2.0-19) 14.2.0, GNU ld (GNU Binutils for Debian) 2.44"
#define LUCAS_DEBIAN_BANNER \
    LUCAS_KERNEL_BANNER(LUCAS_DEBIAN_KREL, LUCAS_DEBIAN_KBUILDER, \
                        LUCAS_DEBIAN_KCC,  LUCAS_DEBIAN_KVER)

/* ── Fedora 42 «Adams» · Server Edition ──────────────────────────────────────
 *
 * Sacado del `vmlinuz` del rpm oficial `kernel-core-6.19.14-108.fc42.x86_64`:
 * se descomprime la imagen y el `linux_banner` esta ahi adentro como una sola
 * cadena.  El `mockbuild@<hash>` es el builder efimero de Koji de verdad — no
 * es un nombre de maquina inventado, y un atacante que conozca Fedora lo
 * reconoce como tal. */
#define LUCAS_FEDORA_KREL     "6.19.14-108.fc42.x86_64"
#define LUCAS_FEDORA_KVER     "#1 SMP PREEMPT_DYNAMIC Thu May 21 18:06:59 UTC 2026"
#define LUCAS_FEDORA_KBUILDER "mockbuild@14c6e9dc78654ab2b36007daa300f51f"
#define LUCAS_FEDORA_KCC      "gcc (GCC) 15.2.1 20260123 (Red Hat 15.2.1-7), GNU ld version 2.44-12.fc42"
#define LUCAS_FEDORA_BANNER \
    LUCAS_KERNEL_BANNER(LUCAS_FEDORA_KREL, LUCAS_FEDORA_KBUILDER, \
                        LUCAS_FEDORA_KCC,  LUCAS_FEDORA_KVER)

/* ── openSUSE Leap 15.6 ──────────────────────────────────────────────────────
 *
 * Del `vmlinuz` del rpm oficial `kernel-default-6.4.0-150600.23.103.1`.  El
 * builder `geeko@buildhost` es el de SUSE de verdad, y la linea de gcc dice
 * «(SUSE Linux) 7.5.0» — un compilador viejo para un kernel 6.4, que es
 * exactamente lo que hace SLE/Leap y lo que un atacante que conozca SUSE
 * espera ver. */
#define LUCAS_SUSE_KREL     "6.4.0-150600.23.103-default"
#define LUCAS_SUSE_KVER     "#1 SMP PREEMPT_DYNAMIC Fri May  8 13:08:22 UTC 2026 (52e00eb)"
#define LUCAS_SUSE_KBUILDER "geeko@buildhost"
#define LUCAS_SUSE_KCC      "gcc (SUSE Linux) 7.5.0, GNU ld (GNU Binutils; SUSE Linux Enterprise 15) 2.45.0.20251103-150100757"
#define LUCAS_SUSE_BANNER \
    LUCAS_KERNEL_BANNER(LUCAS_SUSE_KREL, LUCAS_SUSE_KBUILDER, \
                        LUCAS_SUSE_KCC,  LUCAS_SUSE_KVER)

#endif /* LUCAS_DISTRO_IDENTITY_H */
