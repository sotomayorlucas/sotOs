# 0012 · sotLinux: una distribución propia, y su primer entregable para sotHyper

**Status:** accepted (2026-12-25), con las seis precisiones de la sección «Precisiones de la firma».
**Date:** 2026-12-25
**Deciders:** propietario de sotOs.
**Plan:** el documento de arquitectura del repositorio de sotLinux, que es propio y por ahora
local (`~/sotLinux`). En su carpeta de documentos están `architecture.md`, la visión
(`vision.md`) y el contrato de artefactos (`artifacts.md`).

## Context

El 2026-12-25 Lucas pidió planificar «una distro Linux llamado sotLinux que complemente y
funcione con las ideas SOT», y después fijó la dirección: una distribución independiente con
varios perfiles como visión, y el invitado Linux de sotHyper como primer objetivo. Pidió,
antes de implementar nada, el documento de arquitectura y estas decisiones, y evitar
componentes propios que una necesidad concreta todavía no justifique.

Lo que hay hoy, leído del repositorio:

- Las etapas de sotHyper arrancan un `vmlinuz-virt` de Alpine v3.23 (Linux 6.18.60) bajado a
  mano. No está en el repositorio ni se construye; su ruta vive en un archivo que no se
  versiona. Sin él, 14 comprobaciones no corren.
- El [ADR 0009](0009-hybrid-guests.md) habla de un «Linux propio». El
  [plan híbrido](../../sotkernel/docs/hybrid-guest-plan.md) lo define en L1–L3: un perfil
  micro-VM, un LSM `sot` en el kernel invitado y una hypercall autenticada. Para eso el kernel
  tiene que ser uno que compilemos, con sus símbolos.
- El mismo ADR anota que a la línea base de salidas le falta un invitado con disco y red.

## Decisiones

Lucas firmó las ocho el 2026-12-25. La firma llegó como una nota pegada en la conversación,
sin texto suyo alrededor, que dice «Apruebo las ocho decisiones del ADR 0012 con las siguientes
precisiones»; se tomó como suya. En las ocho firma la opción de la columna «propuesta», leída
con las precisiones de la sección siguiente.

| # | Decisión | Opciones | Propuesta | Firmado |
| --- | --- | --- | --- | --- |
| 1 | Alcance | solo el invitado de sotHyper · distribución con perfiles, y el invitado primero | distribución con perfiles como visión; hasta cerrar 0.1 solo se construye el perfil `guest-test` | Lucas, 2026-12-25 |
| 2 | Dónde vive | repositorio propio `sotLinux` · directorio dentro de sotOs | repositorio propio, local; publicarlo es otra decisión. sotOs lo consume por la suma de un artefacto | Lucas, 2026-12-25 |
| 3 | Con qué se construye | Buildroot LTS fijado · kernel a mano con el compilador del anfitrión · derivar de Debian o Alpine · Yocto · Nix o Guix · todo propio | Buildroot, serie LTS 2025.02.x, como árbol externo. El kernel a mano, solo como sonda de la primera semana | Lucas, 2026-12-25 (precisión 2) |
| 4 | Kernel del perfil `guest-test` | 6.18.y · 6.12.y · la primera LTS 7.x | 6.18.y: es la serie del kernel que hoy usan las etapas, y la etapa exige `Linux version 6\.` | Lucas, 2026-12-25 (precisión 3) |
| 5 | Biblioteca de C de la base | glibc · musl | glibc. Para las etapas da igual: su `init` no usa ninguna | Lucas, 2026-12-25 |
| 6 | `init` | BusyBox · s6 y s6-rc · systemd · uno propio | BusyBox en 0.1; s6 y s6-rc cuando un perfil tenga dos o más servicios que supervisar; systemd y uno propio, no | Lucas, 2026-12-25 |
| 7 | Identidad dentro de un señuelo | el kernel de un señuelo puede decir que es sotLinux · no puede | no puede. Lo que ve un atacante lo decide la persona; sotLinux aporta la maquinaria de construcción y la tabla de símbolos, y su manifiesto no viaja en esa imagen | Lucas, 2026-12-25 |
| 8 | Componentes propios (constructor de imágenes, gestor de paquetes, grafo de estado, pruebas de ABI, `init`) y su lenguaje | empezar alguno ahora · ninguno hasta que una necesidad con su comprobación lo pida | ninguno. La sección 10 del plan dice qué necesidad trae cada uno. El lenguaje y el formato de configuración no se deciden hoy | Lucas, 2026-12-25 |

## Precisiones de la firma

1. **Identidad e independencia.** sotLinux es una distribución independiente y un proyecto de
   investigación en sistemas operativos. Tiene repositorio propio, por ahora local, versionado
   propio y contratos explícitos de artefactos con quien la consume.
2. **Buildroot es reversible.** Se fija una versión exacta de la serie al primer uso. Una
   serie nueva (2027.02 u otra) no se adopta por adelantado: se evalúa cuando exista, por su
   soporte, sus regresiones y su compatibilidad. La frontera entre la definición de sotLinux y
   Buildroot queda documentada, sin capas de abstracción hasta que hagan falta.
3. **Todo fijado.** Versiones exactas, fuentes, sumas, configuración efectiva y compilador. El
   kernel quedó fijado en 6.18.71 (`sources.lock` de sotLinux).
4. **Contrato de artefactos.** Qué se produce, para quién, en qué formato, con qué procedencia
   y cómo se comprueba; y qué es obligatorio y qué opcional en cada perfil.
5. **Visión.** Un documento aparte guarda los objetivos de largo plazo. No amplían el alcance
   de 0.1 ni autorizan a implementar nada por adelantado.
6. **Disciplina experimental.** Se escriben por separado las hipótesis, lo comprobado por
   experimento y lo demostrado; y se registran los resultados negativos y los límites de cada
   prueba. Pasar una batería de pruebas no demuestra que un invitado no pueda notar el
   hipervisor: muestra que esas sondas no lo notaron.

## Alternativas consideradas para la decisión 3

| Base | Qué da | Qué cuesta | Por qué no hoy |
| --- | --- | --- | --- |
| Buildroot LTS | imagen entera desde fuentes fijadas; construye su propio compilador; pequeño y legible (Kconfig y make); tres años de arreglos por serie LTS | no hay gestor de paquetes en la imagen ni actualización incremental; cambiar el compilador reconstruye todo | es la propuesta: sus límites no pesan en una imagen de pruebas |
| Kernel a mano | minutos de trabajo; nada que aprender | el compilador es el del anfitrión, que cambia cada semana; no da userland | sirve de sonda, no de producto |
| Derivar de Debian o de Alpine | miles de paquetes mantenidos por otros; seguridad al día | el kernel sigue sin ser nuestro salvo que se reconstruya su paquete; la identidad es la de un derivado | resuelve el userland, que no es lo que falta |
| Yocto | paquetes, SDK, caché de construcción, SBOM de serie | curva de aprendizaje y construcciones pesadas | desproporcionado para un kernel y un BusyBox; es el candidato si hacen falta paquetes |
| Nix o Guix | repetibilidad y generaciones ya resueltas | el modelo entero (almacén, lenguaje propio) pasa a ser el de sotLinux | es una fuente de ideas; adoptarlo es ser un derivado suyo |
| Todo propio | control total | todo el trabajo, y nada contra qué comparar el resultado | contradice la decisión 8 |

## Dónde esta propuesta se aparta de las notas

Las notas que fijaron la dirección se escribieron sin el repositorio delante. En siete puntos
el repositorio dice otra cosa:

1. **Un señuelo no puede llevar marca.** Las notas dan identidad visual y lema a toda la
   familia. Dentro de una VM señuelo eso delata la caja (decisión 7). La identidad propia es
   para las ediciones que usa quien las construye.
2. **Las pruebas de ABI ya existen.** Las notas proponen una infraestructura nueva de
   compatibilidad. `just gate-gvisor-oracle` ya corre el mismo binario en Linux y en sotOs. Lo
   que sotLinux puede añadir es una pata de referencia con el kernel fijado.
3. **Un userland de sotLinux para LucAs no es una persona.** Las cajas corren los binarios
   reales de distros que existen, porque el señuelo tiene que ser creíble. Una distro que
   nadie usa no lo es. Sus binarios sirven de prueba, no de caja.
4. **Las etapas no necesitan userland.** Su `init` es del repositorio y no usa biblioteca de
   C. El BusyBox y la glibc de 0.1 se construyen porque una distribución necesita un userland
   y porque `run_linux.sh` lo aprovecha, no porque sotHyper lo pida.
5. **El kernel es 6.18.y, no «la última LTS».** La etapa exige `Linux version 6\.`. Cambiar de
   serie es un ítem aparte.
6. **ARM64 no entra en el plan.** No tiene consumidor: sotHyper es x86-64.
7. **Rust y TOML no se deciden.** No hay ninguna herramienta propia que escribir en 0.1.

## Consequences

Con la firma:

- Las etapas dejan de depender de una descarga. El kernel invitado pasa a tener fuente,
  configuración, compilador y suma conocidos, y sotOs registra esa suma en un archivo
  versionado.
- Queda la base que L2 necesita: un kernel que compilamos, con `vmlinux` y `System.map`.
- sotLinux no añade líneas al anillo 0 ni toca `abi.h`. Los presupuestos de `just sotkernel-loc`
  no cambian.
- Hay un segundo repositorio que mantener, y un contrato entre los dos que puede desalinearse.
- Buildroot y un kernel entran como dependencias de construcción, con sus actualizaciones.

Si la decisión 2 sale «directorio dentro de sotOs»: una sola historia y una sola tanda, a
cambio de que las reglas de clasificación y de estilo de sotOs tengan que acoger un árbol de
Buildroot, y de que sotLinux no pueda tener vida fuera de sotOs.

El cambio de kernel en las etapas todavía no está hecho: `tools/night/night.env` sigue
apuntando al de Alpine. Es el paso de integración de la tercera semana del plan.
