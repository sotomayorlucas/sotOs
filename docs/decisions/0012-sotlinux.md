# 0012 · sotLinux: una distribución propia, y su primer entregable para sotHyper

**Status:** accepted (2026-12-25), con las seis precisiones de la sección «Precisiones de la firma»;
enmendado el mismo día (sección «Enmienda», al final): 0.1 lleva dos perfiles.
**Date:** 2026-12-25
**Deciders:** propietario de sotOs.
**Plan:** vive en el repositorio de sotLinux, que es propio. Este ADR se lee sin él: lo que sotOs
necesita saber de sotLinux está en la enmienda.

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
| 1 | Alcance | solo el invitado de sotHyper · distribución con perfiles, y el invitado primero | distribución con perfiles como visión; hasta cerrar 0.1 solo se construye el perfil `guest-test` | Lucas, 2026-12-25; enmendada el mismo día: 0.1 lleva también `minimal` |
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

## Enmienda del 2026-12-25 · el perfil `minimal` y el alcance de 0.1

Lucas la aprobó el 2026-12-25, con las dos primeras etapas de sotLinux ya construidas. Llegó
como la firma: en una nota pegada en la conversación, que se tomó como suya. Pidió que este
documento se entienda sin tener delante el repositorio de sotLinux, y por eso esta sección no
remite a ningún archivo de allí.

### Qué cambia

La decisión 1 decía que hasta cerrar 0.1 solo se construía el perfil `guest-test`. La primera
versión de sotLinux lleva dos perfiles:

| Perfil | Qué es | Quién lo consume |
| --- | --- | --- |
| `guest-test` | un kernel Linux 6.18.y, sin userland, hecho para ejercitar un hipervisor | la tanda de etapas de sotOs |
| `minimal` | un sistema que se usa por sí mismo: kernel propio, glibc, BusyBox como `init`, una shell por la consola serie y su `/etc/os-release` | quien lo arranca; la consola a mano de sotOs (`run_linux.sh`), cuando llegue la integración |

El motivo es que sotLinux es una distribución y no solo quien provee un kernel a sotHyper, y la
primera versión tiene que mostrarlo con un sistema que arranca y corre programas. Su nombre
tentativo es «sotLinux 0.1 — Turing».

Las decisiones 2 a 8 y las seis precisiones quedan como se firmaron. Siguen fuera de 0.1 un
gestor de paquetes, un `init` propio, herramientas de administración propias y todo lo gráfico.

### Cómo evolucionó el alcance

| Momento | Alcance de 0.1 | Por qué |
| --- | --- | --- |
| Firma | `guest-test`: un kernel propio para las etapas | era lo que sotOs necesitaba, y nada más estaba justificado |
| Enmienda | `guest-test` y `minimal` | una distribución de propósito general necesita un primer sistema que se use solo; el userland ya estaba previsto para `run_linux.sh` (punto 4 de «Dónde esta propuesta se aparta de las notas») |

`minimal` no añade nada a lo que sotOs espera de `guest-test`. Hacia la CPU y hacia lo que el
monitor emula los dos kernels son iguales; el de `minimal` suma lo que un userland necesita
(hilos, `epoll`, `tmpfs`, sockets locales y lo demás). No tiene red ni disco.

### Dos repositorios independientes

- sotLinux tiene repositorio, historia y numeración de versiones propios. Ninguno de los dos
  contiene al otro ni lo necesita para construirse: sotOs no construye sotLinux ni lee su árbol
  de fuentes, y sotLinux se construye y se prueba sin sotOs, en QEMU/KVM.
- Lo único que los une es el contrato de artefactos de abajo. Si el contrato y la tanda de
  sotOs no coinciden, manda la tanda.
- Publicar cada repositorio es una decisión aparte para cada uno. A la fecha de esta enmienda
  el de sotLinux no está publicado.

### Dónde está el documento de arquitectura

El plan, la arquitectura, la visión, el contrato de artefactos completo, las decisiones propias
y los resultados de cada experimento de sotLinux viven en su repositorio, en su carpeta `docs/`.
Cuando ese repositorio tenga una dirección pública, se anotará aquí. Mientras no la tenga, lo
que este ADR afirma de sotLinux está escrito en esta sección, y nada de sotOs depende de leer
aquellos documentos.

### El contrato de artefactos entre los dos proyectos

sotLinux entrega, por perfil, un directorio de archivos. sotOs usa esos archivos y nada más.

| Archivo | Qué es | Para qué lo usa sotOs |
| --- | --- | --- |
| `bzImage` | el kernel: imagen de arranque de Linux x86, protocolo 2.12 o posterior, con entrada de 64 bits | lo arranca el monitor de sotHyper (`LINUX_BZIMAGE`) |
| `vmlinux`, `System.map` | el mismo kernel sin comprimir y su tabla de símbolos | la introspección desde fuera del invitado; leer una traza |
| `kernel.config` | la configuración efectiva | saber con qué se compiló |
| `manifest.json` | de qué fuentes, con qué fragmentos y con qué compilador salió, y la suma de cada archivo | la procedencia |
| `SHA256SUMS` | la suma de cada archivo | comprobar lo recibido: `sha256sum -c SHA256SUMS` |
| `licenses.tsv` | cada componente, con la licencia que declara su fuente y la suma de cada texto de licencia; dice cuáles van en la imagen y cuáles solo la construyeron | saber bajo qué licencias está lo que se arranca |
| `rootfs.cpio`, solo en `minimal` | el userland como initramfs | `run_linux.sh` (`INITRD=`) |
| `sbom.cdx.json`, solo en `minimal` | los paquetes de la imagen con versión y licencia, en CycloneDX 1.6 | auditar la imagen |

Lo que `guest-test` promete a las etapas:

1. Arranca por el protocolo de 64 bits y se anuncia como `Linux version 6.18.<n>-sotlinux`.
2. Corre un `/init` de un initramfs con la línea de órdenes que el monitor le pasa, y le da lo
   que el `init` de las etapas usa: `/dev/kmsg`, `/proc`, `iopl`, las señales con paso a paso y
   el reinicio.
3. Lee las tablas que el monitor sirve y maneja los dispositivos que emula.
4. Es representativo hacia la CPU y hacia lo que el monitor emula, y mínimo hacia lo demás: en
   esas zonas compila dentro lo mismo que el kernel `virt` de Alpine al que reemplaza, y cada
   diferencia tiene un motivo escrito. Un kernel recortado al mínimo ejercitaría menos al
   hipervisor.
5. Conserva el diagnóstico: puede imprimir un aviso y una traza con nombres. Quitarlo cambiaría
   lo que las etapas pueden comprobar.

Lo que no promete: no es el kernel de una VM señuelo (decisión 7), y que pase las etapas no
dice que un proceso de dentro no pueda notar el hipervisor.

Lo que pone sotOs: identifica el kernel por su suma, que queda en un archivo versionado, y la
etapa dice qué kernel corrió y falla si la suma no coincide. Eso es el paso de integración, que
a la fecha de la enmienda no estaba hecho (ver «La integración», abajo).

### Estado a la fecha de la enmienda

Medido, en una máquina:

- El kernel de `guest-test` se construye de la fuente de Linux 6.18.71 con un compilador que
  sotLinux construye de fuentes con suma (gcc 14.4.0, con el Buildroot 2025.02.21 fijado). Dos
  construcciones en directorios distintos dan los mismos bytes.
- La tanda de etapas de sotOs con ese kernel, una vez y con la máquina tranquila: 137 `OK`,
  0 `FAIL` y 3 `SKIP`, los mismos que con el kernel de Alpine, y las 140 líneas iguales con las
  cifras normalizadas. La prueba de la consola del monitor pasa.
- `minimal` arranca en QEMU/KVM hasta una shell y corre un programa en C enlazado con su glibc.

No medido: `minimal` bajo sotHyper, AMD, hardware real y otra máquina de construcción.

sotOs sigue arrancando el kernel de Alpine en sus etapas. Durante la transición ese kernel se
conserva como referencia de comparación.

### La integración · 2026-12-25

Hecha el mismo día, después de la enmienda. El estado de arriba queda como se escribió; esto es
lo que cambió.

**Las etapas arrancan el kernel de `guest-test`.** `sotkernel/tools/guest-kernel.lock` lleva la
suma de cada kernel que las etapas aceptan, con un papel: uno es el de las etapas, y el de
Alpine queda como referencia. La tanda dice qué kernel arranca antes de sus etapas de Linux, y
falla si la suma no está en ese archivo. Con el kernel de referencia corre, y su línea dice que
no es el de las etapas. Cambiar de kernel es cambiar ese archivo en el commit que informa la
tanda con el nuevo.

Medido, en una máquina y con ella tranquila: la tanda con el kernel fijado da 138 `OK`,
0 `FAIL` y 3 `SKIP`. Son las 140 líneas de la tanda con Alpine, cifras aparte, y la nueva. Con
el mismo kernel y un byte más, la tanda falla.

**`minimal` arranca sobre el monitor.** `run_linux.sh` acepta un initramfs entero
(`ROOTFS=`). Con el kernel y el userland de `minimal`: llega a pedir usuario, da una sesión por
la consola serie, corre un programa en C enlazado con su glibc, un proceso suyo no ve las
marcas `hypervisor`, `vmx` ni `svm` en la CPU, y se apaga en orden. Tres veces, las tres igual.

Lo que no pasó: el registro del kernel de ese invitado trae cuatro mensajes de nivel error que
en QEMU/KVM no aparecen, uno de PCI y tres de ACPI. Vienen de la máquina que el monitor
presenta, no de la imagen: los kernels de las etapas, el de `guest-test` y el de Alpine, anotan
los mismos cuatro. Están en la lista de trabajo como H-042, propuesto y sin aceptar.

**La consola web** dice qué kernel invitado arrancó cada ejecución, y avisa si en el periodo
que se mira hubo más de uno.

Sigue sin medir: AMD, hardware real y otra máquina de construcción.

### El cierre de sotLinux 0.1 · 2026-12-26

Lucas aprobó el cierre técnico de sotLinux 0.1 «Turing» y sotLinux lo etiquetó en su
repositorio, que sigue local. Lo que eso cambia aquí, y lo que no:

- **El kernel de las etapas no cambia.** El cierre le puso a sotLinux su número de versión
  definitivo, que viaja en el manifiesto y no en el kernel: el `bzImage` de `guest-test` es el
  mismo byte a byte, y `guest-kernel.lock` no se toca. La tanda no se volvió a correr.
- **H-042 queda aceptado** como incidencia reproducible de compatibilidad y de diagnóstico. El
  veredicto negativo se conserva: `minimal` sobre el monitor sigue fallando en el paso que lee
  los niveles del registro del kernel, medido otra vez con la imagen de la versión. No bloquea
  el cierre de sotLinux 0.1, cuyo alcance es QEMU/KVM. Antes de tocar el monitor faltan dos
  decisiones de diseño, que el ítem enumera.
- **La licencia de lo propio de sotLinux sigue pendiente**, hasta resolver la titularidad y la
  vinculación institucional del proyecto. Mientras, sus imágenes no se distribuyen. Lo de
  terceros está inventariado en cada imagen.
- **Lo que sigue en sotLinux no está empezado.** Su estudio de viabilidad apunta a un perfil
  con compilador y disco. Un Linux con disco sobre el monitor pide lo mismo que H-042 deja
  abierto, que ese Linux vea el PCI que el monitor ya emula: es el punto donde el trabajo de
  sotLinux volvería a pedir trabajo aquí.

Los dos repositorios siguen sin publicar.

### sotLinux 0.2 empieza, y qué pide de sotOs · 2026-12-26

Lucas dio por cerrada la 0.1 y autorizó el comienzo de sotLinux 0.2 «Dijkstra», con el alcance
escrito en la decisión 0005 de sotLinux: compilar aplicaciones en C dentro de sotLinux, sin red,
en un perfil nuevo. Visto desde aquí:

- **0.2 no pide nada de sotOs.** La persistencia del perfil nuevo se implementa y se valida solo
  en QEMU/KVM. Que un Linux con disco corra sobre el monitor queda para después de 0.2, y con
  ello el punto donde el trabajo de sotLinux volvía a pedir trabajo aquí.
- **El perfil `guest-io` queda postergado.** Era el invitado con disco y red que el plan híbrido
  anotaba para medir salidas de VM con E/S real. Mientras no exista, esa medida sigue sin
  hacerse, y eso no cambia ninguna etapa de hoy.
- **El kernel de las etapas y `guest-kernel.lock` no cambian.** Los contratos de `guest-test` y
  de `minimal` se preservan por decisión. La versión 0.1.0 se reconstruyó entera sin red
  después del cierre y salió con los mismos bytes, el `bzImage` de las etapas incluido.
- **H-042 sigue como estaba:** aceptado como incidencia, con su veredicto negativo.

Los dos repositorios siguen sin publicar. La historia ya pública de sotOs se preserva, con sus
etiquetas históricas.
