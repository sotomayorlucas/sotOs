# sotLinux · arquitectura y plan de arranque

**Estado:** propuesta del 2026-12-25. Nada de lo que describe está construido. Las decisiones
en las que se apoya están sin firmar en el [ADR 0012](../decisions/0012-sotlinux.md).

**Casa provisional:** este archivo vive en sotOs hasta que exista el repositorio de sotLinux
(decisión 2 del ADR). Cuando exista, se muda allí y aquí queda el ADR.

## 1 · Qué es

sotLinux es una distribución Linux con identidad propia: una base común de la que salen
varias imágenes, cada una para un uso. La visión es de años. El primer entregable es de
semanas y tiene un solo consumidor: las etapas de sotHyper que hoy arrancan un kernel de
Alpine bajado a mano.

Tres propiedades la definen, y las tres se comprueban con un comando:

1. **Toda entrada está fijada.** Cada fuente entra con versión y sha256. Nada es «la última».
2. **Cada imagen lleva su manifiesto.** De qué fuentes salió, con qué se compiló y qué
   archivos produjo, con sus sumas.
3. **Cada componente tiene una razón escrita y una prueba.** Si no hay quien lo pida ni
   comprobación que falle sin él, no entra.

## 2 · Lo que sotOs ya fija

Hechos leídos del repositorio el 2026-12-25. El plan sale de aquí.

- **El kernel invitado de hoy** es `vmlinuz-virt` de Alpine v3.23 (Linux 6.18.60, 12,6 MB),
  bajado el 2026-12-19. Su ruta y su sha256 están en `tools/night/night.env`, que no se
  versiona. Sin ese archivo las 14 comprobaciones de `just test-sotkernel-boot` que dependen
  de un Linux invitado no corren y la etapa dice `SKIP`.
- **Cómo se arranca.** `sotkernel/tools/build_vmm.sh` mete el bzImage y un initramfs dentro
  del ELF del monitor. El monitor lo arranca por el protocolo de 64 bits con esta línea:
  `console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 rdinit=/init pci=off nokaslr
  tsc=reliable mitigations=off loglevel=7 panic=-1 reboot=k printk.devkmsg=on`.
- **El `init` de las etapas es del repositorio**, no de una distro: `sotkernel/guest/init.c`,
  381 líneas, sin biblioteca de C. Su initramfs tiene `/init`, `/proc`, `/dev/console` y
  `/dev/kmsg`. Para una consola a mano, `sotkernel/tools/run_linux.sh` usa el BusyBox estático
  que el repositorio ya lleva.
- **Lo que las etapas leen del invitado:** la línea `Linux version 6\.` (un kernel 7.x hace
  fallar la etapa tal como está escrita); la tabla SMBIOS 2.8 y su línea `DMI:`; las banderas
  de `/proc/cpuinfo` (sin `hypervisor`, sin `vmx`, sin `avx`); un registro sin accesos a MSR
  sin atender, sin trazas y sin pánico; el costo de `rdtsc;cpuid;rdtsc` visto por un proceso;
  `/proc/self/pagemap`; un proceso que se depura a sí mismo paso a paso; y el reinicio.
- **«Linux propio» ya tiene definición** en el
  [plan de invitados híbridos](../../sotkernel/docs/hybrid-guest-plan.md): L1 es un perfil
  micro-VM (PVH y virtio), L2 un LSM `sot` dentro del kernel invitado, L3 una hypercall que
  solo vale desde la página de código de ese LSM y da `#UD` a todo lo demás. El invariante 1
  de sotHyper no prohíbe código de SOT en el kernel invitado: exige que un proceso de dentro
  no pueda notar el hipervisor.
- **Una caja señuelo es una persona coherente.** Las cajas de LucAs corren los binarios reales
  de Alpine, Debian, Fedora y openSUSE, con manifiesto de procedencia
  (`src/test/personas/*.manifest`), y ese manifiesto no viaja dentro de la imagen
  ([agregar una distro](../agregar-una-distro.md)).
- **El oráculo de la ABI ya existe.** `just gate-gvisor-oracle` corre el mismo ELF estático en
  el Linux anfitrión y dentro de sotOs; la diferencia es el hallazgo
  ([primeros resultados](../gvisor-oracle-findings.md)). La pata de referencia es el kernel
  del portátil, que cambia con cada actualización del anfitrión.
- **Las dependencias externas se fijan en `deps.lock`**, un registro por línea con URL y suma.

## 3 · Perfiles

Un perfil es una imagen con un consumidor nombrado.

| Perfil | Para qué | Quién lo consume | Cuándo |
| --- | --- | --- | --- |
| `guest-test` | kernel para las etapas, y un userland mínimo para la consola a mano | `just test-sotkernel-boot`, `run_linux.sh` | 0.1 |
| `guest-io` | lo mismo con disco y red, para la carga de E/S que el ADR 0009 dice que falta en I5 | `guest_exit_rates.py` | 0.2 |
| `reference` | un Linux de versión fijada como pata de referencia del oráculo | `gate-gvisor-oracle` | cuando una divergencia dependa de la versión del anfitrión |
| `host` | lleva KVM, la consola web y las imágenes a una máquina | quien opera sotOs | visión |
| `workstation` | sistema de uso diario | Lucas | visión |

**El kernel de un señuelo no es un perfil de sotLinux.** Lo que un atacante ve dentro de una
VM señuelo tiene que ser la distro que la persona dice ser: su `uname`, su `os-release`, sus
paquetes. Un kernel que se anuncie como sotLinux delata la caja. Para L1–L3, sotLinux aporta
la maquinaria (compilar un kernel dado con una serie de parches, de forma repetible, y entregar
su tabla de símbolos), no su nombre. La identidad la pone la persona.

## 4 · Fronteras de responsabilidad

| Asunto | Dueño |
| --- | --- |
| Qué kernel, qué configuración, qué compilador y qué paquetes lleva una imagen | sotLinux |
| Los dispositivos que ve un invitado, la ABI de VM y los invariantes de sotHyper | sotOs (`sotkernel/`) |
| Las líneas que una etapa exige de un invitado | sotOs (`qemu_test.sh`); sotLinux las cumple y lleva una copia como prueba de contrato |
| La identidad que ve un atacante | la persona, en sotOs |
| El diseño del LSM `sot` y de su hypercall | sotOs (plan híbrido); sotLinux lo compila como serie de parches |
| La ABI de Linux sobre sotKernel | LucAs. sotLinux no la implementa: es Linux |
| El oráculo de la ABI | sotOs; sotLinux puede dar la pata de referencia |

Dos reglas de dependencia:

- sotLinux no necesita a sotOs para construirse ni para arrancar. Arranca en QEMU/KVM a secas.
- sotOs depende de un artefacto de sotLinux solo por su suma. No lee su árbol de fuentes.

sotLinux no añade ninguna línea al anillo 0 de sotKernel ni toca `abi.h`.

## 5 · Construcción

### Definición y backend

La definición de una imagen es lo que no depende de la herramienta que la construye:

- `sources.lock`: cada fuente con versión, URL y sha256, en el formato de `deps.lock`.
- Fragmentos de configuración del kernel, en el formato de Kconfig: uno común y uno por perfil.
- Un directorio con los archivos propios de la imagen.
- El contrato del perfil y sus pruebas, que juzgan los artefactos y no nombran al backend.

El backend es Buildroot, usado como árbol externo (`BR2_EXTERNAL`). Por perfil, el único
archivo que solo Buildroot entiende es su `defconfig`.

No se escribe un formato propio de perfil mientras haya un solo backend. En 0.1 el `defconfig`
de Buildroot es parte de la definición, y decirlo es más barato que escribir un traductor.

### Artefactos

Cada construcción deja en `out/<perfil>/`:

| Archivo | Para quién |
| --- | --- |
| `bzImage` | el monitor (`LINUX_BZIMAGE`) |
| `vmlinux`, `System.map` | la introspección: los símbolos se conocen porque el kernel es nuestro |
| `rootfs.cpio` | `run_linux.sh` (`INITRD=`), y QEMU/KVM a secas |
| `config` | la configuración final del kernel, entera |
| `manifest.json` | quien pregunte de dónde salió la imagen |
| SBOM | el que emita el Buildroot fijado; no se escribe uno propio |

### Manifiesto

Un objeto JSON por construcción: perfil y versión; cada fuente con versión, URL y suma;
compilador, binutils y biblioteca de C con sus versiones; la etiqueta y la suma de Buildroot;
la suma de la configuración del kernel; cada archivo producido con tamaño y suma; la fecha
fijada de la construcción; y el anfitrión que construyó, marcado como entrada no fijada.

En una imagen con identidad de sotLinux el manifiesto viaja dentro. En el kernel de un señuelo
no viaja nunca: es la regla que las personas ya siguen.

## 6 · Estrategia de arranque (bootstrap)

| Etapa | Quién compila | Qué queda fuera de control |
| --- | --- | --- |
| 0 · semilla | el anfitrión (Debian testing; gcc 16.2 el 2026-12-25) compila las herramientas de Buildroot y su compilador cruzado | el compilador del anfitrión, que cambia con cada actualización |
| 1 · compilador fijado | el gcc, las binutils y la glibc que Buildroot construye de fuentes fijadas compilan todo lo que va a la imagen | lo que la semilla haya dejado en ese compilador; se mide con la prueba de repetibilidad |
| 2 · se construye a sí misma | un perfil de sotLinux con el compilador dentro construye sotLinux | la primera semilla. Es visión, no plan |

- **Buildroot:** la serie LTS 2025.02.x, por etiqueta y suma. La siguiente LTS es 2027.02; el
  cambio de serie es un ítem, con las pruebas de por medio.
- **Kernel:** la serie 6.18.y, de kernel.org, con suma y firma. Es la serie del kernel de
  Alpine que usan hoy las etapas, así que cambiar de kernel no cambia a la vez de versión.
  Fin de vida proyectado: diciembre de 2028, según fuentes secundarias; confirmar en
  kernel.org al fijarla.
- **Sonda previa.** Antes de montar el backend se compila ese kernel solo, con el compilador
  del anfitrión, y se pasa por las etapas. Es desechable. Responde lo más incierto del plan:
  si una configuración nuestra cumple las 14 comprobaciones.
- **Descargas.** Todo lo bajado va a un directorio propio y se comprueba contra `sources.lock`
  antes de usarse.

## 7 · Estructura del repositorio

```
sotLinux/
  README.md
  VERSION
  sources.lock              fuentes fijadas: Buildroot, kernel
  docs/
    architecture.md         este documento
    decisions/              decisiones propias de sotLinux
  core/
    kernel/base.config      fragmento común a todos los perfiles
  profiles/
    guest-test/
      kernel.config         fragmento del perfil
      contract.md           qué promete a su consumidor
      overlay/              archivos propios de la imagen
  backend/buildroot/        árbol BR2_EXTERNAL; lo único que sabe de Buildroot
    configs/guest_test_defconfig
  tools/
    build.sh                perfil → out/<perfil>/
    manifest.py             escribe manifest.json
  tests/
    pins/  config/  boot/  repro/
  out/                      no se versiona
```

## 8 · Pruebas

Las reglas son las de sotOs: una comprobación que no pudo correr dice `SKIP` con su motivo, y
un `SKIP` no es un `OK`; cada comprobación tiene un mutante que debe hacerla fallar por la
razón correcta; una cifra se escribe con la carga del anfitrión al medirla.

| Comprobación | Qué comprueba | Su mutante |
| --- | --- | --- |
| fuentes | cada archivo bajado coincide con `sources.lock` antes de usarse | una suma con un dígito cambiado: falla y nombra el archivo |
| configuración | cada línea de los fragmentos está en la configuración final (Kconfig descarta en silencio lo que no puede cumplir) | un fragmento que pide un símbolo que no existe |
| arranque | en QEMU/KVM a secas: llega a `init`, imprime las líneas del contrato y se apaga en su tiempo | un initramfs sin `/init`: falla por el pánico, no por el tiempo |
| contrato | en sotOs, `just test-sotkernel-boot` con la imagen: las mismas 140 líneas que con el kernel de Alpine, cifras aparte | los mutantes de sotHyper (las cuatro líneas «broken … Linux») siguen detectados con el kernel nuevo |
| repetibilidad | dos construcciones en directorios distintos dan las mismas sumas; si no, lista qué difiere | una construcción con otra fecha fijada no puede salir igual |
| tamaño y tiempo | se miden y se escriben en el manifiesto; no se juzgan | — |

En 0.1 la repetibilidad se mide y se informa. Pasa a ser condición cuando la medida diga qué
es alcanzable: la opción de Buildroot para esto está marcada como experimental.

## 9 · Plan incremental

### 0.1 · cuatro semanas

Un ítem por commit, con su comprobación y su mutante.

| Semana | Ítem | Hecho cuando |
| --- | --- | --- |
| 1 | Repositorio, `sources.lock` y la comprobación de fuentes | la comprobación y su mutante |
| 1 | Sonda: kernel 6.18.y con configuración mínima y el compilador del anfitrión | `just test-sotkernel-boot` con ese kernel: las 14 comprobaciones en `OK`. Queda el fragmento, y el tamaño y el tiempo de arranque junto a los del kernel de Alpine |
| 2 | Buildroot fijado construye su compilador y el mismo kernel | la comprobación de configuración y su mutante; el contrato se mantiene |
| 2 | Userland: BusyBox y glibc en un `rootfs.cpio`, con el `init` de BusyBox | la comprobación de arranque y su mutante |
| 3 | Integración: la imagen pasa a ser el kernel de las etapas | tanda completa de sotOs: 137 `OK`, 0 `FAIL`, 3 `SKIP`, las mismas 140 líneas; `run_linux.sh` da una consola con el userland de sotLinux |
| 3 | sotOs registra la suma esperada en un archivo versionado y la etapa dice qué kernel corrió | la etapa falla si la suma no coincide |
| 4 | Manifiesto, SBOM y medida de repetibilidad | el manifiesto se valida contra los archivos; la medida se informa |
| 4 | 0.1: documentación de uso; la consola web muestra qué kernel invitado se usó | etiqueta local `v0.1` |

El kernel de Alpine se conserva una versión más para comparar a mano. No entra en la tanda:
cada arranque de invitado cuesta tiempo de tanda.

Si en la sonda una comprobación falla porque el kernel nuestro toca algo que el de Alpine no
toca (un MSR, un dispositivo), eso se anota como hallazgo sobre el monitor y se decide caso por
caso si se corrige el monitor o la configuración.

### Después de 0.1

No hay fechas. Cada paso entra cuando existe la necesidad que lo pide.

| Paso | Lo trae |
| --- | --- |
| `guest-io`: disco AHCI y tarjeta 82574L, sin `pci=off` | I5 del plan híbrido necesita un invitado con E/S real |
| s6 y s6-rc | el primer perfil con dos o más servicios que supervisar |
| Cambio a Buildroot 2027.02 | su publicación |
| Perfil micro-VM (L1) | que el monitor sirva PVH y virtio; es trabajo de sotHyper antes que de sotLinux |
| Kernel con serie de parches y tabla de símbolos por construcción (L2) | el diseño del LSM `sot`, que es de sotOs |
| `reference` | una divergencia del oráculo que cambie con el kernel del anfitrión |
| `host` | la decisión de llevar sotOs a una máquina que no sea el portátil |

## 10 · Lo que queda fuera, y qué lo traería

| Idea | Entra cuando |
| --- | --- |
| Constructor de imágenes propio | exista un segundo backend, o Buildroot no pueda expresar un perfil |
| Gestor de paquetes propio | una edición instalada en disco necesite actualizarse sin reconstruir la imagen |
| Grafo de estado y órdenes de explicación | exista esa edición instalada; para una imagen, el manifiesto ya responde de dónde salió cada cosa |
| Infraestructura de pruebas de ABI | ya existe: es el oráculo de gVisor |
| `init` propio | s6 se haya usado en un perfil y haya una limitación medida y escrita |
| Escritorio, uso diario, construirse a sí misma | exista `host`, y haya respuesta a quién sigue los avisos de seguridad de cada paquete |
| ARM64 | haya un consumidor; sotHyper es x86-64 |
| Lenguaje y formato de las herramientas propias | exista la primera que no sea un guion de construcción |

## 11 · Riesgos y lo que no se sabe

1. **El compilador del anfitrión.** No está probado que las herramientas de un Buildroot de la
   serie 2025.02 ni un kernel 6.18 compilen con gcc 16. Si no, la salida es construir dentro de
   una raíz de Debian estable fijada por fecha. Se sabe el primer día de la semana 1.
2. **Un kernel recortado no es el de Alpine.** Puede tocar otros MSR y otros dispositivos. Es
   el motivo de hacer la sonda antes que nada.
3. **La repetibilidad no está garantizada** entre directorios ni entre máquinas. Se mide.
4. **El tiempo de arranque es una hipótesis.** Un kernel recortado debería arrancar antes que
   `vmlinuz-virt`, y eso daría margen a la correa de cinco segundos de las etapas (H-038 midió
   de 3,2 a 4,2 s con 5 a 8 CPU ajenas). No está medido.
5. **Dos repositorios.** El contrato puede desalinearse. La copia en sotLinux avisa pronto; el
   juez sigue siendo la tanda de sotOs.
6. **El alcance.** La visión es de diez años y el plan de cuatro semanas. La tabla de la
   sección 10 es la defensa: nada de ella entra por entusiasmo.
7. **Sostener una distro de uso diario** obliga a seguir los avisos de seguridad de cada
   paquete, sin fin. Buildroot lo hace tres años para lo que empaqueta en una LTS; fuera de
   eso el trabajo es de quien mantiene sotLinux.

## Fuentes externas

Consultadas el 2026-12-25.

- Linux 6.18 como kernel de soporte largo y su fin de vida proyectado:
  [Thomas-Krenn](https://www.thomas-krenn.com/en/wiki/Linux_longterm_kernel_versions),
  [Phoronix](https://phoronix.com/news/linux-6.18-lts-6.12-6.6-extend).
- Series LTS de Buildroot: [buildroot.org](https://buildroot.org/lts.html),
  [anuncio de 2026.02](https://lwn.net/Articles/1061543/).
- SBOM en Buildroot: [manual](https://buildroot.org/manual.html).
