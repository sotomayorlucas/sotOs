# Problemas abiertos

Problemas acotados, pensados para un trabajo práctico, una tesis de licenciatura
o un proyecto de materia (Sistemas Operativos, Ingeniería de Software, Lógica y
Computabilidad, Seguridad, del DC-FCEN-UBA). Cada uno dice por dónde empezar a
leer, qué habría que entregar y cómo se sabría que está hecho.

P-04 está cerrado y P-05 lo está en su parte principal (v0.1.1); quedan en la
lista con lo que falta. El resto no está resuelto. Los que tienen un
`TODO(clementina)` en el código lo referencian. El orden en que se piensan
encarar está en [ROADMAP.md](ROADMAP.md).

| # | Problema | Área | Tamaño |
|---|---|---|---|
| P-01 | Syscalls de Linux que seL4 interpreta como propias | SO | tesis |
| P-02 | Verificar el reconocedor generado, no probarlo | Métodos formales | tesis |
| P-03 | LucAs: de un proceso a un sistema | SO | varios TPs |
| P-04 | ~~Anillos con índices de un solo escritor~~ **cerrado en v0.1.1**; queda modelarlos | SO / concurrencia | TP |
| P-05 | ~~Cápsulas con firma y claves por slot~~ **hecho en v0.1.1**; quedan rotación y custodia | Seguridad | TP |
| P-06 | Shadow Twin: timeouts, minimización y proyección completa | Testing | tesis |
| P-07 | Driver virtio-gpu de sDDF al transporte nuevo; driver virtio-input upstream (teclado y puntero **hechos en v0.2**) | SO | TP |
| P-08 | Clementina en RISC-V | SO | TP largo |
| P-09 | sotHyper detrás de Mercury | Virtualización | tesis |
| P-10 | `wayland_bridge`: **hecho en v0.2 para LucAs** con un cliente Wayland de socket; faltan sotHyper (el camino para GTK/SDL) y lo que pide un toolkit | Gráficos | TP largo |
| P-11 | sotFS como PD | SO / FS | tesis |
| P-12 | Probar las invariantes del SDF en vez de chequearlas | Métodos formales | TP |
| P-13 | Contratos con estado | Lenguajes | tesis |

---

## P-01 · Syscalls de Linux que seL4 interpreta como propias

**El problema.** LucAs atrapa las llamadas de un binario Linux porque seL4 no
reconoce el número: Linux lo pone en x8 y seL4 lo busca en x7. Pero x7 es un
registro cualquiera para el código Linux. Si en el momento del `svc` contiene
un valor que coincide con una llamada de seL4, el kernel la ejecuta y LucAs
nunca se entera. sotOs lo resolvía con un parche al kernel
(`seL4_TCBFlag_linuxABI`); Clementina no parchea.

**Qué se sabe.** El hijo solo tiene las capacidades mínimas de un PD de
Microkit, así que el daño es a sí mismo. La emulación deja de ser fiel.

**Qué hay que hacer.** Caracterizar el problema (qué valores de x7, con qué
frecuencia aparecen en binarios reales compilados con GCC y Clang) y evaluar
salidas que no toquen el kernel: reescritura binaria de los `svc`, un vCPU por
proceso (`svc` desde EL1 invitado), o proponer upstream un mecanismo general.

**Empezar por.** `execution/lucas/lucas.c` (`fault()`), el manual de seL4
(faltas) y, para el parche original, tag `archive/pre-clementina`: `docs/hardening.md`.

**Hecho cuando.** Hay una medición sobre un corpus de binarios y un prototipo de
al menos una salida, con su costo.

## P-02 · Verificar el reconocedor generado

**El problema.** La frontera depende de que el C que emite `comic-rs` reconozca
exactamente el lenguaje de la gramática. Hoy eso se sostiene con pruebas
diferenciales entre backends del mismo autor.

**Qué hay que hacer.** Elegir un camino y recorrerlo para el contrato de
Modbus: (a) una semántica formal de comic y una prueba de que el backend la
preserva; (b) validación por traducción, contrato por contrato; (c) generar a
un lenguaje con extracción verificada. Comparar con EverParse y Vest.

**Empezar por.** `mercury/langsec/spec/COMIC-v0.md` y
`mercury/langsec/comic-rs/src/emit_c.rs`.

**Hecho cuando.** Hay una prueba mecanizada, para al menos un contrato, de que
el reconocedor acepta una entrada si y solo si la especificación la acepta.

## P-03 · LucAs: de un proceso a un sistema

LucAs atiende 17 llamadas para un proceso de un hilo, y 9 más solo en un slot
gráfico (v0.2, `execution/lucas/lucas_gfx.c`: lo que usa un cliente Wayland).
La hoja de versiones acota este problema: LucAs es para servicios chicos y no
se lo lleva a cientos de llamadas; lo pesado va a sotHyper. Dentro de ese
límite, cada ítem es un TP:

- `mmap`/`munmap` anónimo y `mprotect` sobre la región del invitado, en todo
  slot (hoy `mmap` solo existe en el slot gráfico: `execution/lucas/guest_shm.c`).
- Hilos (`clone`, `futex`, TLS vía `tpidr_el0`).
- Señales.
- ELF estático-PIE y enlazado dinámico (el LucAs de sotOs los tenía).
- `stdin` desde la ventana del slot.
- Un timer en el slot para honrar los timeouts de `select`.
- Correr BusyBox estático.

**Empezar por.** `execution/lucas/lucas.c` (`dispatch()`) y, como referencia de
alcance, tag `archive/pre-clementina`: `src/lucas/` (x86_64, ~250 llamadas).

## P-04 · Anillos de un solo escritor (cerrado en v0.1.1)

**Hecho.** Cada anillo de `sot/ring.h` son dos regiones: la del productor
(índice de escritura y datos) y una página del consumidor (índice de lectura).
Ninguna región de un contrato sot está mapeada con escritura en dos PDs:
`tests/check_sdf.py` lo exige (invariante I8, con un defecto plantado) y
`tests/host/ring_test.c` corre cada extremo con sus permisos reales.

**Lo que queda, como TP.** Modelar el anillo bajo memoria débil, como hizo sDDF
con GenMC para sus colas serie, y probar que con `acquire`/`release` el
consumidor nunca lee datos sin publicar. Hoy eso se sostiene con pruebas.

## P-05 · Cápsulas firmadas (hecho en v0.1.1; quedan rotación y custodia)

**Hecho.** Firma Ed25519 sobre el encabezado completo de cada cápsula, una clave
por enlace, la semilla solo en el emisor, aprovisionamiento en el build con
`tools/mkkeys.c`.

**Lo que queda.**

- **Rotación en ejecución.** Cambiar una clave hoy es reconstruir la imagen.
- **Custodia.** La semilla está en claro en la imagen de arranque y en la
  memoria del emisor. ¿Arranque medido? ¿Un PD de claves que firme por los demás?
- **Qué atestigua una cápsula fuera del sistema** (guardada como evidencia):
  hace falta una identidad de la instalación, no solo del enlace.
- **Auditar la implementación**: es propia, compacta y probada contra el RFC
  8032, pero nadie la revisó contra canales laterales.

**Empezar por.** `mercury/capsules/capsule.h` y `tools/mkkeys.c`.

## P-06 · Shadow Twin completo

- **Timeouts.** Un gemelo que no termina deja a Shadow Twin esperando. Usar el
  timer de sDDF o las faltas de timeout de MCS.
- **Minimización.** El oráculo de MercuriOS reducía cada hallazgo y emitía un
  `.mrepro`. Portarlo desde el oráculo de MercuriOS v0.5 (`kernel/user/oracle05.rs`
  en ese proyecto, externo a este repositorio).
- **Proyección.** Hoy los campos que leyó el legado se infieren de su
  respuesta, y la dirección de una lectura no se ve. Opciones: un gemelo
  instrumentado, o comparar el estado del mapa después de cada pedido.
- **Respuestas.** Comparar la respuesta del slot real con la del gemelo.

## P-07 · Drivers hacia upstream

- El driver virtio-gpu de sDDF incluye una cabecera que el propio sDDF borró
  (commit `ff465ea2`); no compila ni en 0.7.0 ni en `main` al 2026-12-09.
  Clementina recupera la cabecera del historial en el build. Portar el driver a
  `sddf/virtio/transport` y proponerlo. De paso: el driver indexa una tabla con
  el id de pedido del cliente sin acotarlo.
- `drivers/virtio_input/` sigue el patrón de sDDF. **Hecho en v0.2:** un PD
  atiende teclado y tableta (`virtio-tablet`, posición absoluta) sobre un
  anillo, y lee de la configuración del dispositivo su nombre y el rango de
  sus ejes. **Falta:** mouse relativo (`virtio-mouse`: el compositor solo
  entiende posición absoluta), la statusq (LEDs), multitouch, y proponer una
  clase "input" upstream.
- El compositor repinta por rectángulos, pero su backend junta todo el daño en
  una sola caja antes de pedirle al driver la transferencia: dos repintados
  lejanos entre sí transfieren todo lo que hay en el medio.

## P-08 · Clementina en RISC-V

La verificación de MCS está más avanzada en RISC-V que en AArch64, y MercuriOS
nació en rv64gc. Llevar el corte vertical a `qemu_virt_riscv64`: los PDs
nativos y Mercury no dependen de la arquitectura; LucAs sí (números de llamada,
registros, la instrucción `ecall`), y P-01 cambia de forma. sotHyper depende de
la extensión H.

## P-09 · sotHyper detrás de Mercury (primera respuesta en un perfil aparte)

La pregunta: Mercury valida mensajes de aplicación y una NIC virtual transporta
tramas Ethernet; ¿dónde se termina TCP para un invitado que trae su propia pila?

**Hecho.** Una respuesta, en `system/clementina_nanovm.system`: *Split-TCP
dentro del VMM*. La NIC virtio del invitado no llega a ninguna red: su otro
extremo es una pila TCP local a `sothyper_vmm_0`, que abre hacia el invitado una
conexión por cada conexión que Mercury aceptó y solo escribe en ella el
contenido de cápsulas MCP1 verificadas. Consola por virtio-console hacia
`sotsh`, control por `sot/ctl.h`, sin UART ni dispositivos físicos en la VM. La
topología la comprueba `tests/check_sdf.py` (N1 a N7) y el camino completo
`tests/smoke_nanovm_mercury.py`.

**Lo que queda.**

- **Un reloj para el slot** que no sea un PD compartido con el lado no
  confiable. Hoy los temporizadores de la pila local avanzan solo cuando el VMM
  corre.
- **Varios puertos y contratos**, y **conexiones que nacen en el invitado**
  (egreso gobernado). Hoy hay un puerto, un contrato y solo tráfico entrante.
- **Endurecer la emulación**: la emulación de dispositivos procesa datos del
  invitado y no está auditada; hoy se asume que el VMM es comprometible.
  ¿Validar antes de libvmm, o un VMM mínimo propio para este uso?
- **Reinicio completo** (estado del GIC virtual) y **varios vCPU**.
- **Integrar al escritorio**: el gate sella para un solo slot, elegido en el
  build. Enrutar entre slots es un cambio de su contrato.
- **Shadow Twin para una nanoVM**: ¿qué es un gemelo desechable de un kernel?
- **Medir**: no hay ninguna cifra de rendimiento.

**Empezar por.** `execution/sothyper/README.md` (diseño y límites).

## P-10 · `wayland_bridge`

El compositor habla el formato de cable de Wayland sobre anillos.

**Hecho en v0.2.** `userland/wayland_bridge/bridge.c` traduce un socket Wayland
a esos anillos (descriptor del pool, copia de píxeles en cada `commit`, mapa de
teclado xkb con descriptor). LucAs lo aloja y le emula al invitado el socket,
`memfd_create` y `mmap`. Un cliente Wayland de socket (`wl_demo`, proceso Linux
aarch64) abre dos ventanas dentro del sotBox del slot 1, con puntero y teclado.
La libwayland-client real del host pasa por el puente hasta el pool.

**Falta** para la meta original (una aplicación GTK o SDL sin modificar dentro
de un sotBox), en el orden de `userland/wayland_bridge/README.md`: el puente
para sotHyper (un proxy en el invitado y un dispositivo virtio; depende de
P-09), que es el camino para software sin modificar; las interfaces que un
toolkit exige y el compositor no tiene (`wl_output`, `wl_subcompositor`,
popups, `wl_data_device_manager`); y mensajes de 4096 bytes. El slot gráfico de
LucAs es un andamio para probar el puente, no el destino: no se planea llevarle
una libc completa ni libwayland.

## P-11 · sotFS como PD

sotFS (grafo de inodos tipado, WAL con CRC, reescrituras todo-o-nada) no se
migró: su núcleo depende del dispositivo de bloques. Desacoplarlo, ponerlo
detrás de `virtio_blk` de sDDF como un PD, y usarlo para tres cosas que hoy son
constantes de build: la imagen del invitado, la bitácora de Mercury y los
hallazgos de Shadow Twin. Ver `core/sotfs/README.md`.

## P-12 · Probar las invariantes del SDF

`tests/check_sdf.py` chequea alcanzabilidad sobre un grafo no dirigido. Dar una
semántica al SDF (qué flujos de información permite un conjunto de mapeos con
permisos y canales), enunciar G1 a G3 de `ARCHITECTURE.md` sobre ella y
decidirlas, por ejemplo con Alloy o TLA+. Relacionarlo con las pruebas de
integridad y confidencialidad de seL4.

## P-13 · Contratos con estado

comic describe un mensaje. Un protocolo tiene estado: una respuesta solo vale
después de su pedido, un `WRITE` solo después de autenticarse. Hoy esa parte
está escrita a mano en `gate.c` (`on_response()` correlaciona con el pedido
pendiente). Extender comic, o agregar un lenguaje de sesiones al lado, para que
también eso se genere.
