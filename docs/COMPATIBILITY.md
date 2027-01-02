# Compatibilidad

Qué promete no cambiar sotOs "Clementina" en la serie 1.x, y qué corre en cada
lado. Lo que no figura acá no está prometido, aunque hoy funcione.

## 1. Lo congelado

| Contrato | Qué es | Cómo se comprueba que no cambió |
|---|---|---|
| `sot/*.h` ([core/ipc_contracts](../core/ipc_contracts/include/sot)) | los registros que cruzan de un PD a otro: tamaño de cada estructura, lugar y tamaño de cada campo, valor de cada constante | `tests/check_frozen_contracts.py` compila las cabeceras con los compiladores de las dos arquitecturas y con el del host, y compara cada valor (476 en 1.0, 664 con lo que agregó 1.1) con `core/ipc_contracts/contracts-1.0.txt` |
| Formato en disco de sotDB ([core/sotdb](../core/sotdb/README.md)) | páginas, superbloque dual, nodos, cadena de libres | la base que escribe el motor con una historia fija es, byte a byte, la de `core/sotdb/format-1.0.txt`; y la lee un lector que no comparte código (`tests/sotdb_image_check.py`) |
| Imagen de programa firmada (`sot/image.h`) y paquete de evidencia (`sot/export.h`) | lo que entra y lo que sale de la máquina | están en `sot/*.h`, y `tools/verify_evidence.py` lee el segundo sin compartir código |
| Z Server (`sot/zsurface.h`, `sot/zwm.h`), **desde 1.1** | lo que un cliente y `z_core` se dicen de píxeles, y `z_core` y `z_wm` de ventanas | están en `sot/*.h`: se agregaron en 1.1 y desde entonces tampoco cambian |
| Superficie de LucAs | 17 llamadas de Linux | `tests/check_lucas_syscalls.py`, leyendo los binarios |
| Superficie de dAVE | 27 funciones de Windows: las 20 de 1.0 y, desde 1.4, 7 agregadas al final | `tests/check_dave_imports.py`, leyendo los binarios |

Las reglas de la serie 1.x:

- **Agregar al final está permitido.** Una operación nueva, un campo que ocupa lo
  que era relleno, una estructura nueva. Se anota con
  `check_frozen_contracts.py --update`, que rechaza lo que no sea un agregado.
- **Cambiar o sacar pide una versión 2.** Vale también para el significado: un
  campo que pasa a querer decir otra cosa cambió, aunque mida lo mismo. Eso no lo
  nota ninguna prueba; es una regla.
- **La identidad de un contrato de red es su hash.** `modbus_tcp.* v1`,
  `dnp3.* v2` y `resp.* v1` no se editan: una gramática distinta es otra versión,
  con otro hash, y las cápsulas y los `.mrepro` dicen cuál fue.
- **LucAs no crece. dAVE creció una vez, y hay que decirlo.** En 1.0 esta regla
  decía "LucAs y dAVE no crecen". En 1.4 dAVE sumó 7 funciones para poder
  correr un servicio HTTP (línea de comandos, entorno, cuatro que contestan
  algo fijo y una de sockets): fue un pedido explícito de ese hito, y va contra
  la letra de la regla como estaba escrita. Lo que se mantuvo: las 20 de 1.0
  conservan su número y su significado, las nuevas van al final, ninguna le da
  al programa un canal, una región ni un reloj, y la lista entera está
  auditada contra los binarios. LucAs sigue en 17 llamadas. Un programa que
  necesita más que eso va a sotHyper.

Lo que **no** está congelado: las rutas, el JSON y la página de sotWeb (v1.5;
lo congelado del panel es `sot/web.h`, lo que se dicen los PDs entre sí); los nombres y la cantidad de PDs, la topología del
SDF, los textos que contesta `sotsh`, lo que se imprime por el serie, y las
cabeceras que no están en `sot/`. El formato de la bitácora de sotFS (versión 2)
está versionado y un disco con otra se rechaza sin tocarlo, pero no se promete.

## 2. Qué corre en cada arquitectura

Las dos se probaron **solo en QEMU** (11.1.4). No se probó ninguna placa real.

| | aarch64 (`qemu_virt_aarch64`, cortex-a53) | rv64gc (`qemu_virt_riscv64`) |
|---|---|---|
| Escritorio, red, disco, Mercury, Shadow Twin, sotDB | sí | sí |
| Slot 0 · Modbus/TCP · LucAs con libmodbus 3.1.10 | sí | sí |
| Slot 1 · sotHyper (Linux en una nanoVM) | sí | **no**: el kernel del SDK no trae la extensión H |
| Slot 2 · DNP3 · LucAs con opendnp3 2.0.1 | sí | sí |
| Slot 3 · RESP · LucAs con el lector de hiredis 0.14.1 | sí | sí |
| Slot 4 · dAVE (Windows ARM64), un medidor Modbus | sí | **no**: no hay Windows para esa arquitectura |
| Slot 5 · HTTP/1.1 · LucAs con un servidor propio (desde 1.3) | sí | sí |
| Slot 6 · HTTP/1.1 · dAVE con `httpd.exe` y gemelo de Shadow Twin (desde 1.4) | sí | **no** |
| sotTrace y el paquete forense (desde 1.3) | sí | sí |
| sotWeb, el panel web del operador (desde 1.5) | sí | sí, sin las acciones sobre slots que esa placa no tiene |
| Programas gráficos de Linux en el escritorio | sí, por el slot 1 | **no** |
| Cargar un programa firmado desde sotDB | slots 3 y 4 | slot 3 |
| Evidencia firmada | sí | sí |
| Perfil sin escritorio (`make run-nanovm`) | sí | **no** |

## 3. Qué programa entra en qué slot

| | LucAs (Nivel 2) | dAVE (Nivel 2) | sotHyper (Nivel 3) |
|---|---|---|---|
| Qué es | un servidor de ABI de Linux con 17 llamadas | un servidor del Win32 de consola con 27 funciones | una máquina virtual con un Linux entero |
| Para qué | un servicio chico y estático | un servicio chico escrito para esa superficie | todo lo demás |
| Formato | ELF64 estático, sin PIE, hasta 64 KiB si se carga desde sotDB | PE32+ ARM64 de consola | cualquier binario que corra en ese Linux |
| Procesos e hilos | uno y uno | uno y uno | los que quiera |
| Red | un puerto TCP, por Mercury | un puerto TCP, por Mercury | un puerto TCP, por Mercury |
| Archivos | no | no | en RAM: el invitado no tiene disco |
| Ventanas | una de texto, que dibuja LucAs | no | hasta tres programas Wayland |
| Se probó con | libmodbus, opendnp3, hiredis y un servidor HTTP propio | dos programas propios, `no_std` | el kernel y el rootfs de referencia de libvmm; `havoc` 0.7.0, `swayimg` 4.7, `nano`, `htop`, `lsof`, `ip` y `ss` de Alpine 3.23; libmodbus |
| Se sabe que no | glibc dinámica, `epoll`, `futex`, `fork`, sockets Unix | la biblioteca de C de Microsoft, ventanas, archivos, x86 | GTK y Qt no se probaron; al compositor le faltan popups y `wl_output` |

`epoll` y compañía no van a llegar a LucAs, ni las ventanas a dAVE: es una
decisión (principio 1 de [ROADMAP.md](ROADMAP.md)).

## 4. Con qué se construye

Todo está fijado en `third_party/pins.lock`, por versión y por hash: el SDK de
Microkit 2.3.0 (seL4 16.0.0), sDDF 0.7.0, los dos compiladores de C, rustc
1.97.0, y lo que se confina. Las herramientas de verificación, en
`third_party/verify.lock`. Dos cosas dependen de afuera y conviene saberlas: los
espejos de Alpine borran un paquete cuando lo actualizan, y QEMU es el del
sistema, no uno fijado.
