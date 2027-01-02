# dAVE · un programa de Windows en un slot

Un ejecutable de consola de Windows (PE32+, ARM64) corriendo como sotBox detrás
de `mercury_gate`, sin Windows y sin nada de Microsoft. Es al Win32 de consola y
red lo que [LucAs](../lucas/README.md) es a Linux: un servidor de ABI chico, con
una superficie **congelada en 27 funciones** (20 hasta v1.3). Está en el slot 4
(un medidor Modbus/TCP, por `:5030`) y, desde v1.4, en el slot 6 (un
micro-servicio HTTP, por `:8081`, con gemelo de Shadow Twin). Solo en aarch64.

```
 mercury_gate ══ cápsulas ══► dave_slot_4 ──────── falta de seL4 ────── sotbox_4
                              verifica, y le da        svc #0          el .exe: su código,
                              al programa los          x7=1, x16=n     su pila, su heap y
                              bytes por ws2_32                         los trampolines
```

| Archivo | Qué es |
|---|---|
| `dave_api.h` | la lista de las 27 funciones, en su orden. Es el contrato: `tests/check_dave_imports.py` la compara con cada binario |
| `pe_image.[ch]` | el cargador de PE32+. Lógica pura, probada en el host |
| `slot_link.[ch]` | el extremo del slot en su enlace con el gate: cápsulas, conexiones, épocas |
| `win_cpu.h` | dónde pone cada cosa la convención de llamada de Windows en ARM64 |
| `dave.c` | el PD: atiende las 27 funciones y el ciclo de vida. El mismo archivo es el slot 4, el slot 6 y el gemelo del 6: el Makefile le dice cuál con `-D` (contrato, clave, puerto, argumentos y entorno) |
| `guest/gauge.rs` | el programa del slot 4: un medidor que habla Modbus. `no_std`, importa 15 de las 20 de v0.9 |
| `guest/httpd.rs` | el del slot 6 (v1.4): un servidor de notas HTTP. Trae lo que el otro no: datos inicializados, una tabla de rutas con punteros, argumentos y entorno. Importa 22 de las 27, entre ellas las siete nuevas |

## Cómo llama el programa a Windows

Un ejecutable de Windows no hace llamadas al sistema: llama a funciones de DLL
que encuentra en su tabla de importaciones. El cargador apunta cada importación a
un **trampolín** de cuatro instrucciones, en una página que el programa puede
ejecutar pero que ya está escrita cuando arranca: pone en `x16` el número de la
función y hace `svc`. Para seL4 eso es una llamada desconocida, y se la entrega a
`dave_slot_4`, que es el padre del sotBox. Los argumentos están en `x0` a `x7`,
donde los puso el programa.

Una importación que no está en la lista no se resuelve a nada: el programa no
arranca, y `slot 4 status` dice cuál falta.

## Las 27 funciones

Las 20 de v0.9, que no cambiaron de número:
`kernel32`: `ExitProcess`, `GetStdHandle`, `WriteFile`, `GetLastError`,
`GetProcessHeap`, `HeapAlloc`, `HeapFree`, `Sleep`, `GetTickCount64`.
`ws2_32`: `WSAStartup`, `WSACleanup`, `WSAGetLastError`, `socket`, `bind`,
`listen`, `accept`, `recv`, `send`, `closesocket`, `setsockopt`.

Las siete de v1.4, al final de la lista:

| Función | Qué hace acá |
|---|---|
| `GetCommandLineA` | devuelve la línea de comandos, que fija quien arma el sistema (`DAVE_COMMAND_LINE`) |
| `GetEnvironmentVariableA` | busca en el entorno, que también es fijo (`DAVE_ENVIRONMENT`). El nombre se compara tal cual, con mayúsculas y minúsculas |
| `GetCurrentProcessId` | *stub*: siempre 4. Hay un solo proceso |
| `QueryPerformanceCounter` | *stub*: cuenta llamadas, como `GetTickCount64`. El slot no tiene reloj |
| `SetConsoleCtrlHandler` | *stub*: dice que sí y no hace nada. No hay consola que mande Ctrl+C |
| `shutdown` | se acepta y no hace nada: la conexión se cierra con `closesocket` |
| `getsockname` | `AF_INET`, el puerto que el sistema le dio al slot, y `0.0.0.0` |

Un *stub* contesta algo fijo y razonable para que un programa que lo llama de
rutina arranque. Ninguna de las siete agrega un canal, una región ni un reloj.

## Qué ejecutable carga (v1.4)

Exactamente esto, y lo que no está en la lista se rechaza con su motivo:

| Del PE32+ | Qué se hace |
|---|---|
| Máquina ARM64, ejecutable, de consola | se exige. DLL, GUI, .NET: no |
| Secciones (`.text`, `.rdata`, `.data`, `.pdata`, `.reloc`, hasta 16) | se copian todas. Lo que en el archivo mide menos que en memoria queda en cero: así llega `.bss` |
| Base de carga | la región del slot, no la que el archivo prefiere. Por eso **siempre** se aplican las reubicaciones |
| Reubicaciones | tipo `DIR64` (y el relleno `ABSOLUTE`). Cualquier otro tipo: no se carga. Un ejecutable sin tabla de reubicaciones, tampoco |
| Imports | por nombre, de `kernel32.dll` y `ws2_32.dll`, dentro de las 27. Por ordinal, demorados o de otra biblioteca: no |
| TLS, excepciones estructuradas, recursos, firma | TLS no se carga. `.pdata` se copia y nadie la usa: no hay desenrollado de pila. El resto se ignora |
| Permisos de cada sección | **no se aplican**: toda la región es de lectura, escritura y ejecución para el programa |
| Argumentos y entorno | una página que llena dAVE: la línea de comandos y `NOMBRE=valor`. Fijos en el armado, de solo lectura por convención |
| Punto de entrada | se llama una vez, sin argumentos. No hay `main(argc, argv)`: el programa parte su línea de comandos |

Lo que un programa hecho con Visual Studio importa de la biblioteca de C de
Microsoft (`memcpy`, el arranque, las excepciones) no está: `httpd.rs` trae sus
propias `memcpy`, `memset`, `memmove` y `memcmp`, y dice por qué.

## Qué cubre y qué no

Cubre servicios de consola y red hechos para esta superficie. **No es Wine y no
corre un programa cualquiera de Windows:**

- **Sin ventanas**: ni `user32`, ni `gdi32`, ni COM, ni registro.
- **Sin la biblioteca de C de Microsoft.** Casi todo ejecutable compilado con
  Visual Studio importa decenas de funciones de arranque que no están acá. El
  programa de prueba es `no_std` a propósito.
- **Un proceso y un hilo.** Sin DLL propias, sin TLS, sin excepciones
  estructuradas, sin archivos.
- **ARM64, no x86.** No hay emulación.
- **`Sleep` vuelve enseguida y `GetTickCount64` cuenta llamadas**: el slot no
  tiene reloj, a propósito. Un programa que mida tiempo se va a equivocar.
- **Sockets bloqueantes, de a uno.** Sin `select`. `HeapFree` solo devuelve el
  último bloque pedido.
- **Sin ventana en el escritorio**, y ausente en RISC-V: Windows no existe para
  esa arquitectura. El slot 6 tiene gemelo de Shadow Twin desde v1.4 (otro dAVE
  con el mismo ejecutable); el slot 4 sigue sin gemelo.
- **Los argumentos y el entorno no se cambian en ejecución**: son constantes
  del binario de dAVE de ese slot.
- El cargador rechaza lo que no entiende (otro tipo de reubicación, secciones que
  se pisan, una importación por número). Se probó con un ejecutable de verdad y
  con ese mismo archivo roto de a un campo y de a un byte (5.678 comprobaciones);
  no se verificó con una herramienta.

## En qué confía el resto

En nada de esto. `dave_slot_4` es a este slot lo que `lucas_slot_0` al suyo: abre
sus cápsulas, así que está en el TCB de G1 **para este slot**; comprometido, puede
mandarle a `mercury_gate` bytes, que el gate valida. No comparte memoria ni canal
con ningún otro slot (`tests/check_sdf.py`, I10).

## Pruebas

| Prueba | Qué |
|---|---|
| `tests/check_dave_imports.py` | la tabla de cada binario (slot 4, slot 6 y gemelo) son esas 27, en ese orden, con las 20 de v0.9 primero; ningún `.exe` importa otra; LucAs no se enteró. 10 defectos plantados |
| `tests/host/pe_test.c` | el cargador, contra cada ejecutable real y sus variantes rotas (5.678 comprobaciones con `gauge.exe`, 18.485 con `httpd.exe`) |
| `tests/dave_http_qemu.py` | **v1.4**: `httpd.exe` detrás de la frontera, 23 comprobaciones: datos, reubicaciones, argumentos y entorno; solo lectura en vivo; Tipo I en su gemelo; detener y arrancar |
| `tests/smoke_qemu.py` | el programa detrás de la frontera: lee, escribe, relee; fuera de contrato se corta; solo lectura; detener y reiniciar |
| `tests/evidence_qemu.py` | cargar otra versión del programa, firmada, desde sotDB |
