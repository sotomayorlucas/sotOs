# dAVE · un programa de Windows en un slot

Un ejecutable de consola de Windows (PE32+, ARM64) corriendo como sotBox detrás
de `mercury_gate`, sin Windows y sin nada de Microsoft. Es al Win32 de consola y
red lo que [LucAs](../lucas/README.md) es a Linux: un servidor de ABI chico, con
una superficie **congelada en 20 funciones**. Está en el slot 4 (Modbus/TCP por
`:5030`), solo en aarch64.

```
 mercury_gate ══ cápsulas ══► dave_slot_4 ──────── falta de seL4 ────── sotbox_4
                              verifica, y le da        svc #0          el .exe: su código,
                              al programa los          x7=1, x16=n     su pila, su heap y
                              bytes por ws2_32                         los trampolines
```

| Archivo | Qué es |
|---|---|
| `dave_api.h` | la lista de las 20 funciones, en su orden. Es el contrato: `tests/check_dave_imports.py` la compara con el binario |
| `pe_image.[ch]` | el cargador de PE32+. Lógica pura, probada en el host |
| `slot_link.[ch]` | el extremo del slot en su enlace con el gate: cápsulas, conexiones, épocas |
| `win_cpu.h` | dónde pone cada cosa la convención de llamada de Windows en ARM64 |
| `dave.c` | el PD: atiende las 20 funciones y el ciclo de vida |
| `guest/gauge.rs` | el programa: un medidor que habla Modbus. `no_std`, importa 15 de las 20 |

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

## Las 20 funciones

`kernel32`: `ExitProcess`, `GetStdHandle`, `WriteFile`, `GetLastError`,
`GetProcessHeap`, `HeapAlloc`, `HeapFree`, `Sleep`, `GetTickCount64`.
`ws2_32`: `WSAStartup`, `WSACleanup`, `WSAGetLastError`, `socket`, `bind`,
`listen`, `accept`, `recv`, `send`, `closesocket`, `setsockopt`.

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
- **Sin gemelo de Shadow Twin**, sin ventana en el escritorio, y ausente en
  RISC-V: Windows no existe para esa arquitectura.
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
| `tests/check_dave_imports.py` | la tabla del binario son esas 20, en ese orden; el `.exe` no importa otra; LucAs no se enteró. 10 defectos plantados |
| `tests/host/pe_test.c` | el cargador, contra el ejecutable real y sus variantes rotas |
| `tests/smoke_qemu.py` | el programa detrás de la frontera: lee, escribe, relee; fuera de contrato se corta; solo lectura; detener y reiniciar |
| `tests/evidence_qemu.py` | cargar otra versión del programa, firmada, desde sotDB |
