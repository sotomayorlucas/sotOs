---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/rt/include/sot/rt.h
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# rt/include/sot/rt.h

**Propósito del archivo:** API pública de sotrt para los programas: datos de arranque (nombre, `argc`, `argv`, `envp`), gancho de salida estándar, arranque común y salida. Sólo declaraciones (no hay funciones definidas aquí; las implementaciones están en [[rt-src-start.c]] y [[rt-src-sys.c]]). Incluye `sot/ipc.h`.

## Estructuras y constantes
- `write_buf_fn`: `size_t (*)(void *data, size_t count)`. Función de salida: escribe `count` bytes y devuelve cuántos escribió. El valor por defecto escribe en la consola de depuración.

## Declaraciones
- `sotrt_process_name`, `sotrt_argc`, `sotrt_argv`, `sotrt_envp`: lectores de los datos de la pila de arranque (ver `start.c`).
- `sotrt_stdio_hook(write_buf_fn fn)`: cambia el destino de stdout/stderr y devuelve el anterior (`sys.c`).
- `sotrt_start_main(main_fn, argc, argv, envp, auxv)`: arranque común; la declaración dice que lo usan la entrada genérica y la tarea raíz, "que no tiene pila de arranque propia" (la usa el root de producción, `src/root/start.c:53`; el `root/root_main.c` de pruebas del kernel no la llama, tiene su propio `_start_c`: ver [[root-root_main.c]]).
- `sotrt_exit(int code)`: corre destructores y termina; `noreturn`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
