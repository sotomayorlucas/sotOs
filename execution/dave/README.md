# daVE · ABI de Windows NT (Nivel 2)

**No migrado en v0.1. Este directorio no contiene código.**

En sotOs, daVE son unas 94.000 líneas (cargador PE32+, 140 de 177 llamadas NT
de la build 26100, WoW64, metadatos de .NET, win32k) que comparten el camino de
faltas de LucAs. Casi todo es lógica pura con pruebas de host; solo
`vm/mapper_sot.[ch]` toca el kernel.

No se trajo por una razón de fondo y no de esfuerzo: daVE ejecuta código x86_64
de Windows, y el target de Clementina es aarch64. Un PE x64 no corre nativo en
un PD aarch64.

Caminos posibles, ninguno empezado:

1. **daVE dentro de sotHyper.** No aplica tal cual: una nanoVM aarch64 tampoco
   ejecuta x86_64.
2. **Target x86_64 de Microkit** (`x86_64_generic`). daVE se portaría con el
   mismo esquema de faltas que LucAs. Esa configuración de seL4 tiene menos
   cobertura de verificación que AArch64 y RISC-V.
3. **Windows on Arm.** Otra ABI (PE ARM64, otra tabla de llamadas): es en gran
   parte reescribir.

TODO(clementina): decidir el camino. Hasta entonces el perfil "muestra de
Windows" de sotOs no existe en Clementina.
