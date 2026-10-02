---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/sotk_image.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/sotk_image.sh

**Propósito del archivo:** arma la imagen de arranque de sotKernel junto al espacio de usuario compilado con `-DSOTK=ON`, con los nombres de archivo que espera el tooling de imágenes, para que todo gate que use `BUILD_DIR` (o `SOTOS_IMAGES`) corra sobre sotKernel sin cambios.

**Argumentos:** `sotk_image.sh [build-dir]` (por defecto `build`). Variables: `SOTK_MEM_PAGES` (524288 = pool de 512 MiB), `SOTK_MAX_CAPS` (262144), `SOTK_ARENA_MAX` (1024), `SOTK_ROOT_SLOTS` (131072), `SOTK_EXTRA` (se antepone `-DROOT_WAIT_FOREVER`).
**Qué hace:** desde la raíz del repo exige que exista `<build-dir>/images` (si no, `no <dir>/images: build the SOTK user space first` y sale 1); llama a [[tools-build_kernel.sh]] con los tamaños de producción para producir `<build-dir>/images/kernel-x86_64-pc99`; copia `sotk-root.elf` a `sotOs-root-image-x86_64-pc99` y lista el directorio.
**Qué comprueba:** nada más que la compilación; el resto de archivos (`sotfs.img`, `vdso.so`) deben venir ya del build del espacio de usuario.
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
