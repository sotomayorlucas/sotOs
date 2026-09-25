# daVE · Mach-O · Segment Mapping · progreso

Fecha: 2026-09-24.

## Alcance

Mapear los segmentos `LC_SEGMENT_64` en un buffer de imagen — el "loading"
de Mach-O, el paso natural después del recognizer.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| Parsear segmentos (vmaddr, vmsize, fileoff, filesize, prot) | ✅ | Ya existía del recognizer |
| Mapear segmentos en memoria de la caja | ✅ | `dave_macho_layout` |
| Configurar entry point desde LC_MAIN | ✅ | `entry_off` ya se parsea |
| Tests | ✅ | `dave_macho_unit` 8 grupos OK |

## Qué se implementó

### `dave_macho_layout(file, file_len, m, image, image_len, load_base)`

Copia cada segmento desde su `fileoff` en el archivo hasta su `vmaddr`
relativo a `load_base` en el buffer de imagen. Igual que `dave_pe_layout`
para PE.

**Diferencias con PE:**
- Mach-O **NO usa relocations** — los punteros son relativos o los arregla
  dyld en tiempo de carga. Por eso no hay callback de `resolve`.
- Los segmentos se mapean en su `vmaddr`, no en un offset de la imagen.
- `initprot` (0x1=r, 0x2=w, 0x4=x) dice los permisos; la caja los aplica.

**Validaciones:**
- `fileoff + filesize <= file_len` — el segmento cabe en el archivo
- `vmaddr - load_base + filesize <= image_len` — el segmento cabe en la imagen
- Segmentos con `filesize=0` (BSS) no se copian — quedan en cero

### Tests (`dave_macho_unit` — 8 grupos OK)

| Grupo | Qué ataca |
|---|---|
| 8 | Segment mapping — datos copiados, BSS en cero, load_base inválido → error |

## Qué NO se hace (y está dicho)

**dyld, trampas de Mach, BSD de XNU** — la carga real de un binario Darwin.
Lo que falta está dicho en `dave_macho_verdict()`.

## Archivos modificados

```
dave/mach/macho.h                           |  +15  (dave_macho_layout)
dave/mach/macho.c                           |  +35  (dave_macho_layout)
src/test/dave_macho_unit/dave_macho_unit.c  |  +55  (grupo 8)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-macho` | ✅ 8 grupos OK |
| `just test-dave-clr` | ✅ 10 grupos OK |
| `just test-dave-pe` | ✅ 24 grupos OK |
| `just test-dave-win` | ✅ 10 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
