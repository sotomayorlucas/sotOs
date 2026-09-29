---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# file · archivos

**`dave/nt/file.c`** implementa las `Nt*` de archivo sobre el store de **`dave/fs/store.c`**.

## Qué implementa

| Syscall | Nota |
|---|---|
| `NtCreateFile` | 11 argumentos (la más larga de ntdll) |
| `NtOpenFile` | |
| `NtReadFile` / `NtWriteFile` | |
| `NtQueryInformationFile` | tamaño, posición, nombre |
| `NtSetInformationFile` | truncar, extender, rename |
| `NtQueryDirectoryFile` | enumeración (`FindFirstFile`) |
| `NtQueryVolumeInformationFile` | |
| `NtDeleteFile` | |
| `NtDeviceIoControlFile` / `NtFsControlFile` | stubs (kernel pesado) |

## El store (`dave/fs/store.c`)

Un filesystem mínimo en memoria: archivos con datos + directorios, con `dave_fs_file_t` y acceso por `dave_fs_by_id`. Los bytes viven en un solo sitio; el respaldo (`sec_map`) pone las páginas.

## La relación con las secciones

Cuando una **sección de archivo** se mapea por primera vez (`sec_file_id` y `sec_views == 0`), `section.c` rellena la vista desde el store:

```c
if (o->sec_file_id && o->sec_views == 0 && c->fs) {
    const dave_fs_file_t *f = dave_fs_by_id(c->fs, o->sec_file_id);
    if (f) c->mem.write(c->mem.user, base, dave_fs_data(f) + off, n);
}
```

Las escrituras **no** vuelven al STO (la vista no persiste al archivo).

## El patrón de procedencia

`file.c` emite eventos de procedencia con el **objeto exacto** y la cap involucrada — el puente genérico adivina el objeto; los sitios explícitos lo dicen.

## API

| Firma | Contrato |
|---|---|
| `static uint32_t nt_create_file(ctx, args, out)` | 11 args; crea en `dave/fs/store.c` |
| `static uint32_t nt_read_file(ctx, args, out)` / `nt_write_file` | lectura/escritura del store |
| `static uint32_t nt_query_directory_file(ctx, args, out)` | enumeración (`FindFirstFile`) |
| `const dave_fs_file_t *dave_fs_by_id(fs, id)` | resuelve un archivo del store |

## Formal

La sección de archivo se rellena en el primer mapeo (ver [[section]]); el store es un solo sitio para los bytes (ver [[11 Formal/Mapper|Mapper]] para la compartición de páginas).

Ver [[section]], [[daVE]], [[nt-dispatch]].
