---
tipo: componente
area: lucas
tags: [componente, lucas, vfs]
estado: completo
---

# VFS y backends

El VFS de LucAs es una capa de abstracción **pluggable**: cada filesystem es un **backend** registrado por prefijo, y `vfs_resolve` elige el correcto por *longest-prefix match*.

## `vfs.c` — la interfaz

```c
typedef struct {
    int (*open)(void*, const char*, int, ...);
    int (*read)(void*, const char*, ...);
    int (*write)(void*, const char*, ...);
    int (*stat)(void*, const char*, ...);
    int (*getdents)(void*, const char*, ...);
    int (*readlink)(void*, const char*, char*, size_t);
    int (*pin)(void*, const char*);           /* mmap perezoso */
    int (*dup_handle)(void*, ...);
    int (*truncate)(void*, const char*, ...);
    int (*mkdir)(void*, const char*, ...);
    int (*unlink)(void*, const char*);
    int (*rmdir)(void*, const char*);
    int (*rename)(void*, const char*, const char*);
} vfs_ops_t;
```

- **`vfs_resolve`** — resolución por prefijo; redirige alias canary a sotfs.
- **`vfs_install_defaults`**, **`vfs_set_profile`** (persona), **`vfs_set_tier`** (tier).
- `lx_stat`/`lx_dirent64` y banderas Linux (incl. `O_PATH`).

## Los backends

| Backend | Mount | Qué sirve |
|---|---|---|
| `backends_static` | `/etc`, `/proc/…` | contenido hardcodeado + profiles de distro |
| `backends_sysroot` | `/usr` | árbol musl read-only (tcc-libc) |
| `backends_sotfs` | `/tmp`, `/var`, `/dev/shm` | el grafo DPO compartido; `/dev/shm` arranca vacío |
| `backends_union` / `_ops` | `/usr` overlay | UPPER (sotfs writable) + BASE (sysroot RO) |
| `backends_binstore` | — | bytes ELF para `ORCH_OP_SPAWN` |
| `backends_rwbinstore` | — | binstore writable |
| `backends_python_stdlib` | `/install/lib/python312.zip` | stdlib de CPython |
| `backends_cacert` | `/etc/ssl/cert.pem` | bundle CA de Alpine |
| `backends_proc` | `/proc` | `/proc/self/*` sintético coherente |
| `backends_doom_wad` | `/doom1.wad` | WAD de Doom |
| `backends_pty` | — | PTY/TTY |

## El union (`backends_union` + `backends_union_ops`)

- **`backends_union.c`** — el **núcleo de decisión puro** (host-testable, sin dependencias del kernel):

```c
int union_resolve_layer(uint8_t upper_has, uint8_t upper_whiteout, uint8_t base_has);
int union_merge_dents(/* upper ∪ base, upper sombrea, whiteouts ocultan */);
```

- **`backends_union_ops.c`** — el `vfs_ops` del overlay `/usr`: read/stat **upper-first** con fallback a base; write/create en upper; getdents mergeado (whiteouts y `.wh.*` filtrados); copy-up diferido (`-EROFS`).

## `path_matcher.c` — detección de rutas

```c
int sotos_path_is_persistence_sensitive(const char *path);
int sotos_path_is_cred_sensitive(const char *path);
```

Clasifica rutas (crontab, systemd units, autostart, rc files, `/etc/shadow`) por sufijo/prefijo/whitelist. Usado por el VFS y el monitor de persistencia para decidir qué vigilar.

## `symlink_table.c` — symlinks por sesión

`lucas_symlink_add/get/del/reap` — symlinks **contenidos y por sesión** (`cow_session`), en memoria (no en sotfs), reapeados al desconectar. Evita el *tell* de un `readlink` que muestra target pero `cat` devuelve `ENOENT`.

## `fmap_invalidate.c` — coherencia mmap↔write

```c
int fmap_invalidations(...);
int fmap_invalidations_truncate(...);
```

Aritmética pura (host-testable) que decide qué páginas invalidar cuando cambia/trunca un inodo mapeado (MAP_SHARED). La decisión (aritmética) separada de la ejecución del kernel (en `handlers_mem.c`).

Ver [[backends_static]], [[backends_sysroot]], [[backends_sotfs]], [[backends_proc]].
