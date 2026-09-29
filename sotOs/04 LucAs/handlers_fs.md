---
tipo: componente
area: lucas
tags: [componente, lucas, handler]
estado: completo
---

# handlers_fs · syscalls de filesystem

**`handlers_fs.c`** es el handler más grande y central de LucAs: el grueso de las syscalls de filesystem.

## Qué implementa

`read`/`write`, `open`/`openat`/`close`, `stat`/`lstat`/`fstat`/`newfstatat`, `getdents`/`getdents64`, `access`/`faccessat`, `readlink`/`readlinkat`, `ioctl`, `fcntl`, `dup`/`dup2`/`dup3`, `pipe`/`pipe2`, `mkdir`/`rmdir`, `unlink`/`unlinkat`, `rename`/`renameat`, `truncate`/`ftruncate`, `chmod`/`fchmod`, `utimensat`, `link`/`symlink`, …

## Responsabilidades clave

- **Copiar buffers cliente↔orch** página a página (`lucas_copy_to_client`/`lucas_copy_from_client`) — nunca un `memcpy` ciego sobre el vspace del guest.
- **Resolver paths** (`lucas_resolve_path`) + follow de symlinks (`lucas_follow_symlinks`).
- **fd table** + **unveil** + *sentinel facts*.
- **Netlink route socket** read/write (apt-T7).

## El porqué de la coherencia

> Copiar mal un buffer o resolver mal un path produce un *tell*: el atacante ve un archivo a medias, o un `cat` que devuelve `ENOENT` sobre un `readlink` que sí lo muestra.

## El hallazgo que costó caro

> Un `newfstatat` que truncaba el camino en silencio devolvía ÉXITO sobre otro archivo. El binario seguía, se corrompía más adelante, y el análisis apuntaba al lugar equivocado. «Cero stubs silenciosos» nace de ahí.

## API (handlers)

| Firma | Contrato |
|---|---|
| `lucas_sys_read(st, fd, buf, n)` / `lucas_sys_write(st, fd, buf, n)` | copia cliente↔orch página a página |
| `lucas_sys_open(st, path, flags, mode)` | resuelve path + follow symlinks + unveil |
| `lucas_sys_stat(st, path, &st)` / `lucas_sys_fstat` / `lucas_sys_newfstatat` | stat coherente (el `newfstatat` truncado era el bug canónico) |
| `lucas_sys_getdents(st, fd, buf, n)` | enumeración de directorio |
| `lucas_copy_to_client(st, dst, src, n)` / `lucas_copy_from_client` | copia segura de buffers |
| `lucas_resolve_path(st, path, ...)` / `lucas_follow_symlinks` | resolución de rutas |

Ver [[VFS y backends]], [[LucAs]], [[handlers_net]], [[infra]] (unveil).
