---
tipo: componente
area: lucas
tags: [componente, lucas, backend]
estado: completo
---

# backends_static · fachada sintética

**`backends_static.c`** es el "sintético" por excelencia: sirve la fachada de sistema **hardcodeada** — el contenido de miel base y el sistema de **profiles** de distro.

## Qué sirve

- `/etc/passwd`, `/etc/hostname`, `/etc/os-release`, `/proc/version`, `/proc/cpuinfo`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/shells`, `/etc/resolv.conf`, …
- Los árboles de directorios de cada persona (Fedora/Debian/OpenSUSE/Alpine), con los binarios *stub* (`bin_busybox_stub`) que se resuelven al binstore real.

## El sistema de profiles

`vfs_set_profile(profile)` cambia la persona activa. La identidad de distro se **deriva** (no se transcribe) de `distro_identity.h` — el merge con COW overlay y `sotfs_session_route` hace que un solo `/etc` sirva a sesiones distintas sin contradecirse.

## Funciones

```c
vfs_ops_t vfs_static_ops;
void vfs_set_profile(const char *profile_id);
```

## El porqué

> Una Fedora real tiene `/etc/fedora-release`, `/etc/system-release-cpe`, `/usr/lib/rpm`; un Alpine no. Un atacante que hace `cat /etc/os-release` + `uname -a` + `rpm -qa` espera coherencia: los tres leen la MISMA fila de la persona. Un `rpm -qa` que contesta paquetes `.fc42` en un box SUSE se delata en una línea.

## Los binarios stub

`/usr/bin/top`, `/usr/bin/ss`, `/usr/bin/curl`, `/usr/bin/python3`, etc. son `bin_busybox_stub` — archivos vacíos que el `execve` intercepta y resuelve al binario real del binstore (`<os_id>-<nombre>`). Ver [[Binstore y personas]].

Ver [[VFS y backends]], [[Personas]], [[backends_sysroot]].
