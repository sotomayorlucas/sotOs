---
tipo: componente
area: lucas
tags: [componente, lucas, backend]
estado: completo
---

# backends_sysroot · árbol base read-only

**`backends_sysroot.c`** sirve el árbol musl (`/usr/include` + `/usr/lib`, con tcc-libc) como mount **read-only**, leído desde `sotfs.img[64,112MiB)` por `virtio_blk_read_sector`.

## Qué hace

- **`read_blob`** — lectura directa del sector (sin VFS).
- **`sysroot_lazy_init`** — init perezoso.
- **Seguimiento de symlinks acotado** (`SYSROOT_MAX_SYMLINK_FOLLOW`) con **anti-loop**.

## El rol

Es la capa **BASE** (inmutable) de la que cuelga el overlay `/usr` ([[VFS y backends#El union]]). Sirve de suelo a las escrituras del guest, que van al upper.

## El porqué de la inmutabilidad

> La base nunca muta. En Tier-2, las escrituras del atacante van al COW overlay / upper, no al sysroot. Si el sysroot mutara, un atacante podría envenenar las librerías compartidas que cargan *todos* los procesos — y un recon que compare hashes lo vería.

Ver [[VFS y backends|backends_union_ops]], [[backends_static]], [[VFS y backends]].
