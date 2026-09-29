---
tipo: componente
area: sotfs
tags: [componente, sotfs]
estado: completo
---

# storage · backends de almacenamiento

La capa de bloques de sotfs abstrae el backend físico detrás de una **vtable** `sotfs_storage_t`.

## Los backends

| Backend | Fase | Persistencia |
|---|---|---|
| `storage_ram` | 1 | RAM 64 KiB, volátil |
| `storage_virtio_blk` | 2 | persistente a `sotfs.img` (4 MiB) |
| `storage_virtio_net` | — | driver de red (lo usa sotnet, no storage) |

## `blkdev.c`

Superblock + bitmap libre + heap de bloques de 4 KiB, con caché **LRU write-back**:

```c
int sotfs_blkdev_init(...);
int sotfs_blk_alloc(...);
int sotfs_blk_free(...);
int sotfs_blk_read(...);
int sotfs_blk_write(...);
int sotfs_blk_flush(...);
```

## `virtio_pci_modern.c`

Parsing de capabilities PCI de virtio *moderno* (common/notify/isr/device) + mapeo de BARs (`virtio_pci_parse_caps`, `bar_base`).

## `io.c`

```c
int sotfs_file_write(...);   /* sparse-zero: regiones no escritas leen ceros */
int sotfs_file_read(...);
int sotfs_file_truncate(...);
```

## El porqué

> El WAL solo es durable si el backend lo es. `storage_virtio_blk` (descubrimiento PCI + virtqueue) es lo que hace que un replay de WAL sobreviva a un reinicio real.

## API

| Firma | Contrato |
|---|---|
| `int sotfs_blkdev_init(...)` | superblock + bitmap + heap |
| `int sotfs_blk_alloc(free/read/write/flush)` | bloques 4 KiB con caché LRU |
| `uint64_t sotfs_crc64(payload, n)` | CRC-64 ECMA-182 |

Ver [[sotfs]], [[wal]], [[06 Red/sotnet|sotnet]].
