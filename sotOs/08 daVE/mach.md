---
tipo: componente
area: dave
tags: [componente, dave, macho]
estado: completo
---

# mach · Mach-O (Hito 9)

**`dave/mach/macho.c`** **reconoce** un Mach-O — no lo carga.

## Qué hace

- Detecta el magic Mach-O (thin `0xFEEDFACF` / fat `0xCAFEBABE`) y parsea los headers.
- Se distingue de un PE/ELF para que el loader no confunda formatos.

## El porqué (Hito 9)

> Un Mach-O se **reconoce, no se carga**: es un binario macOS, y daVE es NT. Confundirlo con un PE y «cargarlo» produciría basura; reconocerlo y reportarlo es la respuesta honesta.

## El hallazgo

El loader necesita distinguir los tres formatos (ELF para LucAs, PE para daVE, Mach-O que se reconoce) antes de intentar mapear. Un Mach-O mal detectado como PE se cargaría como un ejecutable que no es, con resultados indefinidos.

## API

| Firma | Contrato |
|---|---|
| `int dave_macho_probe(const uint8_t *bytes, size_t n)` | reconoce el magic Mach-O (thin/fat), sin cargar |

Ver [[daVE]], [[pe-loader]], [[01 Introduccion/Milestones (Hitos)|Hito 9]].
