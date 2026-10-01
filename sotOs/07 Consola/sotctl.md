---
tipo: componente
area: consola
tags: [componente, consola]
estado: completo
---

# sotctl · control nativo del operador

**sotctl** (`src/sotctl/`) es una CLI nativa que habla el **ABI formal sotabi** al truth-core — **nunca** el `/proc` curado de persona.

## Qué hace

```c
int sotabi_hello(...);          /* handshake */
int sotabi_stats(...);          /* lectura de stats */
int sotabi_render_stream(...);  /* render-stream del contenido elegido (pull por chunks) */
```

## El porqué

> `sotctl` es un binario nativo que alcanza el *núcleo de verdad* (`truth_core`), a diferencia de un sotBox Linux que ve la persona curada. Es el canal del operador que **no** pasa por la fachada — la misma asimetría, desde el lado del operador.

Ver [[03 Nucleo/sotcrt + sotabi|sotabi]], [[sotshell]], [[04 LucAs/infra|truth_core]].
