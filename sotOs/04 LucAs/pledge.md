---
tipo: componente
area: lucas
tags: [componente, lucas, seguridad]
estado: completo
---

# pledge · compuerta de operaciones

**`pledge.c`** implementa una compuerta estilo **OpenBSD pledge**: una máscara de *promesas* que se estrecha **monotónicamente**.

## Qué hace

```c
int  pledge_category(const char *promise);        /* promise-string → bitmask */
int  pledge_check_args(uint32_t mask, uint64_t num, const uint64_t *args);
uint32_t lucas_sys_pledge(lucas_state_t *st, const char *promises, const char *execpromises);
```

- **Parsear** el promise-string → bitmask.
- **Categorizar** syscalls por clase.
- **Estrechar** monotónicamente (solo subset permitido — un `pledge` posterior no puede re-ampliar).

## El porqué

> Es la primera barrera de contención por syscall. Una vez que un proceso `pledge`a (p. ej. `stdio rpath`), ya no puede abrir sockets ni ejecutar — y una violación repetida dispara el escalado de tier (ver [[anomaly + antidos]]).

La aplica `lucas_dispatch_call` **antes** de cada handler.

## El paralelo con OpenBSD

Es la misma idea que `pledge(2)` de OpenBSD: una whitelist de categorías de operación, en vez de una blacklist de syscalls. Un proceso se compromete a un subconjunto y ya no puede salirse.

Ver [[dispatch]], [[anomaly + antidos]], [[Modelo de amenaza]].
