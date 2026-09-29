---
tipo: componente
area: lucas
tags: [componente, lucas, persona, functor]
estado: completo
---

# persona_session + functor

Dos piezas que definen **qué distro** presenta un sotBox y **qué tier** lo contiene.

## `persona_session.c` — identidad por sesión

Side-table `cow_session → persona` (profile/tier/name/host + os-release/uname/banner/pkg_bins/ps1/layout/buildhost).

```c
int lucas_persona_session_set(uint32_t cow_session, const lucas_persona_t *p);
int lucas_persona_session_get(uint32_t cow_session, lucas_persona_t *out);
void lucas_persona_session_clear(uint32_t cow_session);
const lucas_persona_t *lucas_persona_for_profile(const char *os_id);
const char *lucas_persona_banner(const lucas_persona_t *p);
int lucas_persona_layout_owns(const lucas_persona_t *p, const char *path);
```

- **Un registro por distro** (una fila = una distro); catálogo de distros.
- El *seam* que permite **multi-persona coexistente**: varias sesiones presentando distros distintas sin contradecirse.

## `functor.c` — los funtores

Instancias canónicas de los funtores `F_0` (identidad), `F_1` (silenciado), `F_2` (aislado), `F_0e` (egress real).

```c
const lucas_functor_t *lucas_functor_for_tier(int tier);
int lucas_set_tier(lucas_state_t *st, int tier);
```

- Enmarca categorialmente los **tiers** como funtores **Graph→Graph**.
- **Transición = reasignación de puntero**; `lucas_set_tier` **nunca** promueve un sotBox *trusted* (no degrada lo que el operador marcó como confiable).

## El porqué

> La identidad (persona) y el comportamiento (functor/tier) viajan **juntos por sesión**. Una persona sin functor miente mal; un functor sin persona no sabe sobre qué mentir.

Ver [[Tiers y STAR (funtores)]], [[Personas]], [[cow_overlay]].
