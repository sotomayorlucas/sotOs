# sotWeb

El panel web del operador: lo que se ve en `sotsh` y en `mercury-ui`, en un
navegador. Nuevo en v1.5. El contrato está en
[sot/web.h](../../core/ipc_contracts/include/sot/web.h); el porqué, en
[ARCHITECTURE.md](../../docs/ARCHITECTURE.md), sección 3.19; lo que **no**
garantiza, en la sección 6. Conviene leer esa parte antes de usarlo.

| Archivo | Qué es |
|---|---|
| `sot_web.c` | el PD `sot_web`: atiende el puerto de gestión, arma el estado en JSON, compara el token y le deja pedidos a `sotsh_orch` |
| `web_http.c`, `web_http.h` | lo que entiende de HTTP/1.1 y del cuerpo de una acción. Lógica pura, sin Microkit: se prueba en el host |
| `ui/index.html`, `ui/app.css`, `ui/app.js` | la página. Tres archivos, sin bibliotecas; viajan dentro del ELF |
| `assets.S` | mete esos tres archivos y el mapa de capacidades en el ELF |

Del otro lado: [drivers/net_stack/web_lane.c](../../drivers/net_stack/web_lane.h)
es el puerto de gestión dentro de `net_stack`; `sotsh_orch`
([userland/sotsh/main.c](../sotsh/main.c)) es quien hace lo que el panel pide;
`sotfs` genera el token y arma el paquete forense; y
[tools/gen_webcaps.py](../../tools/gen_webcaps.py) genera el mapa de capacidades
desde el SDF.

## La idea en un dibujo

```
 navegador
    │  HTTP, puerto 9090 (en claro)
    ▼
 net_stack ══ anillos ══► sot_web ──┬── LEE   el estado de la frontera     (mr_merc_status)
 (cupo aparte del                   ├── LEE   los últimos 128 registros    (mr_trace_tail, de sot_trace)
  de los slots)                     ├── LEE   el hash del token y qué se atendió (mr_web_state, de sotsh_orch)
                                    ├── LEE   el paquete forense           (mr_web_bundle, de sotfs)
                                    └── PIDE  un número de una lista ────► sotsh_orch ──► lo hace, lo muestra
                                                                           en la terminal y lo anota en sotTrace
```

`sot_web` es el único PD del plano del operador que atiende a la red, y por eso
es el que menos puede. No tiene canal ni memoria en común con `mercury_gate`,
con ningún slot, con Shadow Twin ni con el escritorio. No atenúa nada: se lo
pide a `sotsh_orch`, que es quien tiene esa autoridad. Eso no es una
convención: es lo que dice el plano del sistema, y
[tests/check_sdf.py](../../tests/check_sdf.py) lo comprueba (invariante I24, con
16 defectos plantados).

## Probarlo

```
make run                      # arranca el sistema en QEMU
```

En la terminal del operador (la ventana `sotsh`):

```
sotsh> web token
token de sotWeb de este arranque: 3f0c…(24 dígitos)
```

Y en un navegador de la misma máquina: `http://127.0.0.1:59090/`. Se pega el
token y se entra. El panel arranca **cerrado**: hasta ese `web token` no
contesta nada de `/api`. `web off` lo cierra de nuevo.

Sin navegador, lo mismo con `curl`:

```
T=<el token>
curl -s -H "X-Sot-Token: $T" http://127.0.0.1:59090/api/state | python3 -m json.tool | head -40
curl -s -H "X-Sot-Token: $T" -d 'accion=atenuar&slot=0&arg=ro' http://127.0.0.1:59090/api/action
curl -s -H "X-Sot-Token: $T" -d 'accion=paquete' http://127.0.0.1:59090/api/action
curl -s -H "X-Sot-Token: $T" -o paquete.txt http://127.0.0.1:59090/api/bundle
python3 tools/verify_forensic_bundle.py --key build/gen/keys/sotfs_pk.h paquete.txt
```

Y la prueba entera, con un solo comando (dos arranques de QEMU, unos tres
minutos):

```
python3 tests/webapp_qemu.py
```

## Las rutas

| Ruta | Token | Qué da |
|---|---|---|
| `GET /`, `/app.css`, `/app.js` | no | la página. No contiene nada del sistema |
| `GET /api/state?since=N` | sí | slots, frontera, Z Server y los registros de sotTrace posteriores al N (hasta 64) |
| `GET /api/caps` | sí | el mapa de capacidades: qué mapea cada PD y con quién tiene canal, del SDF de esta imagen |
| `POST /api/action` | sí | pide una acción; contesta `{"pedido": n}`. Cuando `panel.atendido` llega a n, la consola ya lo hizo (o lo rechazó) |
| `GET /api/bundle` | sí | el paquete forense, después de pedirlo con `accion=paquete` y de que `panel.paquete` diga `listo` |

El token va en la cabecera `X-Sot-Token`. No va en la URL (quedaría en el
historial) ni en una cookie (el navegador la mandaría sola desde cualquier otra
página; una cabecera propia, no).

Las acciones son cinco, y el cuerpo tiene que ser exactamente una de estas
formas:

```
accion=atenuar&slot=N&arg=rw|ro|none     como `mercury attenuate slotN ...`
accion=perfil&arg=hardening|deception    como `mercury profile ...`
accion=reset&slot=N                      como `slot N reset`
accion=zwm                               como `zwm restart`
accion=paquete                           como `trace export`, hacia el panel
```

Cada una aparece en la terminal del operador como `[sotweb] <el comando>` y en
sotTrace como `WEB-ACCION`. Lo que no está en la lista se contesta con 400 y no
llega a la consola. Un slot que no existe lo rechaza la consola, y queda como
`WEB-RECHAZADA`.

## Cómo leer el código

1. [sot/web.h](../../core/ipc_contracts/include/sot/web.h): qué comparte
   `sot_web` con cada vecino, y quién escribe cada cosa.
2. `web_http.h`: el subconjunto de HTTP, regla por regla. Es el mismo criterio
   que el de los slots ([mercury/http/http_wire.h](../../mercury/http/http_wire.h)):
   donde dos programas podrían leer distinto un pedido, el pedido no pasa.
3. `sot_web.c`, de arriba hacia abajo: el escritor de texto acotado, cómo sale
   una respuesta (`respond`, `pump`), qué se lee de los otros PDs (siempre una
   copia entera), el token, y las rutas.
4. `ui/app.js`: unas trescientas líneas. Nada de lo que viene del sistema se
   mete en la página como HTML.

## Pruebas

| Prueba | Qué comprueba |
|---|---|
| `tests/host/web_http_test.c` | el parser y la lista de acciones: pedidos de navegador, uno roto por cada regla, cada prefijo de un pedido bueno, y un millón de pedidos rotos al azar bajo ASan |
| `tests/web_mutants.py` | 23 defectos plantados en `web_http.c` que esa prueba tiene que ver |
| `tests/check_sdf.py` (I24) | qué mapea `sot_web`, quién más usa cada región suya, sus canales y su prioridad; 16 defectos plantados |
| `tests/webapp_qemu.py` | el panel por la red, en las dos arquitecturas: 85 comprobaciones |
| `tests/webapp_mutants.py` (`make test-mutants`) | 18 defectos plantados en `sot_web`, `sotsh`, `net_stack` y `sotfs` que la prueba de QEMU tiene que ver |

| `tests/webapp_browser.py` | la página en un Chrome sin cabeza contra el sistema en QEMU: entrar, los clics, los filtros, las capacidades, bajar el paquete, y bytes de un atacante que no se ejecutan. 35 comprobaciones; se omite donde no hay Chrome |
| `tests/stress_web_qemu.py` (`make stress`) | miles de pedidos rotos, descargas abandonadas y conexiones que no piden nada, con un slot de producción contestando todo el tiempo |

Las cuatro primeras hablan HTTP a mano y no ejecutan el JavaScript. La del
navegador usa `tests/cdp.py`, un manejador de Chrome de doscientas líneas hecho
con lo que trae Python.
