# Arsenal EU 2026 · hoja de mesa (Londres, 7-10 dic)

Para Lucas y Diego.  La demo que se presenta es la **rama congelada** `demo/sel4-arsenal-eu` (worktree `/home/lucas/sotOs/sotOs-sel4`, tag `arsenal-eu26-freeze-2026-10-28-k0007`).  Todos los
comandos de abajo se corren **ahí**, no en `sotOs-native`.  El detalle de cada modo está en `docs/operations/arsenal-demo.md`; esta hoja es lo que se mira en la mesa.

Lo marcado «(propuesta)» es una recomendación y no algo que ya esté probado.

## 1 · Qué se lleva (propuesta)

- Laptop **y su cargador**; adaptador de enchufe UK (tipo G); alargue/regleta.
- Video: HDMI y USB-C→HDMI/DisplayPort (no sabemos qué monitor habrá).  Un cable de repuesto.
- Un **segundo dispositivo** (celular o tablet) con el video grabado, para el plan B.
- Disco externo con una copia de `sotOs-sel4/build/` ya construida (para no recompilar allá) y de este repositorio.
- Una copia impresa de esta hoja.

## 2 · El día anterior, con el monitor real (propuesta)

1. Conectar el monitor y elegir **extender** (no espejo) para que la terminal quede en la laptop y la ventana de la demo en el monitor.
2. La ventana sale a **1920x1080** por defecto en seL4.  Si el monitor es otra cosa: `just demo-auto short --res <ancho>x<alto>`.
3. Una pasada completa de `just demo-auto short` **con ventana**, mirando el monitor.  Ver que no se parta nada.
4. Sin internet: el perfil `safe` no la necesita.  No contar con la red del lugar.

## 3 · Antes de abrir cada sesión (5 min)

```sh
cd /home/lucas/sotOs/sotOs-sel4
free -m                  # el host necesita ~4 GiB libres; cerrar navegadores y lo que sobre
just doctor
just build               # ~8 s si no hay nada que recompilar
just demo-reset          # imagen limpia: cada corrida deja un `pwned` que hace fallar a1.recheck
just demo-auto short     # tiene que terminar en: DEMO AUTOMATICA: PASS
```

Ya hay un QEMU vivo → los modos se niegan a competir.  Cerrarlo (`Ctrl-A X`, o `q` en el apuntador).  **No recompilar en el lugar**: la rama está congelada.

## 4 · En la mesa

| Situación | Comando | Dura |
|---|---|---|
| Nadie mirando, o pasa caminando | `just demo-auto short --loop 0` (hasta Ctrl-C) | ~1 min por vuelta (medido sin ventana) |
| Alguien se queda | cortar el bucle (Ctrl-C), `just demo-reset`, `just demo-live safe` | lo marca quien presenta (la corrida automática de `safe` dura ~1 min) |
| Alguien pregunta y quiere salirse del guion | `just demo-live-cue safe` (tecleas tú en la ventana) | libre |
| Quiere ver el flujo de ataque más completo | `just demo-live arsenal` (acto 1, acto 2 sin red y acto 4) | la corrida automática de `arsenal` dura ~1,5 min |

En el apuntador de `demo-live`: **ENTER** siguiente · `r` repetir · `s` saltear · `b` volver · `a` el acto entero · `!` un comando suelto · `q` terminar.  Si un paso no muestra su marcador **no avanza solo**: decide el que presenta.

Reparto (propuesta): uno maneja el teclado, el otro habla con quien mira.  Cambiarse cada hora.

El perfil con red (`showcase-net`) y el `full` **no** van en vivo: se muestran sólo como video.

## 5 · Si se rompe (en este orden)

1. Un paso sin marcador → `s` y seguir, o `r` una vez.
2. La ventana se tildó → cerrarla, `just demo-reset`, relanzar.
3. Nada responde, o el monitor no da imagen → el **video** en el segundo dispositivo.
4. Último recurso → `docs/assets/captures/demo-ssh.svg` (se abre en cualquier navegador).
5. «ya hay un QEMU vivo» → `Ctrl-A X` en la otra ventana; los modos nunca matan un QEMU ajeno.

## 6 · Preguntas probables

- **¿Es seL4 de verdad?**  La demo corre seL4: el kernel fijado más nuestros parches `0001`–`0007`.  **No decir «verificado»**: no reclamamos ninguna verificación de ese kernel parcheado en x86-64.  Si preguntan por las pruebas de seL4, contestar que son del proyecto seL4 para ciertas configuraciones y que lo nuestro no las hereda sin demostrarlo.
- **¿Y sotKernel?**  Es la línea de desarrollo, no la demo.  Nunca decir «seL4» de algo que corre sotKernel.
- **¿Por qué no un honeypot clásico?**  Porque lucAs/daVE corren el ABI real (syscalls de Linux, API de Windows) y el operador ve la verdad por detrás.  Los límites medidos: la cadencia de tipeo es 100 % evadible por un agente que la imite, y el canario se entregó pero 0 de 4 agentes lo siguieron.
- **¿Por qué no usaron un hipervisor existente (KVM, Xen)?**  Está respondido, con sus límites, en `docs/vmi-evaluation.md` (de la línea de desarrollo).  Resumen: la justificación es la base de confianza (9.536 líneas con el módulo, contra 77.310 sólo del módulo KVM de x86) y la integración con sotOs, **no** el rendimiento; no hay comparación contra DRAKVUF/LibVMI.  Eso no está en la demo.
- **¿Es detectable?**  Sí: la lista de rastros conocidos está en `docs/vmi-evaluation.md` §3, y en `sandbox_tells` (18 comprobaciones en sotKernel, 9 en seL4).

## 7 · Qué no poner en la mesa

`wine-gui` · `pip` compilando · volcar logs largos · el trabajo del hipervisor/VMI en vivo (no está en la rama congelada ni tiene evidencia de estabilidad: sólo para responder preguntas) · cualquier cosa que dependa de la red del lugar.

## 8 · Ensayo de estabilidad (2026-11-20, sobre `d6c0ed0a` = el tag de congelamiento)

Diez corridas seguidas con `demo-auto --display none`, restaurando la imagen limpia (`just demo-reset`) antes de cada una.  Registros: `/home/lucas/sotOs/sotOs-gate-logs/arsenal-rehearsal-2026-11-20/`.

| Perfil | Corridas | Resultado | Duración | Beats |
|---|---|---|---|---|
| `short` | 5 | 5 PASS | 57–59 s | 12 |
| `safe` | 3 | 3 PASS | 62 s | 13 |
| `arsenal` | 2 | 2 PASS | 92 s | 17 |

- **Fallos del host: 0** en las diez (`host_faults` vacío en cada `report.json`).  En `arsenal` hay un fallo **contenido** (`code=139`, el paso de W^X): es el comportamiento esperado y está en todas las tomas.
- Memoria disponible del host: ~9,6–9,9 GiB antes y después de cada corrida.

Lo que este ensayo **no** muestra:
- Es **sin ventana**: no prueba que la ventana se dibuje bien, ni el monitor externo, ni el cambio entre el bucle y `demo-live`.
- Son diez corridas **cortas** y seguidas: no prueba una sesión larga (dos horas en bucle) ni la carga de un host con otras cosas abiertas.
- No se ensayaron `demo-live` (el apuntador con una persona) ni el atacante real por SSH.
- Corrió en esta laptop y en esta red, no en el lugar.

### Sesión larga (2026-11-20, 14:46–16:47, sobre `d6c0ed0a`)

`just demo-auto short --loop 0` **sin ventana** durante dos horas.  Registros: `/home/lucas/sotOs/sotOs-gate-logs/arsenal-longrun-2026-11-20/` (`evidence/round-NN/report.json`, `samples.csv`).

- **125 vueltas completas, 125 PASS, 0 fallos del host.**  La vuelta 126 la cortó el límite de dos horas y no se cuenta.
- **Sin fugas visibles:** QEMU ocupó 2.114–2.123 MiB en todas las muestras (sin crecer entre la primera y la segunda hora), la memoria disponible del host se mantuvo entre 7.595 y 9.750 MiB sin tendencia, y `/tmp` quedó en 2 MiB.
- Lo que **no** cubre: es sin ventana (no prueba el dibujado), fue sólo el perfil `short`, en esta laptop sin otras cargas pesadas, y sin el cambio a `demo-live`.

### Pasada con ventana y la resolución (2026-11-20, rama congelada `1958a919`)

La demo se veía **enorme y con las líneas partidas** en esta laptop.  Causa medida: con la ventana GTK, QEMU 10.2.1 (GNOME/Wayland) le contesta al invitado el tamaño de la ventana y no el `xres/yres` pedido, así que el invitado quedaba a **640x480** (26 columnas con la consola a escala 3) aunque se pidiera 1920x1080.  Tampoco lo arreglaban `zoom-to-fit=off`, `GDK_BACKEND=x11` ni `edid=off`; con **`-display sdl`** el invitado recibe 1920x1080.

Arreglo (sólo el arnés de la demo): `--display auto` (el defecto de `demo-auto` y `demo-live`) elige SDL si QEMU lo tiene y si no GTK; `--display gtk|sdl|none` fuerza uno.  Con él, en esta laptop y con ventana: `short` PASS (`anomaly-log` sale entera) y `arsenal` PASS (17 beats, 0 fallos del host, `set_scanout 1920x1080`).

- La ventana de SDL es de 1920x1080: en la pantalla de la laptop (2880x1800 con escala 1,5, ≈1920x1200 lógicos) ocupa casi todo el alto.  En un monitor externo de 1080p entra justo.
- Una ventana más chica con las mismas 80 columnas exigiría compilar la demo con la consola a escala 2 y usar `--res 1280x720`: **no se hizo** (rama congelada).  Bajar sólo `--res` achica las columnas y vuelve a partir las líneas.
- SDL captura el ratón al hacer clic en la ventana; se suelta con `Ctrl+Alt+G`.  No probado `demo-live` con una persona delante.

**Bucle con ventana (2026-11-20, 17:25–17:46, rama `1958a919`, con Lucas delante):** `just demo-auto short --loop 0` con la ventana de SDL durante 20 minutos: **20 vueltas, 20 PASS, 0 fallos del host**; QEMU ocupó 2.201 MiB en todas las muestras.  Lucas: «nada raro se vio» (tamaño del texto, encaje de la ventana, foco).  Registros: `/home/lucas/sotOs/sotOs-gate-logs/arsenal-longrun-window-2026-11-20/`.  Falta: `demo-live` con una persona, el monitor externo real, y una sesión larga con ventana (sólo se hicieron 20 minutos).
