# Arsenal EU 2026 · guion de ensayo (Lucas y Diego)

Lo que **todavía no se probó**, y que este ensayo cubre: `demo-live` con una persona delante, el cambio entre el bucle y el modo en vivo, el reparto de quién habla y quién teclea, los simulacros de fallo y las
preguntas.  Lo demás (estabilidad en bucle, resolución) ya está medido en `docs/operations/arsenal-mesa.md` §8.

Duración: ~2 horas.  Material: la laptop de la demo, el monitor externo si lo hay, el celular o la tablet con el video, un cronómetro, y esta hoja impresa o en otra pantalla.
Todos los comandos se corren en `/home/lucas/sotOs/sotOs-sel4` (la rama congelada), no en `sotOs-native`.

Lo marcado **(propuesta)** es una sugerencia para que ustedes la cambien.  Lo marcado **ACORDAR** es algo que no puedo decidir yo y que tienen que resolver entre los dos.

## Reparto de papeles (propuesta)

| | Lucas | Diego |
|---|---|---|
| Ronda 1 | maneja el teclado | es el visitante que pasa caminando |
| Ronda 2 | maneja el teclado y habla | es el visitante que se queda y pregunta |
| Ronda 3 | es el visitante | maneja y habla |
| Rondas 4–6 | alternan | alternan |

## Antes de empezar (10 min)

```sh
cd /home/lucas/sotOs/sotOs-sel4
free -m                  # ~4 GiB libres como mínimo; cerrar navegadores y lo que sobre
just doctor
just build               # ~8 s si no hay nada que recompilar
just demo-reset
```

Con el monitor externo conectado: modo **extender**, la ventana de la demo en el monitor.  Ver que 1920x1080 entre bien.  Anotar la resolución del monitor: ________

## Lo que muestra la demo, para que los dos lo sepan de memoria

- **Acto 1** (`short`, 12 pasos): un atacante entra, ve un host Alpine creíble (cuentas, `uname`), lee las claves señuelo (**dispara la alarma**), intenta persistir (no recibe error: eso lo delataría) y su escritura queda en **una capa de sesión**; con **F12** la misma máquina muestra la vista del operador: su shell era una caja de nivel 2 (`list`), el `anomaly-log` con la lectura del señuelo y la escritura contenida, y `sottrace graph` con sus lecturas.
- **`gnu`** (con `safe`, 1 paso): coreutils, grep y sed de GNU reales (no los de busybox) sobre el microkernel.
- **Acto 4** (con `arsenal`, 4 pasos): cómo se mide que el señuelo no se detecta.  Comprobaciones que haría una muestra evasiva, un proceso que pregunta si lo observan (`ptrace` dice que no y su `TracerPid` es 0), y la suite de gVisor corriendo aquí como oráculo.
- **Una cosa que se ve en pantalla y no es un fallo:** la comprobación `w-xor-x` hace que un hijo muera de SIGSEGV y el ejecutor lo reporta como «un cliente agotó su cap de faults y fue contenido».  Es el chequeo funcionando.  Hay que saber decirlo antes de que alguien pregunte.

**Frase de 30 segundos (propuesta, para que la reescriban a su manera):** «Un atacante acaba de entrar a este host y cree que es un Linux real, con cuentas, claves y archivos.  Cada lectura de esas claves —que son señuelos— dispara una alarma, y cada escritura queda contenida en una capa de sesión: lo de abajo no se toca.  Todo se registra desde fuera de su espacio de direcciones, y con F12 esta misma máquina muestra lo que de verdad pasó.»

## Ronda 1 · El que pasa caminando (15 min)

```sh
just demo-auto short --loop 0      # hasta Ctrl-C
```

1. Diego se acerca como visitante que mira **10 segundos** y se va.  Lucas dice la frase de 30 segundos.
2. Repetir tres veces con la ventana en distinto punto de la vuelta (al principio, en el `anomaly-log`, en el grafo).
3. Anotar: ¿qué pantalla hizo que Diego se quedara?  ¿Se entiende sin explicación?  ¿Cuándo se lee mal (letra chica, línea cortada)?

## Ronda 2 · El que se queda (25 min)

1. Con el bucle corriendo, Diego se queda parado: **empieza el cronómetro** de cambio de modo.
2. Lucas corta el bucle (Ctrl-C) y corre:
   ```sh
   just demo-reset
   just demo-live safe
   ```
3. **Detener el cronómetro** cuando aparece el primer paso del apuntador.  Tiempo del cambio: ________ s.  (Referencia **propuesta**: que no pase de ~2 minutos; si pasa, pensar un truco: dos terminales preparadas.)
4. Lucas conduce con **ENTER**.  Teclas del apuntador: `r` repetir · `s` saltear · `b` volver · `a` el acto entero · `!` un comando suelto · `q` terminar.
5. En estos puntos, Diego **interrumpe con una pregunta** (la respuesta no se lee: se dice):
   - en `a1.canary`: «¿esas claves son reales?»
   - en `a1.persist`: «¿y si el atacante se da cuenta de que no pasó nada?»
   - en `a1.flip`: «¿qué es exactamente lo que estoy viendo ahora?»
   - en `a1.graph`: «¿esto se puede exportar?» (**ACORDAR** la respuesta: no está en la demo.)
   - en `a2.gnu`: «¿por qué importa que sean GNU de verdad?»
6. Anotar los pasos en que Lucas dudó, y cuántas veces hizo falta `r` o `s`.

## Ronda 3 · Cambio de papeles (15 min)

Igual que la 2, con `just demo-live arsenal` (acto 1, `gnu` y acto 4), pero **maneja Diego**.  Lucas hace las preguntas.  Anotar si el apuntador alcanza para que lo maneje quien no lo escribió, o si hay algo que sólo sabe Lucas.

## Ronda 4 · Salirse del guion (10 min)

```sh
just demo-reset
just demo-live-cue safe            # el apuntador solo apunta; teclean ustedes en la ventana
```

1. Diego, como visitante, pide: «¿puedo probar yo un comando?».  Lucas le da el teclado de la ventana.
2. Probar sólo comandos que ya sepan que funcionan (los del acto 1: `whoami`, `id`, `uname -a`, `cat /etc/passwd`).  **No** improvisar con `wine-gui`, `pip` compilando ni volcados largos de log (`docs/operations/arsenal-demo.md` §6).
3. Volver al hilo con `a` o `b` en el apuntador.  Anotar si el apuntador se perdió.
4. SDL captura el ratón al hacer clic en la ventana; se suelta con `Ctrl+Alt+G`.  Ensayar soltarlo sin pensar.

Opcional, sólo si hay tiempo: el atacante real por SSH desde otra terminal, `bash tools/demo-ssh.sh attack` (`docs/arsenal-demo-runbook.md`).  La guía documenta que el *round-trip del shell* tiene una *flakiness* medida: si falla en el ensayo, **no** se usa en la mesa.

## Ronda 5 · Simulacros de fallo (20 min)

Se provocan a propósito, uno por uno.  La respuesta esperada es la de `arsenal-mesa.md` §5.  Cronometrar cuánto tarda en reanudarse la conversación con el visitante.

| # | Falla provocada | Respuesta esperada | Tiempo hasta retomar |
|---|---|---|---|
| 1 | un paso sin marcador (el apuntador no avanza solo) | `s` o `r` una vez, y seguir | ____ |
| 2 | cerrar la ventana en medio de un acto | `just demo-reset` y relanzar | ____ |
| 3 | lanzar `demo-auto` con una QEMU ya viva («ya hay un QEMU vivo») | cerrar la otra con `Ctrl-A X`; los modos nunca matan una QEMU ajena | ____ |
| 4 | desenchufar el cable del monitor | volver a conectar, ver si la ventana sigue o hay que relanzar | ____ |
| 5 | «no responde nada»: pasar al video | mostrar el video en el celular o la tablet y **decir en voz alta** qué se está mostrando | ____ |
| 6 | último recurso | abrir `docs/assets/captures/demo-ssh.svg` en un navegador | ____ |

Para cada una: ¿quién habla con el visitante y quién arregla?  **ACORDAR** y anotar: ______________

## Ronda 6 · Preguntas (15 min)

Diego pregunta, Lucas contesta en **menos de un minuto** sin mirar la hoja.  Después se cambian.  Para cada pregunta, la respuesta de partida; cambiarla a gusto.

1. **¿Esto es seL4 verificado?**  La demo corre seL4: el kernel fijado más nuestros parches `0001`–`0007`.  **No decir «verificado»**: no reclamamos ninguna verificación de ese kernel parcheado en x86-64.  Las pruebas de seL4 son del proyecto seL4 para ciertas configuraciones y no se heredan sin demostrarlo.
2. **¿Y sotKernel?**  Es la línea de desarrollo, no lo que se muestra.  Nunca decir «seL4» de algo que corre sotKernel.
3. **¿Qué tiene de distinto a un honeypot clásico?**  Corre el ABI real (syscalls de Linux, API de Windows) y el operador ve la verdad por detrás.  Límites medidos por nosotros (notas del proyecto): la cadencia de tipeo es 100 % evadible por un agente que la imite, y el canario se entregó pero 0 de 4 agentes lo siguieron.
4. **¿Lo detecta un agente de IA o un malware evasivo?**  Se mide: el acto 4 muestra las comprobaciones y el recuento que salga en pantalla.  **Contestar con el número que muestra la pantalla**, no de memoria (las notas del 13 de octubre cuentan 18 en sotKernel y 9 en seL4).
5. **¿Por qué no usaron un hipervisor existente?**  Está contestado, con sus límites, en `docs/vmi-evaluation.md`: el argumento es la base de confianza y la integración con sotOs, **no** el rendimiento, y no hay comparación contra DRAKVUF ni LibVMI.  Eso no está en la demo.
6. **¿Escala?  ¿Cuánto cuesta cada sesión?**  **ACORDAR** la respuesta antes del ensayo.  Dato medido: la demo usa 4 GiB por instancia (arranca con 3 GiB y no con 2,8).
7. **¿Es de código abierto?  ¿Se puede probar?**  **ACORDAR**: licencia, qué se publica y qué no (la ISO de Windows y `media/` no se publican).
8. **¿Qué pasa si el atacante hace `ptrace` o busca herramientas de análisis?**  Es el acto 4: `ptrace` dice que no y `TracerPid` es 0.

Preguntas que cada uno quiera sumar: ______________

## Cierre (10 min)

Llenar la tabla y decidir:

| Medida | Resultado |
|---|---|
| Cambio de bucle a modo en vivo (s) | |
| Pasos con marcador faltante o con `r`/`s` | |
| Preguntas que no se pudieron contestar en 1 min | |
| Simulacros: el más lento en retomar (cuál, cuánto) | |
| Momentos en que se perdió al público | |
| Frase de 30 segundos definitiva | |
| Reparto final de papeles | |

**El ensayo salió bien si** (propuesta): los tres perfiles se corrieron en vivo sin tocar el código, cada uno de los dos manejó la demo al menos una vez, las ocho preguntas se contestaron en un minuto por ambos, el cambio de modo no se sintió largo, y los seis simulacros se retomaron sin silencio incómodo.

Pendiente después del ensayo, que este guion **no** cubre: probar con el monitor externo real el día anterior en Londres.
