# orch · orquestación de sotBoxes

En sotOs, orch era un ELF de 31.000 líneas que creaba cajas en ejecución y
tenía enlazados adentro a LucAs, daVE, sotFS, la red y los drivers. En Microkit
los slots existen desde el arranque, así que orch se reduce a su parte de
política: qué corre en cada slot y bajo qué perfil.

`orch.[ch]` es eso: la tabla de pares que `sotsh_orch` puede alcanzar (leída
del manifiesto que se genera del SDF) y el envío de pedidos por `sot/ctl.h`.
Está enlazado en el mismo PD que la shell (`userland/sotsh/`).

Lo que orch hace hoy: arrancar y detener un slot, pedirle estado, cambiar el
perfil y la atenuación de Mercury. Sumar un slot es agregar su bloque al SDF y
una línea a `peers[]`.

No migrado de sotOs: tiers, personas, pledge/unveil, pool de lanzamiento,
`procd`. TODO(clementina).
