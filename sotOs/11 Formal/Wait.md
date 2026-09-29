---
tipo: referencia
area: formal
tags: [formal, hoare, invariantes, dave, sync]
estado: completo
---

# Wait · especificación formal

El contrato de la espera en `dave/nt/object.c` / `sync.c` ([[08 daVE/sync|sync]], [[08 daVE/object + om|object]]). La propiedad central es la **atomicidad de WaitAll**.

## La propiedad que hay que sostener

> **`WaitAll` sobre N objetos no puede consumir tres y después bloquearse.** Esas tres adquisiciones no se devuelven: el semáforo bajó, el evento automático se limpió, y el proceso queda esperando un estado que él mismo destruyó. Es un interbloqueo que aparece bajo carga y se diagnostica como «el programa se cuelga a veces».

La solución es **dos fases**: comprobar y adquirir, y la segunda solo corre si la primera dijo que sí.

## `dave_wait_check` — puro (sin efectos)

```
{ I_store }  dave_wait_check(objs, n, wait_all, tid, &index, &abandoned)  { I_store ∧ (ret==1 ⇔ satisfacible) }
```

- `check` **no muta** nada — es la mitad que permite la atomicidad.
- Devuelve `1` si se puede satisfacer *ahora*, `0` si no.
- `index` = el objeto que satisface (`WaitAny`) o 0 (`WaitAll`); `abandoned` = 1 si alguno era un mutant abandonado.

## `dave_wait_acquire` — aplica solo si check dijo sí

```
{ check(objs, n, wait_all, tid, &index, &ab) == 1 }
  dave_wait_acquire(s, objs, n, wait_all, tid, index)
{ ∀ i ∈ [0,n): se aplicó el efecto de la adquisición sobre objs[i] (si WaitAll)
  ∨ solo sobre objs[index] (si WaitAny) }
```

## La tripla compuesta (atomicidad)

```
{ check == 1 }
  dave_wait_acquire(s, objs, n, wait_all, tid, index)
{ WaitAll ⇒ TODOS los efectos aplicados   — nunca un subconjunto propio
  WaitAny ⇒ exactamente UNO aplicado }
```

> [!important] La separación ES la propiedad
> `check` y `acquire` separados garantizan que **no hay adquisición parcial**. Si se fundieran, un `WaitAll` podría consumir tres y bloquearse en el cuarto.

## `dave_obj_signaled_for` — señalizado *para* un tid

```
dave_obj_signaled_for(o, tid) ≜
    (o es EVENT/TIMER)     ⇒ o.signaled
  ∧ (o es SEMAPHORE)       ⇒ o.count > 0
  ∧ (o es MUTANT)          ⇒ o.owner_tid == 0 ∨ o.owner_tid == tid
```

> El `tid` importa: un mutant que ya posee el hilo que pregunta está señalado **para él**, y no para los demás. Ignorarlo hace que un lock recursivo se bloquee contra sí mismo.

## El estado señalado SE DERIVA (invariante anti-duplicación)

```
I_no_dup ≜
    (SEMAPHORE) ⇒ no existe un campo `signaled` aparte de (count > 0)
  ∧ (MUTANT)    ⇒ no existe un campo `signaled` aparte de (owner_tid == 0)
```

Solo EVENT y TIMER guardan la bandera, porque para ellos la señalización **ES** el estado. Guardar además un `signaled` para semáforo/mutant sería **dos registros del mismo hecho**.

## Mutants abandonados

```
{ el dueño `tid` muere }
  dave_objs_abandon_by_tid(s, tid)
{ ∀ o con owner_tid == tid: o.abandoned == 1 ∧ o.owner_tid == 0
  ∧ ret == cuántos se marcaron }
```

> El siguiente en esperar un mutant abandonado lo consigue con `STATUS_ABANDONED_WAIT_0` — para que sepa que el estado protegido puede estar a medias. Es EL patrón del ransomware commodity («¿ya estoy corriendo?»).

Ver [[08 daVE/sync|sync]], [[08 daVE/object + om|object + om]].
