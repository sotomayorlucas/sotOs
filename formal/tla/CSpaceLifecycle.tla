------------------------- MODULE CSpaceLifecycle -------------------------
(***************************************************************************)
(* Teorema 1 · el ciclo de vida de los cslots de respuesta dentro de UNA    *)
(* sotBox.                                                                 *)
(*                                                                         *)
(* Este modelo NO es una idealizacion.  Cada accion transcribe un sitio     *)
(* concreto del arbol de C, citado en su comentario.  Si el C cambia y el   *)
(* modelo no, el modelo miente — por eso cada accion lleva archivo:linea.   *)
(*                                                                         *)
(* El objeto modelado es el recurso que orch administra a mano y que el     *)
(* microkernel no puede proteger: un cslot con una reply cap adentro.       *)
(* seL4 garantiza que invocar una cap invalida es un error reportado, no    *)
(* una escalada — pero NO garantiza que orch lleve la contabilidad bien.    *)
(* Esa contabilidad es lo que se verifica aca.                             *)
(*                                                                         *)
(* HECHO CENTRAL DEL C · v1 de este modelo (state.h:509) · `waiting_reply_cap`*)
(* era UN SOLO campo por sotBox, escrito por siete caminos de park y con DOS *)
(* disciplinas de propiedad incompatibles: futex/iomux/vfork guardaban un   *)
(* cslot de vka (hay que liberarlo) y el park de consola guardaba           *)
(* `console_reply_cslot`, permanente (liberarlo es un error).  Un campo, dos *)
(* contratos.  Y `state`, un solo campo tambien, era la guarda de TODOS los  *)
(* caminos de despertar.                                                     *)
(*                                                                          *)
(* Esa version encontro dos contraejemplos de cuatro estados — el lector de  *)
(* stdin que no despierta mas, y el cslot de poll() que queda huerfano — y   *)
(* los dos eran reales.                                                     *)
(*                                                                          *)
(* v2 (ESTA) modela el arreglo: src/lucas/parks.c + parks[] en state.h.  Un  *)
(* park es un hecho POR HILO y ahora se guarda como tal — quien parkeo, en   *)
(* que, con que cap se lo despierta, y si esa cap hay que liberarla.  Las    *)
(* guardas de despertar leen la tabla, no `state`.  `waiting_reply_cap` y    *)
(* `state` siguen escribiendose (los lee medio arbol) pero dejaron de ser la *)
(* fuente de verdad, y el modelo lo refleja: `shared` se sigue pisando y ya  *)
(* no importa.                                                              *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    NThreads,             \* hilos dentro de la sotBox (LUCAS_MAX_THREADS en el C)
    NVkaSlots,            \* cslots que el vka de arena puede entregar
    WakeGuardIsPerThread  \* TRUE = el C de hoy · FALSE = el C de antes

(***************************************************************************)
(* POR QUE HAY UN INTERRUPTOR ACA                                          *)
(*                                                                         *)
(* Un invariante vacio tambien se verifica.  "TLC no encontro violaciones"  *)
(* no dice nada si los invariantes no pueden distinguir el codigo arreglado *)
(* del codigo roto — y escribir un invariante sin filo, DESPUES de arreglar *)
(* el bug, es facil y no se nota.                                          *)
(*                                                                         *)
(* WakeGuardIsPerThread = FALSE reconstruye el mecanismo VIEJO: la guarda   *)
(* de despertar es `boxState` (un campo por sotBox que cualquier hermano    *)
(* pisa) y la cap sale de `waiting_reply_cap` (otro campo por sotBox que    *)
(* cualquier park pisa).  Con eso, TLC tiene que volver a encontrar los     *)
(* contraejemplos.                                                         *)
(*                                                                         *)
(*   just verify-cspace             · TRUE  · tiene que pasar              *)
(*   just verify-cspace-regression  · FALSE · tiene que FALLAR             *)
(*                                                                         *)
(* Si la segunda deja de fallar, los invariantes perdieron filo y hay que   *)
(* arreglarlos antes de creerle a la primera.                              *)
(***************************************************************************)

Threads  == 1 .. NThreads
VkaSlots == 1 .. NVkaSlots

(* v1 tenia aca un PermSlot: console_reply_cslot, un solo slot por sotBox
   reusado en cada park de consola y nunca devuelto al vka.  Ese slot ya no
   existe.  El modelo lo tuvo y sirvio para dos cosas: mostro que mezclaba dos
   disciplinas de propiedad en un mismo campo, y despues — cuando el resto del
   arreglo ya estaba — mostro que dos hilos parkeados en la consola hacian
   SaveCaller sobre el MISMO slot y el segundo destruia la reply cap del
   primero.  handlers_fs.c ahora pide un cslot por park, asi que todos los
   slots son de vka y hay una sola disciplina. *)
AllSlots == VkaSlots
NullSlot == 0

(* Direcciones de futex.  ClearTid(t) es el clear_tid_ptr del hilo t: el
   joiner de pthread_join duerme ahi y lucas_thread_exit_one lo despierta
   (threading.c:530-540).  MutexAddr es la direccion compartida donde
   contienden los mutex/cond. *)
ClearTid(t) == t
MutexAddr   == NThreads + 1
Addrs       == 1 .. (NThreads + 1)

EmptyWq == [inUse |-> FALSE, addr |-> 0, slot |-> NullSlot]

VARIABLES
    pool,      \* [VkaSlots -> {"free","alloc"}] · la free-list del vka
    live,      \* [AllSlots -> BOOLEAN] · el cslot contiene una reply cap viva
    wq,        \* [Threads -> entrada] · st->futex_waiters[]
    shared,    \* st->waiting_reply_cap  (state.h:509)
    boxState,  \* st->state · UN campo por sotBox, compartido por TODOS los hilos
    nThreads,  \* st->n_threads
    tstate,    \* [Threads -> ...] · el bloqueo REAL, que si es por hilo
    pk,        \* [Threads -> entrada] · st->parks[] · la fuente de verdad
    dead,      \* la sotBox ya fue destruida (sotbox_destroy + free_slot)
    fault      \* "none", o el contrato roto

vars == <<pool, live, wq, shared, boxState, nThreads, tstate, pk, dead, fault>>

ParkKinds == {"none", "console", "poll", "accept", "child"}
EmptyPk   == [kind |-> "none", slot |-> 0, owns |-> FALSE]
PkEntries == [kind: ParkKinds, slot: AllSlots \cup {0}, owns: BOOLEAN]

BoxStates   == {"running", "waitFutex", "waitConsole", "waitPoll",
                "waitAccept", "waitChild"}
ThreadStates== {"absent", "run", "parkFutex", "parkConsole", "parkPoll",
                "parkAccept", "parkChild", "exit"}

WqEntries == [inUse: BOOLEAN, addr: Addrs \cup {0}, slot: AllSlots \cup {NullSlot}]

TypeOK ==
    /\ pool     \in [VkaSlots -> {"free", "alloc"}]
    /\ live     \in [AllSlots -> BOOLEAN]
    /\ wq       \in [Threads -> WqEntries]
    /\ shared   \in AllSlots \cup {NullSlot}
    /\ boxState \in BoxStates
    /\ nThreads \in 0 .. NThreads
    /\ tstate   \in [Threads -> ThreadStates]
    /\ pk       \in [Threads -> PkEntries]
    /\ dead     \in BOOLEAN
    /\ fault    \in STRING

(***************************************************************************)
(* Contratos del microkernel y del asignador.                              *)
(*                                                                         *)
(* Son genericos a proposito: ninguno nombra futex, consola ni poll.  Si un *)
(* contraejemplo aparece, sale de la mecanica, no de una sospecha metida a  *)
(* mano en el modelo.                                                      *)
(***************************************************************************)

(* seL4_Send sobre un cslot.  Si no hay cap viva adentro, el kernel imprime
   "[handleInvocation]: Invocation of invalid cap". *)
SendFault(s) ==
    IF s = NullSlot     THEN "invoke-null-cap"
    ELSE IF ~live[s]    THEN "invoke-dead-cap"
    ELSE "none"

(* vka_cspace_free.  Devolver dos veces el mismo slot corrompe la free-list.
   arena_cspace_free (src/orch/arena.c:44) SI recupera el slot: borra la cap y
   devuelve el offset a una free-list LIFO, asi que liberar es real y doble
   liberar es un error de verdad. *)
FreeFault(s) ==
    IF s \in VkaSlots /\ pool[s] = "free" THEN "double-free-cslot" ELSE "none"

Release(s) == IF s \in VkaSlots THEN [pool EXCEPT ![s] = "free"] ELSE pool

(***************************************************************************)
(* Acciones · una por sitio del C, citado.                                 *)
(***************************************************************************)

Alive == ~dead /\ fault = "none"

(* clone(CLONE_THREAD) · threading.c:837-841 *)
Clone(t) ==
    /\ Alive
    /\ \E c \in Threads : tstate[c] = "run"
    /\ tstate[t] = "absent"
    /\ nThreads' = nThreads + 1
    /\ tstate'   = [tstate EXCEPT ![t] = "run"]
    /\ UNCHANGED <<pool, live, wq, shared, boxState, pk, dead, fault>>

(* FUTEX_WAIT · handlers_python.c:105-160.  Sigue con su propia cola
   (futex_waiters[]), que ya era por waiter · no migro a parks[]. *)
FutexWait(t, s, a) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ s \in VkaSlots
    /\ pool[s] = "free"
    /\ a \in Addrs
    /\ fault'    = IF live[s] THEN "savecaller-into-nonempty-slot" ELSE "none"
    /\ live'     = [live EXCEPT ![s] = TRUE]
    /\ pool'     = [pool EXCEPT ![s] = "alloc"]
    /\ wq'       = [wq EXCEPT ![t] = [inUse |-> TRUE, addr |-> a, slot |-> s]]
    /\ shared'   = IF nThreads = 0 THEN s ELSE shared
    /\ boxState' = "waitFutex"      \* sigue pisando `state` · ya no importa
    /\ tstate'   = [tstate EXCEPT ![t] = "parkFutex"]
    /\ UNCHANGED <<nThreads, pk, dead>>

(* futex_wake_slot · threading.c:108-205 *)
WakeEntry(t) ==
    LET s == wq[t].slot IN
    /\ fault'    = IF SendFault(s) # "none" THEN SendFault(s) ELSE FreeFault(s)
    /\ live'     = [live EXCEPT ![s] = FALSE]
    /\ pool'     = Release(s)
    /\ shared'   = IF boxState = "waitFutex" /\ shared = s THEN NullSlot ELSE shared
    /\ boxState' = IF boxState = "waitFutex" THEN "running" ELSE boxState
    /\ wq'       = [wq EXCEPT ![t] = EmptyWq]

FutexWake(a) ==
    /\ Alive
    /\ \E c \in Threads : tstate[c] = "run"
    /\ \E t \in Threads :
        /\ wq[t].inUse
        /\ wq[t].addr = a
        /\ WakeEntry(t)
        /\ tstate' = [tstate EXCEPT ![t] = "run"]
    /\ UNCHANGED <<nThreads, pk, dead>>

(* lucas_thread_exit_one · threading.c:520-565 *)
ThreadExitNoJoiner(t) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ nThreads > 0
    /\ {u \in Threads : wq[u].inUse /\ wq[u].addr = ClearTid(t)} = {}
    /\ nThreads' = nThreads - 1
    /\ tstate'   = [tstate EXCEPT ![t] = "exit"]
    /\ UNCHANGED <<pool, live, wq, shared, boxState, pk, dead, fault>>

ThreadExitWakesJoiner(t, j) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ nThreads > 0
    /\ wq[j].inUse
    /\ wq[j].addr = ClearTid(t)
    /\ nThreads' = nThreads - 1
    /\ WakeEntry(j)
    /\ tstate'   = [tstate EXCEPT ![j] = "run", ![t] = "exit"]
    /\ UNCHANGED <<pk, dead>>

(***************************************************************************)
(* Los cuatro parks que migraron a parks[].                                 *)
(*                                                                         *)
(* Todos comparten la forma: registran la entrada por hilo (lucas_park_record)*)
(* Y SIGUEN escribiendo `shared` y `boxState`, porque el C lo hace.  La     *)
(* diferencia con v1 es que ningun camino de despertar los lee.             *)
(***************************************************************************)

(* handlers_fs.c:795-824 · un cslot de vka POR PARK · owns = TRUE *)
ConsolePark(t, s) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ pk[t].kind = "none"
    /\ s \in VkaSlots
    /\ pool[s] = "free"
    /\ fault'    = IF live[s] THEN "savecaller-into-nonempty-slot" ELSE "none"
    /\ live'     = [live EXCEPT ![s] = TRUE]
    /\ pool'     = [pool EXCEPT ![s] = "alloc"]
    /\ pk'       = [pk EXCEPT ![t] = [kind |-> "console", slot |-> s, owns |-> TRUE]]
    /\ shared'   = s
    /\ boxState' = "waitConsole"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkConsole"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* iomux.c:338, 424, 467 · cslot de vka · owns = TRUE *)
IomuxPark(t, s) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ pk[t].kind = "none"
    /\ s \in VkaSlots
    /\ pool[s] = "free"
    /\ fault'    = IF live[s] THEN "savecaller-into-nonempty-slot" ELSE "none"
    /\ live'     = [live EXCEPT ![s] = TRUE]
    /\ pool'     = [pool EXCEPT ![s] = "alloc"]
    /\ pk'       = [pk EXCEPT ![t] = [kind |-> "poll", slot |-> s, owns |-> TRUE]]
    /\ shared'   = s
    /\ boxState' = "waitPoll"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkPoll"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* handlers_net.c · accept/recv/unix · cslot de vka *)
AcceptPark(t, s) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ pk[t].kind = "none"
    /\ s \in VkaSlots
    /\ pool[s] = "free"
    /\ fault'    = IF live[s] THEN "savecaller-into-nonempty-slot" ELSE "none"
    /\ live'     = [live EXCEPT ![s] = TRUE]
    /\ pool'     = [pool EXCEPT ![s] = "alloc"]
    /\ pk'       = [pk EXCEPT ![t] = [kind |-> "accept", slot |-> s, owns |-> TRUE]]
    /\ shared'   = s
    /\ boxState' = "waitAccept"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkAccept"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* handlers_proc.c:964 · wait4 *)
Wait4Park(t, s) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ pk[t].kind = "none"
    /\ s \in VkaSlots
    /\ pool[s] = "free"
    /\ fault'    = IF live[s] THEN "savecaller-into-nonempty-slot" ELSE "none"
    /\ live'     = [live EXCEPT ![s] = TRUE]
    /\ pool'     = [pool EXCEPT ![s] = "alloc"]
    /\ pk'       = [pk EXCEPT ![t] = [kind |-> "child", slot |-> s, owns |-> TRUE]]
    /\ shared'   = s
    /\ boxState' = "waitChild"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkChild"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(***************************************************************************)
(* lucas_park_wake · parks.c.                                              *)
(*                                                                         *)
(* UNA sola definicion para los cuatro, porque en el C tambien es una sola  *)
(* funcion.  Send sobre la cap de LA ENTRADA; libera el cslot solo si la    *)
(* entrada es dueña; y limpia `shared` si nombraba esa misma cap, ANTES de  *)
(* liberar, para que un drop posterior no la libere de nuevo.               *)
(*                                                                         *)
(* La guarda es pk[t].kind — no boxState.  Ese cambio de una linea por      *)
(* camino es todo el arreglo.                                              *)
(***************************************************************************)
KindState(k) == CASE k = "console" -> "waitConsole"
                  [] k = "poll"    -> "waitPoll"
                  [] k = "accept"  -> "waitAccept"
                  [] k = "child"   -> "waitChild"

(* La guarda del mecanismo de hoy es pk[t].kind.  La del viejo era boxState,
   que cualquier hermano pisaba con su propio park. *)
WakeEnabled(t, k) == \/ WakeGuardIsPerThread
                     \/ boxState = KindState(k)

(* Y la cap: hoy sale de la entrada; antes salia del campo compartido. *)
WakeCap(t) == IF WakeGuardIsPerThread THEN pk[t].slot ELSE shared

ParkWake(t, k) ==
    /\ Alive
    /\ pk[t].kind = k
    /\ WakeEnabled(t, k)
    /\ LET s == WakeCap(t) IN
       /\ fault'  = IF SendFault(s) # "none" THEN SendFault(s)
                    ELSE IF pk[t].owns THEN FreeFault(s) ELSE "none"
       /\ live'   = IF s = NullSlot THEN live ELSE [live EXCEPT ![s] = FALSE]
       /\ pool'   = IF s = NullSlot \/ ~pk[t].owns THEN pool ELSE Release(s)
       /\ shared' = IF shared = s THEN NullSlot ELSE shared
    /\ pk'       = [pk EXCEPT ![t] = EmptyPk]
    /\ boxState' = "running"
    /\ tstate'   = [tstate EXCEPT ![t] = "run"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* Teardown · fault_loop.c:156/368/391, sotbox_table.c:394, main.c:2855.
   Ahora libera la tabla entera (lucas_parks_release_all, agregado en
   sotbox_destroy) ademas del campo compartido.  Sin eso, una caja destruida
   con hilos parkeados se lleva sus cslots puestos. *)
Teardown ==
    /\ Alive
    /\ fault'  = "none"
    /\ live'   = [s \in AllSlots |-> FALSE]
    /\ pool'   = [s \in VkaSlots |-> "free"]
    /\ shared' = NullSlot
    /\ pk'     = [t \in Threads |-> EmptyPk]
    /\ dead'   = TRUE
    /\ UNCHANGED <<wq, boxState, nThreads, tstate>>

Init ==
    /\ pool     = [s \in VkaSlots |-> "free"]
    /\ live     = [s \in AllSlots |-> FALSE]
    /\ wq       = [t \in Threads |-> EmptyWq]
    /\ shared   = NullSlot
    /\ boxState = "running"
    /\ nThreads = 0
    /\ tstate   = [t \in Threads |-> IF t = 1 THEN "run" ELSE "absent"]
    /\ pk       = [t \in Threads |-> EmptyPk]
    /\ dead     = FALSE
    /\ fault    = "none"

Next ==
    \/ \E t \in Threads : Clone(t)
    \/ \E t \in Threads, s \in VkaSlots, a \in Addrs : FutexWait(t, s, a)
    \/ \E a \in Addrs : FutexWake(a)
    \/ \E t \in Threads : ThreadExitNoJoiner(t)
    \/ \E t \in Threads, j \in Threads : ThreadExitWakesJoiner(t, j)
    \/ \E t \in Threads, s \in VkaSlots : ConsolePark(t, s)
    \/ \E t \in Threads, s \in VkaSlots : IomuxPark(t, s)
    \/ \E t \in Threads, s \in VkaSlots : AcceptPark(t, s)
    \/ \E t \in Threads, s \in VkaSlots : Wait4Park(t, s)
    \/ \E t \in Threads, k \in ParkKinds \ {"none"} : ParkWake(t, k)
    \/ Teardown

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* TEOREMA 1 · seguridad del ciclo de vida de CSpace.                       *)
(***************************************************************************)

(* 1a · ningun contrato del microkernel ni del asignador se rompe. *)
NoFault == fault = "none"

(* 1b · mientras la sotBox vive, ningun dueno nombra un slot que el
   asignador ya recupero. *)
NoDanglingOwner ==
    dead \/
    /\ \A t \in Threads :
        wq[t].inUse => /\ wq[t].slot \in VkaSlots
                       /\ pool[wq[t].slot] = "alloc"
                       /\ live[wq[t].slot]
    /\ \A t \in Threads :
        pk[t].kind # "none" => /\ live[pk[t].slot]
                               /\ (pk[t].owns => pool[pk[t].slot] = "alloc")

(* 1c · toda entrada de park es dueña de un cslot de vka.  Reemplaza al
   StateNamesItsOwnCap de v1: ya no se pide nada de `shared`, porque ningun
   camino de despertar lo lee.  Lo que se pide ahora es que exista UNA sola
   disciplina de propiedad — que es el resultado de haber sacado el slot
   permanente de la consola. *)
ParkOwnershipIsTyped ==
    dead \/
    \A t \in Threads :
        pk[t].kind # "none" => (pk[t].slot \in VkaSlots /\ pk[t].owns)

(* 1d · ningun cslot de vka tiene dos duenos que lo puedan liberar.  El alias
   entre la cola de futex y el campo compartido en una caja de un hilo sigue
   permitido (el C lo hace a proposito); lo que se prohibe es que DOS entradas
   de park nombren el mismo slot, porque las dos lo liberarian. *)
NoUnintendedAlias ==
    dead \/
    /\ \A t1, t2 \in Threads :
        (t1 # t2 /\ pk[t1].owns /\ pk[t2].owns) => pk[t1].slot # pk[t2].slot
    /\ \A t \in Threads :
        (wq[t].inUse /\ shared = wq[t].slot) => boxState = "waitFutex"

(* 1e · todo hilo parkeado conserva el dueno que lo va a despertar.  Sin esto
   "no hubo fallo" se cumple trivialmente colgando a todos los hilos.
   ESTE es el invariante que v1 violaba en cuatro estados: la guarda de
   despertar era `boxState`, que cualquier hermano pisaba.  Ahora es pk[t], que
   nadie mas toca. *)
ParkedThreadIsWakeable ==
    dead \/
    \A t \in Threads :
        /\ (tstate[t] = "parkFutex") => wq[t].inUse
        /\ (tstate[t] \in {"parkConsole", "parkPoll", "parkAccept", "parkChild"})
             => /\ pk[t].kind # "none"
                /\ live[pk[t].slot]
                \* La guarda tiene que estar HABILITADA · si no, el hilo esta
                \* parkeado y NINGUNA accion lo puede despertar.  Esta
                \* conjuncion es lo que le da filo al invariante.
                /\ WakeEnabled(t, pk[t].kind)

(* 1f · todo cslot que el asignador entrego sigue teniendo dueno.  Un slot en
   "alloc" que nadie nombra ya no se puede liberar: es la fuga que termina en
   `cspace exhausted`.  v1 lo violaba porque el unico dueno posible era el
   campo compartido, y el siguiente park lo pisaba.  Ahora el dueno es la
   entrada de park, y pisar `shared` no pierde nada. *)
NoOrphanSlot ==
    dead \/
    \A s \in VkaSlots :
        pool[s] = "alloc" =>
            \/ shared = s
            \/ \E t \in Threads : wq[t].inUse /\ wq[t].slot = s
            \* La tabla de parks cuenta como dueña SOLO en el mecanismo nuevo:
            \* en el viejo no existia, y el unico dueno posible era el campo
            \* compartido — que el siguiente park pisaba.
            \/ (WakeGuardIsPerThread /\
                \E t \in Threads : pk[t].kind # "none" /\ pk[t].slot = s)

=============================================================================
