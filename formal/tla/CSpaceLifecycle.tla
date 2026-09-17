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
(* HECHO CENTRAL DEL C (state.h:509) · `waiting_reply_cap` es UN SOLO campo *)
(* por sotBox, escrito por siete caminos de park distintos, y con DOS       *)
(* disciplinas de propiedad incompatibles:                                  *)
(*   - futex / iomux / vfork guardan un cslot pedido a vka  -> hay que      *)
(*     liberarlo (sotbox_drop_waiting_reply_cap: Delete + cspace_free)      *)
(*   - el park de consola guarda `console_reply_cslot`, permanente, que se  *)
(*     reusa para siempre  -> NO hay que liberarlo nunca                    *)
(* Un campo, dos contratos.  El modelo existe para decidir si esa mezcla    *)
(* es alcanzable y que la rompe.                                            *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    NThreads,    \* hilos dentro de la sotBox (LUCAS_MAX_THREADS en el C)
    NVkaSlots    \* cslots que el vka de arena puede entregar

Threads  == 1 .. NThreads
VkaSlots == 1 .. NVkaSlots

(* console_reply_cslot · handlers_fs.c:798-808.  Se pide UNA vez al armar la
   sotBox y se hace SaveCaller adentro en cada park de consola.  Nunca vuelve
   al vka, asi que vive fuera del pool. *)
PermSlot == NVkaSlots + 1
AllSlots == VkaSlots \cup {PermSlot}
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
    dead,      \* la sotBox ya fue destruida (sotbox_destroy + free_slot)
    fault      \* "none", o el contrato roto

vars == <<pool, live, wq, shared, boxState, nThreads, tstate, dead, fault>>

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
   Sobre PermSlot el free del arena es un no-op (handlers_fs.c:1135), asi que
   NO se cuenta como falla: el modelo copia esa realidad, no la mejora. *)
FreeFault(s) ==
    IF s \in VkaSlots /\ pool[s] = "free" THEN "double-free-cslot" ELSE "none"

Release(s) == IF s \in VkaSlots THEN [pool EXCEPT ![s] = "free"] ELSE pool

(* Un park publica su cslot en el campo compartido PISANDO lo que hubiera.
   Ningun sitio del C mira si el campo ya estaba ocupado.  Modelarlo como
   sobreescritura silenciosa es la transcripcion literal. *)
Overwrite(s) == s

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
    /\ UNCHANGED <<pool, live, wq, shared, boxState, dead, fault>>

(* FUTEX_WAIT · handlers_python.c:105-160.
   La linea 150 es la que importa: SOLO una caja de un hilo publica en el
   campo compartido.  Esa guarda fue el arreglo de una colision anterior.
   La linea 147, en cambio, pisa boxState SIN condicion — y ese es el punto
   que este modelo existe para examinar. *)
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
    /\ shared'   = IF nThreads = 0 THEN Overwrite(s) ELSE shared
    /\ boxState' = "waitFutex"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkFutex"]
    /\ UNCHANGED <<nThreads, dead>>

(* futex_wake_slot · threading.c:108-205.
   Send sobre la reply cap (seL4 la consume), despues vka_cspace_free.  El
   campo compartido se limpia SOLO si boxState sigue en waitFutex Y nombra
   justo esta cap (threading.c:182-184). *)
WakeEntry(t) ==
    LET s == wq[t].slot IN
    /\ fault'    = IF SendFault(s) # "none" THEN SendFault(s) ELSE FreeFault(s)
    /\ live'     = [live EXCEPT ![s] = FALSE]
    /\ pool'     = Release(s)
    /\ shared'   = IF boxState = "waitFutex" /\ shared = s THEN NullSlot ELSE shared
    /\ boxState' = IF boxState = "waitFutex" THEN "running" ELSE boxState
    /\ wq'       = [wq EXCEPT ![t] = EmptyWq]

(* FUTEX_WAKE · handlers_python.c:163 -> lucas_futex_wake_bitset *)
FutexWake(a) ==
    /\ Alive
    /\ \E c \in Threads : tstate[c] = "run"
    /\ \E t \in Threads :
        /\ wq[t].inUse
        /\ wq[t].addr = a
        /\ WakeEntry(t)
        /\ tstate' = [tstate EXCEPT ![t] = "run"]
    /\ UNCHANGED <<nThreads, dead>>

(* lucas_thread_exit_one · threading.c:520-565.
   DOS despertares en un solo retiro: primero lucas_walk_robust_list (los
   mutex que el hilo tenia tomados), despues el clear_tid_ptr que desbloquea
   al joiner.  Modelamos el caso en que el robust list no tiene nada y el
   clear_tid si — y tambien el inverso — dejando que TLC elija. *)
ThreadExitNoJoiner(t) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ nThreads > 0
    /\ {u \in Threads : wq[u].inUse /\ wq[u].addr = ClearTid(t)} = {}
    /\ nThreads' = nThreads - 1
    /\ tstate'   = [tstate EXCEPT ![t] = "exit"]
    /\ UNCHANGED <<pool, live, wq, shared, boxState, dead, fault>>

ThreadExitWakesJoiner(t, j) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ nThreads > 0
    /\ wq[j].inUse
    /\ wq[j].addr = ClearTid(t)
    /\ nThreads' = nThreads - 1
    /\ WakeEntry(j)
    /\ tstate'   = [tstate EXCEPT ![j] = "run", ![t] = "exit"]
    /\ UNCHANGED dead

(* park de read(fd0) · handlers_fs.c:808-816.  Publica el slot PERMANENTE en
   el mismo campo compartido que usan los parks con slot de vka. *)
ConsolePark(t) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ live'     = [live EXCEPT ![PermSlot] = TRUE]
    /\ shared'   = Overwrite(PermSlot)
    /\ boxState' = "waitConsole"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkConsole"]
    /\ UNCHANGED <<pool, wq, nThreads, dead, fault>>

(* lucas_console_resume_parked · handlers_fs.c:1133-1145.  Guard real del C:
   solo boxState.  Send y despues SOLO borra el marcador — no libera, porque
   el slot es permanente.  Si el campo compartido dejo de nombrar al slot
   permanente, esto libera de menos o Sendea la cap equivocada. *)
ConsoleResume(t) ==
    /\ Alive
    /\ boxState = "waitConsole"
    /\ tstate[t] = "parkConsole"
    /\ fault'    = SendFault(shared)
    /\ live'     = IF shared = NullSlot THEN live ELSE [live EXCEPT ![shared] = FALSE]
    /\ shared'   = NullSlot
    /\ boxState' = "running"
    /\ tstate'   = [tstate EXCEPT ![t] = "run"]
    /\ UNCHANGED <<pool, wq, nThreads, dead>>

(* park de poll/select/epoll_wait · iomux.c:405-420.
   Publica en el campo compartido SIN mirar n_threads — a diferencia de
   FUTEX_WAIT, que si mira.  La asimetria es del C, no del modelo. *)
IomuxPark(t, s) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ s \in VkaSlots
    /\ pool[s] = "free"
    /\ fault'    = IF live[s] THEN "savecaller-into-nonempty-slot" ELSE "none"
    /\ live'     = [live EXCEPT ![s] = TRUE]
    /\ pool'     = [pool EXCEPT ![s] = "alloc"]
    /\ shared'   = Overwrite(s)
    /\ boxState' = "waitPoll"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkPoll"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* iomux.c:353-358 · Send sobre el campo compartido y despues
   sotbox_drop_waiting_reply_cap (Delete + cspace_free). *)
IomuxWake(t) ==
    /\ Alive
    /\ boxState = "waitPoll"
    /\ tstate[t] = "parkPoll"
    /\ fault'    = IF SendFault(shared) # "none" THEN SendFault(shared)
                   ELSE FreeFault(shared)
    /\ live'     = IF shared = NullSlot THEN live ELSE [live EXCEPT ![shared] = FALSE]
    /\ pool'     = IF shared = NullSlot THEN pool ELSE Release(shared)
    /\ shared'   = NullSlot
    /\ boxState' = "running"
    /\ tstate'   = [tstate EXCEPT ![t] = "run"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* park de accept(2) sobre AF_UNIX · handlers_net.c:1402. *)
AcceptPark(t, s) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ s \in VkaSlots
    /\ pool[s] = "free"
    /\ fault'    = IF live[s] THEN "savecaller-into-nonempty-slot" ELSE "none"
    /\ live'     = [live EXCEPT ![s] = TRUE]
    /\ pool'     = [pool EXCEPT ![s] = "alloc"]
    /\ shared'   = Overwrite(s)
    /\ boxState' = "waitAccept"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkAccept"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* lucas_unix_wake_acceptor · handlers_net.c:945-960.  Lo dispara OTRA
   sotBox al conectarse.  Guard real, copiado literal: mira UNICAMENTE
   `w->state != SOTBOX_STATE_WAITING_FOR_ACCEPT`.  No mira que hilo parkeo,
   ni si el campo compartido sigue nombrando la cap de ESE park. *)
PeerWakeAcceptor ==
    /\ Alive
    /\ boxState = "waitAccept"
    /\ fault'    = IF SendFault(shared) # "none" THEN SendFault(shared)
                   ELSE FreeFault(shared)
    /\ live'     = IF shared = NullSlot THEN live ELSE [live EXCEPT ![shared] = FALSE]
    /\ pool'     = IF shared = NullSlot THEN pool ELSE Release(shared)
    /\ shared'   = NullSlot
    /\ boxState' = "running"
    /\ tstate'   = [t \in Threads |->
                       IF tstate[t] = "parkAccept" THEN "run" ELSE tstate[t]]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* park de wait4(2) · handlers_proc.c:967. *)
Wait4Park(t, s) ==
    /\ Alive
    /\ tstate[t] = "run"
    /\ s \in VkaSlots
    /\ pool[s] = "free"
    /\ fault'    = IF live[s] THEN "savecaller-into-nonempty-slot" ELSE "none"
    /\ live'     = [live EXCEPT ![s] = TRUE]
    /\ pool'     = [pool EXCEPT ![s] = "alloc"]
    /\ shared'   = Overwrite(s)
    /\ boxState' = "waitChild"
    /\ tstate'   = [tstate EXCEPT ![t] = "parkChild"]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* sotbox_try_wakeup_waiter_p · sotbox_table.c:675-735.  Lo dispara la salida
   de OTRA sotBox.  Mismo guard de un solo campo: `st->state !=
   SOTBOX_STATE_WAITING_FOR_CHILD`. *)
PeerWakeWait4 ==
    /\ Alive
    /\ boxState = "waitChild"
    /\ fault'    = IF SendFault(shared) # "none" THEN SendFault(shared)
                   ELSE FreeFault(shared)
    /\ live'     = IF shared = NullSlot THEN live ELSE [live EXCEPT ![shared] = FALSE]
    /\ pool'     = IF shared = NullSlot THEN pool ELSE Release(shared)
    /\ shared'   = NullSlot
    /\ boxState' = "running"
    /\ tstate'   = [t \in Threads |->
                       IF tstate[t] = "parkChild" THEN "run" ELSE tstate[t]]
    /\ UNCHANGED <<wq, nThreads, dead>>

(* Teardown · fault_loop.c:156/368/391, sotbox_table.c:394, main.c:2855.
   Los cinco hacen sotbox_drop_waiting_reply_cap y ACTO SEGUIDO
   sotbox_destroy + sotbox_free_slot: la caja deja de existir.  Por eso pone
   dead = TRUE y nada mas corre despues.  Un puntero colgante que queda al
   morir la caja no puede ser invocado por nadie, y NoDanglingOwner se
   condiciona a ~dead para no contar ese caso como falla — seria un
   contraejemplo que el C no puede sufrir. *)
Teardown ==
    /\ Alive
    /\ fault'  = IF shared = NullSlot THEN "none" ELSE FreeFault(shared)
    /\ live'   = IF shared = NullSlot THEN live ELSE [live EXCEPT ![shared] = FALSE]
    /\ pool'   = IF shared = NullSlot THEN pool ELSE Release(shared)
    /\ shared' = NullSlot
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
    /\ dead     = FALSE
    /\ fault    = "none"

Next ==
    \/ \E t \in Threads : Clone(t)
    \/ \E t \in Threads, s \in VkaSlots, a \in Addrs : FutexWait(t, s, a)
    \/ \E a \in Addrs : FutexWake(a)
    \/ \E t \in Threads : ThreadExitNoJoiner(t)
    \/ \E t \in Threads, j \in Threads : ThreadExitWakesJoiner(t, j)
    \/ \E t \in Threads : ConsolePark(t)
    \/ \E t \in Threads : ConsoleResume(t)
    \/ \E t \in Threads, s \in VkaSlots : IomuxPark(t, s)
    \/ \E t \in Threads : IomuxWake(t)
    \/ \E t \in Threads, s \in VkaSlots : AcceptPark(t, s)
    \/ PeerWakeAcceptor
    \/ \E t \in Threads, s \in VkaSlots : Wait4Park(t, s)
    \/ PeerWakeWait4
    \/ Teardown

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* TEOREMA 1 · seguridad del ciclo de vida de CSpace.                       *)
(***************************************************************************)

(* 1a · ningun contrato del microkernel ni del asignador se rompe. *)
NoFault == fault = "none"

(* 1b · mientras la sotBox vive, ningun dueno nombra un slot que el
   asignador ya recupero.  Prohibe el estado PREVIO al fallo, no solo el
   fallo: un puntero colgante detectado aca es un "invoke-dead-cap" que
   todavia no ocurrio. *)
NoDanglingOwner ==
    dead \/
    /\ \A t \in Threads :
        wq[t].inUse => /\ wq[t].slot \in VkaSlots
                       /\ pool[wq[t].slot] = "alloc"
                       /\ live[wq[t].slot]
    /\ (shared \in VkaSlots) => /\ pool[shared] = "alloc"
                               /\ live[shared]

(* 1c · el campo compartido nombra la cap del park que boxState declara.  Si
   esto se rompe, un peer-waker guiado por boxState Sendea sobre la cap de
   OTRO park y la libera.  Es el acoplamiento que une los dos campos. *)
StateNamesItsOwnCap ==
    dead \/
    /\ (boxState = "waitConsole") => shared = PermSlot
    /\ (boxState \in {"waitPoll", "waitAccept", "waitChild"}) => shared \in VkaSlots

(* 1d · ningun cslot de vka tiene dos duenos a la vez.  Con dos duenos, el
   free de uno es un use-after-free del otro.  El C lo permite a proposito en
   un solo caso (caja de un hilo: la entrada de futex y el campo compartido
   nombran el mismo cslot), asi que se excluye ESE caso por nombre y se
   verifica que no haya ningun otro. *)
NoUnintendedAlias ==
    dead \/
    \A t \in Threads :
        (wq[t].inUse /\ shared = wq[t].slot) => boxState = "waitFutex"


(* 1e · todo hilo parkeado conserva el dueno que lo va a despertar.  Sin
   esto "no hubo fallo" se cumple trivialmente colgando a todos los hilos:
   una sotBox donde nadie puede avanzar no rompe ningun contrato de caps.
   El park de consola y los de peer-wake solo se despiertan si boxState
   sigue declarando SU tipo de park — ese es el guard literal del C. *)
ParkedThreadIsWakeable ==
    dead \/
    \A t \in Threads :
        /\ (tstate[t] = "parkFutex")   => wq[t].inUse
        /\ (tstate[t] = "parkConsole") => (boxState = "waitConsole" /\ shared = PermSlot)
        /\ (tstate[t] = "parkPoll")    => (boxState = "waitPoll"    /\ shared \in VkaSlots)
        /\ (tstate[t] = "parkAccept")  => (boxState = "waitAccept"  /\ shared \in VkaSlots)
        /\ (tstate[t] = "parkChild")   => (boxState = "waitChild"   /\ shared \in VkaSlots)

(* 1f · todo cslot que el asignador entrego sigue teniendo dueno.  Un slot
   en "alloc" que nadie nombra ya no se puede liberar: es la fuga que
   termina en `cspace exhausted` (el gate gate-ls-churn existe por esto). *)
NoOrphanSlot ==
    dead \/
    \A s \in VkaSlots :
        pool[s] = "alloc" => \/ shared = s
                             \/ \E t \in Threads : wq[t].inUse /\ wq[t].slot = s

=============================================================================
