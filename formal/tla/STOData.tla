------------------------------ MODULE STOData ------------------------------
(***************************************************************************)
(* sotOs · STO v4 · el plano de DATOS                                       *)
(*                                                                          *)
(* STO.tla modela la parte de CONTROL (transacciones, OCC, caps derivadas). *)
(* Este modulo modela lo que v4 le agrega y que STO.tla no tiene: un        *)
(* almacen de objetos CON CONTENIDO y VERSION, escrituras en etapa que son   *)
(* privadas de la tx, instalacion todo-o-nada al confirmar, un historial con *)
(* la imagen anterior y la posterior de cada objeto, y UNDO: deshacer una tx *)
(* ya confirmada, comparando versiones (si alguien escribio despues, no).    *)
(*                                                                          *)
(* La validacion OCC es la MISMA de STO.tla (lectura contra el commit_log   *)
(* completo, conservadora): este modulo no la cambia.  Lo nuevo es que un    *)
(* UNDO entra al commit_log como una escritura mas.                          *)
(*                                                                          *)
(* Lo que esto NO prueba: que src/sto/registry.c implemente este modelo.     *)
(* Eso lo cubren src/test/sto_unit (pruebas dirigidas + una aleatoria contra *)
(* un modelo de referencia, y 9 mutantes).  Aca se prueba que el DISENO es   *)
(* correcto: que las invariantes se sostienen bajo TODO entrelazado de       *)
(* transacciones dentro de las cotas del modelo.                             *)
(*                                                                          *)
(* Interruptores (constantes) para reintroducir un defecto y comprobar que   *)
(* las invariantes lo detectan:  UseCAS = FALSE · RestoreVersion = FALSE.    *)
(***************************************************************************)

EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS Objects, Values, MaxTx, MaxSeq, UseCAS, RestoreVersion

ASSUME Cardinality(Objects) >= 1
ASSUME MaxTx >= 1 /\ MaxSeq >= 1
ASSUME UseCAS \in BOOLEAN /\ RestoreVersion \in BOOLEAN

VARIABLES
    phase,      \* [1..MaxTx -> {"NONE","ACTIVE","COMMITTED","ABORTED"}]
    staged,     \* [1..MaxTx -> [Objects -> Values \cup {0}]]  la escritura privada de cada tx (0 = nada en etapa: TLC no compara cadenas con enteros)
    reads,      \* [1..MaxTx -> SUBSET Objects]
    store,      \* [Objects -> State]   lo CONFIRMADO
    seq,        \* contador de commit_seq (0 = nada confirmado con contenido)
    hist,       \* Seq of Entry · el historial, en orden de confirmacion
    clog,       \* Seq of [tx, ws] · el commit_log para la validacion OCC (no se vacia: es conservador, como STO.tla)
    nextid      \* proximo id de tx (los UNDO consumen ids, como en el codigo)

vars == <<phase, staged, reads, store, seq, hist, clog, nextid>>

Absent == [live |-> FALSE, ver |-> 0, val |-> 0]
State  == [live: BOOLEAN, ver: 0..MaxSeq, val: Values \cup {0}]

Entry == [tx: 1..(MaxTx+MaxSeq), seq: 1..MaxSeq, is_undo: BOOLEAN, target: 0..(MaxTx+MaxSeq),
          objs: SUBSET Objects, before: [Objects -> State], after: [Objects -> State]]

TypeOK ==
    /\ phase  \in [1..MaxTx -> {"NONE", "ACTIVE", "COMMITTED", "ABORTED"}]
    /\ staged \in [1..MaxTx -> [Objects -> Values \cup {0}]]
    /\ reads  \in [1..MaxTx -> SUBSET Objects]
    /\ store  \in [Objects -> State]
    /\ seq    \in 0..MaxSeq
    /\ hist   \in Seq(Entry)
    /\ clog   \in Seq([tx: 1..(MaxTx+MaxSeq), ws: SUBSET Objects])
    /\ nextid \in (MaxTx+1)..(MaxTx+MaxSeq+1)

Init ==
    /\ phase  = [t \in 1..MaxTx |-> "NONE"]
    /\ staged = [t \in 1..MaxTx |-> [o \in Objects |-> 0]]
    /\ reads  = [t \in 1..MaxTx |-> {}]
    /\ store  = [o \in Objects |-> Absent]
    /\ seq    = 0
    /\ hist   = <<>>
    /\ clog   = <<>>
    /\ nextid = MaxTx + 1          \* ids de los UNDO: distintos de los de las txs (1..MaxTx), como en el codigo (un solo contador)

(* ── acciones de la tx ── *)

Begin(t) ==
    /\ phase[t] = "NONE"
    /\ phase'  = [phase EXCEPT ![t] = "ACTIVE"]
    /\ UNCHANGED <<staged, reads, store, seq, hist, clog, nextid>>

Put(t, o, v) ==
    /\ phase[t] = "ACTIVE"
    /\ staged' = [staged EXCEPT ![t][o] = v]
    /\ UNCHANGED <<phase, reads, store, seq, hist, clog, nextid>>

Get(t, o) ==
    /\ phase[t] = "ACTIVE"
    /\ reads' = [reads EXCEPT ![t] = @ \cup {o}]
    /\ UNCHANGED <<phase, staged, store, seq, hist, clog, nextid>>

Written(t) == {o \in Objects : staged[t][o] # 0}

(* OCC conservadora: igual que STO.tla *)
CanCommit(t) == \A i \in 1..Len(clog) : reads[t] \cap clog[i].ws = {}

(* Commit: instala TODO lo que esta en etapa en UN paso (todo o nada), deja la imagen anterior y la posterior en el historial. *)
Commit(t) ==
    /\ phase[t] = "ACTIVE"
    /\ CanCommit(t)
    /\ IF Written(t) = {}
       THEN /\ UNCHANGED <<seq, hist, store>>
       ELSE /\ seq < MaxSeq
            /\ LET s2    == seq + 1
                   after == [o \in Objects |-> IF o \in Written(t)
                                               THEN [live |-> TRUE, ver |-> s2, val |-> staged[t][o]]
                                               ELSE store[o]]
               IN /\ store' = after
                  /\ hist'  = Append(hist, [tx |-> t, seq |-> s2, is_undo |-> FALSE, target |-> 0, objs |-> Written(t),
                                            before |-> store, after |-> after])
                  /\ seq'   = s2
    /\ clog'  = Append(clog, [tx |-> t, ws |-> Written(t)])
    /\ phase' = [phase EXCEPT ![t] = "COMMITTED"]
    /\ UNCHANGED <<staged, reads, nextid>>

AbortOnConflict(t) ==
    /\ phase[t] = "ACTIVE"
    /\ ~CanCommit(t)
    /\ phase' = [phase EXCEPT ![t] = "ABORTED"]
    /\ UNCHANGED <<staged, reads, store, seq, hist, clog, nextid>>

Rollback(t) ==
    /\ phase[t] = "ACTIVE"
    /\ phase' = [phase EXCEPT ![t] = "ABORTED"]
    /\ UNCHANGED <<staged, reads, store, seq, hist, clog, nextid>>

(* ── UNDO: deshacer una tx YA confirmada ── *)

AlreadyUndone(id) == \E j \in 1..Len(hist) : hist[j].is_undo /\ hist[j].target = id

(* Comparar-y-cambiar: cada objeto sigue en la version que ESA tx le dejo. *)
CASHolds(e) == \A o \in e.objs : store[o].live /\ store[o].ver = e.after[o].ver

Undo(i) ==
    /\ i \in 1..Len(hist)
    /\ ~hist[i].is_undo
    /\ ~AlreadyUndone(hist[i].tx)
    /\ (UseCAS => CASHolds(hist[i]))
    /\ seq < MaxSeq
    /\ nextid <= MaxTx + MaxSeq
    /\ LET e     == hist[i]
           s2    == seq + 1
           restored(o) == IF RestoreVersion THEN e.before[o]
                          ELSE [e.before[o] EXCEPT !.ver = IF e.before[o].live THEN s2 ELSE 0]
           after == [o \in Objects |-> IF o \in e.objs THEN restored(o) ELSE store[o]]
       IN /\ store' = after
          /\ hist'  = Append(hist, [tx |-> nextid, seq |-> s2, is_undo |-> TRUE, target |-> e.tx, objs |-> e.objs,
                                    before |-> store, after |-> after])
          /\ clog'  = Append(clog, [tx |-> nextid, ws |-> e.objs])
          /\ seq'   = s2
    /\ nextid' = nextid + 1
    /\ UNCHANGED <<phase, staged, reads>>

Next ==
    \/ \E t \in 1..MaxTx : Begin(t) \/ Commit(t) \/ AbortOnConflict(t) \/ Rollback(t)
    \/ \E t \in 1..MaxTx, o \in Objects, v \in Values : Put(t, o, v)
    \/ \E t \in 1..MaxTx, o \in Objects : Get(t, o)
    \/ \E i \in 1..Len(hist) : Undo(i)

Spec == Init /\ [][Next]_vars

(* ── invariantes ── *)

(* El almacen es EXACTAMENTE lo que resulta de aplicar el historial en orden: ninguna instalacion a medias ni cambio sin registrar. *)
Replay(n) ==
    LET step[k \in 0..n] ==
            IF k = 0 THEN [o \in Objects |-> Absent]
            ELSE [o \in Objects |-> IF o \in hist[k].objs THEN hist[k].after[o] ELSE step[k-1][o]]
    IN step[n]

StoreEqualsReplay == store = Replay(Len(hist))

SeqStrictlyIncreasing ==
    \A i, j \in 1..Len(hist) : i < j => hist[i].seq < hist[j].seq

(* Un deshacer RESTAURA la imagen anterior de la tx deshecha (valor y version) y ENCONTRO lo que ella dejo (compare-and-swap). *)
UndoRestores ==
    \A j \in 1..Len(hist) :
        hist[j].is_undo =>
            \E i \in 1..Len(hist) :
                /\ hist[i].tx = hist[j].target /\ ~hist[i].is_undo /\ i < j
                /\ \A o \in hist[i].objs :
                      /\ hist[j].after[o]  = hist[i].before[o]
                      /\ hist[j].before[o] = hist[i].after[o]

(* Una tx se deshace como mucho UNA vez, y un deshacer no se deshace. *)
UndoAtMostOnce ==
    \A i, j \in 1..Len(hist) :
        (hist[i].is_undo /\ hist[j].is_undo /\ hist[i].target = hist[j].target) => i = j

NoLostUpdate ==
    \A i, j \in 1..Len(clog) : (i < j) => \* una tx que confirma despues de otra no leyo lo que esa escribio
        (\A t \in 1..MaxTx : (clog[j].tx = t) => reads[t] \cap clog[i].ws = {})

(* Cota del modelo: acota el espacio de estados (los UNDO tambien consumen ids). *)
=============================================================================
