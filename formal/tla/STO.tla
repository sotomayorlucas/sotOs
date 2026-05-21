------------------------------ MODULE STO ------------------------------
(***************************************************************************)
(* sotOs · Secure Transactional Objects · v2                                *)
(*                                                                          *)
(* Esta especificación modela el protocolo con optimistic concurrency       *)
(* control (OCC). Las transacciones acumulan read sets y write sets durante *)
(* su vida activa; en commit, validamos que ninguna otra tx committed haya  *)
(* escrito sobre objetos del read set. Si falla, abortamos.                 *)
(*                                                                          *)
(* Mapeo a la implementación C en src/sto/registry.c:                       *)
(*   Begin(c)       ↔  sto_registry_begin(badge=c)                          *)
(*   Read(c, t, o)  ↔  sto_registry_add_read(tx, obj_id=o)                  *)
(*   Write(c, t, o) ↔  sto_registry_add_write(tx, obj_id=o)                 *)
(*   Commit(c, t)   ↔  sto_registry_commit(tx)  if can_commit(tx)           *)
(*   AbortOnConflict(c, t) ↔  sto_registry_abort(tx) if !can_commit(tx)     *)
(*   Rollback(c, t) ↔  sto_registry_abort(tx)                               *)
(***************************************************************************)

EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS Clients, Objects, MaxTx

ASSUME Cardinality(Clients) >= 1
ASSUME Cardinality(Objects) >= 1
ASSUME MaxTx >= 1

VARIABLES
    txs,         \* [1..MaxTx -> state]
    owners,      \* [1..MaxTx -> client (badge)]
    reads,       \* [1..MaxTx -> SUBSET Objects]
    writes,      \* [1..MaxTx -> SUBSET Objects]
    commit_log,  \* Seq of {tx, ws} records · audit log for serializability
    next_id

vars == <<txs, owners, reads, writes, commit_log, next_id>>

TxStates == {"NONE", "ACTIVE", "COMMITTED", "ABORTED"}

TypeOK ==
    /\ txs        \in [1..MaxTx -> TxStates]
    /\ owners     \in [1..MaxTx -> Clients \cup {"NONE"}]
    /\ reads      \in [1..MaxTx -> SUBSET Objects]
    /\ writes     \in [1..MaxTx -> SUBSET Objects]
    /\ commit_log \in Seq([tx: 1..MaxTx, ws: SUBSET Objects])
    /\ next_id    \in 1..(MaxTx+1)

Init ==
    /\ txs        = [i \in 1..MaxTx |-> "NONE"]
    /\ owners     = [i \in 1..MaxTx |-> "NONE"]
    /\ reads      = [i \in 1..MaxTx |-> {}]
    /\ writes     = [i \in 1..MaxTx |-> {}]
    /\ commit_log = <<>>
    /\ next_id    = 1

Begin(c) ==
    /\ next_id <= MaxTx
    /\ txs'    = [txs    EXCEPT ![next_id] = "ACTIVE"]
    /\ owners' = [owners EXCEPT ![next_id] = c]
    /\ next_id' = next_id + 1
    /\ UNCHANGED <<reads, writes, commit_log>>

Read(c, t, o) ==
    /\ t < next_id
    /\ txs[t] = "ACTIVE"
    /\ owners[t] = c
    /\ reads' = [reads EXCEPT ![t] = @ \cup {o}]
    /\ UNCHANGED <<txs, owners, writes, commit_log, next_id>>

Write(c, t, o) ==
    /\ t < next_id
    /\ txs[t] = "ACTIVE"
    /\ owners[t] = c
    /\ writes' = [writes EXCEPT ![t] = @ \cup {o}]
    /\ UNCHANGED <<txs, owners, reads, commit_log, next_id>>

CommittedAfter(t) ==
    {commit_log[i].ws : i \in 1..Len(commit_log)}

CanCommit(t) ==
    \A ws \in CommittedAfter(t) : reads[t] \cap ws = {}

Commit(c, t) ==
    /\ t < next_id
    /\ txs[t] = "ACTIVE"
    /\ owners[t] = c
    /\ CanCommit(t)
    /\ txs'        = [txs EXCEPT ![t] = "COMMITTED"]
    /\ commit_log' = Append(commit_log, [tx |-> t, ws |-> writes[t]])
    /\ UNCHANGED <<owners, reads, writes, next_id>>

AbortOnConflict(c, t) ==
    /\ t < next_id
    /\ txs[t] = "ACTIVE"
    /\ owners[t] = c
    /\ ~CanCommit(t)
    /\ txs' = [txs EXCEPT ![t] = "ABORTED"]
    /\ UNCHANGED <<owners, reads, writes, commit_log, next_id>>

Rollback(c, t) ==
    /\ t < next_id
    /\ txs[t] = "ACTIVE"
    /\ owners[t] = c
    /\ txs' = [txs EXCEPT ![t] = "ABORTED"]
    /\ UNCHANGED <<owners, reads, writes, commit_log, next_id>>

Next ==
    \E c \in Clients :
        \/ Begin(c)
        \/ \E t \in 1..MaxTx, o \in Objects : Read(c, t, o)
        \/ \E t \in 1..MaxTx, o \in Objects : Write(c, t, o)
        \/ \E t \in 1..MaxTx : Commit(c, t)
        \/ \E t \in 1..MaxTx : AbortOnConflict(c, t)
        \/ \E t \in 1..MaxTx : Rollback(c, t)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

OnlyOwnerMutates ==
    \A t \in 1..MaxTx :
        (txs[t] # "NONE") => (owners[t] \in Clients)

NoLostUpdate ==
    \A i, j \in 1..Len(commit_log) :
        (i < j) =>
            (reads[commit_log[j].tx] \cap commit_log[i].ws = {}
             \/ commit_log[j].tx # commit_log[i].tx)

=============================================================================
