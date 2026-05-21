------------------------------ MODULE STO ------------------------------
(***************************************************************************)
(* sotOs · STO · abstract protocol sketch.                                  *)
(*                                                                          *)
(* Modela el lifecycle básico de una transacción: begin → (read | stage)*  *)
(* → (commit | rollback). La expansión a OCC, conflict detection y         *)
(* serializability viene en la próxima iteración (deepen-1).               *)
(***************************************************************************)

EXTENDS Integers, FiniteSets

CONSTANTS Clients, MaxTx

VARIABLES txs, owners, next_id

vars == <<txs, owners, next_id>>

TxStates == {"NONE", "ACTIVE", "COMMITTED", "ABORTED"}

TypeOK ==
    /\ txs    \in [1..MaxTx -> TxStates]
    /\ owners \in [1..MaxTx -> Clients \cup {"NONE"}]
    /\ next_id \in 1..(MaxTx+1)

Init ==
    /\ txs     = [i \in 1..MaxTx |-> "NONE"]
    /\ owners  = [i \in 1..MaxTx |-> "NONE"]
    /\ next_id = 1

Begin(c) ==
    /\ next_id <= MaxTx
    /\ txs'    = [txs    EXCEPT ![next_id] = "ACTIVE"]
    /\ owners' = [owners EXCEPT ![next_id] = c]
    /\ next_id' = next_id + 1

Commit(c, t) ==
    /\ t < next_id
    /\ owners[t] = c
    /\ txs[t] = "ACTIVE"
    /\ txs' = [txs EXCEPT ![t] = "COMMITTED"]
    /\ UNCHANGED <<owners, next_id>>

Rollback(c, t) ==
    /\ t < next_id
    /\ owners[t] = c
    /\ txs[t] = "ACTIVE"
    /\ txs' = [txs EXCEPT ![t] = "ABORTED"]
    /\ UNCHANGED <<owners, next_id>>

Next ==
    \E c \in Clients :
        \/ Begin(c)
        \/ \E t \in 1..MaxTx : Commit(c, t)
        \/ \E t \in 1..MaxTx : Rollback(c, t)

Spec == Init /\ [][Next]_vars

OnlyOwnerMutates ==
    \A t \in 1..MaxTx :
        (txs[t] # "NONE") => (owners[t] \in Clients)

=============================================================================
