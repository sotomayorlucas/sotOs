---------------------------- MODULE ThreadFacts ----------------------------
(***************************************************************************)
(* La familia de defectos, como modelo · "un hecho de un nivel guardado en  *)
(* un campo de otro".                                                      *)
(*                                                                         *)
(* CSpaceLifecycle.tla modela UN subsistema (los cslots de reply).  Este    *)
(* modela el PATRON, porque el patron aparecio cinco veces en un dia y las  *)
(* dos primeras las encontro un model checker en segundos mientras las tres *)
(* siguientes costaron corridas de oraculo de ~50 minutos cada una:         *)
(*                                                                         *)
(*   campo                        el hecho es de        lo encontro         *)
(*   ---------------------------- --------------------- ------------------- *)
(*   state + waiting_reply_cap    cada HILO             TLC · 4 estados     *)
(*   console_reply_cslot          cada LECTOR           TLC · 4 estados     *)
(*   signal_mask                  cada HILO             contador del serial *)
(*   fasync por (archivo,fd)      cada ARCHIVO          3 tests de gVisor   *)
(*   exited                       DOS cosas distintas   printf en la guarda *)
(*                                                                         *)
(* Los tres ultimos son la MISMA forma que los dos primeros.  Si el modelo  *)
(* hubiera hablado del patron en vez de un subsistema, habrian salido de    *)
(* una corrida de TLC de dos segundos.  Eso es lo que este archivo intenta  *)
(* arreglar para la sexta vez.                                             *)
(*                                                                         *)
(* QUE MODELA, EN ABSTRACTO                                                *)
(*                                                                         *)
(* Agentes (hilos) que registran un hecho y despues esperan que alguien lo  *)
(* observe.  El hecho se guarda en un campo POR AGENTE o en un campo        *)
(* COMPARTIDO, segun la constante FactIsPerAgent.  Y un observador decide a *)
(* quien atender leyendo ese campo.                                        *)
(*                                                                         *)
(* No hay caps, ni pipes, ni señales.  A proposito: lo que se verifica es   *)
(* la FORMA, asi que un subsistema nuevo se chequea instanciandolo, no      *)
(* reescribiendo el modelo.                                                *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    NAgents,          \* hilos / lectores / descriptores · los que compiten
    NFacts,           \* valores distintos que el hecho puede tomar
    FactIsPerAgent    \* TRUE = el arreglo · FALSE = el defecto

Agents == 1 .. NAgents
Facts  == 1 .. NFacts
NoFact == 0

VARIABLES
    perAgent,   \* [Agents -> Facts \cup {NoFact}] · el campo por agente
    shared,     \* Facts \cup {NoFact} · el campo compartido
    waiting,    \* [Agents -> BOOLEAN] · el agente espera ser atendido
    served      \* [Agents -> BOOLEAN] · alguien lo atendio

vars == <<perAgent, shared, waiting, served>>

TypeOK ==
    /\ perAgent \in [Agents -> Facts \cup {NoFact}]
    /\ shared   \in Facts \cup {NoFact}
    /\ waiting  \in [Agents -> BOOLEAN]
    /\ served   \in [Agents -> BOOLEAN]

(* Donde vive el hecho del agente a · la unica diferencia entre el codigo
   correcto y el codigo roto, y por eso es una constante y no dos modelos. *)
FactOf(a) == IF FactIsPerAgent THEN perAgent[a] ELSE shared

(* El agente a registra el hecho f y se pone a esperar.
   Escribe SIEMPRE los dos campos, porque el C hace eso: los caminos que
   migraron a una tabla por hilo siguen tocando el campo compartido, que lo
   lee medio arbol. *)
Register(a, f) ==
    /\ ~waiting[a]
    /\ ~served[a]
    /\ perAgent' = [perAgent EXCEPT ![a] = f]
    /\ shared'   = f                       \* pisa lo que hubiera · nadie mira
    /\ waiting'  = [waiting EXCEPT ![a] = TRUE]
    /\ UNCHANGED served

(* El observador atiende al agente a · lo encuentra leyendo el campo donde
   cree que esta el hecho, y lo atiende solo si lo que lee coincide con lo que
   a registro.  Es la guarda real: `st->state == WAITING_FOR_X`,
   `w->state != WAITING_FOR_ACCEPT`, `if (!st->exited)`. *)
Serve(a, f) ==
    /\ waiting[a]
    /\ FactOf(a) = f
    /\ perAgent[a] = f          \* el observador atiende al agente CORRECTO
    /\ served'  = [served EXCEPT ![a] = TRUE]
    /\ waiting' = [waiting EXCEPT ![a] = FALSE]
    /\ UNCHANGED <<perAgent, shared>>

Init ==
    /\ perAgent = [a \in Agents |-> NoFact]
    /\ shared   = NoFact
    /\ waiting  = [a \in Agents |-> FALSE]
    /\ served   = [a \in Agents |-> FALSE]

Next ==
    \/ \E a \in Agents, f \in Facts : Register(a, f)
    \/ \E a \in Agents, f \in Facts : Serve(a, f)

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* EL INVARIANTE.                                                          *)
(*                                                                         *)
(* Todo agente que registro su hecho y espera tiene que seguir siendo       *)
(* ATENDIBLE: existir un f con el que el observador lo encuentre.           *)
(*                                                                         *)
(* Con FactIsPerAgent = FALSE esto se rompe en tres estados, y el           *)
(* contraejemplo es literalmente el bug: el agente 1 registra, el agente 2  *)
(* registra y pisa el campo compartido, y ya nadie puede encontrar al 1.    *)
(*                                                                         *)
(* No importa que "el hecho" sea un estado de park, una mascara de señales, *)
(* un cslot de reply o un flag de exit.  Es la misma traza.                 *)
(***************************************************************************)
Attendable(a) == \E f \in Facts : /\ FactOf(a) = f
                                  /\ perAgent[a] = f

WaiterStaysAttendable ==
    \A a \in Agents : waiting[a] => Attendable(a)

(* Y el corolario que se ve en el log: si nadie es atendible, el sistema
   queda con esperas que no avanzan.  Se chequea aparte porque es el sintoma
   que uno observa (el cuelgue), no la causa. *)
NoStuckWaiter ==
    ~(\E a \in Agents : waiting[a] /\ ~Attendable(a))

=============================================================================
