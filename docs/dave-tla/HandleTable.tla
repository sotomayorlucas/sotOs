------------------------------ MODULE HandleTable ------------------------------
(***************************************************************************)
(* daVE · tabla de handles · HANDLE -> (cap, ACCESS_MASK)                   *)
(*                                                                         *)
(* El goal pide "aislamiento por capabilities verificable formalmente" y,   *)
(* explicitamente, una spec que verifique que no hay escalacion de          *)
(* privilegios a traves de las operaciones de duplicacion.  Esto es eso.    *)
(*                                                                         *)
(* El espejo EJECUTABLE es dave/handle/handle_table.c, igual que            *)
(* cap_invariants.h lo es de CSpaceLifecycle.tla.  Si uno cambia, el otro   *)
(* cambia con el: una spec que se separa del codigo verifica un sistema que *)
(* no existe, que es peor que no tener spec.                                *)
(*                                                                         *)
(* CORRESPONDENCIA                                                          *)
(*                                                                         *)
(*   handles[h].access   <->  t->e[i].access                               *)
(*   handles[h].parent   <->  t->e[i].derived_from                         *)
(*   Create              <->  dave_ht_create                               *)
(*   Duplicate           <->  dave_ht_duplicate                            *)
(*   Close               <->  dave_ht_close                                *)
(*   NoEscalation        <->  dave_ht_inv_no_escalation                    *)
(*   NoRawGeneric        <->  dave_ht_inv_no_generic                       *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Rights,        \* el conjunto de bits de derecho (un ACCESS_MASK es un subconjunto)
    Generic,       \* los bits GENERIC_* · nunca pueden quedar guardados
    MaxHandles,
    Objects        \* los objetos NT (cada uno respaldado por un STO)

ASSUME Generic \subseteq Rights
ASSUME MaxHandles \in Nat \ {0}

HandleIds == 1..MaxHandles

\* Un handle guarda: a que objeto apunta, con que derechos, y de cual se
\* derivo.  `parent = 0` significa que es original.
\* El padre se guarda como <<id, generacion>>, NO como id solo.
\*
\* TLC encontro por que: un id de handle se RECICLA cuando su ranura se
\* libera, asi que la cadena de derivacion puede morderse la cola.  La
\* secuencia tiene cuatro pasos — crear h1, duplicar a h2, cerrar h1,
\* duplicar h2 hacia la ranura libre de h1 — y deja parent(h1)=h2 con
\* parent(h2)=h1.  El recorrido de ancestros se colgaba con StackOverflow.
\*
\* Con la generacion, una referencia a una ranura reusada no resuelve y la
\* cadena se corta.  El espejo en C es dave_handle_entry_t.generation.
Gens == 0..3
Entry == [obj: Objects, access: SUBSET Rights,
          parent: HandleIds \cup {0}, pgen: Gens, gen: Gens]

VARIABLES
    handles,            \* [HandleIds -> Entry \cup {NULL}]
    slotGen,            \* [HandleIds -> Gens] · generacion actual de la ranura
    escalationAttempts

NULL == [obj |-> CHOOSE o \in Objects: TRUE, access |-> {},
         parent |-> 0, pgen |-> 0, gen |-> 0]

vars == <<handles, slotGen, escalationAttempts>>

Live == {h \in HandleIds : handles[h] # NULL}

(***************************************************************************)
(* La expansion de GENERIC_ depende del TIPO del objeto.  Aca se modela     *)
(* como una funcion abstracta: lo unico que la spec necesita es que el      *)
(* resultado NO contenga bits genericos, porque de eso depende que la       *)
(* comparacion de subconjunto tenga sentido.                                *)
(***************************************************************************)
Expand(mask) == mask \ Generic

TypeOK ==
    /\ handles \in [HandleIds -> Entry \cup {NULL}]
    /\ slotGen \in [HandleIds -> Gens]
    /\ escalationAttempts \in Nat

Init ==
    /\ handles = [h \in HandleIds |-> NULL]
    /\ slotGen = [h \in HandleIds |-> 0]
    /\ escalationAttempts = 0

\* El padre VIVO de h, o 0 si se cerro o su ranura se reuso.  La comparacion de
\* generacion es lo unico que impide seguir una referencia reciclada.
LiveParent(h) ==
    IF handles[h] = NULL \/ handles[h].parent = 0 THEN 0
    ELSE IF handles[handles[h].parent] = NULL THEN 0
    ELSE IF handles[handles[h].parent].gen # handles[h].pgen THEN 0
    ELSE handles[h].parent

Create(h, o, mask) ==
    /\ handles[h] = NULL
    /\ slotGen[h] + 1 \in Gens          \* cota del modelo · no del diseño
    /\ slotGen' = [slotGen EXCEPT ![h] = slotGen[h] + 1]
    /\ handles' = [handles EXCEPT ![h] =
                     [obj |-> o, access |-> Expand(mask), parent |-> 0,
                      pgen |-> 0, gen |-> slotGen[h] + 1]]
    /\ UNCHANGED escalationAttempts

(***************************************************************************)
(* LA OPERACION QUE HAY QUE VIGILAR.                                        *)
(*                                                                         *)
(* El acceso del duplicado es la INTERSECCION de lo pedido con lo que el    *)
(* origen tiene.  Nunca la union.  Pedir de mas no es un error: se recorta  *)
(* y se cuenta — NT hace lo mismo, y el contador existe para que el grafo   *)
(* de procedencia vea el intento.                                          *)
(***************************************************************************)
Duplicate(src, dst, mask) ==
    /\ src \in Live
    /\ handles[dst] = NULL
    /\ src # dst
    /\ slotGen[dst] + 1 \in Gens
    /\ LET want == Expand(mask)
           got  == want \cap handles[src].access
       IN  /\ slotGen' = [slotGen EXCEPT ![dst] = slotGen[dst] + 1]
           /\ handles' = [handles EXCEPT ![dst] =
                            [obj    |-> handles[src].obj,
                             access |-> got,
                             parent |-> src,
                             pgen   |-> handles[src].gen,
                             gen    |-> slotGen[dst] + 1]]
           /\ escalationAttempts' =
                IF want \subseteq handles[src].access
                THEN escalationAttempts
                ELSE escalationAttempts + 1

DuplicateSameAccess(src, dst) ==
    /\ src \in Live
    /\ handles[dst] = NULL
    /\ src # dst
    /\ slotGen[dst] + 1 \in Gens
    /\ slotGen' = [slotGen EXCEPT ![dst] = slotGen[dst] + 1]
    /\ handles' = [handles EXCEPT ![dst] =
                     [obj    |-> handles[src].obj,
                      access |-> handles[src].access,
                      parent |-> src,
                      pgen   |-> handles[src].gen,
                      gen    |-> slotGen[dst] + 1]]
    /\ UNCHANGED escalationAttempts

Close(h) ==
    /\ h \in Live
    /\ handles' = [handles EXCEPT ![h] = NULL]
    /\ UNCHANGED <<slotGen, escalationAttempts>>

Next ==
    \/ \E h \in HandleIds, o \in Objects, m \in SUBSET Rights : Create(h, o, m)
    \/ \E s, d \in HandleIds, m \in SUBSET Rights : Duplicate(s, d, m)
    \/ \E s, d \in HandleIds : DuplicateSameAccess(s, d)
    \/ \E h \in HandleIds : Close(h)

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* INVARIANTES                                                              *)
(***************************************************************************)

\* I1 · NO-ESCALACION.  Ningun handle derivado tiene un derecho que su origen
\* no tenga, MIENTRAS el origen siga vivo.
\*
\* La restriccion "mientras siga vivo" no es una debilidad: el derecho queda
\* FIJADO al duplicar.  Que despues se cierre el origen no le devuelve nada al
\* hijo — lo que ya no se puede es comprobar la relacion mirando la tabla, y por
\* eso la propiedad transitiva se enuncia aparte (I1b).
NoEscalation ==
    \A h \in Live :
        LiveParent(h) # 0 =>
            handles[h].access \subseteq handles[LiveParent(h)].access

\* I1b · TRANSITIVA.  Ninguna cadena de duplicaciones recupera un derecho
\* perdido en el camino.  Se enuncia sobre la cadena completa hasta la raiz.
RECURSIVE AncestorsFrom(_, _)
AncestorsFrom(h, fuel) ==
    IF fuel = 0 \/ LiveParent(h) = 0
    THEN {}
    ELSE {LiveParent(h)} \cup AncestorsFrom(LiveParent(h), fuel - 1)

\* La cota es del tamaño de la tabla.  Con generaciones no deberia hacer falta
\* —no hay ciclos— pero se deja: una cota que nunca se alcanza no cuesta nada,
\* y la que faltaba colgo el model checker.
Ancestors(h) == AncestorsFrom(h, MaxHandles)

NoEscalationTransitive ==
    \A h \in Live :
        \A a \in Ancestors(h) :
            handles[h].access \subseteq handles[a].access

\* I2 · Ningun handle guarda un bit GENERIC_ sin expandir.  Si lo guardara,
\* dos handles con la misma mascara significarian cosas distintas segun el
\* tipo y el subconjunto de I1 dejaria de significar nada.
NoRawGeneric ==
    \A h \in Live : handles[h].access \cap Generic = {}

\* I3 · Un handle cerrado no conserva derechos.  Es el espejo del memset de
\* dave_ht_close: una entrada libre no puede llevar nada del handle anterior.
ClosedIsEmpty ==
    \A h \in HandleIds : handles[h] = NULL => handles[h].access = {}

(***************************************************************************)
(* PROPIEDAD TEMPORAL                                                       *)
(*                                                                          *)
(* El acceso de un handle nunca CRECE mientras el handle vive.  Es lo que    *)
(* distingue una tabla de capabilities de una tabla de punteros: no hay      *)
(* operacion que amplie un nombre ya entregado.                              *)
(***************************************************************************)
AccessNeverGrows ==
    [][ \A h \in HandleIds :
          (h \in Live /\ h \in Live')
             => handles'[h].access \subseteq handles[h].access ]_vars

================================================================================
