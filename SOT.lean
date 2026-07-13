import Mathlib

/-!
# Sufficient Observer Theory — deterministic validation kernel

This file formalizes the deterministic core of M1/M3:

* contextual equivalence;
* the universal quotient and induced context updates;
* its universal property relative to every exact repair;
* a blindness-bundle presentation;
* the exact local-to-global descent theorem;
* a finite coherence-gap witness.
-/

universe u v w uA uB uZ

namespace SOT

structure ContextSystem where
  Obj : Type u
  Hom : Obj → Obj → Type v
  id : (i : Obj) → Hom i i
  comp : {i j k : Obj} → Hom i j → Hom j k → Hom i k
  id_comp : ∀ {i j} (c : Hom i j), comp (id i) c = c
  comp_id : ∀ {i j} (c : Hom i j), comp c (id j) = c
  assoc : ∀ {i j k l} (c : Hom i j) (d : Hom j k) (e : Hom k l),
    comp (comp c d) e = comp c (comp d e)
  State : Obj → Type w
  act : {i j : Obj} → Hom i j → State i → State j
  act_id : ∀ (i : Obj) (x : State i), act (id i) x = x
  act_comp : ∀ {i j k} (c : Hom i j) (d : Hom j k) (x : State i),
    act (comp c d) x = act d (act c x)

structure Problem (C : ContextSystem) where
  Base : C.Obj → Type uA
  Beh : C.Obj → Type uB
  observe : (i : C.Obj) → C.State i → Base i
  behavior : (i : C.Obj) → C.State i → Beh i

variable {C : ContextSystem}

def ContextualEq (P : Problem C) {i : C.Obj} (x y : C.State i) : Prop :=
  ∀ {j : C.Obj} (c : C.Hom i j),
    P.observe j (C.act c x) = P.observe j (C.act c y) ∧
    P.behavior j (C.act c x) = P.behavior j (C.act c y)

@[refl] theorem contextualEq_refl (P : Problem C) {i : C.Obj} (x : C.State i) :
    ContextualEq P x x := by
  intro j c
  exact ⟨rfl, rfl⟩

@[symm] theorem contextualEq_symm (P : Problem C) {i : C.Obj} {x y : C.State i}
    (h : ContextualEq P x y) : ContextualEq P y x := by
  intro j c
  exact ⟨(h c).1.symm, (h c).2.symm⟩

@[trans] theorem contextualEq_trans (P : Problem C) {i : C.Obj} {x y z : C.State i}
    (hxy : ContextualEq P x y) (hyz : ContextualEq P y z) :
    ContextualEq P x z := by
  intro j c
  exact ⟨(hxy c).1.trans (hyz c).1, (hxy c).2.trans (hyz c).2⟩

def contextualSetoid (P : Problem C) (i : C.Obj) : Setoid (C.State i) where
  r := ContextualEq P
  iseqv := ⟨contextualEq_refl P, contextualEq_symm P, contextualEq_trans P⟩

abbrev UniversalRepair (P : Problem C) (i : C.Obj) := Quotient (contextualSetoid P i)

def quotientMap (P : Problem C) (i : C.Obj) : C.State i → UniversalRepair P i :=
  Quotient.mk (contextualSetoid P i)

theorem contextualEq_present (P : Problem C) {i : C.Obj} {x y : C.State i}
    (h : ContextualEq P x y) :
    P.observe i x = P.observe i y ∧ P.behavior i x = P.behavior i y := by
  have hi := h (C.id i)
  simpa only [C.act_id] using hi

theorem contextualEq_act (P : Problem C) {i j : C.Obj} (c : C.Hom i j)
    {x y : C.State i} (h : ContextualEq P x y) :
    ContextualEq P (C.act c x) (C.act c y) := by
  intro k d
  have hcd := h (C.comp c d)
  simpa only [C.act_comp] using hcd

def universalUpdate (P : Problem C) {i j : C.Obj} (c : C.Hom i j) :
    UniversalRepair P i → UniversalRepair P j :=
  Quotient.map (C.act c) (by
    intro x y h
    exact contextualEq_act P c h)

@[simp] theorem universalUpdate_mk (P : Problem C) {i j : C.Obj}
    (c : C.Hom i j) (x : C.State i) :
    universalUpdate P c (quotientMap P i x) = quotientMap P j (C.act c x) := rfl

@[simp] theorem universalUpdate_id (P : Problem C) (i : C.Obj) :
    universalUpdate P (C.id i) = id := by
  funext q
  refine Quotient.inductionOn q ?_
  intro x
  change quotientMap P i (C.act (C.id i) x) = quotientMap P i x
  rw [C.act_id]

@[simp] theorem universalUpdate_comp (P : Problem C) {i j k : C.Obj}
    (c : C.Hom i j) (d : C.Hom j k) :
    universalUpdate P (C.comp c d) = universalUpdate P d ∘ universalUpdate P c := by
  funext q
  refine Quotient.inductionOn q ?_
  intro x
  change quotientMap P k (C.act (C.comp c d) x) =
    quotientMap P k (C.act d (C.act c x))
  rw [C.act_comp]

def decodeBase (P : Problem C) (i : C.Obj) : UniversalRepair P i → P.Base i :=
  Quotient.lift (P.observe i) (by
    intro x y h
    exact (contextualEq_present P h).1)

def decodeBehavior (P : Problem C) (i : C.Obj) : UniversalRepair P i → P.Beh i :=
  Quotient.lift (P.behavior i) (by
    intro x y h
    exact (contextualEq_present P h).2)

@[simp] theorem decodeBase_mk (P : Problem C) (i : C.Obj) (x : C.State i) :
    decodeBase P i (quotientMap P i x) = P.observe i x := rfl

@[simp] theorem decodeBehavior_mk (P : Problem C) (i : C.Obj) (x : C.State i) :
    decodeBehavior P i (quotientMap P i x) = P.behavior i x := rfl

structure AdmissibleCongruence (P : Problem C) where
  Rel : (i : C.Obj) → C.State i → C.State i → Prop
  refl : ∀ {i} (x : C.State i), Rel i x x
  symm : ∀ {i} {x y : C.State i}, Rel i x y → Rel i y x
  trans : ∀ {i} {x y z : C.State i}, Rel i x y → Rel i y z → Rel i x z
  output : ∀ {i} {x y : C.State i}, Rel i x y →
    P.observe i x = P.observe i y ∧ P.behavior i x = P.behavior i y
  stable : ∀ {i j} (c : C.Hom i j) {x y : C.State i},
    Rel i x y → Rel j (C.act c x) (C.act c y)

theorem contextualEq_greatest (P : Problem C) (R : AdmissibleCongruence P)
    {i : C.Obj} {x y : C.State i} (h : R.Rel i x y) :
    ContextualEq P x y := by
  intro j c
  exact R.output (R.stable c h)

structure ExactRepair (P : Problem C) where
  Z : C.Obj → Type uZ
  encode : (i : C.Obj) → C.State i → Z i
  surjective : ∀ i, Function.Surjective (encode i)
  update : {i j : C.Obj} → C.Hom i j → Z i → Z j
  natural : ∀ {i j} (c : C.Hom i j) (x : C.State i),
    update c (encode i x) = encode j (C.act c x)
  baseDecode : (i : C.Obj) → Z i → P.Base i
  behaviorDecode : (i : C.Obj) → Z i → P.Beh i
  base_correct : ∀ i (x : C.State i), baseDecode i (encode i x) = P.observe i x
  behavior_correct : ∀ i (x : C.State i),
    behaviorDecode i (encode i x) = P.behavior i x

theorem exactRepair_kernel_contextual (P : Problem C) (R : ExactRepair P)
    {i : C.Obj} {x y : C.State i} (h : R.encode i x = R.encode i y) :
    ContextualEq P x y := by
  intro j c
  have henc : R.encode j (C.act c x) = R.encode j (C.act c y) := by
    calc
      R.encode j (C.act c x) = R.update c (R.encode i x) := (R.natural c x).symm
      _ = R.update c (R.encode i y) := congrArg (R.update c) h
      _ = R.encode j (C.act c y) := R.natural c y
  constructor
  · calc
      P.observe j (C.act c x) = R.baseDecode j (R.encode j (C.act c x)) :=
        (R.base_correct j (C.act c x)).symm
      _ = R.baseDecode j (R.encode j (C.act c y)) := congrArg (R.baseDecode j) henc
      _ = P.observe j (C.act c y) := R.base_correct j (C.act c y)
  · calc
      P.behavior j (C.act c x) = R.behaviorDecode j (R.encode j (C.act c x)) :=
        (R.behavior_correct j (C.act c x)).symm
      _ = R.behaviorDecode j (R.encode j (C.act c y)) :=
        congrArg (R.behaviorDecode j) henc
      _ = P.behavior j (C.act c y) := R.behavior_correct j (C.act c y)

noncomputable def repairFactor (P : Problem C) (R : ExactRepair P) (i : C.Obj) :
    R.Z i → UniversalRepair P i := fun z =>
  quotientMap P i (Classical.choose (R.surjective i z))

@[simp] theorem repairFactor_encode (P : Problem C) (R : ExactRepair P)
    (i : C.Obj) (x : C.State i) :
    repairFactor P R i (R.encode i x) = quotientMap P i x := by
  apply Quotient.sound
  exact exactRepair_kernel_contextual P R
    (Classical.choose_spec (R.surjective i (R.encode i x)))

theorem repairFactor_natural (P : Problem C) (R : ExactRepair P)
    {i j : C.Obj} (c : C.Hom i j) (z : R.Z i) :
    repairFactor P R j (R.update c z) =
      universalUpdate P c (repairFactor P R i z) := by
  rcases R.surjective i z with ⟨x, rfl⟩
  calc
    repairFactor P R j (R.update c (R.encode i x)) =
        repairFactor P R j (R.encode j (C.act c x)) := by rw [R.natural]
    _ = quotientMap P j (C.act c x) := repairFactor_encode P R j (C.act c x)
    _ = universalUpdate P c (quotientMap P i x) := rfl
    _ = universalUpdate P c (repairFactor P R i (R.encode i x)) := by
      rw [repairFactor_encode]

theorem repairFactor_unique (P : Problem C) (R : ExactRepair P) (i : C.Obj)
    (f : R.Z i → UniversalRepair P i)
    (hf : ∀ x, f (R.encode i x) = quotientMap P i x) :
    f = repairFactor P R i := by
  funext z
  rcases R.surjective i z with ⟨x, rfl⟩
  rw [hf, repairFactor_encode]

theorem repairFactor_surjective (P : Problem C) (R : ExactRepair P) (i : C.Obj) :
    Function.Surjective (repairFactor P R i) := by
  intro q
  refine Quotient.inductionOn q ?_
  intro x
  exact ⟨R.encode i x, repairFactor_encode P R i x⟩

def TaggedState (P : Problem C) (i : C.Obj) :=
  Σ a : P.Base i, {x : C.State i // P.observe i x = a}

def tagState (P : Problem C) {i : C.Obj} (x : C.State i) : TaggedState P i :=
  ⟨P.observe i x, ⟨x, rfl⟩⟩

def untagState (P : Problem C) {i : C.Obj} (t : TaggedState P i) : C.State i := t.2.1

@[simp] theorem untag_tag (P : Problem C) {i : C.Obj} (x : C.State i) :
    untagState P (tagState P x) = x := rfl

def taggedSetoid (P : Problem C) (i : C.Obj) : Setoid (TaggedState P i) where
  r t u := ContextualEq P (untagState P t) (untagState P u)
  iseqv := ⟨
    fun t => contextualEq_refl P _,
    fun h => contextualEq_symm P h,
    fun h₁ h₂ => contextualEq_trans P h₁ h₂⟩

abbrev BlindnessBundle (P : Problem C) (i : C.Obj) := Quotient (taggedSetoid P i)

def toBlindnessBundle (P : Problem C) (i : C.Obj) :
    UniversalRepair P i → BlindnessBundle P i :=
  Quotient.map (tagState P) (by
    intro x y h
    exact h)

def fromBlindnessBundle (P : Problem C) (i : C.Obj) :
    BlindnessBundle P i → UniversalRepair P i :=
  Quotient.map (untagState P) (by
    intro t u h
    exact h)

@[simp] theorem from_to_bundle (P : Problem C) (i : C.Obj)
    (q : UniversalRepair P i) :
    fromBlindnessBundle P i (toBlindnessBundle P i q) = q := by
  refine Quotient.inductionOn q ?_
  intro x
  rfl

@[simp] theorem to_from_bundle (P : Problem C) (i : C.Obj)
    (q : BlindnessBundle P i) :
    toBlindnessBundle P i (fromBlindnessBundle P i q) = q := by
  refine Quotient.inductionOn q ?_
  intro t
  apply Quotient.sound
  exact contextualEq_refl P _

def blindnessBundleEquiv (P : Problem C) (i : C.Obj) :
    UniversalRepair P i ≃ BlindnessBundle P i where
  toFun := toBlindnessBundle P i
  invFun := fromBlindnessBundle P i
  left_inv := from_to_bundle P i
  right_inv := to_from_bundle P i

theorem contextualEq_sameFiber (P : Problem C) {i : C.Obj} {x y : C.State i}
    (h : ContextualEq P x y) : P.observe i x = P.observe i y :=
  (contextualEq_present P h).1

structure FiberCode (P : Problem C) where
  Code : (i : C.Obj) → P.Base i → Type uZ
  code : (i : C.Obj) → (x : C.State i) → Code i (P.observe i x)

def FiberTotal (P : Problem C) (F : FiberCode P) (i : C.Obj) :=
  Σ a : P.Base i, F.Code i a

def fiberEncode (P : Problem C) (F : FiberCode P) (i : C.Obj)
    (x : C.State i) : FiberTotal P F i :=
  ⟨P.observe i x, F.code i x⟩

def FiberReachable (P : Problem C) (F : FiberCode P) (i : C.Obj) :=
  {z : FiberTotal P F i // ∃ x : C.State i, fiberEncode P F i x = z}

def fiberReach (P : Problem C) (F : FiberCode P) (i : C.Obj)
    (x : C.State i) : FiberReachable P F i :=
  ⟨fiberEncode P F i x, ⟨x, rfl⟩⟩

def LocallySufficient (P : Problem C) (F : FiberCode P) : Prop :=
  ∀ {i : C.Obj} {x y : C.State i},
    fiberEncode P F i x = fiberEncode P F i y →
      P.behavior i x = P.behavior i y

def TransportCoherent (P : Problem C) (F : FiberCode P) : Prop :=
  ∀ {i j : C.Obj} (c : C.Hom i j) {x y : C.State i},
    fiberEncode P F i x = fiberEncode P F i y →
      fiberEncode P F j (C.act c x) = fiberEncode P F j (C.act c y)

structure Descended (P : Problem C) (F : FiberCode P) where
  decode : (i : C.Obj) → FiberReachable P F i → P.Beh i
  update : {i j : C.Obj} → C.Hom i j → FiberReachable P F i → FiberReachable P F j
  decode_encode : ∀ i (x : C.State i),
    decode i (fiberReach P F i x) = P.behavior i x
  update_encode : ∀ {i j} (c : C.Hom i j) (x : C.State i),
    update c (fiberReach P F i x) = fiberReach P F j (C.act c x)

noncomputable def fiberRepresentative (P : Problem C) (F : FiberCode P)
    (i : C.Obj) (z : FiberReachable P F i) : C.State i :=
  Classical.choose z.2

@[simp] theorem fiberRepresentative_spec (P : Problem C) (F : FiberCode P)
    (i : C.Obj) (z : FiberReachable P F i) :
    fiberEncode P F i (fiberRepresentative P F i z) = z.1 :=
  Classical.choose_spec z.2

noncomputable def descendFiberCode (P : Problem C) (F : FiberCode P)
    (hs : LocallySufficient P F) (hc : TransportCoherent P F) : Descended P F where
  decode i z := P.behavior i (fiberRepresentative P F i z)
  update c z := fiberReach P F _ (C.act c (fiberRepresentative P F _ z))
  decode_encode := by
    intro i x
    apply hs
    exact fiberRepresentative_spec P F i (fiberReach P F i x)
  update_encode := by
    intro i j c x
    apply Subtype.ext
    apply hc c
    exact fiberRepresentative_spec P F i (fiberReach P F i x)

theorem locallySufficient_of_descended (P : Problem C) (F : FiberCode P)
    (D : Descended P F) : LocallySufficient P F := by
  intro i x y hxy
  have hr : fiberReach P F i x = fiberReach P F i y := by
    apply Subtype.ext
    exact hxy
  calc
    P.behavior i x = D.decode i (fiberReach P F i x) := (D.decode_encode i x).symm
    _ = D.decode i (fiberReach P F i y) := congrArg (D.decode i) hr
    _ = P.behavior i y := D.decode_encode i y

theorem transportCoherent_of_descended (P : Problem C) (F : FiberCode P)
    (D : Descended P F) : TransportCoherent P F := by
  intro i j c x y hxy
  have hr : fiberReach P F i x = fiberReach P F i y := by
    apply Subtype.ext
    exact hxy
  have hu := congrArg (D.update c) hr
  have hv := congrArg Subtype.val hu
  simpa only [D.update_encode] using hv

theorem fiberwiseDescent_iff (P : Problem C) (F : FiberCode P) :
    Nonempty (Descended P F) ↔ LocallySufficient P F ∧ TransportCoherent P F := by
  constructor
  · rintro ⟨D⟩
    exact ⟨locallySufficient_of_descended P F D,
      transportCoherent_of_descended P F D⟩
  · rintro ⟨hs, hc⟩
    exact ⟨descendFiberCode P F hs hc⟩

namespace Examples

inductive Ctx where
  | id
  | step
  deriving DecidableEq, Repr

def Ctx.comp : Ctx → Ctx → Ctx
  | .id, c => c
  | c, .id => c
  | .step, .step => .step

@[simp] theorem Ctx.id_comp (c : Ctx) : Ctx.comp .id c = c := by cases c <;> rfl
@[simp] theorem Ctx.comp_id (c : Ctx) : Ctx.comp c .id = c := by cases c <;> rfl
@[simp] theorem Ctx.assoc (a b c : Ctx) :
    Ctx.comp (Ctx.comp a b) c = Ctx.comp a (Ctx.comp b c) := by
  cases a <;> cases b <;> cases c <;> rfl

abbrev X := Fin 4

def stepState : X → X
  | ⟨0, _⟩ => 2
  | ⟨1, _⟩ => 3
  | ⟨2, _⟩ => 2
  | ⟨3, _⟩ => 3

@[simp] theorem stepState_idem (x : X) : stepState (stepState x) = stepState x := by
  fin_cases x <;> rfl

def coherenceSystem : ContextSystem where
  Obj := Unit
  Hom _ _ := Ctx
  id _ := .id
  comp := Ctx.comp
  id_comp := Ctx.id_comp
  comp_id := Ctx.comp_id
  assoc := Ctx.assoc
  State _ := X
  act c := match c with
    | .id => id
    | .step => stepState
  act_id := by intro i x; rfl
  act_comp := by
    intro i j k c d x
    cases c <;> cases d <;> simp [Ctx.comp, stepState_idem]

def coherenceProblem : Problem coherenceSystem where
  Base _ := Unit
  Beh _ := Bool
  observe _ _ := ()
  behavior _ x := x.val == 3

def coarseCode : X → Fin 3
  | ⟨0, _⟩ => 0
  | ⟨1, _⟩ => 0
  | ⟨2, _⟩ => 1
  | ⟨3, _⟩ => 2

def coherenceFiberCode : FiberCode coherenceProblem where
  Code _ _ := Fin 3
  code _ x := coarseCode x

theorem coarse_locally_sufficient :
    LocallySufficient coherenceProblem coherenceFiberCode := by
  intro i x y h
  cases i
  fin_cases x <;> fin_cases y <;>
    simp [fiberEncode, coherenceFiberCode, coarseCode, coherenceProblem] at h ⊢

theorem coarse_not_transport_coherent :
    ¬ TransportCoherent coherenceProblem coherenceFiberCode := by
  intro h
  have bad := h (i := ()) (j := ()) Ctx.step
    (x := (0 : X)) (y := (1 : X)) (by rfl)
  simpa [fiberEncode, coherenceFiberCode, coarseCode, coherenceProblem,
    coherenceSystem, stepState] using bad

theorem coherence_gap :
    ¬ Nonempty (Descended coherenceProblem coherenceFiberCode) := by
  intro h
  have hc := (fiberwiseDescent_iff coherenceProblem coherenceFiberCode).mp h
  exact coarse_not_transport_coherent hc.2

theorem zero_not_contextualEq_one :
    ¬ ContextualEq coherenceProblem (i := ()) (0 : X) (1 : X) := by
  intro h
  have hs := h Ctx.step
  norm_num [coherenceProblem, coherenceSystem, stepState] at hs

end Examples

end SOT
