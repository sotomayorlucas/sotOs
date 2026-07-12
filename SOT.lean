import Mathlib

/-!
# Sufficient Observer Theory - V1 deterministic validation kernel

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
  map : {i j : Obj} → Hom i j → State i → State j
  map_id : ∀ (i : Obj) (x : State i), map (id i) x = x
  map_comp : ∀ {i j k} (c : Hom i j) (d : Hom j k) (x : State i),
    map (comp c d) x = map d (map c x)

structure Problem (C : ContextSystem) where
  Base : C.Obj → Type uA
  Beh : C.Obj → Type uB
  observe : (i : C.Obj) → C.State i → Base i
  behavior : (i : C.Obj) → C.State i → Beh i

variable {C : ContextSystem} (P : Problem C)

def ContextualEq {i : C.Obj} (x y : C.State i) : Prop :=
  ∀ {j : C.Obj} (c : C.Hom i j),
    P.observe j (C.map c x) = P.observe j (C.map c y) ∧
    P.behavior j (C.map c x) = P.behavior j (C.map c y)

@[refl] theorem contextualEq_refl {i : C.Obj} (x : C.State i) :
    P.ContextualEq x x := by
  intro j c
  exact ⟨rfl, rfl⟩

@[symm] theorem contextualEq_symm {i : C.Obj} {x y : C.State i}
    (h : P.ContextualEq x y) : P.ContextualEq y x := by
  intro j c
  exact ⟨(h c).1.symm, (h c).2.symm⟩

@[trans] theorem contextualEq_trans {i : C.Obj} {x y z : C.State i}
    (hxy : P.ContextualEq x y) (hyz : P.ContextualEq y z) :
    P.ContextualEq x z := by
  intro j c
  exact ⟨(hxy c).1.trans (hyz c).1, (hxy c).2.trans (hyz c).2⟩

def contextualSetoid (i : C.Obj) : Setoid (C.State i) where
  r := P.ContextualEq
  iseqv := ⟨P.contextualEq_refl, P.contextualEq_symm, P.contextualEq_trans⟩

abbrev UniversalRepair (i : C.Obj) := Quotient (P.contextualSetoid i)

def quotientMap (i : C.Obj) : C.State i → P.UniversalRepair i :=
  Quotient.mk (P.contextualSetoid i)

theorem contextualEq_present {i : C.Obj} {x y : C.State i}
    (h : P.ContextualEq x y) :
    P.observe i x = P.observe i y ∧ P.behavior i x = P.behavior i y := by
  have hi := h (C.id i)
  simpa only [C.map_id] using hi

theorem contextualEq_map {i j : C.Obj} (c : C.Hom i j) {x y : C.State i}
    (h : P.ContextualEq x y) :
    P.ContextualEq (C.map c x) (C.map c y) := by
  intro k d
  have hcd := h (C.comp c d)
  simpa only [C.map_comp] using hcd

def universalUpdate {i j : C.Obj} (c : C.Hom i j) :
    P.UniversalRepair i → P.UniversalRepair j :=
  Quotient.map (C.map c) (by
    intro x y h
    exact P.contextualEq_map c h)

@[simp] theorem universalUpdate_mk {i j : C.Obj} (c : C.Hom i j)
    (x : C.State i) :
    P.universalUpdate c (P.quotientMap i x) =
      P.quotientMap j (C.map c x) := rfl

@[simp] theorem universalUpdate_id (i : C.Obj) :
    P.universalUpdate (C.id i) = id := by
  funext z
  refine Quotient.inductionOn z ?_
  intro x
  simp only [universalUpdate_mk, C.map_id, id_eq]

@[simp] theorem universalUpdate_comp {i j k : C.Obj}
    (c : C.Hom i j) (d : C.Hom j k) :
    P.universalUpdate (C.comp c d) =
      P.universalUpdate d ∘ P.universalUpdate c := by
  funext z
  refine Quotient.inductionOn z ?_
  intro x
  simp only [universalUpdate_mk, C.map_comp, Function.comp_apply]

def decodeBase (i : C.Obj) : P.UniversalRepair i → P.Base i :=
  Quotient.lift (P.observe i) (by
    intro x y h
    exact (P.contextualEq_present h).1)

def decodeBehavior (i : C.Obj) : P.UniversalRepair i → P.Beh i :=
  Quotient.lift (P.behavior i) (by
    intro x y h
    exact (P.contextualEq_present h).2)

@[simp] theorem decodeBase_mk (i : C.Obj) (x : C.State i) :
    P.decodeBase i (P.quotientMap i x) = P.observe i x := rfl

@[simp] theorem decodeBehavior_mk (i : C.Obj) (x : C.State i) :
    P.decodeBehavior i (P.quotientMap i x) = P.behavior i x := rfl

structure AdmissibleCongruence where
  Rel : (i : C.Obj) → C.State i → C.State i → Prop
  refl : ∀ {i} (x : C.State i), Rel i x x
  symm : ∀ {i} {x y : C.State i}, Rel i x y → Rel i y x
  trans : ∀ {i} {x y z : C.State i}, Rel i x y → Rel i y z → Rel i x z
  output : ∀ {i} {x y : C.State i}, Rel i x y →
    P.observe i x = P.observe i y ∧ P.behavior i x = P.behavior i y
  stable : ∀ {i j} (c : C.Hom i j) {x y : C.State i},
    Rel i x y → Rel j (C.map c x) (C.map c y)

theorem contextualEq_greatest (R : P.AdmissibleCongruence)
    {i : C.Obj} {x y : C.State i} (h : R.Rel i x y) :
    P.ContextualEq x y := by
  intro j c
  exact R.output (R.stable c h)

structure ExactRepair where
  Z : C.Obj → Type uZ
  encode : (i : C.Obj) → C.State i → Z i
  surjective : ∀ i, Function.Surjective (encode i)
  update : {i j : C.Obj} → C.Hom i j → Z i → Z j
  natural : ∀ {i j} (c : C.Hom i j) (x : C.State i),
    update c (encode i x) = encode j (C.map c x)
  baseDecode : (i : C.Obj) → Z i → P.Base i
  behaviorDecode : (i : C.Obj) → Z i → P.Beh i
  base_correct : ∀ i (x : C.State i), baseDecode i (encode i x) = P.observe i x
  behavior_correct : ∀ i (x : C.State i),
    behaviorDecode i (encode i x) = P.behavior i x

namespace ExactRepair

variable (R : P.ExactRepair)

theorem kernel_le_contextual {i : C.Obj} {x y : C.State i}
    (h : R.encode i x = R.encode i y) : P.ContextualEq x y := by
  intro j c
  have henc : R.encode j (C.map c x) = R.encode j (C.map c y) := by
    calc
      R.encode j (C.map c x) = R.update c (R.encode i x) := (R.natural c x).symm
      _ = R.update c (R.encode i y) := congrArg (R.update c) h
      _ = R.encode j (C.map c y) := R.natural c y
  constructor
  · calc
      P.observe j (C.map c x) = R.baseDecode j (R.encode j (C.map c x)) :=
        (R.base_correct j (C.map c x)).symm
      _ = R.baseDecode j (R.encode j (C.map c y)) := congrArg (R.baseDecode j) henc
      _ = P.observe j (C.map c y) := R.base_correct j (C.map c y)
  · calc
      P.behavior j (C.map c x) = R.behaviorDecode j (R.encode j (C.map c x)) :=
        (R.behavior_correct j (C.map c x)).symm
      _ = R.behaviorDecode j (R.encode j (C.map c y)) :=
        congrArg (R.behaviorDecode j) henc
      _ = P.behavior j (C.map c y) := R.behavior_correct j (C.map c y)

noncomputable def factor (i : C.Obj) : R.Z i → P.UniversalRepair i := fun z =>
  P.quotientMap i (Classical.choose (R.surjective i z))

@[simp] theorem factor_encode (i : C.Obj) (x : C.State i) :
    R.factor i (R.encode i x) = P.quotientMap i x := by
  apply Quotient.sound
  exact R.kernel_le_contextual (Classical.choose_spec (R.surjective i (R.encode i x)))

theorem factor_natural {i j : C.Obj} (c : C.Hom i j) (z : R.Z i) :
    R.factor j (R.update c z) = P.universalUpdate c (R.factor i z) := by
  obtain ⟨x, rfl⟩ := R.surjective i z
  simp only [R.natural, factor_encode, universalUpdate_mk]

theorem factor_unique (i : C.Obj) (f : R.Z i → P.UniversalRepair i)
    (hf : ∀ x, f (R.encode i x) = P.quotientMap i x) :
    f = R.factor i := by
  funext z
  obtain ⟨x, rfl⟩ := R.surjective i z
  rw [hf, factor_encode]

theorem factor_surjective (i : C.Obj) : Function.Surjective (R.factor i) := by
  intro q
  refine Quotient.inductionOn q ?_
  intro x
  exact ⟨R.encode i x, R.factor_encode i x⟩

end ExactRepair

def TaggedState (i : C.Obj) :=
  Σ a : P.Base i, {x : C.State i // P.observe i x = a}

def tagState {i : C.Obj} (x : C.State i) : P.TaggedState i :=
  ⟨P.observe i x, ⟨x, rfl⟩⟩

def untagState {i : C.Obj} (t : P.TaggedState i) : C.State i := t.2.1

@[simp] theorem untag_tag {i : C.Obj} (x : C.State i) :
    P.untagState (P.tagState x) = x := rfl

def taggedSetoid (i : C.Obj) : Setoid (P.TaggedState i) where
  r t u := P.ContextualEq (P.untagState t) (P.untagState u)
  iseqv := ⟨
    fun t => P.contextualEq_refl _,
    fun h => P.contextualEq_symm h,
    fun h₁ h₂ => P.contextualEq_trans h₁ h₂⟩

abbrev BlindnessBundle (i : C.Obj) := Quotient (P.taggedSetoid i)

def toBlindnessBundle (i : C.Obj) : P.UniversalRepair i → P.BlindnessBundle i :=
  Quotient.map P.tagState (by
    intro x y h
    simpa only [untag_tag] using h)

def fromBlindnessBundle (i : C.Obj) : P.BlindnessBundle i → P.UniversalRepair i :=
  Quotient.map P.untagState (by
    intro t u h
    exact h)

@[simp] theorem from_to_bundle (i : C.Obj) (q : P.UniversalRepair i) :
    P.fromBlindnessBundle i (P.toBlindnessBundle i q) = q := by
  refine Quotient.inductionOn q ?_
  intro x
  rfl

@[simp] theorem to_from_bundle (i : C.Obj) (q : P.BlindnessBundle i) :
    P.toBlindnessBundle i (P.fromBlindnessBundle i q) = q := by
  refine Quotient.inductionOn q ?_
  intro t
  apply Quotient.sound
  exact P.contextualEq_refl _

def blindnessBundleEquiv (i : C.Obj) :
    P.UniversalRepair i ≃ P.BlindnessBundle i where
  toFun := P.toBlindnessBundle i
  invFun := P.fromBlindnessBundle i
  left_inv := P.from_to_bundle i
  right_inv := P.to_from_bundle i

theorem contextualEq_sameFiber {i : C.Obj} {x y : C.State i}
    (h : P.ContextualEq x y) : P.observe i x = P.observe i y :=
  (P.contextualEq_present h).1

structure FiberCode where
  Code : (i : C.Obj) → P.Base i → Type uZ
  code : (i : C.Obj) → (x : C.State i) → Code i (P.observe i x)

namespace FiberCode

variable (F : P.FiberCode)

def Total (i : C.Obj) := Σ a : P.Base i, F.Code i a

def encode (i : C.Obj) (x : C.State i) : F.Total i :=
  ⟨P.observe i x, F.code i x⟩

def Reachable (i : C.Obj) := Set.range (F.encode i)

def reach (i : C.Obj) (x : C.State i) : F.Reachable i :=
  ⟨F.encode i x, ⟨x, rfl⟩⟩

def LocallySufficient : Prop :=
  ∀ {i : C.Obj} {x y : C.State i},
    F.encode i x = F.encode i y → P.behavior i x = P.behavior i y

def TransportCoherent : Prop :=
  ∀ {i j : C.Obj} (c : C.Hom i j) {x y : C.State i},
    F.encode i x = F.encode i y →
      F.encode j (C.map c x) = F.encode j (C.map c y)

structure Descended where
  decode : (i : C.Obj) → F.Reachable i → P.Beh i
  update : {i j : C.Obj} → C.Hom i j → F.Reachable i → F.Reachable j
  decode_encode : ∀ i (x : C.State i), decode i (F.reach i x) = P.behavior i x
  update_encode : ∀ {i j} (c : C.Hom i j) (x : C.State i),
    update c (F.reach i x) = F.reach j (C.map c x)

noncomputable def representative (i : C.Obj) (z : F.Reachable i) : C.State i :=
  Classical.choose z.property

@[simp] theorem representative_spec (i : C.Obj) (z : F.Reachable i) :
    F.encode i (F.representative i z) = z.1 :=
  Classical.choose_spec z.property

noncomputable def descend (hs : F.LocallySufficient) (hc : F.TransportCoherent) :
    F.Descended where
  decode i z := P.behavior i (F.representative i z)
  update c z :=
    ⟨F.encode _ (C.map c (F.representative _ z)),
      ⟨C.map c (F.representative _ z), rfl⟩⟩
  decode_encode := by
    intro i x
    apply hs
    exact F.representative_spec i (F.reach i x)
  update_encode := by
    intro i j c x
    apply Subtype.ext
    apply hc c
    exact F.representative_spec i (F.reach i x)

theorem locallySufficient_of_descended (D : F.Descended) : F.LocallySufficient := by
  intro i x y hxy
  have hr : F.reach i x = F.reach i y := by
    apply Subtype.ext
    exact hxy
  calc
    P.behavior i x = D.decode i (F.reach i x) := (D.decode_encode i x).symm
    _ = D.decode i (F.reach i y) := congrArg (D.decode i) hr
    _ = P.behavior i y := D.decode_encode i y

theorem transportCoherent_of_descended (D : F.Descended) : F.TransportCoherent := by
  intro i j c x y hxy
  have hr : F.reach i x = F.reach i y := by
    apply Subtype.ext
    exact hxy
  have hu := congrArg (D.update c) hr
  have hout : F.reach j (C.map c x) = F.reach j (C.map c y) := by
    simpa only [D.update_encode] using hu
  exact congrArg Subtype.val hout

theorem fiberwiseDescent_iff :
    Nonempty F.Descended ↔ F.LocallySufficient ∧ F.TransportCoherent := by
  constructor
  · intro h
    rcases h with ⟨D⟩
    exact ⟨F.locallySufficient_of_descended D, F.transportCoherent_of_descended D⟩
  · rintro ⟨hs, hc⟩
    exact ⟨F.descend hs hc⟩

end FiberCode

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
  map c := match c with
    | .id => id
    | .step => stepState
  map_id := by intro i x; rfl
  map_comp := by
    intro i j k c d x
    cases c <;> cases d <;> simp [Ctx.comp, stepState_idem]

def coherenceProblem : Problem coherenceSystem where
  Base _ := Unit
  Beh _ := Bool
  observe _ _ := ()
  behavior _ x := x = 3

def coarseCode : X → Fin 3
  | ⟨0, _⟩ => 0
  | ⟨1, _⟩ => 0
  | ⟨2, _⟩ => 1
  | ⟨3, _⟩ => 2

def coherenceFiberCode : coherenceProblem.FiberCode where
  Code _ _ := Fin 3
  code _ x := coarseCode x

theorem coarse_locally_sufficient :
    coherenceFiberCode.LocallySufficient := by
  intro i x y h
  fin_cases x <;> fin_cases y <;>
    simp [FiberCode.encode, coherenceFiberCode, coarseCode, coherenceProblem] at h ⊢

theorem coarse_not_transport_coherent :
    ¬ coherenceFiberCode.TransportCoherent := by
  intro h
  have bad := h (i := ()) (j := ()) Ctx.step (x := (0 : X)) (y := (1 : X)) (by rfl)
  simp [FiberCode.encode, coherenceFiberCode, coarseCode, coherenceSystem, stepState] at bad

theorem coherence_gap : ¬ Nonempty coherenceFiberCode.Descended := by
  intro h
  have hc := (coherenceFiberCode.fiberwiseDescent_iff.mp h).2
  exact coarse_not_transport_coherent hc

theorem zero_not_contextualEq_one :
    ¬ coherenceProblem.ContextualEq (0 : X) (1 : X) := by
  intro h
  have hs := h Ctx.step
  simp [coherenceProblem, coherenceSystem, stepState] at hs

end Examples

end SOT
