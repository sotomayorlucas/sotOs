import Mathlib

/-!
# Sufficient Observer Theory - V2 finite stochastic validation kernel

This file formalizes the finite stochastic core:
* finite rational channels and Blackwell post-processing;
* exact causal descent through overlap fibres;
* the strict gap between marginal and causal correctness;
* total-variation marginal/joint/conditional bounds;
* a compositional causal error budget;
* rational primal-dual certificate soundness.
-/

open scoped BigOperators

universe u v w r

namespace SOTV2

@[ext]
structure Channel (X A : Type*) [Fintype A] where
  prob : X → A → ℚ
  nonneg : ∀ x a, 0 ≤ prob x a
  sum_one : ∀ x, ∑ a, prob x a = 1

namespace Channel

variable {X : Type u} {A : Type v} {B : Type w} {C : Type r}

protected def comp [Fintype A] [Fintype B]
    (E : Channel X A) (D : Channel A B) : Channel X B where
  prob x b := ∑ a, E.prob x a * D.prob a b
  nonneg := by
    intro x b
    exact Finset.sum_nonneg fun a _ => mul_nonneg (E.nonneg x a) (D.nonneg a b)
  sum_one := by
    intro x
    calc
      (∑ b, ∑ a, E.prob x a * D.prob a b)
          = ∑ a, ∑ b, E.prob x a * D.prob a b := Finset.sum_comm
      _ = ∑ a, E.prob x a * (∑ b, D.prob a b) := by
          apply Finset.sum_congr rfl
          intro a ha
          rw [Finset.mul_sum]
      _ = ∑ a, E.prob x a := by
          apply Finset.sum_congr rfl
          intro a ha
          rw [D.sum_one]
          ring
      _ = 1 := E.sum_one x

protected def deterministic [Fintype A] [DecidableEq A]
    (f : X → A) : Channel X A where
  prob x a := if a = f x then 1 else 0
  nonneg := by
    intro x a
    by_cases h : a = f x <;> simp [h]
  sum_one := by
    intro x
    simp

@[simp] theorem comp_deterministic_id [Fintype A] [DecidableEq A]
    (E : Channel X A) :
    E.comp (Channel.deterministic (fun a : A => a)) = E := by
  ext x a
  simp [Channel.comp, Channel.deterministic]

@[simp] theorem deterministic_comp [Fintype A] [Fintype B] [DecidableEq A]
    (f : X → A) (D : Channel A B) :
    (Channel.deterministic f).comp D =
      { prob := fun x b => D.prob (f x) b
        nonneg := fun x b => D.nonneg (f x) b
        sum_one := fun x => D.sum_one (f x) } := by
  ext x b
  simp [Channel.comp, Channel.deterministic]

end Channel

section Blackwell

variable {X : Type u} {Y : Type v} {Z : Type w}
variable [Fintype Y] [Fintype Z]

def BlackwellLe (T : Channel X Y) (R : Channel X Z) : Prop :=
  ∃ D : Channel Z Y, R.comp D = T

@[refl] theorem blackwell_refl [DecidableEq Y] (T : Channel X Y) :
    BlackwellLe T T := by
  exact ⟨Channel.deterministic (fun y : Y => y), Channel.comp_deterministic_id T⟩

end Blackwell

section CausalDescent

variable {X : Type u} {Z : Type v} {W : Type w}
variable [Fintype Z] [Fintype W]

def Supports (R : Channel X Z) (x : X) (z : Z) : Prop :=
  0 < R.prob x z

def OverlapConstancy (R : Channel X Z) (Q : Channel X W) : Prop :=
  ∀ x y z, Supports R x z → Supports R y z →
    ∀ w, Q.prob x w = Q.prob y w

def CausalExact (R : Channel X Z) (Q : Channel X W) : Prop :=
  ∃ U : Channel Z W, ∀ x z w,
    R.prob x z * Q.prob x w = R.prob x z * U.prob z w

noncomputable def supportRep [Nonempty X]
    (R : Channel X Z) (z : Z) : X :=
  if h : ∃ x, Supports R x z then Classical.choose h else Classical.choice inferInstance

theorem supportRep_pos [Nonempty X] (R : Channel X Z) (z : Z)
    (h : ∃ x, Supports R x z) : Supports R (supportRep R z) z := by
  unfold supportRep
  rw [dif_pos h]
  exact Classical.choose_spec h

noncomputable def overlapUpdater [Nonempty X]
    (R : Channel X Z) (Q : Channel X W) : Channel Z W where
  prob z w := Q.prob (supportRep R z) w
  nonneg := by
    intro z w
    exact Q.nonneg (supportRep R z) w
  sum_one := by
    intro z
    exact Q.sum_one (supportRep R z)

theorem overlapConstancy_of_causalExact (R : Channel X Z) (Q : Channel X W)
    (h : CausalExact R Q) : OverlapConstancy R Q := by
  rcases h with ⟨U, hU⟩
  intro x y z hx hy w
  have hxw := hU x z w
  have hyw := hU y z w
  have ex : Q.prob x w = U.prob z w := by
    nlinarith
  have ey : Q.prob y w = U.prob z w := by
    nlinarith
  exact ex.trans ey.symm

theorem causalExact_of_overlapConstancy [Nonempty X]
    (R : Channel X Z) (Q : Channel X W)
    (h : OverlapConstancy R Q) : CausalExact R Q := by
  let U := overlapUpdater R Q
  refine ⟨U, ?_⟩
  intro x z w
  by_cases hx : Supports R x z
  · have hex : ∃ y, Supports R y z := ⟨x, hx⟩
    have hr : Supports R (supportRep R z) z := supportRep_pos R z hex
    have hq := h x (supportRep R z) z hx hr w
    change R.prob x z * Q.prob x w =
      R.prob x z * Q.prob (supportRep R z) w
    rw [hq]
  · have hx0 : R.prob x z = 0 := by
      have hn := R.nonneg x z
      unfold Supports at hx
      linarith
    simp [hx0]

theorem causalExact_iff_overlapConstancy [Nonempty X]
    (R : Channel X Z) (Q : Channel X W) :
    CausalExact R Q ↔ OverlapConstancy R Q := by
  constructor
  · exact overlapConstancy_of_causalExact R Q
  · exact causalExact_of_overlapConstancy R Q

theorem causalExact_implies_blackwell [Nonempty X]
    (R : Channel X Z) (Q : Channel X W)
    (h : CausalExact R Q) : BlackwellLe Q R := by
  rcases h with ⟨U, hU⟩
  refine ⟨U, ?_⟩
  ext x w
  calc
    (R.comp U).prob x w = ∑ z, R.prob x z * U.prob z w := rfl
    _ = ∑ z, R.prob x z * Q.prob x w := by
      apply Finset.sum_congr rfl
      intro z hz
      exact (hU x z w).symm
    _ = (∑ z, R.prob x z) * Q.prob x w := by
      rw [Finset.sum_mul]
    _ = Q.prob x w := by
      rw [R.sum_one]
      ring

end CausalDescent

section TotalVariation

variable {X : Type u} {Z : Type v} {W : Type w}
variable [Fintype Z] [Fintype W]

def tv (p q : W → ℚ) : ℚ :=
  (1 / 2 : ℚ) * ∑ w, |p w - q w|

def marginalError (R : Channel X Z) (Q : Channel X W)
    (U : Channel Z W) (x : X) : ℚ :=
  tv (Q.prob x) ((R.comp U).prob x)

def jointError (R : Channel X Z) (Q : Channel X W)
    (U : Channel Z W) (x : X) : ℚ :=
  (1 / 2 : ℚ) * ∑ z, ∑ w,
    |R.prob x z * Q.prob x w - R.prob x z * U.prob z w|

theorem tv_nonneg (p q : W → ℚ) : 0 ≤ tv p q := by
  unfold tv
  positivity

theorem abs_sum_le_sum_abs_finset {α : Type*} [DecidableEq α]
    (s : Finset α) (f : α → ℚ) :
    |∑ a in s, f a| ≤ ∑ a in s, |f a| := by
  induction s using Finset.induction_on with
  | empty => simp
  | @insert a s ha ih =>
      simp [ha]
      exact le_trans (abs_add _ _) (add_le_add le_rfl ih)

theorem jointError_eq_weightedTV (R : Channel X Z) (Q : Channel X W)
    (U : Channel Z W) (x : X) :
    jointError R Q U x = ∑ z, R.prob x z * tv (Q.prob x) (U.prob z) := by
  unfold jointError tv
  congr 1
  apply Finset.sum_congr rfl
  intro z hz
  calc
    (∑ w, |R.prob x z * Q.prob x w - R.prob x z * U.prob z w|)
        = ∑ w, R.prob x z * |Q.prob x w - U.prob z w| := by
          apply Finset.sum_congr rfl
          intro w hw
          rw [← mul_sub, abs_mul, abs_of_nonneg (R.nonneg x z)]
    _ = R.prob x z * (∑ w, |Q.prob x w - U.prob z w|) := by
          rw [Finset.mul_sum]
  ring

theorem marginalError_le_jointError (R : Channel X Z) (Q : Channel X W)
    (U : Channel Z W) (x : X) :
    marginalError R Q U x ≤ jointError R Q U x := by
  unfold marginalError tv jointError
  apply mul_le_mul_of_nonneg_left _ (by norm_num)
  have hinner :
      (∑ w, |Q.prob x w - (∑ z, R.prob x z * U.prob z w)|)
        ≤ ∑ w, ∑ z,
          |R.prob x z * Q.prob x w - R.prob x z * U.prob z w| := by
    apply Finset.sum_le_sum
    intro w hw
    have hrepr :
        Q.prob x w - (∑ z, R.prob x z * U.prob z w)
          = ∑ z, (R.prob x z * Q.prob x w - R.prob x z * U.prob z w) := by
      calc
        Q.prob x w - (∑ z, R.prob x z * U.prob z w)
            = (∑ z, R.prob x z) * Q.prob x w -
                (∑ z, R.prob x z * U.prob z w) := by
                  rw [R.sum_one]
                  ring
        _ = (∑ z, R.prob x z * Q.prob x w) -
                (∑ z, R.prob x z * U.prob z w) := by
                  rw [Finset.sum_mul]
        _ = ∑ z, (R.prob x z * Q.prob x w - R.prob x z * U.prob z w) := by
                  rw [← Finset.sum_sub_distrib]
    rw [hrepr]
    exact abs_sum_le_sum_abs_finset Finset.univ
  calc
    (∑ w, |Q.prob x w - (∑ z, R.prob x z * U.prob z w)|)
        ≤ ∑ w, ∑ z,
          |R.prob x z * Q.prob x w - R.prob x z * U.prob z w| := hinner
    _ = ∑ z, ∑ w,
          |R.prob x z * Q.prob x w - R.prob x z * U.prob z w| := Finset.sum_comm

theorem jointError_le_of_conditionalBound (R : Channel X Z) (Q : Channel X W)
    (U : Channel Z W) (x : X) (ε : ℚ) (hε : 0 ≤ ε)
    (h : ∀ z, Supports R x z → tv (Q.prob x) (U.prob z) ≤ ε) :
    jointError R Q U x ≤ ε := by
  rw [jointError_eq_weightedTV]
  calc
    (∑ z, R.prob x z * tv (Q.prob x) (U.prob z))
        ≤ ∑ z, R.prob x z * ε := by
          apply Finset.sum_le_sum
          intro z hz
          by_cases hp : Supports R x z
          · exact mul_le_mul_of_nonneg_left (h z hp) (R.nonneg x z)
          · have hz0 : R.prob x z = 0 := by
              have hn := R.nonneg x z
              unfold Supports at hp
              linarith
            simp [hz0]
    _ = (∑ z, R.prob x z) * ε := by rw [Finset.sum_mul]
    _ = ε := by rw [R.sum_one]; ring

end TotalVariation

section ErrorBudget

def causalBudget : List ℚ → ℚ
  | [] => 0
  | a :: rest => a + (1 - a) * causalBudget rest

theorem causalBudget_closed (xs : List ℚ) :
    causalBudget xs = 1 - (xs.map (fun a => 1 - a)).prod := by
  induction xs with
  | nil => simp [causalBudget]
  | cons a rest ih =>
      simp [causalBudget, ih]
      ring

@[simp] theorem causalBudget_two (a b : ℚ) :
    causalBudget [a, b] = a + b - a * b := by
  simp [causalBudget]
  ring

end ErrorBudget

section Certificates

variable {I : Type u} {J : Type v}
variable [Fintype I] [Fintype J]

def dot {K : Type*} [Fintype K] (x y : K → ℚ) : ℚ :=
  ∑ k, x k * y k

def PrimalFeasible (A : I → J → ℚ) (b : I → ℚ) (x : J → ℚ) : Prop :=
  (∀ j, 0 ≤ x j) ∧ (∀ i, b i ≤ ∑ j, A i j * x j)

def DualFeasible (A : I → J → ℚ) (c : J → ℚ) (y : I → ℚ) : Prop :=
  (∀ i, 0 ≤ y i) ∧ (∀ j, ∑ i, y i * A i j ≤ c j)

theorem weak_duality (A : I → J → ℚ) (b : I → ℚ) (c : J → ℚ)
    (x : J → ℚ) (y : I → ℚ)
    (hx : PrimalFeasible A b x) (hy : DualFeasible A c y) :
    dot b y ≤ dot c x := by
  rcases hx with ⟨hx0, hxA⟩
  rcases hy with ⟨hy0, hyA⟩
  calc
    dot b y = ∑ i, y i * b i := by
      unfold dot
      apply Finset.sum_congr rfl
      intro i hi
      ring
    _ ≤ ∑ i, y i * (∑ j, A i j * x j) := by
      apply Finset.sum_le_sum
      intro i hi
      exact mul_le_mul_of_nonneg_left (hxA i) (hy0 i)
    _ = ∑ j, (∑ i, y i * A i j) * x j := by
      calc
        (∑ i, y i * (∑ j, A i j * x j))
            = ∑ i, ∑ j, y i * (A i j * x j) := by
                apply Finset.sum_congr rfl
                intro i hi
                rw [Finset.mul_sum]
        _ = ∑ j, ∑ i, y i * (A i j * x j) := Finset.sum_comm
        _ = ∑ j, (∑ i, y i * A i j) * x j := by
                apply Finset.sum_congr rfl
                intro j hj
                rw [Finset.sum_mul]
                apply Finset.sum_congr rfl
                intro i hi
                ring
    _ ≤ ∑ j, c j * x j := by
      apply Finset.sum_le_sum
      intro j hj
      exact mul_le_mul_of_nonneg_right (hyA j) (hx0 j)
    _ = dot c x := rfl

theorem certificate_sound (A : I → J → ℚ) (b : I → ℚ) (c : J → ℚ)
    (x : J → ℚ) (y : I → ℚ)
    (hx : PrimalFeasible A b x) (hy : DualFeasible A c y)
    (hobj : dot c x = dot b y) :
    ∀ x', PrimalFeasible A b x' → dot c x ≤ dot c x' := by
  intro x' hx'
  calc
    dot c x = dot b y := hobj
    _ ≤ dot c x' := weak_duality A b c x' y hx' hy

end Certificates

namespace Examples

@[simp] theorem sum_bool (f : Bool → ℚ) :
    (∑ b, f b) = f false + f true := by
  change (∑ b in (Finset.univ : Finset Bool), f b) = _
  rw [show (Finset.univ : Finset Bool) = {false, true} by decide]
  simp

def noisyProb : Bool → Bool → ℚ
  | false, false => 3 / 4
  | false, true => 1 / 4
  | true, false => 1 / 4
  | true, true => 3 / 4

def noisyBit : Channel Bool Bool where
  prob := noisyProb
  nonneg := by
    intro x a
    cases x <;> cases a <;> norm_num [noisyProb]
  sum_one := by
    intro x
    cases x <;> norm_num [sum_bool, noisyProb]

def fairBit : Channel Bool Bool where
  prob _ _ := 1 / 2
  nonneg := by norm_num
  sum_one := by
    intro x
    norm_num [sum_bool]

def identityBit : Channel Bool Bool :=
  Channel.deterministic (fun b : Bool => b)

theorem noisy_marginal_identity :
    marginalError noisyBit noisyBit identityBit false = 0 := by
  norm_num [marginalError, tv, Channel.comp, identityBit,
    Channel.deterministic, noisyBit, noisyProb, sum_bool]

theorem noisy_joint_identity :
    jointError noisyBit noisyBit identityBit false = 3 / 8 := by
  norm_num [jointError, identityBit, Channel.deterministic,
    noisyBit, noisyProb, sum_bool]

theorem noisy_uniform_conditional :
    tv (noisyBit.prob false) (fairBit.prob false) = 1 / 4 := by
  norm_num [tv, noisyBit, noisyProb, fairBit, sum_bool]

theorem noisy_blackwell_self : BlackwellLe noisyBit noisyBit := by
  exact blackwell_refl noisyBit

theorem noisy_not_causalExact : ¬ CausalExact noisyBit noisyBit := by
  intro h
  have hc := (causalExact_iff_overlapConstancy noisyBit noisyBit).mp h
  have hh := hc false true false (by norm_num [Supports, noisyBit, noisyProb])
    (by norm_num [Supports, noisyBit, noisyProb]) false
  norm_num [noisyBit, noisyProb] at hh

theorem marginal_not_causal :
    BlackwellLe noisyBit noisyBit ∧ ¬ CausalExact noisyBit noisyBit :=
  ⟨noisy_blackwell_self, noisy_not_causalExact⟩

end Examples

end SOTV2
