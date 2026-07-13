import Mathlib

/-!
# Sufficient Observer Theory — V2 stochastic finite kernel

This development formalizes the finite probabilistic core of M2/M3:
* finite stochastic channels and Blackwell post-processing;
* overlap fibers and exact causal descent;
* marginal, joint, and conditional one-step errors;
* the strict marginal/history separation on a noisy bit;
* multiplicative composition of conditional path errors;
* sound rational primal-dual certificates.
-/

universe uX uY uZ uW

namespace SOTV2

section Channel

variable (X : Type uX) (Y : Type uY) [Fintype Y]

structure Channel where
  prob : X → Y → ℚ
  nonneg : ∀ x y, 0 ≤ prob x y
  sum_one : ∀ x, ∑ y, prob x y = 1

namespace Channel

variable {X : Type uX} {Y : Type uY} {Z : Type uZ} {W : Type uW}
variable [Fintype Y] [Fintype Z] [Fintype W]

instance : CoeFun (Channel X Y) (fun _ => X → Y → ℚ) := ⟨Channel.prob⟩

@[ext] theorem ext {E F : Channel X Y} (h : ∀ x y, E x y = F x y) : E = F := by
  cases E with
  | mk ep enn esum =>
    cases F with
    | mk fp fnn fsum =>
      simp only [mk.injEq]
      funext x y
      exact h x y

def comp (E : Channel X Y) (D : Channel Y Z) : Channel X Z where
  prob x z := ∑ y, E x y * D y z
  nonneg x z := Finset.sum_nonneg fun y _ => mul_nonneg (E.nonneg x y) (D.nonneg y z)
  sum_one x := by
    calc
      (∑ z, ∑ y, E x y * D y z)
          = ∑ y, ∑ z, E x y * D y z := by rw [Finset.sum_comm]
      _ = ∑ y, E x y * (∑ z, D y z) := by
        apply Finset.sum_congr rfl
        intro y hy
        rw [Finset.mul_sum]
      _ = ∑ y, E x y := by simp [D.sum_one]
      _ = 1 := E.sum_one x

@[simp] theorem comp_apply (E : Channel X Y) (D : Channel Y Z) (x : X) (z : Z) :
    E.comp D x z = ∑ y, E x y * D y z := rfl

@[simp] theorem comp_assoc (E : Channel X Y) (D : Channel Y Z) (K : Channel Z W) :
    (E.comp D).comp K = E.comp (D.comp K) := by
  ext x w
  simp only [comp_apply]
  calc
    (∑ z, (∑ y, E x y * D y z) * K z w)
        = ∑ z, ∑ y, (E x y * D y z) * K z w := by
          apply Finset.sum_congr rfl
          intro z hz
          rw [Finset.sum_mul]
    _ = ∑ y, ∑ z, (E x y * D y z) * K z w := by rw [Finset.sum_comm]
    _ = ∑ y, E x y * (∑ z, D y z * K z w) := by
          apply Finset.sum_congr rfl
          intro y hy
          rw [Finset.mul_sum]
          apply Finset.sum_congr rfl
          intro z hz
          ring

def deterministic [DecidableEq Y] (f : X → Y) : Channel X Y where
  prob x y := if f x = y then 1 else 0
  nonneg x y := by split_ifs <;> norm_num
  sum_one x := by simp

def identity [DecidableEq X] [Fintype X] : Channel X X := deterministic id

@[simp] theorem comp_identity [DecidableEq Y] (E : Channel X Y) :
    E.comp (identity (X := Y)) = E := by
  ext x y
  simp [comp_apply, identity, deterministic]

@[simp] theorem identity_comp [DecidableEq X] [Fintype X] (E : Channel X Y) :
    (identity (X := X)).comp E = E := by
  ext x y
  simp [comp_apply, identity, deterministic]


def BlackwellLE (E : Channel X Y) (R : Channel X Z) : Prop :=
  ∃ D : Channel Z Y, R.comp D = E

@[refl] theorem blackwell_refl [DecidableEq Y] (E : Channel X Y) : BlackwellLE E E := by
  exact ⟨identity (X := Y), comp_identity E⟩

@[trans] theorem blackwell_trans {A : Type uW} [Fintype A]
    {E : Channel X Y} {R : Channel X Z} {Q : Channel X A}
    (hER : BlackwellLE E R) (hRQ : BlackwellLE R Q) : BlackwellLE E Q := by
  rcases hER with ⟨D, rfl⟩
  rcases hRQ with ⟨K, rfl⟩
  exact ⟨K.comp D, by simp⟩

end Channel

end Channel

section TotalVariation

variable {Y : Type uY} [Fintype Y]

def tv (p q : Y → ℚ) : ℚ := (1 / 2 : ℚ) * ∑ y, |p y - q y|

 theorem tv_nonneg (p q : Y → ℚ) : 0 ≤ tv p q := by
  unfold tv
  positivity

 theorem tv_self (p : Y → ℚ) : tv p p = 0 := by
  simp [tv]

 theorem tv_symm (p q : Y → ℚ) : tv p q = tv q p := by
  unfold tv
  congr 1
  apply Finset.sum_congr rfl
  intro y hy
  rw [abs_sub_comm]

end TotalVariation

section CausalDescent

variable {X : Type uX} {Z : Type uZ} {W : Type uW}
variable [Fintype X] [Fintype Z] [Fintype W]

open Channel


def CausalExact (R : Channel X Z) (Q : Channel X W) (U : Channel Z W) : Prop :=
  ∀ x z w, R x z * Q x w = R x z * U z w


def OverlapConstant (R : Channel X Z) (Q : Channel X W) : Prop :=
  ∀ x y z, 0 < R x z → 0 < R y z → (fun w => Q x w) = fun w => Q y w

 theorem causalExact_implies_overlapConstant
    {R : Channel X Z} {Q : Channel X W} {U : Channel Z W}
    (h : CausalExact R Q U) : OverlapConstant R Q := by
  intro x y z hx hy
  funext w
  have hxEq : Q x w = U z w := by
    have hm : R x z * (Q x w - U z w) = 0 := by
      calc
        R x z * (Q x w - U z w)
            = R x z * Q x w - R x z * U z w := by ring
        _ = 0 := sub_eq_zero.mpr (h x z w)
    exact (mul_eq_zero.mp hm).resolve_left (ne_of_gt hx)
  have hyEq : Q y w = U z w := by
    have hm : R y z * (Q y w - U z w) = 0 := by
      calc
        R y z * (Q y w - U z w)
            = R y z * Q y w - R y z * U z w := by ring
        _ = 0 := sub_eq_zero.mpr (h y z w)
    exact (mul_eq_zero.mp hm).resolve_left (ne_of_gt hy)
  exact hxEq.trans hyEq.symm

noncomputable def overlapUpdate [DecidableEq W] [Nonempty W]
    (R : Channel X Z) (Q : Channel X W) : Channel Z W where
  prob z w :=
    if h : ∃ x, 0 < R x z then Q (Classical.choose h) w
    else if w = Classical.choice inferInstance then 1 else 0
  nonneg z w := by
    split_ifs with h hz
    · exact Q.nonneg _ _
    · norm_num
    · norm_num
  sum_one z := by
    split_ifs with h
    · exact Q.sum_one (Classical.choose h)
    · simp

 theorem overlapConstant_implies_causalExact [DecidableEq W] [Nonempty W]
    {R : Channel X Z} {Q : Channel X W}
    (h : OverlapConstant R Q) :
    CausalExact R Q (overlapUpdate R Q) := by
  intro x z w
  by_cases hx0 : R x z = 0
  · simp [hx0]
  · have hx : 0 < R x z := lt_of_le_of_ne (R.nonneg x z) (Ne.symm hx0)
    have hex : ∃ y, 0 < R y z := ⟨x, hx⟩
    have hrow := h x (Classical.choose hex) z hx (Classical.choose_spec hex)
    have hw : Q x w = Q (Classical.choose hex) w := congrFun hrow w
    simp only [overlapUpdate, dif_pos hex]
    rw [hw]

 theorem causalExact_iff_overlapConstant [DecidableEq W] [Nonempty W]
    (R : Channel X Z) (Q : Channel X W) :
    (∃ U : Channel Z W, CausalExact R Q U) ↔ OverlapConstant R Q := by
  constructor
  · rintro ⟨U, hU⟩
    exact causalExact_implies_overlapConstant hU
  · intro h
    exact ⟨overlapUpdate R Q, overlapConstant_implies_causalExact h⟩

end CausalDescent

section ErrorHierarchy

variable {X : Type uX} {Z : Type uZ} {W : Type uW}
variable [Fintype X] [Fintype Z] [Fintype W]

open Channel


def marginalGapAt (R : Channel X Z) (Q : Channel X W) (U : Channel Z W)
    (x : X) : ℚ :=
  (1 / 2 : ℚ) * ∑ w, |∑ z, R x z * (Q x w - U z w)|


def jointGapAt (R : Channel X Z) (Q : Channel X W) (U : Channel Z W)
    (x : X) : ℚ :=
  (1 / 2 : ℚ) * ∑ w, ∑ z, |R x z * (Q x w - U z w)|


def ConditionalBound (R : Channel X Z) (Q : Channel X W) (U : Channel Z W)
    (α : ℚ) : Prop :=
  0 ≤ α ∧ ∀ x z, 0 < R x z → tv (fun w => Q x w) (fun w => U z w) ≤ α

 theorem marginalGap_le_jointGap
    (R : Channel X Z) (Q : Channel X W) (U : Channel Z W) (x : X) :
    marginalGapAt R Q U x ≤ jointGapAt R Q U x := by
  unfold marginalGapAt jointGapAt
  gcongr
  exact Finset.abs_sum_le_sum_abs _ _

 theorem jointGap_eq_weighted_tv
    (R : Channel X Z) (Q : Channel X W) (U : Channel Z W) (x : X) :
    jointGapAt R Q U x = ∑ z, R x z * tv (fun w => Q x w) (fun w => U z w) := by
  unfold jointGapAt tv
  calc
    (1 / 2 : ℚ) * ∑ w, ∑ z, |R x z * (Q x w - U z w)|
        = (1 / 2 : ℚ) * ∑ w, ∑ z, R x z * |Q x w - U z w| := by
            congr 2
            apply Finset.sum_congr rfl
            intro w hw
            apply Finset.sum_congr rfl
            intro z hz
            rw [abs_mul]
            rw [abs_of_nonneg (R.nonneg x z)]
    _ = (1 / 2 : ℚ) * ∑ z, ∑ w, R x z * |Q x w - U z w| := by
            rw [Finset.sum_comm]
    _ = ∑ z, R x z * ((1 / 2 : ℚ) * ∑ w, |Q x w - U z w|) := by
            rw [Finset.mul_sum]
            apply Finset.sum_congr rfl
            intro z hz
            rw [Finset.mul_sum]
            ring

 theorem jointGap_le_of_conditionalBound
    (R : Channel X Z) (Q : Channel X W) (U : Channel Z W) {α : ℚ}
    (hα : ConditionalBound R Q U α) (x : X) :
    jointGapAt R Q U x ≤ α := by
  rw [jointGap_eq_weighted_tv]
  calc
    (∑ z, R x z * tv (fun w => Q x w) (fun w => U z w))
        ≤ ∑ z, R x z * α := by
          apply Finset.sum_le_sum
          intro z hz
          by_cases h0 : R x z = 0
          · simp [h0]
          · have hp : 0 < R x z := lt_of_le_of_ne (R.nonneg x z) (Ne.symm h0)
            exact mul_le_mul_of_nonneg_left (hα.2 x z hp) (R.nonneg x z)
    _ = α := by rw [← Finset.sum_mul, R.sum_one x, one_mul]

 theorem marginalGap_le_of_conditionalBound
    (R : Channel X Z) (Q : Channel X W) (U : Channel Z W) {α : ℚ}
    (hα : ConditionalBound R Q U α) (x : X) :
    marginalGapAt R Q U x ≤ α :=
  le_trans (marginalGap_le_jointGap R Q U x)
    (jointGap_le_of_conditionalBound R Q U hα x)

end ErrorHierarchy

section NoisyBit

open Channel

abbrev Bit := Fin 2


def noisyBit : Channel Bit Bit where
  prob x z := if x = z then (3 / 4 : ℚ) else 1 / 4
  nonneg x z := by split_ifs <;> norm_num
  sum_one x := by fin_cases x <;> norm_num


def bitIdentity : Channel Bit Bit := Channel.identity

 theorem noisyBit_marginal_exact : noisyBit.comp bitIdentity = noisyBit := by
  exact Channel.comp_identity noisyBit

 theorem noisyBit_not_causal_identity :
    ¬ CausalExact noisyBit noisyBit bitIdentity := by
  intro h
  have bad := h (0 : Bit) (1 : Bit) (0 : Bit)
  norm_num [noisyBit, bitIdentity, Channel.identity, Channel.deterministic] at bad

 theorem noisyBit_overlap_fails : ¬ OverlapConstant noisyBit noisyBit := by
  intro h
  have rows := h (0 : Bit) (1 : Bit) (0 : Bit) (by norm_num [noisyBit]) (by norm_num [noisyBit])
  have bad := congrFun rows (0 : Bit)
  norm_num [noisyBit] at bad

 theorem noisyBit_no_exact_causal_update :
    ¬ ∃ U : Channel Bit Bit, CausalExact noisyBit noisyBit U := by
  intro h
  exact noisyBit_overlap_fails ((causalExact_iff_overlapConstant noisyBit noisyBit).mp h)

end NoisyBit

section PathBounds


def failureBound : List ℚ → ℚ
  | [] => 0
  | a :: as => a + (1 - a) * failureBound as

 theorem failureBound_eq_one_sub_prod (as : List ℚ) :
    failureBound as = 1 - (as.map (fun a => 1 - a)).prod := by
  induction as with
  | nil => simp [failureBound]
  | cons a as ih =>
      simp [failureBound, ih]
      ring

 theorem failureBound_nonneg
    (as : List ℚ) (h : ∀ a ∈ as, 0 ≤ a ∧ a ≤ 1) : 0 ≤ failureBound as := by
  rw [failureBound_eq_one_sub_prod]
  have hprod_nonneg : 0 ≤ (as.map (fun a => 1 - a)).prod := by
    apply List.prod_nonneg
    intro b hb
    rcases List.mem_map.mp hb with ⟨a, ha, rfl⟩
    exact sub_nonneg.mpr (h a ha).2
  have hprod_le : (as.map (fun a => 1 - a)).prod ≤ 1 := by
    apply List.prod_le_one
    · intro b hb
      rcases List.mem_map.mp hb with ⟨a, ha, rfl⟩
      exact sub_nonneg.mpr (h a ha).2
    · intro b hb
      rcases List.mem_map.mp hb with ⟨a, ha, rfl⟩
      linarith [(h a ha).1]
  linarith

 theorem failureBound_le_sum
    (as : List ℚ) (h : ∀ a ∈ as, 0 ≤ a ∧ a ≤ 1) :
    failureBound as ≤ as.sum := by
  induction as with
  | nil => simp [failureBound]
  | cons a as ih =>
      have ha := h a (by simp)
      have htail : ∀ b ∈ as, 0 ≤ b ∧ b ≤ 1 := by
        intro b hb
        exact h b (by simp [hb])
      have hfb := failureBound_nonneg as htail
      have hih := ih htail
      simp only [failureBound, List.sum_cons]
      nlinarith

end PathBounds

section Certificates

variable {I : Type uX} {J : Type uY} [Fintype I] [Fintype J]

structure LinearProgram where
  A : I → J → ℚ
  b : I → ℚ
  c : J → ℚ

namespace LinearProgram

variable (L : LinearProgram (I := I) (J := J))


def primalFeasible (x : J → ℚ) : Prop :=
  (∀ j, 0 ≤ x j) ∧ ∀ i, L.b i ≤ ∑ j, L.A i j * x j


def dualFeasible (y : I → ℚ) : Prop :=
  (∀ i, 0 ≤ y i) ∧ ∀ j, (∑ i, L.A i j * y i) ≤ L.c j


def primalObj (x : J → ℚ) : ℚ := ∑ j, L.c j * x j

def dualObj (y : I → ℚ) : ℚ := ∑ i, L.b i * y i

 theorem weakDuality {x : J → ℚ} {y : I → ℚ}
    (hx : L.primalFeasible x) (hy : L.dualFeasible y) :
    L.dualObj y ≤ L.primalObj x := by
  calc
    (∑ i, L.b i * y i)
        ≤ ∑ i, (∑ j, L.A i j * x j) * y i := by
          apply Finset.sum_le_sum
          intro i hi
          exact mul_le_mul_of_nonneg_right (hx.2 i) (hy.1 i)
    _ = ∑ j, x j * (∑ i, L.A i j * y i) := by
          calc
            (∑ i, (∑ j, L.A i j * x j) * y i)
                = ∑ i, ∑ j, (L.A i j * x j) * y i := by
                    apply Finset.sum_congr rfl
                    intro i hi
                    rw [Finset.sum_mul]
            _ = ∑ j, ∑ i, (L.A i j * x j) * y i := by rw [Finset.sum_comm]
            _ = ∑ j, x j * (∑ i, L.A i j * y i) := by
                    apply Finset.sum_congr rfl
                    intro j hj
                    rw [Finset.mul_sum]
                    apply Finset.sum_congr rfl
                    intro i hi
                    ring
    _ ≤ ∑ j, x j * L.c j := by
          apply Finset.sum_le_sum
          intro j hj
          exact mul_le_mul_of_nonneg_left (hy.2 j) (hx.1 j)
    _ = ∑ j, L.c j * x j := by
          apply Finset.sum_congr rfl
          intro j hj
          ring

 theorem optimal_of_certificate {x : J → ℚ} {y : I → ℚ}
    (hx : L.primalFeasible x) (hy : L.dualFeasible y)
    (hEq : L.primalObj x = L.dualObj y) :
    ∀ x', L.primalFeasible x' → L.primalObj x ≤ L.primalObj x' := by
  intro x' hx'
  rw [hEq]
  exact L.weakDuality hx' hy

end LinearProgram

namespace CertificateExample

abbrev One := Fin 1

def lp : LinearProgram (I := One) (J := One) where
  A _ _ := 1
  b _ := 1
  c _ := 1

def primal : One → ℚ := fun _ => 1

def dual : One → ℚ := fun _ => 1

 theorem primal_ok : lp.primalFeasible primal := by
  constructor
  · intro j
    fin_cases j
    norm_num [primal]
  · intro i
    fin_cases i
    norm_num [lp, primal]

 theorem dual_ok : lp.dualFeasible dual := by
  constructor
  · intro i
    fin_cases i
    norm_num [dual]
  · intro j
    fin_cases j
    norm_num [lp, dual]

 theorem certificate_exact : lp.primalObj primal = lp.dualObj dual := by
  norm_num [lp, primal, dual, LinearProgram.primalObj, LinearProgram.dualObj]

 theorem primal_is_optimal :
    ∀ x', lp.primalFeasible x' → lp.primalObj primal ≤ lp.primalObj x' :=
  lp.optimal_of_certificate primal_ok dual_ok certificate_exact

end CertificateExample

end Certificates

end SOTV2
