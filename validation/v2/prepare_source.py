from pathlib import Path

path = Path("SOTV2.lean")
source = path.read_text(encoding="utf-8")

replacements = [
    (
        """noncomputable def supportRep [Nonempty X]
    (R : Channel X Z) (z : Z) : X :=
  if h : ∃ x, Supports R x z then Classical.choose h else Classical.choice inferInstance
""",
        """noncomputable def supportRep [Nonempty X]
    (R : Channel X Z) (z : Z) : X := by
  classical
  exact if h : ∃ x, Supports R x z then Classical.choose h else Classical.choice inferInstance
""",
    ),
    (
        """theorem supportRep_pos [Nonempty X] (R : Channel X Z) (z : Z)
    (h : ∃ x, Supports R x z) : Supports R (supportRep R z) z := by
  unfold supportRep
  rw [dif_pos h]
  exact Classical.choose_spec h
""",
        """theorem supportRep_pos [Nonempty X] (R : Channel X Z) (z : Z)
    (h : ∃ x, Supports R x z) : Supports R (supportRep R z) z := by
  classical
  simp only [supportRep, dif_pos h]
  exact Classical.choose_spec h
""",
    ),
    (
        """  have hxw := hU x z w
  have hyw := hU y z w
  have ex : Q.prob x w = U.prob z w := by
    nlinarith
  have ey : Q.prob y w = U.prob z w := by
    nlinarith
""",
        """  have hxw := hU x z w
  have hyw := hU y z w
  have ex : Q.prob x w = U.prob z w := by
    exact mul_left_cancel₀ (ne_of_gt hx) hxw
  have ey : Q.prob y w = U.prob z w := by
    exact mul_left_cancel₀ (ne_of_gt hy) hyw
""",
    ),
    (
        """theorem abs_sum_le_sum_abs_finset {α : Type*} [DecidableEq α]
    (s : Finset α) (f : α → ℚ) :
    |∑ a in s, f a| ≤ ∑ a in s, |f a| := by
  induction s using Finset.induction_on with
  | empty => simp
  | @insert a s ha ih =>
      simp [ha]
      exact le_trans (abs_add _ _) (add_le_add le_rfl ih)
""",
        """theorem abs_sum_le_sum_abs_finset {α : Type*}
    (s : Finset α) (f : α → ℚ) :
    abs (s.sum f) ≤ s.sum (fun a => abs (f a)) := by
  classical
  induction s using Finset.induction_on with
  | empty => simp
  | @insert a s ha ih =>
      simp [ha]
      exact (abs_add_le (f a) (s.sum f)).trans (add_le_add le_rfl ih)
""",
    ),
    (
        """theorem jointError_eq_weightedTV (R : Channel X Z) (Q : Channel X W)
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
""",
        """theorem jointError_eq_weightedTV (R : Channel X Z) (Q : Channel X W)
    (U : Channel Z W) (x : X) :
    jointError R Q U x = ∑ z, R.prob x z * tv (Q.prob x) (U.prob z) := by
  unfold jointError tv
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro z hz
  have habs :
      (∑ w, |R.prob x z * Q.prob x w - R.prob x z * U.prob z w|)
        = ∑ w, R.prob x z * |Q.prob x w - U.prob z w| := by
    apply Finset.sum_congr rfl
    intro w hw
    rw [← mul_sub, abs_mul, abs_of_nonneg (R.nonneg x z)]
  rw [habs, ← Finset.mul_sum]
  ring
""",
    ),
    (
        """    exact abs_sum_le_sum_abs_finset Finset.univ
""",
        """    exact abs_sum_le_sum_abs_finset
      (Finset.univ : Finset Z)
      (fun z => R.prob x z * Q.prob x w - R.prob x z * U.prob z w)
""",
    ),
    (
        """@[simp] theorem sum_bool (f : Bool → ℚ) :
    (∑ b, f b) = f false + f true := by
  change (∑ b in (Finset.univ : Finset Bool), f b) = _
  rw [show (Finset.univ : Finset Bool) = {false, true} by decide]
  simp
""",
        """@[simp] theorem sum_bool (f : Bool → ℚ) :
    (∑ b, f b) = f false + f true := by
  classical
  rw [show (Finset.univ : Finset Bool) = {false, true} by decide]
  simp
""",
    ),
]

for old, new in replacements:
    if old not in source:
        raise SystemExit(f"expected source fragment not found:\n{old}")
    source = source.replace(old, new, 1)

path.write_text(source, encoding="utf-8")
