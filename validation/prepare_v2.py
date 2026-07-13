from pathlib import Path

path = Path("V2.lean")
source = path.read_text(encoding="utf-8")

replacements = [
    (
        "exact (mul_eq_zero.mp hm).resolve_left (ne_of_gt hx)",
        "exact sub_eq_zero.mp ((mul_eq_zero.mp hm).resolve_left (ne_of_gt hx))",
    ),
    (
        "exact (mul_eq_zero.mp hm).resolve_left (ne_of_gt hy)",
        "exact sub_eq_zero.mp ((mul_eq_zero.mp hm).resolve_left (ne_of_gt hy))",
    ),
    (
        '''        = (1 / 2 : ℚ) * ∑ w, ∑ z, R x z * |Q x w - U z w| := by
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
''',
        '''        = (1 / 2 : ℚ) * ∑ w, ∑ z, R x z * |Q x w - U z w| := by
            apply congrArg (fun t : ℚ => (1 / 2 : ℚ) * t)
            apply Finset.sum_congr rfl
            intro w hw
            apply Finset.sum_congr rfl
            intro z hz
            rw [abs_mul, abs_of_nonneg (R.nonneg x z)]
    _ = (1 / 2 : ℚ) * ∑ z, ∑ w, R x z * |Q x w - U z w| := by
            rw [Finset.sum_comm]
    _ = ∑ z, R x z * ((1 / 2 : ℚ) * ∑ w, |Q x w - U z w|) := by
            rw [Finset.mul_sum]
            apply Finset.sum_congr rfl
            intro z hz
            calc
              (1 / 2 : ℚ) * ∑ w, R x z * |Q x w - U z w|
                  = (1 / 2 : ℚ) * (R x z * ∑ w, |Q x w - U z w|) := by
                      apply congrArg (fun t : ℚ => (1 / 2 : ℚ) * t)
                      rw [Finset.mul_sum]
              _ = R x z * ((1 / 2 : ℚ) * ∑ w, |Q x w - U z w|) := by ring
''',
    ),
    (
        ''' theorem failureBound_nonneg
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
''',
        ''' theorem failureBound_nonneg
    (as : List ℚ) (h : ∀ a ∈ as, 0 ≤ a ∧ a ≤ 1) : 0 ≤ failureBound as := by
  induction as with
  | nil => simp [failureBound]
  | cons a as ih =>
      have ha := h a (by simp)
      have htail : ∀ b ∈ as, 0 ≤ b ∧ b ≤ 1 := by
        intro b hb
        exact h b (by simp [hb])
      have hih := ih htail
      have hfactor : 0 ≤ 1 - a := sub_nonneg.mpr ha.2
      simp only [failureBound]
      exact add_nonneg ha.1 (mul_nonneg hfactor hih)
''',
    ),
]

for old, new in replacements:
    if old not in source:
        raise SystemExit(f"expected V2 source fragment not found:\n{old[:160]}")
    source = source.replace(old, new, 1)

path.write_text(source, encoding="utf-8")
