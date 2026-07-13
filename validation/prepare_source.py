from pathlib import Path

path = Path("SOT.lean")
source = path.read_text(encoding="utf-8")

replacements = [
    (
        """  have hu := congrArg (D.update c) hr
  have hv := congrArg Subtype.val hu
  simpa only [D.update_encode] using hv
""",
        """  have hu := congrArg (D.update c) hr
  rw [D.update_encode c x, D.update_encode c y] at hu
  exact congrArg Subtype.val hu
""",
    ),
    (
        """  intro i x y h
  cases i
  fin_cases x <;> fin_cases y <;>
    simp [fiberEncode, coherenceFiberCode, coarseCode, coherenceProblem] at h ⊢
""",
        """  intro i x y h
  cases i
  change X at x y
  have hc : coarseCode x = coarseCode y := by
    exact congrArg
      (fun z : FiberTotal coherenceProblem coherenceFiberCode () => z.2) h
  fin_cases x <;> fin_cases y <;>
    norm_num [coarseCode, coherenceProblem] at hc ⊢
""",
    ),
    (
        """  simpa [fiberEncode, coherenceFiberCode, coarseCode, coherenceProblem,
    coherenceSystem, stepState] using bad
""",
        """  have bad' : (1 : Fin 3) = 2 := by
    exact congrArg
      (fun z : FiberTotal coherenceProblem coherenceFiberCode () => z.2) bad
  have badVal : (1 : Nat) = 2 := congrArg Fin.val bad'
  omega
""",
    ),
    (
        """  have hs := h Ctx.step
  norm_num [coherenceProblem, coherenceSystem, stepState] at hs
""",
        """  have hs := h (j := ()) Ctx.step
  have hb := hs.2
  change false = true at hb
  cases hb
""",
    ),
]

for old, new in replacements:
    if old not in source:
        raise SystemExit(f"expected source fragment not found:\n{old}")
    source = source.replace(old, new, 1)

path.write_text(source, encoding="utf-8")
