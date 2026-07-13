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
""",
        """  intro i x y h
  cases i
  change X at x y
  fin_cases x <;> fin_cases y <;>
""",
    ),
    (
        """  simpa [fiberEncode, coherenceFiberCode, coarseCode, coherenceProblem,
    coherenceSystem, stepState] using bad
""",
        """  have bad' : (1 : Fin 3) = 2 := by
    exact congrArg
      (fun z : FiberTotal coherenceProblem coherenceFiberCode () => z.2) bad
  norm_num at bad'
""",
    ),
    (
        """  have hs := h Ctx.step
""",
        """  have hs := h (j := ()) Ctx.step
""",
    ),
]

for old, new in replacements:
    if old not in source:
        raise SystemExit(f"expected source fragment not found:\n{old}")
    source = source.replace(old, new, 1)

path.write_text(source, encoding="utf-8")
