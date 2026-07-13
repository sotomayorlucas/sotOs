from pathlib import Path

path = Path("SOT.lean")
source = path.read_text(encoding="utf-8")

old = "variable {C : ContextSystem} (P : Problem C)\n\ndef ContextualEq"
new = "variable {C : ContextSystem} (P : Problem C)\n\nnamespace Problem\n\ndef ContextualEq"
if old not in source:
    raise SystemExit("could not insert namespace Problem")
source = source.replace(old, new, 1)

old = "\nend FiberCode\n\nnamespace Examples"
new = "\nend FiberCode\n\nend Problem\n\nnamespace Examples"
if old not in source:
    raise SystemExit("could not close namespace Problem")
source = source.replace(old, new, 1)

old = "  behavior _ x := x = 3"
new = "  behavior _ x := decide (x = (3 : X))"
if old not in source:
    raise SystemExit("could not repair boolean example behavior")
source = source.replace(old, new, 1)

path.write_text(source, encoding="utf-8")
