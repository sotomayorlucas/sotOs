# Sufficient Observer Theory — Validation V2

Machine-checked finite stochastic kernel.

Pinned environment:

- Lean 4.31.0
- Mathlib v4.31.0

Validation gates:

```bash
lake update
lake exe cache get
lake build
lake env lean AxiomsV2.lean
```

The workflow rejects `sorry` and `admit` in the checked sources and uploads content-addressed evidence even after a failed build.
