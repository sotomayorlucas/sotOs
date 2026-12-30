<!-- sotOs · Pull Request template
     Keep this short. Delete sections that don't apply. -->

## Summary

<!-- One or two sentences · what does this change accomplish? -->

## Scope

<!-- Tick whichever apply. -->

- [ ] Code (`src/**`, `include/**`)
- [ ] Build (`CMakeLists.txt`, `settings.cmake`, `justfile`, `bootstrap.sh`)
- [ ] Docs (`docs/**`, `README.md`, `ONBOARDING.md`, `CHANGELOG.md`)
- [ ] Formal (`formal/**` · TLA+, Isabelle)
- [ ] CI / infra (`.github/**`, `scripts/**`)
- [ ] External patch (`patches/**`, `external/**`)

## Demo / verification

<!-- Paste the key lines from `bash scripts/smoke-l1-l8.sh 2>&1 | tail -3`
     after running locally. Without this we can't merge. -->

```
Summary: 55 passed, 0 failed, 0 inconclusive
```

<!-- For runtime-visible features: paste 2-5 lines from the QEMU serial
     log that prove the new behaviour. -->

## Related

<!-- Link the spec / plan / ADR this implements, if any. -->

- Design / cert: `docs/...`
- ADR: `docs/decisions/...`

## Checklist

- [ ] Smoke passes locally with **zero failures** (`bash scripts/smoke-l1-l8.sh`) · today's expected count is 55/55, with `just build-full`
- [ ] No new untracked files I didn't intend to commit
- [ ] Atomic commit · single logical change · conventional-commit subject
- [ ] If this changes the demo flow, `CHANGELOG.md [Unreleased]` is updated
