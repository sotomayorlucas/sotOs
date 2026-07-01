# CPython Canary Evidence

Date: 2026-06-29

## Command

```sh
bash tools/python-canary-gate.sh
```

## Environment

- Host path: `/home/lkz/sotOs`
- KVM: present
- Operator QEMU guard: no running `qemu-system-x86_64` process
- Build image reused from the current `just build`
- Gate serial log: `/tmp/sotos-pycanary-serial.log`
- serial_sha256=1e12793452be59b9d85b7266bb4abe710ee707209733f0710eb3b3399940fa0a
- serial_lines=1307

## Verdict

`ATTACKER-PYTHON: PASS`

Gate summary:

- PASS: execve('python') intercepted
- PASS: CPython spawned into heavy arena
- PASS: spawn succeeded
- PASS: python-stdlib mount served
- PASS: CPython printed 42
- PASS: heavy arena revoked
- PASS: no cap fault / abort

## Python Battery

The gate boots the interactive canary shell and injects:

```sh
python3 -c "print(40+2)"
```

## Observed Results

Observed from the retained serial log:

- `execve` intercepted the attacker `python` request and asked orch to spawn CPython.
- A heavy arena was acquired for the static CPython binary.
- The canary spawn returned rc=0.
- The Python stdlib zip mount was installed and served imports.
- The guest console printed `42`, proving real interpreter execution.
- The heavy arena was revoked after exit.
- The fault scan found no invalid-cap invocation or root server abort.

## Retained Artifact

The raw serial log is a transient `/tmp` boot artifact. This repository retains
the command, verdict, observed markers, line count, and SHA-256 digest above.

The artifact is checked by:

```sh
just test-python-canary-artifact
```

## Claim Boundary

This evidence supports the current attacker CPython canary claim for the focused
`python3 -c "print(40+2)"` workload and heavy-arena teardown. Broader Python
package-install, REPL, and long-running workload behavior remain scoped to their
separate gates.
