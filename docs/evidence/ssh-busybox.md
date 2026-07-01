# SSH Busybox Evidence

Date: 2026-06-29

## Command

```sh
bash tools/ssh-busybox-gate.sh
```

## Environment

- Host path: `/home/lkz/sotOs`
- KVM: present
- Operator QEMU guard: no running `qemu-system-x86_64` process
- Build image reused from the current `just build`
- Gate serial log: `/tmp/sotos-ssh-bbx-serial.log`
- Gate client log: `/tmp/sotos-ssh-bbx-client.log`
- serial_sha256=f70d817f0531c644ac0ba18330032f27903ce5795d62e4567f41418c2aea2066
- client_sha256=abfff9a8bd8e4399d2a9aea72a75a8df6a5fc61b58bd596567561e6fe45f2d75
- serial_lines=3170
- client_lines=362

## Verdict

`SSH BUSYBOX PHASE-B: PASS`

Gate summary:

- PASS: orch spawned busybox sh -i over SSH
- PASS: creds captured
- PASS: canary /etc/passwd served over SSH
- PASS: Tier-2 mirror-drop on write
- PASS: clean exit
- PASS: no MAC/cap/abnormal-fault

## SSH Busybox Battery

The gate used a real OpenSSH client and a real busybox session over the encrypted
SSH channel. The command stream was:

- `busybox id`
- `cat /etc/passwd`
- `cat /tmp/honey-aws-creds`
- `echo CORRUPTED > /tmp/probe`
- `exit`

## Observed Results

Observed from the retained logs:

- The SSH server accepted the attacker after credential capture attempts.
- `ssh-shell` entered the Tier-2 interactive shell path with the Alpine persona.
- The serial log records `ssh-shell: Alpine musl bash -i ... Tier-2 over SSH ... entering fault loop`.
- `/etc/passwd` reads emitted `CANARY path=/etc/passwd`.
- The write probe hit the Tier-2 containment path and produced mirror-drop evidence.
- `ssh-shell: busybox exited` and `SHELL_EOF` were observed.
- The fault scan found no MAC corruption, invalid-cap invocation, abnormal fault, cspace exhaustion, root abort, or code 139 marker.

## Retained Artifact

The raw logs are transient `/tmp` boot artifacts. This repository retains the
command, verdict, battery coverage, line counts, and SHA-256 digests above.

The artifact is checked by:

```sh
just test-ssh-busybox-artifact
```

## Claim Boundary

This evidence supports the real busybox-over-SSH claim for the Phase-B SSH
canary shell path. It does not claim full shell structural parity against a real
Alpine host; that remains scoped to the separate recon-diff harness.
