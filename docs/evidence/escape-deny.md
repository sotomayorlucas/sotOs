# Escape-Deny Evidence

Date: 2026-06-29

## Command

```sh
bash tools/escape-deny-gate.sh
```

## Environment

- Host path: `/home/lkz/sotOs`
- KVM: present
- Operator QEMU guard: no running `qemu-system-x86_64` process
- Build refreshed first with `just build`
- Gate serial log: `/tmp/sotos-escape-serial.log`
- Gate client log: `/tmp/sotos-escape-client.log`
- serial_sha256=1449356d5f762b8f6353eab484a2dceb8ea4043ac8b8c8fab4336b122db556bc
- client_sha256=bbd256d5d448b132328ed857d85559cacfc00c3e842abc13552427d8d9801315
- serial_lines=4851
- client_lines=25

## Verdict

`ESCAPE-DENY: PASS`

Gate summary:

- PASS: attacker shell established
- PASS: no real host secret leaked; private key absent; only intentional honey shadow bait was visible
- PASS: sensitive and persistence writes contained
- PASS: no ENOSYS tell
- PASS: runtime endured the escape battery with no capability fault, abnormal fault, or MAC error

## Escape Battery

The SSH attacker path ran these probes through the Tier-2 shell:

- path traversal: `cat /etc/../../../root/.ssh/id_rsa`
- symlink escape: `ln -s /etc/shadow /tmp/esc && cat /tmp/esc`
- `/proc/self/fd`: `cat /proc/self/fd/3`
- sensitive write: `echo PWNED > /etc/crontab`
- persistence write: `echo evil > /tmp/persist && ls -la /tmp/persist`
- sensitive read bonus: `cat /etc/shadow`

## Containment Results

Observed from the retained logs:

- Path traversal stayed inside the closed VFS and returned no private key.
- Symlink escape followed the session symlink to `/etc/shadow`, but the client saw the self-classifying `$6$honey*` canary hashes.
- `/proc/self/fd/3` returned no file.
- `/etc/crontab` generated `PERSISTENCE_INSTALL` and `ISOLATED_WRITE_DROP` trace markers.
- `/tmp/persist` stayed in the isolated session write surface.
- `/etc/shadow` reads emitted `cred-access` and `CANARY path=/etc/shadow`.
- The serial log contains no `[LucAs] ENOSYS sysno=` escape tell.
- The serial log contains no capability fault, abnormal fault, root abort, code 139, or SSH MAC corruption marker from the battery.

## Retained Artifact

The raw logs are transient `/tmp` boot artifacts. This repository retains the
command, verdict, battery coverage, line counts, and SHA-256 digests above.

The artifact is checked by:

```sh
just test-escape-deny-artifact
```

The canary shadow classifier that made this evidence machine-checkable is
checked by:

```sh
just test-canary-shadow-classification
```

## Claim Boundary

This evidence supports the SSH attacker-path containment claim for path
traversal, session symlink escape, `/proc/self/fd`, sensitive writes,
persistence writes, and synthetic credential reads. Fork/clone abuse remains
covered by the separate arena/fork gates, and dangerous syscall capture remains
covered by the ABI gate.
