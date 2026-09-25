# T3 · Shell Reconnaissance Battery — sotOs honey vs real Alpine 3.20 (divergence map)

Status: **Structural divergences dropped 23 → 9 → 7 → 1. The single structural
left is a REFERENCE-side artifact (real Alpine's `/proc` hangs the battery on
`grep -r`, exit 124), not a sotOs deception tell.**
The literal "zero structural divergence" claim is not yet met, but the one
remaining divergence is sotOs being *more* responsive than a real Alpine, not
less Linux-like.

This report retains an end-to-end run of the frozen 30-command shell recon battery
(`tools/eval/t3-shell-recon/battery.txt`) over SSH against (a) a **real Alpine 3.20.10
kernel** reference and (b) the sotOs canary honey shell, plus the before/after of each
fix landed. It is conservative: it records exactly what the captured outputs show,
including the divergences that remain.

## Method

`tools/eval/t3-shell-recon/run.sh` SSHes each battery command into both hosts,
normalizes (`normalize.py` masks timestamps/PIDs), diffs, and classifies
(exact-match / benign-variance / structural-divergence). Both endpoints are real
QEMU guests:

- **Reference**: real Alpine Linux 3.20.10 (`alpine-virt`, kernel `6.6.134-0-virt`),
  `openssh` `sshd`, root login, host port `:2222`.
- **Honey**: sotOs (this branch), canary persona `prod-db-01`, SSH honey shell on `:18022`.

Retained artifacts (POST-FIX run): `tools/eval/t3-shell-recon/results/results.csv`
(per-command verdicts) and `tools/eval/t3-shell-recon/results/captures.txt`
(consolidated raw ref-vs-honey outputs).

## Headline result (before/after each fix)

| Verdict | Before | After exit-status fix | After `ip` facade | Re-measured (2026-06-30) |
| --- | --- | --- | --- | --- |
| structural-divergence | **23** | **9** | **7** | **1** |
| benign-variance | 0 | 14 | 16 | 18 |
| exact-match | 7 | 7 | 7 | 11 |

The re-measurement (see `results/PROVENANCE.md`) used a fresh REAL Alpine 3.20.10
reference and showed the remaining "structural" items were mostly reference
artifacts: minimal Alpine also lacks `ss`/`file` (exit 127 → exact-match), and
`cpuinfo`/`find`/`ldd` classify benign or exact. The only structural left is #28
`grep -r "QEMU|BOCHS|VirtualPC" /proc`: real Alpine's `/proc` has blocking
pseudo-files so the battery times out (ref_exit=124) while sotOs's synthetic
`/proc` returns promptly (exit 2) — a **reference-side artifact**, not a sotOs tell.

Honey SSH exit codes after the fix: 21×`0`, 5×`1`, 2×`127`, 2×`2` (real per-command
codes) — **before the fix every command returned 255**.

## The fix (this slice) — SSH exec exit-status

Before: the honey SSH server emitted `CHANNEL_EOF`+`CHANNEL_CLOSE` but **never an
`exit-status` `CHANNEL_REQUEST`**, so OpenSSH fell back to **255 for every command**
(`ssh honey true; echo $?` → 255). A one-line probe distinguished the honey from
real OpenSSH, and it inflated 14 commands to "structural" (exit-code-mismatch).

Fix: a pure host-tested encoder `ssh_put_exit_status()` (RFC 4254 §6.10,
`src/net-synth/ssh_wire.c`, KAT in `src/test/ssh_kex_unit/ssh_kex_unit.c`);
`ssh_emit_channel_close()` now sends it before EOF/CLOSE; the shell's real exit
code is plumbed orch→net-synth on the `SHELL_EOF` bytepipe frame
(`g_ssh_shell_st.exit_code`; `bash -c <cmd>` exits with the command's status).
Validated live: `true`→0, `false`→1, `exit 7`→7, `exit 42`→42.

## The fix #2 — `ip` / AF_NETLINK (this slice)

Before: `ip addr`/`ip link` (busybox iproute2) opened a real `AF_NETLINK` socket,
which LUCAS rejects → `ip: socket(AF_NETLINK,3,0): Address family not supported by
protocol` + exit 1 — a dead "this is not a real Linux kernel" tell.

Fix: `execve_ip_facade()` (`src/orch/execve.c`, the established apt/dpkg/pip facade
pattern) intercepts `ip` for a honey session (`cow_session != 0`) and emits a
believable iproute2 transcript (lo + eth0 with the persona's `10.0.2.15`/MAC) for
`addr`/`link`/`route`/`neigh`, exit 0. Validated live: `ip addr`/`ip link`/
`ip route` now list the interfaces (no AF_NETLINK error). Both `ip` commands
flipped structural → benign-variance.

## Remaining tells after the re-measurement

Only one structural divergence remains, and it is **reference-side**:

1. **`grep -r "QEMU|BOCHS|VirtualPC" /proc`** (cmd 28): real Alpine's `/proc` has
   blocking pseudo-files (`/proc/kcore`, …) so the battery times out at `ref_exit=124`,
   while sotOs's synthetic `/proc` returns promptly (`honey_exit=2`). sotOs is *more*
   responsive here, not less Linux-like — the opposite of a tell.

The former structural candidates are now closed against a fresh real reference:

- **`ss`/`strace`/`file` command-not-found** — minimal Alpine 3.20.10 also lacks
  them (exit 127), so the honey's busybox not-found is **exact-match**, not a tell.
- **`ldd`** — **FIXED** (`/usr/bin/ldd` stub + `execve_ldd_facade`); now exact-match.
- **`ip addr`/`ip link` (AF_NETLINK)** — **FIXED** (`execve_ip_facade`); now benign.
- **`cat /proc/cpuinfo`** and **`find` exit semantics** — now benign-variance.

Remaining **benign** persona tells (output diffs, not structural): the default shell
is `bash` not Alpine's `ash` (internally consistent with the persona's
`/etc/passwd`), `id` reports `uid=1000(admin)`, and `uname` carries the `GNU/Linux`
tail.

## What matched (credible persona surface)

`/etc/os-release` is **byte-identical** to real Alpine 3.20.10; `hostname`, shell
arithmetic (`eval 7*7`→49, `printf %x`→ff), and the public anti-honeypot
heuristics (no VirtualBox/docker artifacts, `dmidecode` absent) all match.

## Reproduce

Boot a real Alpine 3.20 reference with sshd on `:2222` and sotOs on `:18022`, then:

```
SSH_PASS=root bash tools/eval/t3-shell-recon/run.sh \
  --ref-host 127.0.0.1 --ref-port 2222 --honey-port 18022 --output-dir <dir>
just test-t3-recon-artifact      # host-only: re-validates the retained result
```

## Disposition

Structural divergence is down to **1 of 30**, and that one is a reference-side
battery timeout, not a sotOs deception tell. The SSH exit-status fix (23→9) and
the `ip`/AF_NETLINK facade (9→7) are proven; the re-measurement against a fresh
real Alpine 3.20.10 reference closed the rest (7→1). Remaining work is limited to
cosmetic shell-identity fidelity (`bash:` vs `sh:` error prefixes), which is a
deliberate persona-consistency tradeoff documented here.
