# T3 · Shell Reconnaissance Battery — sotOs honey vs real Alpine 3.20 (divergence map)

Status: **The "zero structural divergence" claim is NOT supported, but two tells
are now FIXED: structural divergences dropped 23 → 9 → 7 (SSH exec exit-status,
then the `ip`/AF_NETLINK "fake kernel" tell). 7 tells remain, documented below.**

This report retains an end-to-end run of the frozen 30-command shell recon battery
(`tools/eval/t3-shell-recon/battery.txt`) over SSH against (a) a **real Alpine 3.20
kernel** reference and (b) the sotOs canary honey shell, plus the before/after of a
fix landed in this slice. It is conservative: it records exactly what the captured
outputs show, including the divergences that remain.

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

## Headline result (before/after the SSH exit-status fix)

| Verdict | Before | After exit-status fix | After `ip` facade |
| --- | --- | --- | --- |
| structural-divergence | **23** | **9** | **7** |
| benign-variance | 0 | 14 | 16 |
| exact-match | 7 | 7 | 7 |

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

## Remaining structural tells (7 — candidate follow-up fixes)

1. **The default shell is `bash`, not Alpine's busybox `ash`** (cmds `ss` 16,
   `strace` 21, `file` 22 — tools both lack, but the honey error reads
   `bash: line 1: X: command not found` vs Alpine `sh: X: not found`). NOTE: this
   is **internally consistent** — the canary `/etc/passwd` lists `root … /bin/bash`,
   so `bash -c` is coherent with the persona (it only diverges from a *default*
   Alpine). Changing it would reverse a deliberate operator design choice.
2. ~~**`ldd` absent** on the honey (`command not found`)~~ **FIXED** (`/usr/bin/ldd`
   stub + `execve_ldd_facade`: `ldd /bin/ls` now prints the musl `ld-musl-x86_64.so.1`
   listing, byte-shape matching real Alpine; verified live).
3. **`cat /proc/cpuinfo`** — ~~an `apk` WARNING from the prior command's session bled
   into the output~~ **FIXED** (`fix(net)` — orphaned async heavy-arena output is now
   dropped from the wire; verified clean across 3 apk→cpuinfo rounds). A
   Xeon-vs-Core-Ultra persona model string remains (benign). The retained
   results.csv/captures.txt above predate this fix; a re-run would flip cmd 11
   structural → benign-variance (structural 7 → 6).
4. **`find` exit semantics** (cmd 25 honey exit 1 vs 0) and a ref-side artifact
   (`grep -r /proc` times out on real Alpine → exit 124).

(`id` uid=1000(admin) and `uname` `GNU/Linux` tail are classified benign-variance —
output diffs, not structural — but remain persona tells.)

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

The SSH exit-status tell is fixed and proven (23→9 structural). The wording "zero
structural divergence" is still NOT met (9 remain) and is corrected in
`docs/evidence-map.md`. The remaining candidates span shell identity (emit
ash-style `sh:` errors instead of `bash: line N:`), tool surface (`ldd`, `ip`/
netlink, `/proc/cpuinfo`), and `find` exit semantics.
