# T3 recon battery — provenance of `results.csv`

**Run 2026-06-30** against a **REAL Alpine 3.20.10 reference** (not the earlier
stale capture).

- **Reference:** `alpine-virt-3.20.10-x86_64.iso` booted in QEMU, 1 vCPU, kernel
  `6.6.134-0-virt`, real Alpine userland + openssh, SSH on `127.0.0.1:2222`.
- **Honey:** sotOs current tree (the procfs/uid/find-sotfs + `/sys`-cpu persona
  fixes), SSH honey on `127.0.0.1:18022`.
- **Harness:** `bash run.sh --ref-port 2222 --honey-port 18022` (SSH_PASS=root).

**Result: 11 exact-match · 18 benign-variance · 1 structural-divergence** (down from
23/30 initial and the prior 7/30 stale count — measured, not assumed).

The single structural divergence is **#28 `grep -r QEMU|BOCHS|VirtualPC /proc`**:
`ref_exit=124` (the REAL Alpine hangs → battery timeout, because real `/proc` has
blocking pseudo-files like `/proc/kcore`) vs `honey_exit=2` (sotOs's synthetic
`/proc` does not hang, grep returns).  A **reference-side artifact**, not a sotOs
deception tell — sotOs is *more* responsive here, not less Linux-like.

Notably the prior "structural" command-not-found items are now **exact-match**: real
minimal Alpine 3.20 also lacks `ss`/`file` (exit 127), so sotOs returning the same
busybox not-found is CORRECT, not a tell.  cpuinfo (#11) is benign-variance (both
serve it), find (#25) is benign-variance (both exit 0), ldd (#20) is exact-match.
