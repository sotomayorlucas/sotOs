# Changelog

All notable changes to sotOs are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows a phase-oriented release scheme tied to the L1-L16
milestone roadmap (see `README.md` and `docs/HORIZON.md`) rather than strict
[SemVer](https://semver.org/) · the `v0.x` line tracks demo readiness, not
ABI compatibility.

## Unreleased

### Added
- **ADR 0013 proposed · everything is testimony.** Four laws for a kernel that lies (coherence, containment, closure, accountability) and
  what the code does about each. In the tree with it: an index of what each group of processes has already been told about a file
  (`src/lucas/testimony.c`), which says whether a given decoy can still replace it. It observes and counts; it changes no answer. Checked
  against a brute-force oracle: 0 inexplicable decoys in 2 750 971 states. `sentinel` prints its counts. The `tier-reread` fixture
  measured the smallest case of a sessionless box: 15 of the 15 writes it was told it made in Tier 1 and Tier 2 were denied by its own
  reread, and the index saw the same 15.
- **A sessionless box that falls keeps its story (ADR 0013, decision 2).** Tier 1 used to answer success and store nothing. Now the whole
  process tree moves, at that moment, to its own view of the files (`src/lucas/file_view.c`): it reads back what it wrote, truncated or
  removed, the real files do not change, and the view goes with its last process. Up to 8 base files among all such trees and 64 KiB in
  each, then `ENOSPC`. `rename` and `link` in Tier 2 answer `EACCES`, like create and unlink, instead of a success that did nothing.
  `just gate-coherence reread` asks for zero, and gets 35 accepted writes and 0 denied.
- **What sotOs lied about leaves the machine first (ADR 0013, decision 5).** procd has a UART of its own, `0x2F0-0x2F7`; root issues that
  port range to procd and to nobody else. Every tier change, and every box born in Tier 1 or 2, goes out through it before procd records
  and acknowledges it, so with the channel stuck the box is held (a full disk on
  the host is not seen: QEMU drops the bytes silently). The detail follows: within about a second orch hands procd a chained
  SHA-256 of the very lines it exports on COM2, and with both files `tools/testimony-verify.py` tells from outside whether orch later
  changed, dropped or added one. `just run` and its variants, `just sensor`, `sotos-run.sh` (`SOTOS_TESTIMONY`) and sothostd profiles
  (`[serial] testimony = "file"`) attach it; without the device everything works as before and procd says so at boot. Checks:
  `just test-witness-unit`, `just gate-testimony`, `just gate-coherence atascado`.
- **Nothing one view does reaches another (ADR 0013, law 2).** Whether something belongs to another view is now asked in one place
  (`lucas_beyond_view`, `src/lucas/file_view.c`) and covers more than file contents. Permissions, symlinks and `/dev/shm` are per view;
  an inotify event goes to whoever shares the view of what caused it; a fallen sessionless program talks over local sockets with its own
  tree and nobody else hears it; and `kill`, `pidfd_*`, `getpgid` and `getsid` answer for a pid of another view what they answer for one
  nobody has. Measured on the previous image: one SSH session killed another's process with a pid neither `ps` nor `/proc` showed it,
  and read the permissions the previous session had set. `just gate-coherence` now runs two sessions at once and an outside listener;
  six mutants, each caught by its own check.
- **`/dev/shm` is a sotFS subtree**, emptied at boot. It was a pool of eight one-page objects that every new box wiped; a shell could
  not write there (`EBADF`) and every file measured 4096 bytes.
- **`ls` shows the symlinks you make**, and `inotifyd` works (`FIONREAD` answered 0 on an inotify descriptor).
- **ADR 0013 accepted**, except decision 3. The four laws are invariants of sotOs, and `docs/PITCH.md` says what is measured instead of
  "the program cannot tell which tier it is in".
- **sotLinux · ADR 0012 accepted.** An own Linux distribution with several profiles as the vision, and as its first deliverable the
  guest kernel of sotHyper's stages, built from pinned sources instead of the Alpine `vmlinuz-virt` downloaded by hand. Eight
  decisions, signed on 2026-12-25 with six qualifications (its own repository and artefact contracts; Buildroot as a reversible
  choice; everything pinned; a vision kept apart from the scope of 0.1; hypotheses, measurements and proofs written apart). The
  distribution lives in a repository of its own, local for now; nothing in sotOs changes yet: the stages still boot Alpine's kernel.
- **ADR 0012 amended.** sotLinux 0.1 carries two profiles instead of one: `guest-test`, the kernel for sotHyper's stages, and
  `minimal`, a system that is used on its own (kernel, glibc, BusyBox, a shell on the serial console). The ADR now states, without
  pointing at the other repository, how the scope moved, that the two repositories are independent, and the artefact contract
  between them. Alpine's kernel stays as the reference to compare against during the transition.
- **sotHyper · the stages say which Linux guest kernel they boot, and refuse one nobody pinned (H-040).**
  `sotkernel/tools/guest-kernel.lock` carries the sha256 of each accepted kernel and its role: one for the stages, now the
  `guest-test` kernel of sotLinux (Linux 6.18.71, built from pinned sources with a pinned compiler), and Alpine's `vmlinuz-virt`
  as a reference to compare against by hand. `qemu_test.sh` asks `guest_kernel_id.sh` before its Linux stages, on VMX and on
  SVM: one more line in the batch, and a FAIL for a kernel whose sum is not in the file. `just test-guest-kernel-id` is in
  `just test`, with six mutants. Measured on one Intel machine: the batch with the pinned kernel says the same 140 lines as with
  Alpine's, numbers aside, plus the new one. Not run: the SVM side.
- **sotHyper · `run_linux.sh` boots a whole userland (H-041).** `ROOTFS=<cpio>` hands the guest that initramfs as it is, instead
  of the BusyBox one the script builds. With it, sotLinux's `minimal` profile (its own kernel, glibc, BusyBox init) boots on the
  monitor to a login on the serial console, runs a dynamically linked C program and powers off in order. What that session found
  is H-042, proposed: a Linux guest's kernel log carries four error-level messages (one from `pci=off`, three from ACPI fixed
  events that do not answer) that the same image does not log on plain QEMU/KVM; the two kernels of the stages log them too.
- **Web console · the dashboard says which guest kernel each run booted.** Read off the batch's own line: the name the kernel
  has in `guest-kernel.lock`, the start of its sum, and whether it is the one pinned for the stages, a reference or an unpinned
  one. When the period shown has runs of more than one kernel the card says so, since their measures are not of the same thing.
  Two mutants in `just test-console`.
- **sotHyper · the VM module in a production kernel is now tested as the sotOs image builds it (H-008, step V1).** The image has
  been built with the module since 8ea6d4d9; what was missing was the check. Two stages in `qemu_test.sh`, each with a mutant: on
  a production kernel nothing of the module speaks at boot but one line, and a ring-0 guest runs when a monitor asks (the only
  stage that starts from VMX off); and on an emulated CPU with neither VMX nor SVM the kernel boots and the monitor's first call
  is answered `-SOT_ENOSYS`. The image's serial with and without the module differs by that one line and by where free memory
  starts. Not tried: a real machine without the extension, AMD, and the module used from sotOs (nothing there asks for a VM).
- **sotHyper · the guest has an SMBIOS table.** It had none, and Windows' WMI answered sixteen of al-khaser's hardware queries with
  nothing. The monitor builds one (`sotkernel/root/vmm_smbios.c`, SMBIOS 2.8) with the builder the personas already use
  (`dave/deception/smbios.c`, extended; what daVE serves is byte for byte what it was). What the machine is comes from the virtual
  machine itself: the processor's name, signature and caches from CPUID, one processor, the guest's RAM as one module. Who it says it
  is sits in one file, `sotkernel/root/vmm_machine.h`, and is a choice not yet made: until then it names no maker and no model. With a
  firmware the table travels as two fw_cfg files; with none, the entry point is in the F segment. `just test-vmm-smbios-unit` (six
  mutants); in the boot test Linux prints the identity it read, and SeaBIOS and OVMF each leave the monitor's table, which the
  monitor reads back the way an operating system does. Not run in Windows: six of the sixteen queries should now be answered, and
  the other ten read a board's connectors, slots and probes, which this table does not describe.

### Changed
- **A tier changes only after procd has it on record (ADR 0013, decision 4).** `lucas_set_tier` used to change the box and then tell procd,
  whatever procd said. Now it asks first, and a box that was about to be contained more is held until procd answers: none of its threads
  run and none of its calls are answered. The call it fell in gives its result on release, or runs again when the result depends on the
  tier. A box born in Tier 1 or 2 is on record before its first answer. The record has one writer: the anomaly service wrote Tier 1 over
  sessions born in Tier 2, and a boot marker wrote Tier 0 over the first box announced, which in a stock image is the first SSH session.
  `just gate-coherence acuse`, on an image whose procd refuses 20 times (`just build-tier-nack`): 4 falls, 4 holds, no call served
  meanwhile, and the same answers as without the wait. `promote` in sotShell says when the change was not recorded.
- **The structured export no longer drops lines on its own.** A reused slot cleared its ring with events still undrained, and the operator's
  `watch` also silenced connection closes in the JSON stream. Both now reach COM2.
- **An SSH session reads back what it wrote.** A shorter text over a longer file left the old tail, a second `>>` on a seeded file ate the
  first, `stat` and `cat` gave two sizes, `: > file` reported success and emptied nothing, a path of 96 bytes or more was written and
  never found again, and `rm` of a file seeded in `/tmp` succeeded while `ls` went on listing it. Writing, truncating, measuring, removing
  and creating again now start from what the session already sees, or are refused. `just gate-coherence`: the image before this change
  fails 14 of its 19 session checks.
- **What a fallen box or an SSH session does stays with it.** `mv` and `ln` on a seeded file moved it in the shared graph, and the next
  session found it under the attacker's name; now they copy it into the view, as overlayfs does. `copy_file_range`, `ftruncate`,
  `O_TRUNC`, shared-mapping write-back, and rename and unlink in Tier 1 reached the real file; now they do not. A reused inode number no
  longer inherits the owner, deletion or overlay of the file that had it before. Still open: `chmod`, `symlink`, `/dev/shm`.
- **sotHyper · the monitor's MMIO instruction decoder is a pure function with a host test (H-001).** The decoding that sat inside
  `mmio_exit` (which of MOV / MOVZX / MOVSX, the sizes, the register, the immediate, the length when the CPU reports none) is
  now `sotkernel/root/vmm_mmio_decode.c`, with no VMM header and no guest memory. The night shift of 2026-12-19 wrote it and
  left it unconfirmed for want of a guest kernel; it no longer applied as it was and was merged by hand. `just
  test-vmm-mmio-decode-unit`: a table of 86 encodings, a fixed pseudo-random family, three mutants; and the whole handler as git
  has it before the change against the handler as it is, over that family -- 3.4 million cases, the same served accesses, rip
  advances, register writes and device calls. One behaviour changed, on purpose: MOV r/m, imm with a reported length shorter than
  its immediate is refused, where the old code read before its buffer. No CPU reports such a length.
- **sotHyper · a guest boot that runs out of its time on a busy host is not judged (H-038).** The root task of a test kernel is
  given five seconds, and a Linux guest takes 3.2 to 4.2 of them to reach its end with five to eight CPUs' worth of other work on
  the host; with sixteen to seventeen it takes 4.0 to 7.3 and 14 boots of 20 were past the five (60 boots; a quiet host was not
  to be had, so that case is not measured). Such a boot left its stages a FAIL that said nothing of the change. Guest boots in
  `qemu_test.sh` now go through `gb`, which brackets them as H-036 brackets a timed one: cut short with more than 1.0 CPU of other
  work, what is judged on that boot and is missing says `SKIP ... NOT JUDGED`; on a quiet host it is a FAIL as before. Tried on
  real boots under fourteen busy loops, and with `SOTK_FOREIGN_MAX=9999` (any host counts as quiet) the same boots FAIL. Test
  only; the five seconds themselves are untouched.
- **sotHyper · the calibration mutant's stage no longer judges one boot (H-039).** It booted the mutant once with the self-test's
  600-tick step and wanted the hidden figure over 300; it failed once in H-008's run with 246. Measured over 200 boots: 197 gave
  650..3102 and three gave 208, 54 and 0, each in a boot where the exit's cost had fallen by itself between the calibration and
  the hidden phase and taken the step away. The stage now boots up to eight times, as `held_boot` does, and says which boot
  showed the mutant when it was not the first. The same kernel without the mutation says "it MOVED" in 200 boots of 200, so no
  number of boots makes the stage pass on its own. Test only; the host was not quiet during the measurement.
- **Two decisions accepted by the owner (2026-12-25): ADR 0010 and ADR 0011.** 0010: the kernel stops on any NMI, from either
  ring, before it asks for the big lock; the code already did. 0011: invariant 2 holds *while the core that runs the vCPU keeps its
  pace* -- the limit is stated now, pinning the core and its pace on bare metal waits for K-003, and scaling by APERF/MPERF is not
  done. The invariant's text carries the condition in the `sothyper` skill and in the console's `status.json`; its state stays "not
  met" while bare metal gives 1477 ticks against 1000 (H-015). No code changed.
- **sotHyper · the monitor is given what it works with, and is linked on its own (H-009, step V2).** The monitor is now
  `sotkernel/root/vmm_monitor.c` and has one way in, `vmm_run(const struct vmm_boot *)`: the TSC's rate, the capability the VM is
  asked through, the Frames for the guest's RAM and the firmware's ROM, and the guest's images with their lengths. `vmm_main.c` is
  what is left of the root task: it reads the boot info, cuts the Frames from the root Untyped and points at the embedded images.
  `tools/build_vmm.sh` links the monitor alone before anything is put under it and stops if it names anything but `memcpy`,
  `memset` and `strlen`; that link found `vmm_acpi.c` reading the firmware's length straight from the embedded image, which it is
  now given. New stage in `qemu_test.sh` with a mutant (a monitor that reaches for the embedded kernel does not build). The boot
  gate gives the same OK and SKIP lines as before plus that one (133 OK, 0 FAIL, 3 SKIP on a quiet host). Not shown: that
  anything other than a root task can start it — nothing else exists yet. The test host's disk (`vmm_blk.c`) still takes the
  root task's I/O ports and Untyped by their slots.
- **sotHyper · what the guest's clock shows when the host is made busy is measured, and the decision about it is written.** A stage
  of the boot test boots the Linux guest once more with one busy loop for every two CPUs, which it starts and stops itself, and
  prints what a traced instruction costs the process both ways (two runs: 3518 and 3946 ticks, then 9743 and 254745). It measures;
  the figure under load has no line to be within. `docs/decisions/0011` sets out what invariant 2 can promise when the core changes
  pace -- three options and a recommendation -- and is not signed: the invariant's text is unchanged.
- **sotHyper · the guest's COM1 is described under the ISA bridge.** It hung from `\_SB`, beside PCI0, with its ports inside the
  window PCI0 hands to its own devices; the PS/2 keyboard was already under the bridge for that reason. Windows 10 on the VM module
  has no COM1 at all, and this placement is the suspect: read, not confirmed, since Windows is only booted by hand. The host test
  now holds every device to the rule (a seventh mutant, `MUT_ACPI_COM1_AT_ROOT`); the Linux guest finds the port by PnP as before.
- **sotHyper · where a guest's EPT exits go, measured.** The monitor counts each `SOT_VMEXIT_EPT` by guest page and, for the
  interrupt controllers and the HPET, by register; the operator byte 0x12 prints both and `guest_exit_rates.py` tabulates the five
  most-touched of each per load. For the Linux guest of the baseline all of them are writes to the LAPIC page: with a busy CPU about
  1000 end-of-interrupt writes and 960 timer re-arms a second, two exits per tick (ADR 0009). The guest measured has no disk, no
  network and no PCI.
- **sotHyper · on AMD, RDTSCP and INVLPGA are intercepted and give the guest `#UD` — written, compiled, never run.** CPUID hides both
  from the guest and the SVM module let them run. There is no AMD machine here (H-007): the stage is in `qemu_test.sh`'s AMD block and
  has never executed. On Intel the same ring-0 guest gets `#UD` for both (two more stages), which tests the guest, not the AMD code.
- **sotHyper · `sotkernel/docs/vm-exits.md`, the guest's exits on Intel and on AMD, row by row.** A reading of the code, not a
  measurement (the AMD side cannot run here). 25 rows: 7 the same, 6 a written decision, 12 with something unexplained, which are
  now backlog items H-021 to H-025.
- **sotFS · the block audit tells orphans a WAL record names from orphans nobody names.** `sotfs_blk_audit_name` and
  `sotfs_blk_audit_split`, pure and host-tested (`just test-blkdev-unit`, a second mutant). Not called at boot yet, and nothing is freed.
- **Shared mappings, step M1 · the page cache as a pure table.** `include/lucas/page_cache.h`: (session, inode, page) to a frame
  identifier, a mapping count and a dirty bit, with get, put, written, list-dirty and truncate. Host-tested against a naive model
  (`just test-page-cache-unit`, two mutants). Nothing uses it yet.
- **sotHyper · host tests for the monitor's HPET, 8259 pair and 8254.** `just test-vmm-hpet-unit` (counter, comparators, periodic
  timers, 32-bit mode past 2^32 ticks) and `just test-vmm-pic-pit` (initialisation, mask, priority, EOI, PIT modes 0, 2 and 3), four
  mutants between them. The PIC and PIT moved, unchanged, from `vmm_main.c` to `vmm_pic.h`.
- **sotHyper · a bootable ISO that measures a Linux guest on real hardware.** `GUEST_BZIMAGE=... make_baremetal_iso.sh` builds the kernel
  with the VM module and the monitor with a results page (`VMM_RESULTS_PAGE`, ring 3): what the guest's init measured stays on the
  screen. Rehearsed under OVMF (`baremetal_guest_test.sh`, with a mutant); not yet run on a physical machine.
- **sotHyper · a narrow negative control for detection tests in a Windows guest** (`MUT_VMX_SHOW_HV`): pafish flags both CPUID checks.
- **sotHyper · a cold CPUID exit no longer shows on the guest's clock (Intel).** pafish and al-khaser, run inside Windows 10 on the
  VM module, timed `rdtsc; cpuid; rdtsc` after a sleep and saw the exit: the module subtracted the exit's smallest cost. Now the
  processor stores the TSC at each exit, the RDTSC after a CPUID exit is trapped once and answered from that anchor. Nested under
  KVM the median a guest process measures went from ~4000–6000 ticks to ~400–850; bare metal is not measured, AMD is not done.
- **sotHyper · a network card for guests (W1.3).** `sotkernel/root/vmm_net.c` models an Intel 82574L, the card Windows 10 has a
  driver for in the box, and `vmm_netsyn.c` is a synthetic gateway at the other end (ARP, DHCP, ICMP echo, nothing beyond). Off
  unless the monitor is built with `NET=1`. Windows 10 LTSC 2021 on the VM module took a lease through it (Intel, seen once).
  No checksum or segmentation offload yet. `just test-vmm-net`.
- **sotHyper · an installed Windows 10 reaches its desktop (W1.1).** `sotkernel/tools/install_windows_kvm.sh` installs Windows 10
  LTSC 2021 unattended under QEMU/KVM; `run_windows.sh DISK=<image>` boots the result on the VM module (Intel, seen once). Two
  defects on the way: the launcher did not enable the AHCI controller, and with more than 2 GiB of guest RAM the PCI memory window
  in the ACPI tables covered RAM (Windows stopped with ACPI_BIOS_ERROR). The debug monitor names the running kernel with the
  symbol table and prints a stop's code and parameters.
- **sotHyper · per-build symbol tables for Windows guests (I4).** `tools/winsym/winsym.py` builds, on the host, a table of function
  RVAs and field offsets from a kernel image and Microsoft's public symbols; `sotkernel/root/vmm_winsym.c` picks the table that
  matches the image found in the guest (TimeDateStamp, SizeOfImage, CheckSum) or none. One real table (Windows 10 LTSC 2021,
  19044.1288); `just test-vmm-winsym`. Nothing is armed with it yet, and no RVA has been checked against a running Windows.
- `sotkernel/tools/run_windows.sh` looks for its media in `~/.local/share/sotos-guest/` instead of a path from another machine.
- **sotHyper · an introspection library in the monitor (I3).** `sotkernel/root/vmm_vmi.c` walks a guest's page tables, reads its
  memory with bounds, and decodes `UNICODE_STRING`, `OBJECT_ATTRIBUTES` and `EPROCESS` (offsets from a table). Host-tested with a
  synthetic guest and a fuzz pass (`just test-vmm-introspect`); the Windows structures have not met a real Windows yet.
- **sotHyper · single-step a guest without it noticing (I2; Intel only).** `step` in `SOT_OBJ_VM_RUN` runs one guest instruction
  (`SOT_VMEXIT_STEP`). The guest's own single-stepping traps as before, and the time of a step or of a permission exit is taken off
  its TSC. On AMD `step` answers `-SOT_ENOSYS`: an open Intel/AMD difference (backlog H-014).
- **sotHyper · page permissions on guest memory (I1 of the hybrid-guest plan; ABI change).** `SOT_OBJ_VM_PROT` makes mapped guest
  memory read-only, no-execute or both, and a forbidden access ends the run with `SOT_VMEXIT_EPT_PERM` (address, access type, RIP).
  Run on Intel with a Linux guest; the AMD branch compiles and its table encoding is host-tested, not executed. `struct sot_vm_run`
  grows `gla`, `gla_valid` and `step` (single-step: reserved, answers `-SOT_ENOSYS`).
- **sotHyper · the VM module is in the production kernel, off (V1).** `just build` builds the kernel with `SOTK_VMX=1`; the module's
  boot self-tests stay out of a production image and VMX/SVM is turned on only by the first `SOT_OBJ_VM_*`. One new serial line.
- **sotHyper · typing at a guest's console no longer takes a third of a second per character.** The monitor looked at the host's serial
  line once every 64 trips round its loop and never while the guest sat in HLT; it now looks every half millisecond, from both places,
  and never pushes onto a full 16550 queue. `just test-vmm-console` types at a Linux guest and times the answers (mutant: the old pace).
- **sotHyper · the I/O APIC no longer delivers a level interrupt twice** when the guest rewrites the entry while it is in service.
- **sotHyper · the guest's CMOS clock can run** (`EPOCH=` in `build_vmm.sh`; `run_linux.sh` sets it to now). `just linux-guest` boots a
  Linux guest with a shell; `sotkernel/tools/guest_exit_rates.py` measures its exits per second by reason.
- `tools/tlc.sh`, `sotkernel/tools/tlc.sh` and `tools/sto-data-gate.sh` find a system-installed `tla2tools.jar`; `just doctor` reports
  Java, the jar, `LINUX_BZIMAGE`, PIL and nested virtualisation.
- **sotKernel is now the default kernel.** `just build` / `just configure` build sotOs for sotKernel (`-DSOTK=ON` is the CMake default) and
  `build/images/` holds the sotKernel image every gate boots. The legacy seL4 tree is `just build-sel4` (`-DSOTK=OFF`, `build-sel4/`), kept
  only to compare behaviour while the migration is verified; its last images are in `build-sel4-archive/`.
- User space still speaks the seL4 API through `sotkernel/compat` (real libsel4/seL4_libs headers); removing that dependency is the next step.
- `tools/fs-gate.sh` counts faults only up to its persistence marker (what follows is a race with the demos).
- **M-SERIAL · framed console channel.** The kernel also emits every console write as a stamped record (sequence, writer thread,
  length, checksum) on QEMU's debugcon; `tools/serial-frames.py` reads it and `tools/serial-absent.py` uses it when it is intact and
  reproduces the serial log. sotcrt/sotlibc `printf`, the LucAs guest-line flush and the runtime's `writev` now write a line per call
  instead of a character per call. Gates run through the common runner record `frames.log`; `tools/run/with-frames.sh` records it
  for the rest. See `docs/evidence/serial-framing-2026-12-18.md` for what it does not cover.
- `bootstrap.sh` installs what a clean machine was missing to build and run `just test` (`clang`, `xxd`, `strace`, `cargo`,
  `python3-jsonschema`) and fetches sothostd's locked crates; `just doctor` checks `clang` and `xxd`.
- Host suites that had drifted from the code they test pass again (`test-wait4-reap`, `test-mmap-watermark`, `test-entropy-unit`,
  `test-gate-runtime`, `test-gate-markers`, `test-doc-syscall-count`).
- **virtio-net receives through the used ring.** The driver no longer scans its buffers for a non-zero ethertype: it takes
  used entries in the order the device completed them, with the length the device reported, and recycles each buffer
  (`include/sotfs/virtio_ring.h`, a pure module; `just test-virtio-net-rx-ring` runs it against a device model, with a mutant).
  A queue whose size does not fit the three mapped pages is refused, for RX and TX.
- `tools/tidy-gate.sh` counts a marker only in the form `TODO(tag):` / `FIXME:` (the Spanish word "TODO" was being counted:
  62 against a baseline of 21), ignores historical path records, and requires `SOTBOX_MAX_SLOTS` to be defined once. Its self
  test restores from copies instead of `git checkout`, so it runs on a tree with uncommitted work. Baseline: 8 markers.
- `tools/repo/inventory.py` classifies `sotkernel/`, `dave/`, `persona/`, `host/`, `probes/`, the vault and `src/lwip`
  (`just repo-check` had 790 unclassified files).
- `docs/architecture/sotos-arquitectura.tex` (+ PDF): the architecture of the whole system, with diagrams, including the hypervisor (sotHyper) and the open work that has a design.
- sotFS counts the blocks nobody owns bit by bit (`sotfs_blk_audit_*`) and the boot line `post-init … orphaned=` names the first
  ones; it was a subtraction of two counts. Nothing is freed yet: `docs/architecture/05-sotfs-bloques-huerfanos.md` says why.
- Designs for the open structural work, each in steps with a machine-checkable criterion: the hypervisor inside sotOs
  (`sotkernel/docs/vm-integration-design.md`), user threads on several CPUs (`sotkernel/docs/smp-design.md`), writable
  `MAP_SHARED` across processes (`docs/architecture/04-mmap-compartido.md`). `docs/architecture/00-overview.md` and
  `sotkernel/docs/roadmap.md` describe the tree as it is.
- Overnight unattended development: `just night` (`tools/night/README.md`), four agents and four skills under `.claude/`.

### Added
- **The panel tells each case (`Casos`).** One row per attacker connection: address, client, how long, lines typed, decoys read, what was
  written, persistence, destinations, pivots, sandbox probes. Opening one gives what was done, in order and in words, and its events
  as NDJSON. It comes from what the host stored, so it works with the guest off. `just test-case-view` runs it over recorded sessions.

### Fixed
- **Sixteen gates reach their test again (S-023).** They waited for `busybox canary shell` as the sign of a finished boot; the code
  stopped printing it on 2026-09-29, when the interactive boot began to open the operator's login first. For three months none of
  them tested anything. The login is now one function, `tools/lib/operator-console.sh`. Fifty more counted faults with seL4's texts
  and said «0 faults» with the kernel dead: they look for `PANIC: ` and `-> thread N ended` now. `just test-gate-markers` rejects a
  gate that waits for a text no source prints, a fault count without today's messages, and a smoke check nothing can satisfy.
- **The guest takes the date from the board's clock (S-029).** It was a constant, 2026-09-15, unless someone passed
  `opt/sotos/epoch`, and neither the fleet nor `scripts/sotos-run.sh` did. Every boot was the same day and no verified TLS
  connection worked with a certificate issued later. Root reads the RTC once and hands orch the number; orch still has no access to
  the CMOS ports. The constant remains as a floor. `just test-rtc-unit` checks every day from 2000 to 2099.
- **The operator's own box reaches the network with egress `guarded` (S-036).** `sotctl policy net` says it is unaffected, and
  `guarded`, which is what the console's wizard leaves, sank its connections like the attacker's: `shell --trusted`, `apk` and `pip`
  had no network. The mode governs the attacker's session.
- **Every box is scored and every box is seen (S-028, S-034).** The last of the sixteen carries pid 16 and the anomaly tables ended
  at 15: it got no points, no byte limit and never changed tier. And the operator's `list`, `sotinfo` and the management plane's
  chain showed eight boxes at most, without saying there were more. A new box no longer inherits the bytes its slot had sent.
- **The operator's console works while an attacker is inside (S-037).** With an SSH session open orch served it only `sotctl` and
  answered everything else with an error nobody read: the keyboard console did not even get its keys, and on the serial line `list`
  said «0 entries» with the attacker inside. What looks, contains or touches files is served by both loops now
  (`src/orch/operator_watch.c`). `just gate-all-boxes` leaves ten processes alive and asks from the console.
- **Turning the attacker's network off cuts what is already open (S-038).** It changed a flag that is read on connect, so a download
  went on to its end and a reverse shell was never cut. What the new policy would not let open gets a RST, from `sotctl policy net`
  and from the management plane. The attacker's SSH session stays. `just gate-egress-cut` judges by the packet capture.
- **A file no longer leaves inside DNS names (S-044).** In `guarded` port 53 reaches sotOs' resolvers, and a name is a message: 260
  pieces of a file sent as 260 names all left. The whole decoy shares one budget now (`src/lucas/dns_meter.c`: about 250 queries at
  once, then about 2000 an hour). What is over it gets `REFUSED` and leaves a finding (`DNS_TUNNEL`, kind 34, contract 1.4). Below the
  budget some 24 bytes a second still leave. TCP to port 53 does not leave in `guarded`. Names longer than 63 characters used to get no
  answer, and now resolve. `just gate-egress-dns-cap`.
- **The attacker's session does not reach the internal network of whoever hosts the decoy (S-045).** In `on` it could connect to
  192.168.x, 172.16.x or a cloud's metadata address. Not in any mode now, unless the operator lists it. `10.0.2.2`, which is the
  host's own loopback, is still open in `guarded` and `on`.
- **A client that drops no longer takes a seat forever (S-046).** Killing an SSH client left its shell alive with no deadline, and the
  decoy seats four: after four of them nobody else got in. The peer's FIN ends the session now, as in `sshd`, and a session ends
  however its shell dies: `kill -9 $$` leaked the seat too. `just gate-ssh-hangup` fails on the image before the change.
- **Every announced connection is reported closed, once (S-047).** One that died by RST, retransmissions or idleness never was.
- **Leaving a key in `authorized_keys` is reported as persistence (S-048).** Also the per-user cron of Alpine and Debian, boot and login
  scripts and `ld.so.preload`, for root and for `/home`. ATT&CK T1098.004 and T1546.004.
- **A static-pie program runs (S-050).** No interpreter and position independent: what Rust builds for musl and much of Go, that is, what a
  visitor downloads. It was mapped at address 0 and answered `Exec format error`. It also kept Wine from starting since the move to
  sotKernel, behind a gate that waited for a line nobody printed any more.
- **Threads are joined, and each one sleeps on its own (S-051).** `clone` did not write the thread id where glibc asks for it, so
  `pthread_join` returned at once and a recursive mutex excluded nobody: two threads adding 600 times got 41. And sleep was one per
  process: with a thread asleep and another waiting on a mutex, the first never woke. `just gate-static-pie` compares with Linux.
- **A write that is not allowed kills the program instead of spinning (S-052).** Answering a permission fault with «already mapped» made the
  program fault on the same instruction 52 000 times a second, with orch serving them. It is `SIGSEGV` now.
- **A page turned off and on again comes back (S-053).** `mprotect(PROT_NONE)` and then the rights it had left it unmapped forever: what
  the collectors of Go, Java and V8 do. `fork` also gave the child stale rights, writable constants and no `.bss` for libraries
  installed in sotFS. With these, Wine runs Windows console programs again, for the first time since the move to sotKernel.
- **An SSH session no longer loses the start of its output under load (S-055).** The first output goes out behind a 52-byte cursor query, and
  if it was exactly 1024 bytes the two did not fit: the query left and the data was dropped without a word.
- **Edge-triggered and one-shot `epoll` (S-057).** `EPOLLET` was reported on every wait, so whoever asks for it span forever: Go registers all
  its sockets that way. `gtk3-widget-factory` draws now, after two limits of the compositor that came from the previous kernel.
- **A program that creates threads no longer takes the machine down (S-058).** sotKernel has 64 threads in all, asking for one more was a
  panic, and a finished thread kept its place until its process died: some forty-five, one after another, were enough, from inside the
  decoy. The kernel refuses now, finished threads give their place back, and the last 14 are kept for new processes.
- **The operator's console answers with a graphical program open, and says what happened (S-059).** Such a program does not end by itself.
  From the serial console, or in an unattended boot, nothing was served meanwhile, not even `kill`; with a keyboard F12 closes it, as before.
  And with an attacker inside `simreboot` answered `rc=0` without rebooting, and `poweroff` did not power off, blamed the ACPI port and
  closed the console. It powers off now. `sleep <seconds>` is new. The smoke runs to its end: 55 of 55, in 133 s.
- **With egress off, the decoy no longer reaches the host's loopback by saying `127.0.0.1` (S-060).** With nobody listening inside, `connect`
  put the frame on the wire, and QEMU's user network delivers what is addressed to 127.0.0.1 to the host's own: an SSH session read a
  service of the host, in the default mode. The earlier fix had closed 10.0.2.2 only, and the judge of the packet capture excused
  `127.x`. A TCP connection to the box itself is answered inside now, in every mode: whoever listens, or `Connection refused`.
- **Two SSH sessions no longer meet inside the decoy (S-024, S-061; ADR 0013, law 3).** One connected to the port another listened on at
  127.0.0.1 and talked to it, and `F_GETLK` told it with what pid the other held a file. A listening port, a socket with a path and a
  held file belong to the view that made them; anyone else gets what a number nobody has gets, and may use the same one. A session and a
  program in the truth do not find each other either (owner's decision D3). `just gate-coherence`, `just test-file-view-unit`.
- **`kill` reaches one's own processes (S-062).** Depending on the slot the process had landed in, `kill` answered success, the process
  went on, and the next `wait` never returned: of six background `sleep`, two died.
- **Debian's `ping` works, and its programs read as themselves (S-031, S-049).** `recvmsg` with nothing to read answered an empty datagram,
  and iputils printed thousands a second. Reading any program of a glibc persona gave busybox: `which`, a script, ran as garbage and
  every binary had the same md5. What is read, measured and run is the same file now, for the persona of whoever asks.
- **Root reads the memory of its other processes (S-041).** `process_vm_readv` on another process always answered `EPERM`.
- **`python3`, `apt` and `apk` say what they are (S-039).** `/proc/self/exe` and `/proc/self/maps` answered `/bin/busybox` for every
  program orch launches on its own.
- **An empty path names nothing, and `fchdir` changes directory (S-040).** `stat("")` answered for the current
  directory, which broke `pip install`; `fchdir` said it had worked and did nothing. The differential probe compares both with Linux.
- **A heavy box gets 128 MiB again (S-042).** Since October the memory was handed out in equal blocks of 64 MiB, so CPython, `apt` and
  `apk` got that much and `pip install` of a package with dependencies died with `MemoryError`. Three blocks go out in pairs now;
  the sixteen ordinary boxes keep theirs.
- **The operator can end a box by hand (S-020).** `kill <pid>` in sotShell said it was not implemented and returned success.
- **sotHyper: the guest's CD-ROM says why a read failed, and four more (S-043).** REQUEST SENSE cleared the reason before answering; three
  commands sent more than the allocation length; an odd byte count shifted the data; a read of 4 GiB or more wrapped; and the disk
  client compared its bound as a sum. `just test-vmm-ide-unit` and `just test-vmm-blk-unit`, ten mutants.
- **The SSH client's fingerprint has its own activity number (S-023).** It went out as Base Event 1, which is the typed line, so the
  export broke its own contract on every SSH session.
- **With egress off, the decoy no longer reaches the host's own loopback.** On QEMU's user network 10.0.2.2 is the host's
  127.0.0.1, and with `opt/sotos/egress=off` a `wget` from an SSH session read a service listening there. Now nothing goes out to a
  neighbour of the wire except ping, which QEMU answers. The caller sees an ordinary network: the gateway, the resolver and the box
  itself refuse the connection, any other address of 10.0.2.0/24 has no route. The attempt is now on the trace; it was not. `guarded` and `on` are
  unchanged: there the host's loopback is still reachable, and `[net] restrict = true` is what closes it. `just gate-egress-wire`
  sees the SYN leave with the previous image.
- **With egress off, port 53 no longer reaches the wire.** With `opt/sotos/egress=off`, announced at boot as «no real wire», an SSH
  session could still send data out through port 53: queries to any address and to the `resolv.conf` server, malformed datagrams, TCP,
  hand-made raw packets. Whether something may leave is now asked in one place (`lucas_egress_may_leave`, `src/lucas/egress_policy.c`)
  by `connect`, `sendto` and raw sockets. `off`: nothing. `guarded`: port 53 only to the two resolvers sotOs itself uses, 1.1.1.1 and
  10.0.2.3; before, to any address. `on` is unchanged. What is held back is still counted by anomaly and seen by sotGuard. The caller
  sees what it saw before: no answer. `just gate-egress-wire` judges by QEMU's packet capture, not by the log, which is what said that
  nothing left; `just test-egress-policy-unit` has four mutants.
- **A persona's machine name is held to 64 bytes, and `uname` no longer copies past its field (S-012).** The persona reader takes
  a `hostname` of up to 95 bytes, `persona_validate` only asked that it not be empty, and `uname` copied it with `strcpy` into
  `utsname.nodename`, which is 65: a name of 65 to 95 bytes wrote up to 31 bytes past the field. They fell on the next field of
  the same structure, which is filled afterwards, so nothing outside the structure was written: `uname -n` would have answered
  the first 65 bytes of the name run together with the kernel release. No persona in the tree has such a name and the designed
  persona is refused above 23 characters, so it took a new `.toml` to get there; read, never provoked in the image. `persona_validate` now refuses such a name with its own verdict, on both ways a persona comes in (the catalog and
  fw_cfg), and `uname` fills its variable fields through a copy that stops at 64 (`include/lucas/uts_field.h`; the session's
  kernel version, which may be 79 bytes long, goes through it too -- the longest in the catalog is 61). `just
  test-persona-invariants-unit`, new and with two mutants, also puts `tests/persona_build.sh` in `just test`, where it was not.
- **sotOs builds without compiler warnings of its own, and two of the warnings were defects (S-001).** Recompiling the 317 units of
  the tree gave 35 warnings; `just build` now gives the two deliberate `#warning`s about committed defaults and nothing else.
  `sotfs_free_inode` cleared its slot outside the guard that checks the id (a line had been added between an unbraced `if` and its
  statement): an id that names no inode zeroed 72 bytes in front of the graph. No caller passes one today; the new
  `just test-sotfs-free-inode-unit` and its mutant keep it that way. `renameat2(RENAME_EXCHANGE)` cut its temporary name with a
  path of 245 bytes or more, and at 255 the temporary was the new path itself; such a path is now refused with `ENAMETOOLONG`
  (read, not run: no test reaches `renameat2`). Of the other twelve truncation warnings, six buffers that could really be cut
  were sized for their worst case (a seeded document's path, the persona's `/etc/passwd` line, `/proc/sys/kernel/hostname` for a
  name over 24 bytes, two error lines, the designed persona's state); the rest were restated so that nothing can be cut. No
  warning was silenced with a pragma.
- **sotHyper · a stage that judges a time says SKIP, not FAIL, when the host was busy with other work.** What the VM module hides
  is what an exit costs while the core runs as it did when the module took its minimums; with other work on the host the same exit
  costs more ticks, and three Linux-guest stages failed for it (a traced instruction: 1427..2577 ticks on a quiet host, 3097..10668
  with five to seven CPUs' worth of someone else's work). Each timed boot in `qemu_test.sh` now measures the work the host did
  meanwhile that was not its own; over its line on a quiet host is still a FAIL, over its line on a busy one is a SKIP, which is
  not an OK. With a broken module in the correct kernel's place: three SKIPs on a busy host, three FAILs when told to judge
  anyway. `just test-vmm-console` held the guest's clock to ten seconds behind the host, flat; the bound is now what that run
  itself took to bring the guest up, and a clock a minute off either way is still caught. Not yet run on a quiet host.
- **sothostd · the fleet's memory-guard test no longer reads the host's free memory.** It read the real `MemAvailable` and left
  120 MiB of slack, so any other load that moved the host's memory between that reading and the launches failed it (reproduced: 16
  runs of 20 with a process taking and releasing 600 MiB). The daemon now reads available memory from the file `[fleet] meminfo`
  names (`/proc/meminfo` by default; the daemon's, injected into every instance like the margin, so a template cannot change it),
  and the test supplies a fixed one. Same load: 20 runs of 20. Two new mutants in the fleet set.
- **sotKernel · the scheduler's boot test no longer measures one wait with two clocks.** Its spinner spun 100M ticks of the TSC
  while its sleeper counted 20 ticks of the timer, and the test asserted that the sleeper woke first. A host that held the virtual
  CPU for a dozen milliseconds let the TSC run out before the timer ticks came: `kassert failed: pc < pa` with the scheduler in
  order, seen once in a gate run. Reproduced: with QEMU and six busy loops on one core the old test fails 12 boots of 12 under KVM
  and 6 of 6 under TCG. The spinner now waits for a mark the sleeper leaves in the memory they share; the TSC is only a cap of about
  a second. Same contention, new test: 200 boots of 200. Three stages in `just test-sotkernel-boot`: a sleeper woken late is still
  caught (`MUT_SLEEP_WAKES_LATE`), a hole made in the timer on purpose does not fail the test (`SELFTEST_SCHED_HOLE`), and the old
  spin fails under that same hole (`MUT_SPIN_BY_TSC`). Test code only, plus the four lines of the mutant in `sched.c`.
- **sotHyper · on Intel an interrupt whose delivery was cut in two is no longer lost.** When an exit comes while the processor is
  delivering an event to the guest (its push to the stack hit a page the monitor watches), the processor says so in the IDT-vectoring
  information; the VMX module never read it, so the event was dropped, and the monitor had already counted it as taken. Reproduced
  first: a ring-0 guest with its stack on a watched page never got its timer interrupt. The module now puts the event back for the
  next entry, as the SVM module always did. A stage and a mutant in `just test-sotkernel-boot`. Not tested: a guest's own exception,
  an `INT n` or an NMI cut the same way; the AMD stage is written and never run.
- **sotHyper · the clock-anchor mutant's stage no longer hangs on one boot.** `MUT_VM_NO_TSC_ANCHOR` measured under the stage's
  line one boot in ten (30 boots: 1628..5222 against a line of 2000; the correct kernel 337..1227), so one gate run in ten ended
  with a FAIL that was not the change's. The mutant is now booted up to three times and one boot over the line is enough; the
  correct kernel's stage is one boot, as before. Put in the mutant's place, the correct kernel is still "not caught".
- **sotHyper · the self-test says when its own measurement of the hidden exit cost cannot be judged.** The stage failed about one run
  in eight with a figure some 550 ticks high. Measured: the same exit costs another number of TSC ticks when the core's clock steps
  down, and it does for a millisecond or a few even on a quiet machine (4.8 to 4.6 GHz: 530 ticks of a 12 200-tick nested exit). The
  last phase now alternates hidden samples with calibration samples, the calibration's two halves are compared, and the kernel says
  "it held" only when all of it agrees to 100 ticks; the stage judges only such a boot. 180 boots, a third of them quiet and the
  rest under twelve busy loops: no figure over the line in a boot the kernel called good, all 30 over the line in boots it marked.
  Two stages and a mutant in `just test-sotkernel-boot`. The module proper subtracts stored minimums and a guest does see the
  difference on a loaded host (a traced instruction: 1427..2577 ticks quiet, 2752..428 469 loaded): not fixed here, proposed as
  H-036. The AMD side is written and compiled, never run.
- **sotKernel · an NMI no longer ends the thread that happened to be running.** From ring 3 the dispatcher treated vector 2 as that
  thread's fault: the thread ended (or its fault handler got a message) and the boot went on to report itself good; measured three
  times out of three. An NMI is the machine's, so the kernel now stops on it with a diagnostic, the same from either ring, before it
  asks for the big lock (`docs/decisions/0010-nmi-policy.md`, proposed, not yet signed). Three stages in `just test-sotkernel-boot`.
- **sotHyper · with SeaBIOS the FADT named neither its DSDT nor its FACS; now it does, and two stages boot a firmware.** The loader
  script reached those two tables through two slots in the tail of the blob, which only OVMF makes anything of. It now patches the
  FADT's own two fields, before the FADT's checksum, as QEMU's script does: one script for both firmwares. Seen failing first: a
  test build of the monitor (`VMM_TEST_ACPI`) reads the tables the way an OS does once the firmware has nothing to boot. New in
  `just test-sotkernel-boot`: SeaBIOS and OVMF, each with no disk, each with a mutant (`SKIP` without the firmware image); the host
  test (`just test-vmm-acpi-unit`) has two more mutants. Windows has not been booted with the new script: that run is manual.
- **sotHyper · on Intel a guest can no longer set a CR4 bit of a feature CPUID hides from it.** Only VMXE was refused; a ring-0
  guest set UMIP, OSXSAVE and PKE (measured, nested). The CR4 mask is now everything a processor with the guest's CPUID would refuse,
  worked out from `vm_cpuid()` itself (`vm_cr4_allowed`), and setting such a bit is `#GP`. Table in `sotkernel/docs/vm-exits.md`.
  A stage and a mutant in `just test-sotkernel-boot`. On AMD nothing changed: it needs every CR4 write intercepted and carried out by
  hand, which is H-032 and waits for a machine. Windows has not been booted with the new mask.
- **sotHyper · channel 2 of the monitor's PIT is read two bytes at a time, latches, and stops with its gate.** It gave the low byte
  to every read, took the latch command for a mode (and lost its count), and counted with the gate down; its arithmetic left 64 bits
  an hour or two after the count was written. `just test-vmm-pit2-unit` (four mutants). No guest here reads that counter: Linux on
  Intel takes its TSC frequency from CPUID, checked by booting it before and after. On AMD it would, and that has not run.
- **sotHyper · the monitor's AHCI controller has a host test with hostile addresses, and it found two things.** `just test-vmm-ahci-unit`
  (in `just test`): a driver's sequence on both ports, the end of the disk, every address the guest hands over outside the RAM, across its
  end or at 2^64, then 60000 random commands; four mutants. Fixed with it: `READ LOG EXT` of several pages wrote them all over the first
  and counted them all; a command whose list or table was not in the RAM vanished, and now the port reports a host bus fatal error and
  stops. No access outside the RAM or the disks was found. No operating system has exercised the new error path.
- **sotHyper · two things the Intel module got right only because of the machine it ran on.** A run whose deadline had already passed
  is now refused before the entry with or without the preemption timer (it was checked only with it), and a call from a CPU other than
  the one that did VMXON comes back `-SOT_EBUSY` instead of faulting in ring 0 (no thread changes CPU today). The unreachable WBINVD
  case is gone, and `abi.h` describes what `qual` means on each vendor for `SOT_VMEXIT_ERROR` (comment only). Five more stages.
- **sotHyper · on Intel, an NMI that arrived while a guest ran was delivered to the guest.** NMI exiting is now requested: the run ends,
  the guest is not moved, and the kernel calls its own handler. That handler is a panic for an NMI in ring 0, so the host now stops
  where the guest used to receive the machine's NMI: the same as an NMI while the kernel itself runs, and as the AMD path. Three more
  stages in `just test-sotkernel-boot` (`tools/guest_nmi_test.sh` sends the NMI from QEMU's monitor), two of them mutants. Nested only.
- **sotHyper · on Intel, INVEPT, INVVPID and a write of CR4.VMXE ended the guest.** They now give it what a processor without VMX gives:
  `#UD`, `#UD` and `#GP`. A hardware task switch still ends the guest, by decision (`sotkernel/docs/vm-exits.md`), and the kernel now
  says so. Four more stages in `just test-sotkernel-boot`, two of them mutants. Nested only.
- **sotHyper · on Intel, MONITOR and MWAIT ran in the guest although CPUID says they are not there.** The two exits are now requested,
  and the handlers that inject `#UD` are reached. The stage's guest is new: `sotkernel/guest/ring0.S`, 4 KiB of ring 0 that the monitor
  starts at the reset vector (`tools/build_ring0.sh`), for what a Linux process cannot ask. Nested only; not run on real hardware.
- **sotHyper · the monitor's PIT channel 0 read back only its low byte.** A two-byte read now gives low then high, the latch command
  (control word with access 0) latches instead of reprogramming the channel, and a deadline nobody polled reads as zero instead of a
  difference that wrapped. `just test-vmm-pic-pit`, three more mutants. Channel 2 has the same defect and is left for its own item.
- **sotHyper · nobody computed the RSDP's checksum on the firmware path.** The table-loader script patched the RSDP's RSDT pointer and
  recomputed the sums of the RSDT and the FADT, not the RSDP's own, whose byte had been zeroed. One more `ADD_CHECKSUM`. Found by the
  first host test of the ACPI tables (`just test-vmm-acpi-unit`), which checks what an OS checks before it trusts a table and runs the
  loader script with SeaBIOS's and OVMF's arithmetic. No real firmware was booted with the new script; OVMF writes its own RSDP.
- **sotHyper · the monitor accepted guest ranges whose sum wraps.** `gpa_ptr`, which every device model uses to turn a guest address
  into a pointer, compared `gpa + n` against the RAM size; an address within `n` of 2^64 passed and gave a pointer below the guest's
  RAM. The writable fw_cfg file had the same mistake in 32 bits (`position + length`), and the first heartbeat dumped memory through an
  unchecked pointer read from the guest. The check now lives in `sotkernel/root/vmm_gpa.h` and forms no sum of two guest numbers.
  Host-tested with the monitor's own code (`just test-vmm-gpa-unit`, `just test-vmm-fwcfg-unit`); no real guest was built to try it,
  so whether it was exploitable or only a way for a guest to stop its own monitor is not known.
- **procd · `SPAWN` recorded the caller's slot as the child's parent.** It records the caller's pid, as `FORK` and `CLONE` do and as
  `WAIT` expects; the two numbers differ once a slot is reused, and then a parent could not reap a spawned child. No caller passes a
  non-zero slot today. Host-tested (`just test-procd-spawn-unit`).
- **sotHyper · a guest can power itself off.** The DSDT now declares `\_S5`, and a write to PM1a_CNT with SLP_EN and that sleep type
  ends the guest. Windows stopped at a black screen on shutdown because it had no `\_S5` to evaluate. Host-tested
  (`just test-vmm-pm-unit`); not yet tried with Windows itself.
- **sotKernel · `SYS_SLEEP` with a count that would wrap.** The deadline saturates instead of wrapping to one already past.
- **sotKernel · boot on a machine with more than 4 GiB of RAM (GRUB path).** The boot heap was taken from the largest free range, which
  there lies above 4 GiB, beyond the boot map: a page fault on the first allocation, a black screen on the real machine. The heap is
  now chosen below 4 GiB. Found by booting the guest ISO on real hardware; the UEFI rehearsal used 2 GiB and could not see it.
- **sotHyper · a guest could read the monitor's memory through the local APIC window.** `lapic_read` indexed a 0x400-byte
  register array with any offset of the 4 KiB page, so a read at `0xFEE00400`..`0xFEE00FFC` returned what follows the array in
  the VMM. It reads zero now. `just test-vmm-apic-unit` (880 checks on priority, TPR, the timer, edge and level pins; the
  unbounded read is its mutant) is the first host test of the device model.
- **virtio-blk · a request that was slow because the guest was stopped left no line.** The wait loop sampled the clock only
  every 4096 turns; a request already complete when the guest resumed left the loop unsampled. The time is now read on the way
  out too. Found with `tools/blk-wait-repro.py` (`just blk-wait-repro`), which provokes a slow device and a stopped guest and
  checks the driver's line tells them apart: 24 of 24 and 11 of 11 (`docs/evidence/blk-wait-2026-12-19.md`). M-BLK stays open.
- **Timers never fired for half the boxes.** A stale fallback `#define SOTBOX_MAX_SLOTS 8` sat above the include of the real
  header (16) in `src/lucas/signals.c`, so `lucas_timers_tick` walked 8 of the 16 slots: `alarm()`, `setitimer()` and the
  CPU-time timers did nothing for a process in slots 8..15. The eight fallback copies are gone.
- `just demo-ssh` (standalone) could never become ready: its evidence tool waited for the line `busybox sh -i` that orch no
  longer prints (`busybox ash -i` / `glibc bash -i`). The host test pinned the old text; it now builds the line from orch's
  format string.

Phases referenced below:

- **L<N>** · killer-feature milestones (L1-L10 minimal-viable today;
  L11-L16 planned · see `docs/HORIZON.md`).
- **A1-A3** · architecture clusters · pool, sentinel, sentinel-sibling.
- **C1-C5** · spec / docs / smoke refresh clusters.
- **α-ω (Greek)** · sub-system sub-milestones · `sotFS-α..θ`, `sotNet-α..ε`,
  `obsd-α..δ`, `cap_ext-v1..v3`, etc.

---

> **v1.0-rc1 freeze point.** The entries from v0.84.0 through v0.99.0
> represent the feature-complete state of the four pillars. Open items
> (TLS 1.3 ε2–ε4, true-24h KVM-CI validation) are listed under
> **Unreleased / Planned**.

---

## [Unreleased / Planned]

### Pozo ε (TLS 1.3) — COMPLETE
- ε1 X25519 (v0.99 #271) · ε2 P-256/P-384 (v1.1.0 #274) · ε3 0x1302+0x1303 cipher
  suites (v1.2.0 #276) · **ε4 JA3S/JA4S byte-exact fingerprint (v1.3.0 #277)** —
  Pillar 1's last pozo is closed: the hand-rolled TLS 1.3 server is byte-exact with
  nginx across version, the full suite set, all three groups, **and** its
  JA3S/JA4S ServerHello fingerprint.

### Validation / infra
- **The literal 24h-on-KVM run** — the v1.5 endurance harness is now built and
  smoke-validated (see `[v1.5.0-24h-real-KVM]` below); what remains is the operator
  executing the literal 24h run on a KVM box and wiring it into a **self-hosted
  KVM-capable CI runner** (`/dev/kvm`; GitHub-hosted runners do not provide it). The
  v1.5 tag (`v1.5.0-24h-real-KVM`) is deliberately deferred until that run produces
  its evidence bundle.
- **Single-process 24h uptime** — the v1.5 run is a relaunch loop; a single
  24h-uptime QEMU process would need an unbounded in-guest soak loop (a guest change).

### Deferred code minors
- TLS 1.3 vestigial `rx_app` field cleanup; version-cache single-connection
  concurrency bound (documented). Carried through ε; to be addressed in a future cycle.

---

## [v1.5.0-24h-real-KVM] — 2026-06-08 · PR #281 · OPENED (harness)

> **Naming caveat.** The tag `v1.5.0-24h-real-KVM` EXISTS and resolves to
> `e7667b5`, so the "not yet tagged" that used to close this heading was wrong.
> More importantly the tag name over-reads its own evidence: the retained bundle
> under `docs/evidence/v1.5-endurance-1h-862fb2af/` records
> `elapsed_s: 3614` against `duration_target_s: 3600` — **one hour**, not
> twenty-four. The harness targets 24h (`DURATION=86400`); what has actually been
> run and archived is a 1h proxy. Cite it as such.

**The literal-24h endurance milestone, OPENED.** What the v1.0/v1.4 certs deferred
to here: a host-supervised run that sustains the deception host under continuous
spawn/reap churn for a wall-clock day on real KVM and **archives an auditable
evidence bundle**. **No new guest features** — pure host-side orchestration plus the
build fixes it uncovered. The harness is built and **smoke-validated**; the literal
24h run is the operator's next step (and fills the verdict / earns the tag).

- **`scripts/v1.5-endurance-run.sh` (`just v15-endurance`)** — a **relaunch loop**
  over a `DURATION` (default 86400 = 24h) wall-clock window; each boot = a full cold
  boot + the 300-spawn soak. Builds the image **soak-first** (temp-edits
  `demo_commands[]` then reverts — mirrors `tools/bbsh-gate.sh`) so the soak runs
  deterministically every boot, and force-cleans the `DeclareRootserver` CPIO bundle
  (which does not track the child binary's mtime) so the edit lands.
- **Evidence bundle** under `evidence/` (gitignored): `build-manifest.json` (sha256 of
  the exact booted kernel/rootserver/sotfs.img + git/toolchain provenance),
  `serial/boot-*.log.gz`, `counters.csv` (the `[stats]` memory/cslot timeseries),
  `restarts.csv`, `faults.txt`, `summary.json`, `REPORT.md`.
- **Verdict logic** — PASS iff 0 abnormal faults (the v1.4 composite scan) + ≥90% of
  completed boots pass the `soak.sh` zero-leak slope gate + the final boot completed.
  Refuses without a writable `/dev/kvm`; only ever kills its **own** qemu PID.
- **`fix(sotshell)`** — removed a stray `"bbsh"` GATE-TEMP from `demo_commands[]`
  accidentally committed in v1.0-rc1 (`949330e`). Headless it launched an interactive
  `busybox sh -i` and left the auto-demo **captive**, so soak/validate/doom/tcc
  silently never ran headless since 2026-06-05 — the real cause of v1.4's "soak
  env-flaky" WARN. (`tools/bbsh-gate.sh` still inserts+reverts its own copy.)
- **Docs** — `docs/v1.5-endurance-cert.md` (methodology + harness cert),
  `-exec-summary.md` (leadership 1-pager), `-smoke-report.md`. Honest framing
  throughout (OPENED not run-to-24h; relaunch-loop not single-process-uptime;
  build-hash = provenance, not reproducible-build) — hardened after a 3-lens
  adversarial review (no shell bugs survived; 4 present-tense "we ran 24h" over-claims
  found + fixed).
- **Smoke (real KVM, 180 s):** 25 boots, 7 500 survivors, **faults = 0**, `root_pages`
  **flat at 14** across 325 samples (zero-leak confirmed live), drift-gate **25/25**.
  At ~7 s/boot → a 24h run is on the order of ~12 k boots / ~3.6 M spawn-reap cycles
  (host-dependent). Confirms the historical "≈7.3 frames/spawn residual" is stale —
  `v0.86.0-zero-leak` holds, measured drift = 0.

---

## [v1.4.0-labyrinth-validation] — 2026-06-08 · PR #280

**The adversarial validation campaign — pivot from features to proving the deception
host DECEIVES / CONTAINS / ENDURES under sustained attack.** PASS (scaled proxy).
Five gates, each checked against an independent ground truth, orchestrated over one
clean image by `scripts/labyrinth-validate.sh`.

- **deception-recon** (DECEIVES) — attacker SSH recon with **zero `ENOSYS` tell**
  (`abi`/`ssh-shell-fidelity`/`ssh-busybox`/`python` gates).
- **escape-deny** (CONTAINS · the genuinely-new gate, `tools/escape-deny-gate.sh`) —
  `..` traversal, symlink escape, `/proc/self/fd`, sensitive-zone write, persistence
  write — all contained with *plausible* hardened-host errors (`EACCES`/`ELOOP`/…,
  never an `ENOSYS` tell), no real secret leaks, no abnormal fault.
- **tls-matrix** (DECEIVES) — TLS 1.2 + 1.3 across suites/groups/HRR/fragmentation +
  **JA3S/JA4S == nginx** (consolidates the pozo-ε work).
- **interactive-workload** (ENDURES) — DOOM / SDL2 / GTK3 render real frames.
- **lifetime-soak** (ENDURES) — spawn/despawn/futex churn with the arena counters:
  no drift, no abnormal fault.
- **Composite invariant** — across every gate's serial log, the abnormal-fault scan
  is 0 (excludes the normal-constant `VMFault` / `UnknownSyscall` classes).
- **Docs** — `docs/labyrinth-validation-cert.md` + `-exec-summary.md`. Honest scope:
  a single-session **scaled proxy** that measures + extrapolates; the literal
  24h-on-KVM run is the separate `v1.5` milestone (above).

---

## [v2.4.0-compat-host] — 2026-06-08 · PR #279 (super-PR · `e82e574`)

**The compatibility-host arc — run real, unmodified software with no special-casing.**
Where v1 is the deception-host, v2 is "hosts real software without special cases" —
and compatibility is deception's *multiplier* (the more real software runs, the more
believable the maze). Shipped as a stacked arc squashed to one commit; the
intermediate milestone tags **v2.1–v2.3 were folded into this super-PR** (M1–M5
below), so the line jumps `v2.0 → v2.4` on `main`.

- **The arc (M1→M5):** real-VFS sysroot → real `libwayland` (M1/M2) →
  **SDL2 software-render over `wl_shm`** (M3) → `wl_shm` pool-lifetime correctness
  (M4) → **Doom over the real Wayland compositor** (M5) → **GTK3 renders over real
  Wayland** (an unmodified Alpine GTK3 app draws a Cairo window over `wl_shm`, no EGL,
  after clearing 9 ABI/loader walls).
- **Reusable lucas/kernel fixes** (benefit *all* guests, not just GTK): futex-wake
  register-restore, the statfs-ABI 8-byte overflow, read-only `MAP_SHARED` accepted
  as private, the heavy arena (>16 MB ELFs), and the dynamic-loader cap bumps.
- **Adversarial review (3 lenses):** a HIGH fork-alias-handle-double-free was fixed
  (owner-only release) and an mmap-`EINVAL` was fixed; verified-OK that `MAP_SHARED`-RO
  stays private and `wl_data_device_manager` leaks nothing.
- **Cert** `docs/v2-compat-host-cert.md`; gate `just run-gtk` / `tools/gtk-gate.sh`
  **PASS 11/11**. Documented follow-ups: GTK fidelity (gdk-pixbuf PNG loader →
  symbolic-SVG/librsvg → theme CSS), Wine (X11, the swamp), EGL/mesa (deferred).

---

## [v2.0.0-terminology-foundation] — 2026-06-07 · `983a42a`

**Codebase-wide metaphor → neutral-runtime rename.** A **pure rename** — no logic,
control flow, or behavior changed, and the **numeric ABI is identical** (IPC opcode
values, endpoint badges, WAL on-disk kind tags keep their values; only C identifiers,
file/dir names, log tags and CLI verbs changed). This is the foundation the v2
compat-host line built on.

- **Mapping:** `phantom → synth` · `honey → canary` · `sentinel → anomaly` ·
  `ghost → silenced` (Tier 1) · `shadow → isolated` (Tier 2) ·
  `ricci → graph_curvature` · `persona → response_profile` · `fake → synthetic` ·
  `plant → install` · `doomed → marked_for_teardown` · `freeze → quarantine`.
- **Deliberately preserved** (so they are not "fixed" as leftovers): the `LucAs`
  eponym; the `sotos-phantom` TLS cert CN (tied to the committed DER + JA3S/JA4S
  fingerprint); attacker-visible tells (`/honey-*` paths, `$…$honeyroot$…` shadow
  salts, `backdoor.service`); honeypot/deception product terms + threat classes; and
  the C sentinel-*value* idiom. Full old→new reference in **`docs/terminology.md`**.
- Build green from a clean image, host unit tests pass, fixture `.bin`s regenerated.

---

## [v1.3.0-tls13-e4-fingerprint] — 2026-06-05 · PR #277

**ε4 — TLS 1.3 JA3S/JA4S byte-exact fingerprint. Pozo ε COMPLETE.** A scanner
fingerprinting the honeypot over TLS 1.3 now sees **nginx** — the ServerHello's
JA3S and JA4S are byte-identical to real `nginx:alpine` (nginx/1.31.1), captured
off the wire and cross-checked against a live nginx reference.

- **The finding:** the 1.3 ServerHello extension *layout* was already byte-exact
  (`[supported_versions 0x002b, key_share 0x0033]`); the only fingerprint
  divergence was the **cipher-suite selection policy**. ε3 shipped
  *server-preference* (`0x1302 > 0x1303 > 0x1301`), but real default nginx
  (`ssl_prefer_server_ciphers off`) **honors the client's offered order** — confirmed
  empirically on OpenSSL 3.5.5. Server-preference was a deception leak (a client
  offering `0x1301`-first got `0x1302` from sotOs but `0x1301` from real nginx).
- **The fix:** `select_suite` now returns the client's **first-offered** served
  suite (the parser records it in wire order). This is the only C change — pure
  TLS-1.3 logic; the serializers/key-schedule are untouched. It also makes 1.3
  consistent with the shipped 1.2 JA3S (`1af33e16` == nginx, also default config).
- **Harness:** `tools/ja3s.py` gains a `ja4s()` server fingerprint (JA4S uses the
  negotiated version `13` + wire-order, no-sort, no-GREASE-strip ext hash; JA3S uses
  legacy `771`); `tools/test_ja3s.py` pins the 1.3 JA3S+JA4S goldens; a host C unit
  pins the ServerHello/HRR extension byte layout.
- **Gates (honest, capture-don't-guess):** the live `tls13-gate` adds a fingerprint
  leg that parses sotOs's **QEMU filter-dump pcap** (real wire, never self-asserted)
  for the discriminating `0x1301`-first client and asserts JA3S `f4febc55…` / JA4S
  `t130200_1301_a56c5b993250`; the cross-order probe (`0x1302` last → server picks
  `0x1301`) proves client-order on the wire. `tools/tls13-ja3s-compare.sh` spins
  real `nginx:alpine` in a netns and asserts **sotOs == nginx** field-for-field.
- ε3's `tls13-gate` probe-1/probe-8 assertions (which encoded the old server-pref)
  were rewritten to assert client-order. `just v1-rc1` regression zero-delta
  (the `select_suite` change is pure net-phantom TLS logic; fork/arena lifetime +
  zero-leak invariants untouched).

Per-suite targets (JA3S md5 / JA4S), captured off the wire == nginx == pinned:
`0x1301` `f4febc55ea12b31ae17cfb7e614afda8` / `t130200_1301_a56c5b993250` ·
`0x1302` `15af977ce25de452b96affa2addb1036` / `t130200_1302_a56c5b993250` ·
`0x1303` `475c9302dc42b2751db9edcac3b74891` / `t130200_1303_a56c5b993250`.

---

## [v1.2.0-tls13-e3-suites] — 2026-06-05 · PR #276

**ε3 — TLS 1.3 cipher-suite agility: `0x1302` AES-256-GCM-SHA384 + `0x1303`
ChaCha20-Poly1305-SHA256.** The hand-rolled TLS 1.3 server now serves the full
nginx suite set. A real `openssl s_client -tls1_3 -ciphersuites
TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256` completes the handshake and
receives the nginx persona (Finished verified → schedule + record correct on the
wire). Server preference is `0x1302 > 0x1303 > 0x1301` (mirrors OpenSSL's TLS-1.3
default that nginx defers to); the policy is enforced regardless of client order.

- **Suite descriptor object** (`tls13_suite_t`: id, hash vtable, hash_len, AEAD kind,
  key_len, iv_len, tag_len, finished_len, sigalg) referenced once per session
  (`s->suite`). Every prior hardcoded SHA-256 / 32-byte / AES-128 / `0x1301`
  assumption became suite-parameterized — the state machine signatures
  (`tls13_key_schedule_*`, `tls13_inbound_feed`) are unchanged (no over-refactor).
- **`0x1302` is the structural one** — SHA-384 transcript + HKDF + 48-byte secrets +
  48-byte Finished + SHA-384 HRR synthetic-hash + a **RSA-PSS-SHA384** CertVerify
  (sigalg `0x0805`, 146-byte blob, MGF1-SHA384, salt=48) dispatched off the sig-alg,
  + AES-256-GCM record (the GCM path shared with AES-128 via a variable key length).
- **`0x1303`** keeps SHA-256 — an AEAD-only drop-in: ChaCha20-Poly1305 record
  (`br_poly1305_ctmul_run` over `br_chacha20_ct_run`) with a **constant-time tag
  compare** (never `memcmp`).
- **Oracle-gated TDD, every crypto layer vs an independent ground truth:** SHA-384
  key schedule → re-derived RFC 8446 §7.1 ladder + **RFC 4231** HMAC-SHA384 KAT;
  AES-256-GCM → Python `AESGCM` + **NIST CAVP GCM-256** KAT; ChaCha20-Poly1305 →
  **RFC 7539 §2.8.2** canonical vector (pinned to the bare primitive) + Python
  `ChaCha20Poly1305`; PSS-SHA384 → independent Python `cryptography` PSS verify.
- **Suite selection + adversarial:** server-preference `select_suite`; RFC 8446
  §4.1.4 — a CH2 (post-HRR) that changes the suite is rejected. Host coverage for
  empty / duplicate / GREASE-only cipher lists, supported-suite + unsupported-group,
  record tamper (each AEAD), transcript mismatch, fragmented ClientHello.
- Gates: `tls13-gate` (8 live probes: ε1/ε2 regression + 0x1302 + 0x1303 +
  cross-order preference, nginx body each) · `test-tls13-unit` (all oracle-matched) ·
  `just v1-rc1` regression zero-delta (0 faults, soak 300/300, `free_arenas=8/8`,
  `root_pages=42` steady — the v1.0 fork/arena lifetime + zero-leak invariants hold;
  the only shared-stack change, `TCP_CONN_MAX` 8→16, is a static-capacity bump).

---

## [v1.1.0-tls13-e2-groups] — 2026-06-05 · PR #274

**ε2 — TLS 1.3 P-256 + P-384 ECDHE key-share groups.** Adds secp256r1 (0x0017) +
secp384r1 (0x0018) alongside ε1's X25519. A real `openssl s_client -tls1_3
-groups P-256` / `-groups P-384` completes the hand-rolled handshake + receives the
nginx persona (Finished verified → the ECDHE shared secret is correct on the wire).
Cipher suite (0x1301) + transcript hash (SHA-256) unchanged — only the ECDHE group.

- Group-dispatched `derive_ecdhe` on BearSSL `br_ec_prime_i31` (curves 23/24).
  **The crypto trap:** for prime curves the ECDHE secret is ONLY the X-coordinate
  (`xoff`); for X25519 it's the full `mul()` output. Validated byte-for-byte against
  an independent Python ECDH oracle (cross-checked vs a from-scratch raw-modular
  impl); the test proven real by falsification (off-by-one → 2 fails, full-point →
  8 fails). `br_ec_keygen` for in-range prime scalars.
- `tls13_sess_t` widened (`srv_eph_*[48/97]` + lengths + `selected_group`); ε1
  X25519 path **byte-identical** (pure-refactor gate). Keysched HKDF-Extract uses
  the variable IKM length (32 X25519/P-256, 48 P-384).
- Group selection **honors the client's sent key_share** (one-shot, no gratuitous
  HRR); RFC 8446 §4.2.8 enforced (a key_share group must be in `supported_groups`)
  + §4.1.4 HRR CH2 group-match. Found + fixed by the ε2 adversarial pass (regression
  test Case C). The v1.0 fork/arena lifetime invariant verified intact.
- Gates: `tls13-gate` (X25519 + 1.2 + P-256 + P-384 + P-256:X25519 live, nginx body
  each) · `test-tls13-unit` (oracle-matched `test_ecdhe`, `test_hrr` A/B/C) ·
  `just v1-rc1` regression PASS.

---

## [v1.0.0-deception-host] — 2026-06-05 · 🎯 v1.0

**sotOs v1.0 — the deception host.** Promotion of `v1.0.0-rc1` after the final
adversarial pass. No new features over rc1 — this is the milestone stamp.

- **Final adversarial pass (5-lens workflow + adversarial verification):** the
  sibling-bug hunt found **NO other instance** of the rc1 fork-lifetime class
  (clone threads suspend-before-revoke; fork DATA/STACK copied-not-shared;
  honey/wl_shm/bytepipe frames orch/root-owned; ordered-teardown
  double-destroy-guarded); **no security hole** (no remote-SSH→operator-truth-view
  path). One false-green hole in the validation runner was found + fixed (the
  composite fault scan now catches every *abnormal* LucAs FAULT class — UserException/
  NullFault/Timeout/cap-reached — while excluding the normal-constant VMFault/
  UnknownSyscall). 2 importants fixed; pre-existing minor leaks documented + deferred.
- **Authoritative `just v1-rc1` with the hardened runner: PASS** — composite scan
  clean across all gate logs.
- The defensible v1.0 claim (cert `docs/v1.0-release-cert.md`): sotOs can host a
  credible attacker session over SSH + TLS 1.2/1.3, run real workloads (CPython,
  DOOM/Chocolate-Doom/SDL2), present operator(truth)⇄attacker(honey) via F12, and
  hold containment + deception with no leaks and no known faults — gated, not asserted.
- **Next:** ε2 (P-256/P-384), ε3 (AES-256-GCM-SHA384 + ChaCha20-Poly1305), ε4
  (JA3S/JA4S) for the full nginx TLS set; true-24h-on-KVM-CI.

---

## [v1.0.0-rc1-deception-host] — 2026-06-05

**Release-candidate freeze of the deception host (v0.84 → v0.99).** No new
features — this candidate validates that the whole accumulated system composes
without degradation, and fixes the one regression the freeze exposed.

### Validation
- `scripts/v1.0-rc1-validate.sh` (`just v1-rc1`) — clean rebuild + the gate suite
  off one image + a composite "no fault anywhere" scan. **Verdict: PASS.**
- Cert: `docs/v1.0-release-cert.md`; compat matrix + known-limitations docs.
- Gates green: tls13 (1.3+1.2), abi (zero ENOSYS), python-honey, f12, bbsh,
  test-tls13-unit, test_ja3s.py (1.2 JA3S). doom + ssh-busybox are env-flaky soft
  WARNs (operator-KVM-verified).

### Fixed — fork-child arena-revoke lifetime (the freeze finding)
- A fork child's TEXT+RODATA frames were RO cap-copies of the **parent's**
  per-sotbox arena; a sharer could outlive the owner → `sotbox_destroy(owner)` →
  `arena revoked` pulled the frames → the still-runnable sharer ifetch-faulted at
  its ELF entry → 64-VMFault cap → `exited code=139` (×8 in the full-demo boot;
  baseline had 0). A **pre-existing race masked by the phantom DNS_PLANT flood**
  and unmasked by v0.98's (correct) flood-fix (bisect: v0.97 clean → v0.98 exposed).
- **Fix:** the `fork.c:486-490` contract is now an executable invariant — *no
  runnable TCB may retain an executable translation to frames of a revoked arena.*
  `sotbox_destroy(owner)` does an **ordered teardown** of dependent TEXT sharers
  (`text_owner_slot` → transitive root) before the arena revoke; a fault-loop
  classifier reaps a stale sharer fault immediately. Re-verified: `code=139` 8→0,
  fork-bomb still frozen, arenas steady 8/8 (no new leak).

---

## [v0.99.0-tls13-e1-core] — 2026-06-05 · PR #271

### TLS 1.3 ε1 — hand-rolled full interop on :443

- Hand-rolled TLS 1.3 server state machine on BearSSL primitives: suite `0x1301`
  (TLS_AES_128_GCM_SHA256) + X25519 key share, HKDF key schedule
  (RFC 8448-validated), AES-128-GCM record AEAD, RSA-PSS CertificateVerify
  (EMSA-PSS + MGF1, openssl-verified). HRR supported. A real
  `openssl s_client -tls1_3` completes the full handshake and receives the nginx
  persona body.
- TLS 1.2 dispatch preserved byte-exact: `supported_versions` peek routes 1.2-only
  clients to the existing `mine2g` engine (JA3S == nginx, unchanged).
- Gate: `tools/tls13-gate.sh`. 12 TDD tasks, every crypto layer
  independently oracle-validated before integration.

---

## [v0.98.0-f12-toggle] — 2026-06-05 · PR #270

### F12 operator/attacker console toggle

- F12 flips the interactive GTK window between the attacker honey shell (bbsh,
  Tier-2) and the operator console (truth view rendered to the framebuffer via
  `ORCH_OP_FB_PUTS`; keyboard via `ORCH_OP_GETKEY`). Two pre-existing bugs surfaced
  and fixed: phantom DNS_PLANT IPC flood from an unbadged shell EP (now badged
  `BADGE_SOTSHELL_OPERATOR`); SaveCaller fix so the perpetual terminal respawns
  correctly on exit.
- Gates: `tools/f12-gate.sh`, `tools/python-honey-gate.sh`, `tools/abi-gate.sh`
  all PASS.

---

## [v0.97.0-attacker-python] — 2026-06-05 · PR #269

### Real CPython in the honey shell (attacker-visible)

- An attacker who types `python` or `python3` in the bbsh honey shell gets a real
  CPython 3.12 interpreter, contained at Tier-2 (heavy arena, write-contained VFS
  honey, clean revoke after exit). Pattern mirrors the `doom` launcher: execve
  intercept in orch → spawn `python3.12-static` into a fresh heavy arena → stdout
  piped back → bbsh survives.
- Gate: `tools/python-honey-gate.sh` PASS 7/7.

---

## [v0.96.0-proc-recon] — 2026-06-05 · PR #267

### Richer /proc recon fidelity

- Added persona-consistent `/proc` entries used by attackers to detect rootkits /
  tampered kernels: `/proc/modules` (believable module list, no out-of-tree
  entries), `/proc/sys/kernel/tainted=0`, `yama/ptrace_scope=1` (consistent with
  `invisible=YES`), `/proc/swaps`, `/proc/diskstats`, `/proc/net/{route,dev,udp}`,
  `/proc/key-users`, and selected sysctl knobs (`ip_forward`, `swappiness`,
  `overcommit_memory`, `mmap_min_addr`).
- Gate: `tools/abi-gate.sh` PASS.

---

## [v0.95.0-linux-abi-harden] — 2026-06-04 · PR #266

### Linux ABI hardening — statx + regression gate

- Implemented `statx` (dominant `AT_FDCWD` path: VFS stat → `struct statx`
  translation, `STATX_BASIC_STATS`), removing the `strace`-visible `ENOSYS` tell
  forced by modern glibc/musl/CPython falling back to `fstatat`.
- Added `tools/abi-gate.sh`: headless QMP-keyboard regression gate covering Tier-1
  file mutations, Tier-3 capture handlers, Tier-4 `/proc` recon, and zero-ENOSYS
  for all 27+ implemented syscalls.

---

## [v0.94.0-python-heavy-arena] — 2026-06-05 · PR #265

### CPython 3.12 runs on sotOs — heavy arena

- CPython 3.12 (`python3.12-static`, ~24 MiB + 2.6 MiB stdlib) exhausted the
  regular per-box arena mid-init. Fix: a HEAVY arena that borrows cslots from
  orch's allocman on demand plus a 64 MiB on-demand untyped, both returned at
  revoke. `sotbox_spawn_into` routes ELFs > 16 MiB to the heavy arena; revoke
  frees all borrowed cslots + untyped cleanly. Operator `python "print(40+2)"` → `42`.
- Gate: `tools/python-honey-gate.sh`.

---

## [v0.93.0-linux-abi-deception] — 2026-06-04 · PR #264

### Linux-ABI deception — 4 tiers

- **Tier 1 (file mutations):** `mkdir`/`rmdir`/`rename`/`chmod`/`chown`/`symlink`/
  `link`/`truncate`/`utime*`/`faccessat` — real side effects in the sotfs rw layer,
  realistic errnos; zero ENOSYS for the file-mutation surface. Honey-shell applet
  list expanded (chmod, ln, mv, cp, rm, sed, awk, wget, nc, …).
- **Tier 2 (modern-binary compat):** `prctl`/`clone3`/`setres*id` stubs so modern
  static binaries (glibc, musl) initialise without ENOSYS.
- **Tier 3 (attacker capture):** dangerous syscalls intercepted and logged with
  `[abi-capture]` markers for forensic correlation.
- **Tier 4 (/proc fidelity):** persona-consistent `/proc/self/status`,
  `/proc/net/tcp`, and related entries. Validated by `tools/abi-shell-probe.py`.

---

## [v0.92.0-chocolate-doom] — 2026-06-04 · PR #262

### Chocolate Doom 3.1.1 interactive on sotOs

- Full Chocolate Doom (real static-musl SDL2) boots and is playable live in the
  virtio-gpu window with the real keyboard. Four latent OS bugs fixed: (1)
  binstore/sysroot region overlap (layout 32→36 MiB binstore, 60→64 MiB sysroot +
  hard overflow check); (2) arena resource exhaustion (floor 23→25 bits / 32 MiB,
  cslots 4096→8192); (3) child-thread register writeback (fault loop resolves
  faulting TCB by SP-matching); (4) `clone()` tls/child_tid ABI argument order
  corrected.
- Keyboard wired into Chocolate via `/dev/doomkbd` (orch fills from the
  virtio-keyboard; `patches/chocolate-doom/0001-sotos-i_video.patch`).
- Gate: `tools/doom-gate.sh` PASS (chocodoom · 600 frames · PPM=E1M1 · no fault).

---

## [v0.91.0-interactive-terminal] — 2026-06-04 · PR #261

### Interactive terminal polish

- Manual busybox shell (no auto-demo) as the boot default; `doom` launcher (keyboard
  + mouse); readable 3x console font; `/dev/null` device. Operator-feedback fixes
  on top of v0.90.

---

## [v0.90.0-interactive-console] — 2026-06-04 · PR #260

### virtio-gpu interactive console

- virtio-gpu display + 8×8 text console + live Doom rendering + keyboard and mouse
  input, all in one boot. Real `virtio-input` keyboard driver; headless (`/dev/fb0`)
  path unchanged.

---

## [v0.89.0-doom-sdl] — 2026-06-04 · PR #259

### SDL2 runs on sotOs

- `doomsdl.bin` (Doom via real static-musl SDL2: Init/Window/Renderer/Texture/
  RenderPresent/PollEvent) runs 517 E1M1 frames, zero faults. Key fix: disable
  SDL2's Dynamic-API jump table (`patches/sdl2/0001-*`) — the lazy jump-table init
  did not run under static-musl, leaving the first SDL call jumping through NULL
  (`rip=0x0`).

---

## [v0.88.0-doom-input] — 2026-06-04 · PR #258

### DOOM interactive — scripted input drives gameplay

- Scripted `DG_GetKey` events walk title → menu → E1M1; the rendered PPM is real
  3D E1M1 gameplay (hangar + HUD), not the title screen.

---

## [v0.87.0-doom-phase1a] — 2026-06-03 · PR #257

### DOOM runs on sotOs

- `doomgeneric` (static-musl, no-PIE) spawns as a LucAs sotbox, loads `doom1.wad`
  from the binstore VFS, runs the full engine init + 276 render-loop frames, presents
  to `/dev/fb0` (`LucAs_FD_FB`). Rendered PPM decodes to the DOOM title screen.
  Key fix: arena cspace 768 → 4096 cslots (Doom's 6 MB zone).
- Gate: `tools/doom-gate.sh` PASS 7/7.

---

## [v0.86.0-zero-leak] — 2026-06-03 · PR #256

### Zero-leak client-vspace bookkeeping

- Per-sotbox PT-aligned 2 MiB arena windows + arena-backed leaf frames freed by
  `seL4_CNode_Revoke`. SOAK DRIFT: **0.000 frames/spawn** (was 7.336). 300/300
  survived. The last P2/P4 residual closed.

---

## [v0.85.0-ssh-shell-fidelity] — 2026-06-03 · PR #255

### SSH honey-shell fidelity

- `ls`/`ls -la` list a believable directory tree; `cd`/cwd work; recon applets
  (`id`/`uname`/`whoami`/`ps`/`hostname`/`wc`) resolve; pipes (`cat /etc/passwd |
  grep root`) stream. Tier-2 write-containment intact. Three root causes fixed:
  (1) no `/` VFS entry + missing per-sotbox `cwd` field; (2) `path_is_busybox_applet`
  broadened to `/bin/`, `/usr/bin/`, `/sbin/` prefix match; (3) `sendfile` to a
  dup2'd pipe — added `LucAs_pipe_write_kbuf` + PIPE_WRITE sink.
- Gate: `tools/ssh-shell-fidelity-gate.sh` PASS 8/8.

---

## [v0.84.1-ssh-busybox-harden] — 2026-06-03 · PR #254

### SSH busybox hardening (security-review follow-up)

- `sendfile` now applies the same Tier-1/Tier-2 write-containment and observability
  gates as `sys_write`. Security-review follow-up to v0.84.0.

---

## [v0.84.0-ssh-busybox] — 2026-06-03 · PR #253

### Real busybox honey shell over SSH (Phase B)

- A real `ssh` attacker logs in and gets a real `busybox sh -i` honey shell:
  `cat /etc/passwd` and `id` stream real honey (passwd + AWS canary credentials)
  over the encrypted channel via real fork + exec; writes are contained (Tier-2).
  Four blockers fixed: `iomux_fd_ready` poll(stdin) checking only UART and not the
  SSH ring (the main blocker); real-fork for the SSH subtree; shellhook bypass; real
  `sendfile` (was an importlib stub returning 0).
- Gate: `tools/ssh-busybox-gate.sh` PASS 6/6.

---

## [v0.46.0-bench-iso] · 2026-05-29

Run each benchmark harness ALONE so its numbers are clean (tight p99/max), and
all four STO harnesses complete — boot-driven, not just isolated operator runs.

### Added / Changed

- **Per-bench "done" rendezvous**: `orch_spawn_bench` allocates a fresh
  orch-owned done EP, mints it into the bench as `argv[2]`, and returns it. Each
  harness `seL4_Send`s on it after emitting its JSON. The `ORCH_OP_SPAWN_BENCH`
  handler **replies to the shell first** (spawn ack · no reply-cap conflict),
  then **`seL4_Recv`s on the done EP** — so orch is unavailable until the bench
  finishes: the shell + demo pause and the bench runs ALONE (no preemption, no
  concurrent STO clients). The four benches are listed consecutively in the demo
  → they serialize, each isolated.
- All four benches now auto-run boot-driven (gates `BENCH·throughput` =
  `"completed":10000`, `BENCH·sweep` = `rollback_n16`, `BENCH·isolated`).

### Results (eyeballed · clean isolated boot)

| Bench | Before (concurrent) | After (isolated) |
|---|---|---|
| baseline IPC roundtrip | median 70782 · max ~30M | **median 6760 · p99 7072** |
| sto_ops commit | median 23188 | **median 8284 · p99 8614** |
| throughput | completed 1–270 · 4.1e9 cyc/tx | **10000/10000 · 37137 cyc/tx** |
| sweep_cost rollback | inverted (n1 3.9M) | **flat n1=574 … n16=624** |

### Notes

- No reply-cap save/restore (orch replies before the Recv) · no fixed timing
  (the Recv waits exactly until done) · hang-safe in practice (harnesses
  reliably Send after emitting). One done EP per spawn is not freed (negligible).
- Load-bearing path UNREGRESSED: REPLAY·*, STRESS·simreboot-10x, TCC·run,
  RUN·sotfs-elf, LIBC·*, SENTINEL·graded, MIGRAR·*, REAPER, PIDRAND, POWEROFF
  all PASS. Demo continues after the bench phase and reaches the clean poweroff.

---

## [v0.45.0-sto-gc] · 2026-05-29

Reclaim the STO server's bounded tables so non-recycling clients (the
`throughput`/`sweep_cost` benches + orch's own sotfs commits) don't exhaust
them — without weakening the OCC invariants of the load-bearing STO server.
Three "v1 leaks the slot" TODOs in `src/sto/registry.c` are closed:

### Changed

- **active[] reclamation** (`sto_registry_commit`): a committed tx's slot is
  freed (`STO_PHASE_FREE`) unless a live COMMIT_ONLY wrapped cap still needs its
  COMMITTED phase (I5). Safe because the conflict record lives in the separate
  `commit_log` (I2 NoLostUpdate). Fixes the `STO_MAX_TX` leak.
- **commit_log GC** (`sto_registry_gc`, called from commit + abort): recompute
  `active_count` to the non-FREE high-water and, when no tx is ACTIVE, clear the
  whole commit_log (its only consumer is `can_commit` for ACTIVE txs). Bounds
  the log for sequential single-client workloads. Fixes the `STO_MAX_COMMIT_LOG`
  leak.
- **wrapped-pool reclamation** (`sweep_wrapped` / `sweep_wrapped_by_mode`): free
  the slot (`id = 0`) when revoking — externally identical to leaving it revoked
  (I4 NoEffectsFromAborted) but reusable; monotonic `next_wrapped_id` prevents
  stale-id collisions. Fixes the `STO_MAX_WRAPPED_CAPS` leak.

### Notes

- **Load-bearing path verified unregressed** (orch's sotfs writes → `sto_local`
  → STO commit): REPLAY·*, STRESS·simreboot-10x, TCC·run/emit, RUN·sotfs-elf,
  LIBC·*, SENTINEL·graded, MIGRAR·* all PASS.
- **Benches unblocked when run alone** (eyeballed isolated boots):
  `throughput` 10000/10000 completed (was 1); `sweep_cost` flat ~700-cycle
  rollback curve, no inversion (was 3.9M/inverted); `sto_ops` clean (≈23k commit
  · 0 STO errors). Under 4-way concurrency their numbers are still
  scheduling-polluted (idle commit_log clear can't fire) → operator-runnable for
  clean figures; auto-isolation is a separate refinement.
- Latent win for orch: its per-commit slot + commit_log no longer leak.

---

## [v0.44.0-bench-sto] · 2026-05-29

Wire the STO-session benchmark harnesses (the 3 that need a real STO session,
not just a replying endpoint), via per-bench session badges.

### Added

- **Per-bench STO session badge**: orch now keeps the **unbadged** STO listen
  EP (`orch_set/get_sto_listen_ep` · `src/orch/sotbox_table.c`) in addition to
  its own 0xA003-badged copy. `orch_spawn_bench` gains a `badge` arg: `badge==0`
  copies orch's 0xA003 EP (baseline ping); `badge!=0` **mints a distinct badge
  from the unbadged listen EP** into the bench (seL4 forbids re-badging the
  0xA003 copy), giving each session bench its own tx namespace.
- The SPAWN_BENCH handler maps `sto_ops`→0xB001, `throughput`→0xB002,
  `sweep_cost`→0xB003. All three harness ELFs baked into orch's CPIO.
- **`bench sto_ops`** runs boot-driven (gates `BENCH·sto-ops` +
  `BENCH·sto-ops-commit`): per-op latency for begin/read/stage/commit/rollback/
  wrap/invoke, n=1000 each, **0 STO errors** (it recycles its tx every 16 ops to
  stay within `STO_MAX_TX=32`). Eyeballed: e.g. commit median ≈ 18.5k cycles,
  rollback ≈ 760, with tight distributions for the recycled ops.

### Notes

- **`throughput` (0xB002) + `sweep_cost` (0xB003)** are wired (CPIO + per-bench
  badge + `bench` dispatch) and operator-runnable, but **not auto-run**: they do
  not recycle their tx, so they exhaust the OCC registry (committed txs are
  retained for conflict detection, not reclaimed) and report degenerate numbers
  (`throughput` completed=1 · `sweep_cost` inverted). Reliable numbers need
  tx-recycling in the harness or active-slot reclamation in `src/sto/registry.c`
  (a change to the load-bearing STO server · deferred). Documented in
  `docs/eval/README.md`.
- Per-bench sessions verified by eyeball: spawns show `badge=0xb001/2/3`; the
  STO server processes their ops with 0 errors.

---

## [v0.43.0-poweroff] · 2026-05-29

Clean VM poweroff: a `poweroff`/`shutdown` command (and unattended-boot
auto-poweroff) that persists state and then actually powers off the QEMU VM.

### Added

- **`ORCH_OP_POWEROFF` (30)** + orch shell-op handler (`src/orch/main.c`):
  WAL checkpoint (`shutdown_reason = 2` · distinct from SIMREBOOT=1) +
  `sotfs_wal_flush` (the simreboot Phase 1 "fsync boundary"), then power off
  the QEMU VM by writing the ACPI PM1a S5 value to port `0x604`
  (`seL4_X86_IOPort_Out16(orch_get_io_port_cap(), 0x604, 0x2000)`, `0xB004`
  fallback, `seL4_DebugHalt` last resort). orch already holds a full-range x86
  IOPort cap, so **no new capability** and **no QEMU flag change** are needed.
- **`poweroff` / `shutdown`** sotShell commands (`cmd_poweroff`). `quit` keeps
  its shell-close meaning (Unix-like separation).
- **Unattended auto-poweroff**: after the demo's 5 s input poll with no input,
  sotShell issues `poweroff` so an unattended boot exits cleanly; an
  interactive operator reaches the console and can `poweroff` when done.
- Gates `POWEROFF·checkpoint` + `POWEROFF·acpi`.

### Notes

- Verified by eyeball: a fresh boot exits with **QEMU code 0 in ~29 s** (not
  the 120 s timeout). Serial: `POWEROFF · clean shutdown` → `[wal] checkpoint
  shutdown_reason=2` → `WAL checkpoint+flush rc=0` → `powering off VM (ACPI S5
  · port 0x604)` → QEMU exits (the `halting CPU` fallback never prints — 0x604
  killed QEMU immediately).
- Side benefit: the smoke now exits cleanly when the demo completes instead of
  hanging to the 120 s `timeout` · all gates fire before the poweroff.

---

## [v0.42.0-pidrand] · 2026-05-29

Demo-feedback **#10**: make the per-sotbox `display_pid` reproducible across
boots WITHOUT weakening ASLR. Closes the last open demo-feedback item (15/15).

### Added / Changed

- **`src/sotos/pidrand.{c,h}`** — `sotos_pid_display(fake_pid)`: a stateless
  SplitMix64 finalizer over (fixed compile-time seed + `fake_pid`), folded to a
  plausible pid range `[1000,60000)` (never 0). Stateless + keyed on `fake_pid`
  (= slot+1) → reproducible across boots AND independent of call order (the lazy
  re-draws now reproduce the spawn-time value). It NEVER reads the global
  `arc4random` stream.
- Rewired all 8 `display_pid` assignment sites (`src/orch/spawn.c`,
  `src/orch/fork.c`, `src/lucas/handlers_proc.c` ×6) to `sotos_pid_display`.
  The ASLR consumers (mmap/heap jitter, stack AT_RANDOM) and the bootstrap
  entropy seed are **untouched** — ASLR keeps full entropy.
- Bootstrap self-test `[pidrand] selftest · display(1)=43465 display(2)=5110`;
  gate `PIDRAND·deterministic` asserts the exact values (reproducibility proven
  in a single boot).

### Notes

- Verified: the OS computes 43465/5110 (matches a host reference); ASLR still
  varies boot-to-boot (mmap jitter unchanged · separate streams).
- `display_pid` now repeats for reused slots (`fake_pid` is reused after reap);
  proto translation keys on `fake_pid`, not `display_pid`, so this is safe.
- With #3 (v0.41.0) and #10 here, all 15 demo-feedback items are addressed.

---

## [v0.41.0-guest-channel] · 2026-05-29

Re-implement demo-feedback **#3** (guest stdout visually distinct from system
trace) correctly, after the v0.39.0 attempt was reverted in v0.39.1 for
mis-attribution.

### Added / Changed

- **Per-sotbox line buffer** (`LucAs_state_t.guest_line[256]`,
  `src/lucas/handlers_fs.c`) — `write_serial` accumulates a guest's own fd 1/2
  output and flushes WHOLE lines, each tagged `│guest:<pid>│ `, so every line
  is attributed to the writing sotbox and never breaks mid-line. Flushed on
  newline, on overflow, and at `LucAs_sys_exit_group` (trailing partial line).
- The flush (`LucAs_guest_line_flush`) emits the entire line — prefix + content
  + newline — via `serial_putc` (direct) ONLY, never `printf`. printf here is
  line-buffered; the v0.39.0 attempt mixed a no-newline printf prefix with
  serial_putc content, leaving the prefix in printf's buffer to be prepended to
  the next `[subsystem]` line (the mis-attribution). serial_putc-only keeps
  prefix+content ordered and atomic.

### Notes

- Eyeballed (per [[feedback_eyeball_observability_output]] — the lesson from
  this very feature): 0/29 guest tags mis-attributed; headline guest output
  (`[st-hello] tcc-run OK`, `[sp2-libc] hello from musl printf`, the fixtures)
  all correctly `│guest:N│`-prefixed; no `[LucAs]`/`[orch]` system line tagged.
- Gate `DEMO·guest-tag` re-added (asserts a headline guest line is prefixed);
  `TCC·run-output`/`LIBC·run-output` still pass (substring survives the prefix).
- Closes #3 → 14/15 demo-feedback items now done (only #10 demo-seed remained
  at this point).

---

## [v0.40.0-benchmarks] · 2026-05-29

Wire the (built-but-orphaned) `src/bench` harnesses to actually run, emit, and
be gate-asserted — closing the HORIZON "Performance benchmarks" item for the
first harness, `micro_baseline` (IPC roundtrip).

### Added

- **`orch_spawn_bench`** (`src/orch/spawn_native.c`) — spawns a bench harness
  (byte-loaded like `orch_spawn_native`) and COPIES orch's STO endpoint
  (`orch_get_sto_ep`, badged `0xA003`) into the child as its `argv[1]` session
  cap. The bench `seL4_Call`s the STO server directly and times the roundtrip.
- **`ORCH_OP_SPAWN_BENCH` (29)** + `orch_bench_req_t` + orch handler (resolve
  `sotOs-bench_<name>` via `spawn_load_elf` → `orch_spawn_bench`).
- **`bench [name]`** sotShell command (default `baseline`); `bench baseline`
  runs boot-driven in the demo (PHASE 1 · allocman pool fresh).
- **`sotOs-bench_baseline` baked into orch's CPIO** (`ORCH_CHILD_BINS` ·
  `$<TARGET_FILE:…>`).
- **`STO_OP_BENCH_PING` (0xFFFF)** — the STO server replies SILENTLY (no
  per-call print), so the timed path is pure IPC (not IPC+printf) and the
  serial isn't flooded with 1000+ "unknown opcode" lines.
- **Gates** `BENCH·begin` / `BENCH·end` / `BENCH·identity` / `BENCH·run-stats`
  (presence/structure · never absolute cycles).
- `docs/eval/results/` (+ `.gitkeep`); `scripts/bench.sh` + `docs/eval/README.md`
  rewritten to the real boot-driven flow (the old `sotos_spawn_child`/`sto_hello`
  instructions were stale).

### Changed

- `micro_baseline` emits its JSON block AFTER the measure loop so it lands as
  one contiguous burst (the header-before-loop ordering split it across the
  demo output running concurrently during the ~1000 measured calls).

### Notes

- **Honest numbers:** `min`/`median` are the pure-IPC-roundtrip estimate
  (e.g. min≈13.5k, median≈71k cycles under KVM); `p99`/`max`/`stddev` are
  inflated by the bench running concurrently with the boot demo (scheduling
  jitter), not by IPC cost. QEMU TSC is reproducible-ratio-only, never
  wall-clock (gates assert presence/structure only). An isolated bench mode to
  clean the tail is future work.
- **Pending:** the three STO-session harnesses (`sto_ops`, `throughput`,
  `sweep_cost`) need a real per-bench STO session (begin/commit with a session
  badge), not just a replying endpoint; wiring those is queued.

---

## [v0.39.1-demomode] · 2026-05-29

Follow-up to v0.39.0: **revert the #3 guest-stdout tag**. A boot-output review
showed the `│guest:<pid>│` line-prefix was **mis-attributing**: 22 of 26 tags
landed on system `[LucAs]`/`[orch]` trace lines, while the headline guest
output (`[st-hello] tcc-run OK`, `[sp2-libc] hello from musl printf`) was left
untagged. Root cause: guest output (`write_serial`) and system trace
(`printf`) interleave on the one shared serial console, and a single global
line-start flag desyncs whenever a guest write lacks a trailing newline — so
the prefix precedes the next (often system) line. The tag was therefore
*more* confusing than no tag (the opposite of #3's intent).

### Changed

- Reverted the `LucAs_sys_write` / `write_serial` guest tag
  (`src/lucas/handlers_fs.c`) and removed the `DEMO·guest-tag` gate.

### Notes

- **#3 deferred (with #10).** Correct guest-output separation on a shared
  console needs either a real second channel or per-line buffering with the
  system trace cooperating on line boundaries — out of scope for a patch.
  The other six C2 items (phases, baseline, incident summary, integrity
  check, bounded claims) are unaffected and stay.

---

## [v0.39.0-demomode] · 2026-05-29

Demo mode (Arc C2 · demo-feedback #3, #4, #7, #9, #14, #15 · #10 deferred).
A thin narrative/observability layer over the existing capabilities — it adds
no OS features, it makes the existing ones legible and honest. Closes the
15-point demo feedback (with C1).

### Added

- **Phase banners** (#9) — a `banner <text>` sotShell command + five framed
  `═══ PHASE N · … ═══` labels grouping the demo flow (BASELINE · DECEPTION ·
  SELF-TESTS · COMPILER · PERSISTENCE · SUMMARY). The existing command order is
  unchanged (gate-order safe).
- **Benign baseline** (#7) — PHASE 1 prepends `cat /tmp/welcome`, a normal read
  with no honey/cred path that produces no sentinel promotion — the contrast
  for the later attack phase.
- **Guest-stdout tag** (#3) — `LucAs_sys_write` (`src/lucas/handlers_fs.c`)
  prefixes a sotbox's own stdout/stderr (fd 1/2) with `│guest:<pid>│ ` at line
  starts, so the guest program's output is visually distinct from the sotOs
  `[subsystem]` system trace on the shared serial. Gate-safe (guest-output
  gates match substrings).
- **Incident summary + `incident` command** (#4, #11) — `cmd_incident` folds
  the sentinel event log (`ORCH_OP_QUERY_SENTINEL_LOG`) per `fake_pid` into an
  event count + worst-severity `VERDICT` (hostile-intent / suspect / benign,
  derived from observed event kinds — a presentation rollup, not a re-score).
  An `incident` command on the existing sotShell, **not** a new `sotctl`
  binary. PHASE 5/6 demo step.
- **Post-attack integrity check** (#14) — `cmd_verify <path> <substr>` re-reads
  a REAL file and confirms it survived; PHASE 6 runs `verify /tmp/welcome HOLA`
  proving the deception never mutated real data.

### Changed

- **Bounded closing** (#15) — the demo ends by stating exactly what was
  demonstrated AND what was NOT claimed (no real exploit, no external network
  egress · phantom-redirected, scope-reduced simreboot teardown).

### Notes

- **#10 (demo seed) deferred** — a fixed `arc4random` seed for reproducible
  display-pids was the lowest-value item; seeding the shared RNG with a
  constant would weaken ASLR (a real security property) and shift gate-matched
  pids. Splitting a separate display-pid stream is more invasive than the
  reproducibility nicety justifies. Deferred (documented).
- Fresh-image smoke: `DEMO·phase-banners`, `DEMO·guest-tag`,
  `DEMO·incident-summary`, `DEMO·integrity-ok` PASS; `TCC·run-output` /
  `LIBC·run-output` (guest output) still PASS under the guest tag;
  SENTINEL / RWBIN / MIGRAR / REAPER unregressed.

---

## [v0.38.0-loghygiene] · 2026-05-29

Demo log hygiene (Arc C1 · demo-feedback #2, #5, #6, #8, #12, #13).
Observability-only — six edits to the boot/demo serial output so it reads
honestly; no behavioural logic change (the mmap item only coalesces log
lines).

### Changed

- **STO local fallback wording** (`src/lucas/sto_local.c`) — `(local · STO
  server error)` → `(local fallback · no STO server reply)`; the local tx
  counter is a designed fallback when the STO server returns 0, not a bug.
- **Honey credentials are unambiguous canaries** (`src/lucas/backends_sotfs.c`)
  — a `# SOTOS CANARY · FAKE tripwire credentials · NOT real secrets` header
  + `AKIAFAKECANARY0SOTOS` / `FAKEcanary…` values (and a canary `/honey-readme`).
  Field names (`aws_access_key_id`) kept so `grep aws_access` still matches;
  the `sotFS-ζ·plant` smoke gate updated to the new value. The bait mechanism
  (path + read-count) is unchanged — a Tier-2 read still trips the sentinel.
- **Trust transition is explicit** (`src/lucas/sentinel.c`) — the gate-matched
  `[sentinel] … reply-driven promote Tier X → Y` line is kept and a human
  companion is added: `[trust] pid=N Tier X→Y (untrusted→suspect) · sentinel
  rule fired`.
- **Ricci line carries a human reading** (`src/sotfs/ricci.c`) — the `[ricci]
  op=… mean_k=… min_k=…` line gains a trailing interpretation (tight cluster /
  tree-like backbone / fragmenting · bridges forming); the head is unchanged
  so the `sotFS-η·ricci` gate still matches.
- **file-backed mmap coalesced to one line** (`src/lucas/handlers_mem.c`) — the
  per-call entry + ok prints merge into a single `[mmap] file-backed ok · …`
  summary (fd/offset/len/prot/flags + vaddr/pages/seeded); Python/busybox
  startup no longer floods the trace. Error-path lines unchanged.

### Added

- **Deception policy banner** (`src/orch/bootstrap.c`) — one line at boot:
  `[deception] policy · /honey-* + planted creds are FAKE canaries (tripwires)
  · real secrets untouched · ghost/shadow functors serve lies to Tier-2
  sotboxes`, so a viewer can tell the lies are intentional and bounded.

### Notes

- Fresh-image smoke: all C1-coupled gates (`sotFS-ζ·plant` new value,
  `sotFS-η·ricci`, `sotShell·grep`, `SENTINEL·test·tier1`/`graded-tier1`/
  `recon-credread`) PASS; RWBIN/MIGRAR/REAPER unregressed.

---

## [v0.37.0-reaper] · 2026-05-29

Interim hardening of orch's process reaper (Spec C · demo-feedback #1).
orch is the reaper today: when a sotbox exits, `sotbox_record_exit` parks a
zombie until a parent `wait4`s it.  The fixed 8-slot table dropped the
**newest** exit on overflow and logged "zombie table full, pid=X lost" — the
code was unrecoverable and the wording read as corruption.  The
procd-authoritative reaper (procd owns the table + GCs over an SHM ring)
remains blocked by the procd writer-gate, so this arc hardens the interim
orch reaper honestly without waiting on it.

### Changed

- **Evict-oldest zombie ring** (`src/orch/sotbox_table.c`): `MAX_ZOMBIES`
  8 → 32 with a per-entry monotonic `seq`.  On overflow `sotbox_record_exit`
  evicts the **oldest** waiting zombie (smallest `seq`) instead of dropping
  the new exit — the newest exit (most likely to be waited on) is never lost.
  `sotbox_reap` / `sotbox_dump_zombies` / `sotbox_has_children` are
  order-independent and unchanged; the load-bearing `wait4`/wakeup path is
  untouched.
- **Honest accounting**: a `g_zombies_evicted` counter +
  `sotbox_zombies_evicted()` accessor; the log line is now `[sotbox] zombie
  table full · evicted oldest pid=Y (evicted N total) to record pid=X` — no
  more "lost".

### Added

- **Deterministic over-capacity self-test** `sotbox_reaper_selftest()` (run
  at orch bootstrap beside `binstore_selftest`, before children spawn, on an
  empty table, draining itself): records `cap + 2` synthetic exits in a
  reserved high pid range, asserts the 2 oldest were evicted and the newest
  is reapable.  Gate `REAPER·selftest` (`[sotbox] reaper selftest OK · cap=32
  · evicted 2 · newest reapable`) — depth-independent, unlike the flaky
  deep-boot PROCD gates.

### Notes

- **Deferred** (→ procd-authoritative reaper): ppid-scoped reaping (the data
  model has no parent id; the L3a-T9 single-parent assumption holds) and the
  full procd-owned process GC (blocked by the procd writer-gate · async
  SHM-ring transport).  The evicted counter makes the bound observable
  (ties to demo-feedback #15 "bounded claims").
- Fresh-image smoke: `REAPER·selftest` + `PROCD·fork·born/announce/exec` PASS
  (reaper path intact); RWBIN + MIGRAR gates unregressed.

---

## [v0.36.0-rwbinstore] · 2026-05-29

Second of the two-arc loader initiative (A2).  Adds a **writable on-disk
binary store** (`rwbinstore`): the operator installs a binary into a
dedicated disk region, it persists across a simreboot (and a real
restart), and orch spawns it via the A1 ELF-from-bytes loader.  The
headline capability is **updatable TCC** — the compiler becomes a mutable,
persistent, replaceable artifact: `bininstall tcc.bin tcc.bin` makes a
writable copy that shadows the read-only baked binstore at spawn time.
Six PRs (image grow → read → write → resolve → bininstall → closure) on
`rwbinstore/arc`, super-PR squashed to main.

### Added

- **`rwbinstore` region** (`include/sotfs/layout.h`): image grown
  80 → 96 MiB; writable store at `[80,92 MiB)` (12 MiB); WAL relocated
  76 → 92 MiB; CMake `truncate -s 96M` + an empty `'RWBN'` header
  (count = 0) baked on a fresh image.  `VBLK_CAPACITY` tracks the new
  total.
- **rwbinstore backend** (`src/lucas/backends_rwbinstore.c` +
  `include/sotfs/rwbinstore.h`): `'RWBN'` header + 16-entry mutable table,
  index cached in RAM and persisted on disk.  `rwbinstore_read` /
  `_lookup` (sector reads, mirror binstore) + `rwbinstore_write`
  (bump-allocate 4 KiB-aligned, `vblk_write_block` RMW, rewrite the
  header/table so the index survives reboot).  Lazy-init treats an absent
  magic as an empty store (count = 0) so a fresh image cleanly falls
  through to the read-only binstore.  Boot self-test writes + reads back
  `'RWBT'` (gate `RWBIN·selftest`).
- **`bininstall <src> [dest]`** operator command (`src/sotshell/main.c`
  `cmd_bininstall` + `ORCH_OP_RWBIN_INSTALL` = 28).  orch reads the source
  bytes (a binstore name, or a sotfs path when `/`-prefixed) and
  `rwbinstore_write`s them under `dest` (defaults to `src`).  Demo:
  `bininstall tcc.bin tcc.bin` before the hosted-libc compile, so the
  subsequent `tcc` runs from the writable copy.
- Gates `RWBIN·write-spawn` (`[spawn] load 'tcc.bin' · source=rwbinstore`
  after install) and `RWBIN·persist-simreboot` (`[rwbinstore] ready · N
  entries` re-read from disk after the cascade).

### Changed

- **`spawn_load_elf`** (`src/orch/main.c`): for bare names, check
  `rwbinstore` **before** the read-only binstore, so an installed copy
  shadows the baked one with no change to `cmd_tcc` (it still spawns
  `tcc.bin`).  Resolution order is now `rwbinstore → binstore →
  sotfs-graph → CPIO`; `/`-paths still resolve from the sotfs graph.
  Gate `RWBIN·resolve-order` (empty store falls through to binstore).
- **simreboot cascade** re-reads the rwbinstore index from disk
  (`rwbinstore_reinit`) after the reset boundary — the writable-store
  analogue of the Phase 5 WAL replay — so the post-cascade `ready · N
  entries` line proves installed binaries survived the userspace reset,
  not just the in-RAM copy.

### Notes

- **Persistence is the disk itself** (writeback virtio-blk) — no separate
  WAL records for binaries (simpler than the sotfs graph).  Replacing a
  binary leaks its old region slot (acceptable for a 12 MiB demo store).
- **Non-goals (honoured):** no external upload channel (the store is
  populated from binaries already in the image), no deception functors on
  the binary region (it is a plain operator-action store, distinct from
  the sotfs DPO graph), no `sel4utils` change (spawn reuses A1's loader).
- The fresh-image smoke is the source of truth: `RWBIN·resolve-order` +
  `TCC·from-binstore` assert "tcc resolves from binstore when rwbinstore
  is empty", so they only hold on a freshly-built image — re-running smoke
  on an image that already ran `bininstall` flips them (tcc then always
  resolves from rwbinstore).  CI rebuilds first, so this is expected.

---

## [v0.35.0-native-spawn] · 2026-05-29

First of the two-arc loader initiative (A1).  Makes `orch_spawn_native`
**actually use** its `elf_bytes` argument — instead of ignoring it and
auto-loading the process ELF from the boot CPIO by name — then migrates
`sotOs-sto` + `sotOs-shell` out of the CPIO into the binstore region.
Closes the deferred SP2-migración tail (sto/shell · documented as "stay in
the CPIO" under v0.33.1-tcc-migración because `orch_spawn_native` was
CPIO-by-name bound).  Three feature PRs + closure on `native-spawn/arc`.

### Added

- **Byte-aware `orch_spawn_native`** (`src/orch/spawn_native.c`): when
  `elf_bytes != NULL`, build a no-ELF `sel4utils` process config
  (`config.is_elf = false`) so `sel4utils_configure_process_custom` only
  sets up CNode/fault-EP/vspace/IPC-buffer, then load the ELF segments
  manually with the **same** `elf_newFile` + `sel4utils_elf_load` the CPIO
  path uses (libsel4utils `process.c:548-551`) into the child vspace and
  set `child.entry_point` before `sel4utils_spawn_process_v`.  No
  `sel4utils` library modification (built from the existing public API).
  Gate `NATIVE·sto-from-bytes` (`[spawn-native] 'sotOs-sto' from bytes ·
  NNN bytes · entry=0x...`).

### Changed

- **`sotOs-sto` (116 KB) + `sotOs-shell` (190 KB) migrated CPIO →
  binstore.**  Both spawns (`src/orch/main.c` · sto block + the
  `ORCH_OP_SPAWN_NATIVE` handler) now route their byte-fetch through
  `spawn_load_elf` (binstore→CPIO) and feed the bytes to the byte-aware
  loader; both removed from `ORCH_CHILD_BINS` + the orch `MakeCPIO
  DEPENDS`, baked into binstore (`src/CMakeLists.txt` packer).  binstore
  now holds **5 entries** (tcc + python + busybox + sto + shell);
  `orch.elf` shrank by ~306 KB.  sto is load-bearing (it serves sotfs IPC)
  and still comes up + serves real IPC from binstore bytes; the sotShell
  comes up from binstore bytes.  Gates `MIGRAR·sto-binstore` +
  `MIGRAR·shell-binstore` (`[spawn] load '<name>' · source=binstore`).

### Notes

- `elf_bytes == NULL` keeps the legacy CPIO-by-name path unchanged
  (backward-compatible) — the truly-early servers (sentinel / phantom /
  procd / sotinit / sotcron + orch itself) stay in the CPIO since they
  spawn before binstore exists.
- The byte loader is the enabler for **A2** (writable on-disk binary store
  + updatable TCC · reuses this ELF-from-bytes path · queued).

---

## [v0.34.0-tcc-libc] · 2026-05-29

Hosted C in-OS: the in-OS TinyCC compiles + links a program that
`#include <stdio.h>` and calls `printf`, against a real musl sysroot —
the in-OS C dev environment now builds real libc programs, not just
freestanding raw-syscall ones.

### Added
- **Image grown 64 → 80 MiB**; new read-only **musl sysroot region** `[60,76 MiB)`;
  WAL relocated 60 → 76 MiB (simreboot 10/10 holds).
- **`/usr` directory-tree VFS backend** (`backends_sysroot.c` · open/read/stat/getdents)
  serving a baked musl sysroot — a real, browsable `/usr/include` + `/usr/lib`.
- **`scripts/build-sysroot.sh`** packer (header `SYSR` + entry table + 4-KiB-aligned data).
- **`libtcc1.a`** vendored (full TinyCC make) for hosted linking.
- **`cmd_tcc` passthrough**: tokenizes the operator line, injects
  `-I/usr/include -B/usr/lib -static`, forwards the rest (freestanding = pass `-nostdlib`).
- Writable DPO graph bumped 256 → 1024 blocks (512 KiB) for hosted emitted ELFs.
- Hosted milestone: `tcc -o /tmp/hello-libc.elf /tmp/hello-libc.c` → emits a 28 KB
  static musl EXEC → `run` it → `[sp2-libc] hello from musl printf`. Gates
  `LIBC·emit` + `LIBC·run-output` + `LIBC·sysroot-ready` + `LIBC·wal-offset` + `LIBC·graph-cap`.

### Notes
- The sysroot bakes a **separate standard x86_64 musl** (Alpine musl-dev · raw `syscall`,
  `__set_thread_area` = inline `arch_prctl`), vendored at `src/test/musl-x86_64`. The OS's
  own `x86_64_sel4` musl (whose syscalls route through a sel4 `__sysinfo` shim) is **wrong
  for a LucAs Linux guest** — it has no `AT_SYSINFO`, so a hosted ELF SIGSEGVs in `__init_tp`.
  Using the standard musl for the sysroot fixed it, and left the OS musl untouched (no OS relink).

---

## [v0.33.1-tcc-migración] · 2026-05-29

Follow-on to `v0.33.0-tcc-emit`: migrate large binaries out of orch's boot
CPIO into the sotfs binstore region `[28,60 MiB)`.

### Added
- **On-demand large-binary staging buffer** (`orch_spawn_stage`): `spawn_load_elf`
  uses a 2 MiB static buffer for small loads, else lazily maps up to 28 MiB from
  orch's parent vspace (only on the first >2 MiB spawn — boot footprint unaffected).

### Changed
- **`python3.12-static` (24.4 MB) + `busybox-static` (1.1 MB) migrated CPIO → binstore.**
  `orch.elf` shrank **26.7 MB → 1.1 MB (−24.4 MiB)**, relieving root's untyped/load
  budget. binstore now holds tcc + python + busybox (3 entries). `execve.c`
  `resolve_path` routed binstore-first (CPIO fallback) so busybox re-exec still works.

### Deferred (documented)
- **`sotOs-sto` + `sotOs-shell` stay in the CPIO.** They spawn via `orch_spawn_native`,
  which loads the ELF *by name* through sel4utils (it ignores ELF bytes), so they
  can't be served from binstore without a new ELF-bytes-capable native-spawn loader.
  Out of scope here; both are small (116 KB / 190 KB). Queued.

## [v0.33.0-tcc-emit] · 2026-05-28

Second sub-project of the in-OS C dev environment initiative (after
`v0.32.0-tcc-run`).  A compiled binary becomes a first-class, persistable
sotfs artifact; TinyCC itself migrates out of the boot CPIO into a new
read-only binary blob region (`binstore`) and becomes a regular updatable
sotfs binary.  Seven feature PRs on `tcc-emit/sp2`.

### Added — image layout + binstore region

- **sotfs.img grown 32 → 64 MiB · repartitioned** into four regions:
  `[0..4 KiB)` stdlib header, `[4 KiB..28 MiB)` python312.zip + free space,
  `[28 MiB..60 MiB)` binary blob region (binstore), `[60 MiB..64 MiB)` WAL
  (moved 28 → 60 MiB).  `include/sotfs/layout.h` drives the offsets; the
  CMake `sotfs-img` target `truncate`s to 64M (zero-extends an existing
  32 MiB image, preserving `[0..32 MiB)`).  Gate `SP2·wal-offset`.
- **binstore region · backend + packer + bake** · `include/sotfs/binstore.h`
  (header magic/version/count + ≤16 name/offset/size entries),
  `src/lucas/backends_binstore.c` (sector-read backend mirroring the
  python-stdlib pattern · ADR-010 · large binaries never enter the in-RAM
  deception graph), `scripts/build-binstore.sh` (build-time bake of
  `tcc.bin`), and `binstore_selftest()` round-tripping the ELF magic at
  boot.  Gate `SP2·binstore-selftest` (`elf-magic OK · size=423896`).

### Added — unified spawn resolver + TCC migration

- **Unified `spawn_load_elf` resolver** in orch · `ORCH_OP_SPAWN` routes
  through one helper: `"/path"` → sotfs writable DPO graph (TCC-emitted
  ELFs), bare `"name"` → binstore first then CPIO fallback.  Logs
  `[spawn] load '<name>' · source=<binstore|sotfs-graph|cpio>`.  Gate
  `SP2·resolve-cpio`.
- **TCC migrated CPIO → binstore** · `${TCC_BIN}` removed from
  `ORCH_CHILD_BINS` / the orch CPIO; TinyCC is now sourced exclusively from
  binstore.  Gate `TCC·from-binstore`; the SP1 gates `TCC·run-output` /
  `TCC·trusted-msyscall` stay green (identical behavior from binstore).

### Added — emit-to-file + run + graph capacity

- **Writable DPO graph 64 → 256 blocks** (`include/sotfs/graph.h` · inodes
  40→48, edges 64→96 · 128 KiB writable) for the emit source + emitted
  ELFs.  Gate `SP2·graph-cap` (`inodes=48 edges=96 blocks=256`).
- **`tcc -o <out.elf> <src.c>` emit mode** · `cmd_tcc` parses `-o` →
  `argv=[tcc,-nostdlib,-static,-o,<out>,<src>]` (legacy `-run` path
  unchanged).  `-static` forces a non-PIE static EXEC (no `PT_INTERP`) that
  the L1 ELF loader accepts — TCC otherwise defaults to a dynamic exe the
  loader rejects.  A
  freestanding `_start` source (no crt0/libc) is planted at
  `/st-hello-emit.c`; the boot demo emits it to `/tmp/sp2-hello.elf` in the
  graph.  Gate `TCC·emit-elf`.
- **`run /tmp/<elf>` command (untrusted)** · `cmd_run` load+executes a
  standalone ELF from the sotfs graph as a new untrusted sotbox
  (`trusted = 0` · NOT pinned · `trusted` reserved for `tcc -run` JIT).
  The boot demo closes the emit→run loop, printing `[sp2-hello] elf-run OK`.
  Gate `RUN·sotfs-elf-output`.

> **Version note**: the queued musl stretch was reserved as
> `v0.33.0-tcc-libc` in HORIZON; this emit arc shipped first and takes
> `v0.33.0-tcc-emit`.  The musl arc renumbers (e.g. `v0.34.0-tcc-libc`) when
> it lands.

---

## [v0.5-showcase] · 2026-05-23 (proposed)

The release-candidate cut for the v0.5 showcase. Smoke 46/46 green.
Demo flow `just bootstrap && just build && just run` reproducible
end-to-end on Fedora 44 with a KVM-capable host.

### Added — Triple A · operator + sentinel + formal

- **Phantom-trigger sotShell command** · operator-driven redirect
  demo end-to-end (commit `ecd2b07`).
- **DNS honey-hit → sentinel event** · sotNet-ε Phase 2 wires
  honey-domain DNS lookups into the sentinel audit trail
  (`a956217`).
- **Isabelle δ-1 proofs** · sotFS-δ-1 strengthens the observable
  predicate and lands the first non-`sorry` proofs of the deception
  functor algebra (`21926c4`, prior scaffolding in `ea3675c`).

### Added — Triple B · LucAs ABI surface + research

- **LucAs L11-α-4** · `gettid` / `readlinkat` / `sched_getaffinity`
  stubs · brings the unimplemented-syscall count on the CPython
  trace to zero (`04839a0`).
- **DNS lookup sotShell command** · `plant` → `lookup` → audit demo
  proves the deception path for DNS in addition to TCP (`7efb310`).
- **OBSD-δ research memo** · `pledge()` template inventory and
  tier-escalation trigger design (`6f9d8c8`,
  `docs/obsd-delta-pledge-templates.md`).

### Added — Demo axis · γ Phase 3-A through 3-D-1

- **sotNet-γ Phase 3-A** · `sotOs-net-phantom` spawned via Path D
  (sibling of orch, not child) · ADR-007 pattern applied (`73aba03`).
- **γ Phase 3-B** · persona dispatch + HTTP banner samples
  (`50666f3`).
- **γ Phase 3-C** · close loop · `phantom → sotbox` response IPC
  (`6170379`).
- **γ Phase 3-D-1** · close `phantom → orch` callback loop ·
  motivates **ADR-008 · NBSend over Call** (`8bed61a`).

### Added — DNS deception + STO transactional sendto

- **sotNet-δ Phase 1 (STS)** · each `sendto` wrapped in an STO
  transaction · ghost tier rollback is now a real transactional
  abort, not an in-handler short-circuit (`556e861`).
- **sotNet-δ Phase 2** · per-tx buffer + sentinel pre-commit hook
  (`96a9dee`).
- **sotNet-ε Phase 1** · DNS deception · honey-domain A-record
  injection (`35d3036`).

### Added — Python-on-LucAs prep · L11-α syscall surface

- **L11-α-1** · stub 12 syscalls CPython needs · futex, epoll, etc.
  (`675a6e3`).
- **L11-α-2** · `futex` per-op dispatch + value check (`978fa01`).
- **L11-α-3 prep** · `clone()` threading-flag visibility (`3968253`).
- **L11-α-4** · close last 3 ENOSYS gaps (see Triple B above).
- **L11-β-1 prep** · CPython static-build scaffold doc (`605ff55`).
- Net result · 22 syscalls real / 25 stub / **0 missing** on the
  CPython trace.

### Added — sentinel surface

- **sentinel δ Phase 3** · rule pack + sotFS-θ → sentinel-ext audit
  trail (`0b51ba2`).
- **A3 round-trip via REAL Linux sotbox writes** · proves the
  promotion path on a non-fixture workload (`2e3dd8f`).

### Documentation

- **ADR-008** · NBSend over Call · this changelog's headline
  decision artifact (ADR · nbsend-over-call).
- **L11 phase plan** · Python on LucAs · syscall surface (`1b73f0c`).
- **HORIZON.md** · post-C5 long-horizon plan (L11-L16 + research)
  (`d4bfec7`).
- **CHANGELOG.md** · this file · scaffolded with phase-grouped
  history.
- **ONBOARDING.md** · new-contributor onramp.
- **CI** · `.github/workflows/smoke.yml` · build-only CI on Ubuntu
  24.04 (KVM-less; QEMU smoke deferred to a future self-hosted
  runner).

### Smoke

- **46/46** signature checks pass (up from 41/41 at v0.4).

---

## [v0.4-cluster-c5] · 2026-05-22 (proposed)

The C1-C5 cluster · sentinel-sibling architecture + Path D + smoke
expansion. This is the cut where orch stops self-spawning native
helpers and root takes over.

### Added

- **Path D · sibling-spawn pattern (ADR-007)** · root pre-spawns
  sotOs-sentinel as a peer of orch · breaks the libsel4allocman
  pool-exhaustion class for native helpers (`5a0bac0`, `ba5148e`).
- **A3-Phase-B-v2** · sentinel-driven tier promotion via IPC
  round-trip · on-demand infra (`7d110fd`) → real round-trip demo
  (`811e407`).
- **OBSD-δ pledge → sentinel audit trail** · pledge violations now
  fire sentinel events (`00076c9`).
- **sotFS-θ trigger demo** · synthetic ransomware fixture fires
  `[sotfs-θ] RANSOMWARE candidate` (`8ab5cf0`).
- **sotShell L4-Phase-C v2 · interactive console** · runtime
  detection of operator typing at QEMU serial console
  (`710184f`).
- **sotShell · ls / cat / plant / mkdir / rm / tail / grep** · 7
  new operator-side VFS commands (`8d985bb`, `f237de9`).
- **sotShell · sotnet subcommand** · live flow telemetry per
  sotBox (`3c9df5e`).
- **sotShell · tier-toggle aliases + sentinel audit trail**
  (`d43c6dc`).
- **sotNet-γ Phase 1 · Ghost Connection** · Tier-1 `sendto` silent
  drop (`909b741`).
- **sotNet-γ Phase 2 scaffold** · Phantom Internet stub (`d0c404a`).
- **sotFS-θ Forman-Ricci rule pack** · ransomware + lateral-movement
  detection (`479bd70`).
- **L10 full · PTY VFS** · backend mounted at `/dev/p` · busybox vi
  can open a pty (`cafafff`, smoke check added in `9409ec6`).
- **sotNet-β-1 … β-4** · virtio-net QEMU device, PCI discovery,
  init + virtqueue, raw frame TX/RX + minimal ARP/ICMP,
  LucAs `sendto` routes UDP through sotnet stack (`a83af15`,
  `f654893`, `da8a186`, `8bdbf79`).
- **A1-Robust Step 1** · mspace_reserve watermark chunks ·
  documents the dynamic-pool dead-end and freezes orch on the
  256 KiB static pool until ADR-007 supersedes the question
  (`d6aaaa9`).

### Fixed

- **justfile run recipe** · aligned with current build artifacts
  (`f3bd7fe`).

### Smoke

- **41/41** signature checks · up from 33/33 · adds Path D + A3
  round-trip + sotFS-θ + sotShell extension checks (`e09f6db`).

---

## [v0.3-l8-deception] · 2026-05-22 (proposed)

L1-L8 killer-feature minimal-viable complete. The "asymmetry"
property is end-to-end demonstrable: a Linux ELF binary can't tell
which tier it's in, but the sotShell operator can.

### Added — L6-L8 deception triplet

- **L8 · honey-access tracking** · per-sotBox honey-read count
  surfaced via `sotinfo` · attack-intent telemetry (`ab820e4`).
- **L7 · Tier 2 Mirror Phantom** · `cat /etc/passwd` returns
  sentinel-planted honey users (admin / backer / ops) (`e706777`).
- **L6 · Tier 1 Ghost Mode** · `write()` silently rolled back,
  binary believes the write succeeded (`05fff3d`).

### Added — sotFS subsystem (α → θ)

- **sotFS-α** · DPO graph + 5 rewrites · busybox cat reads
  DPO-graph content (`744bd73`, `f9e2b36`, `e272f65`).
- **sotFS-β** · STO transactions wrap each DPO rewrite (`289b0c2`);
  Phase B · real STO IPC integration (`9476e0b`).
- **sotFS-γ** · WAL serialization + storage-backend interface
  (`98084bb`) · Phase 2a-d · virtio-blk QEMU device, IOPort cap
  delegation, virtqueue, WAL backend swap (`fe66ee3`, `e145c10`,
  `2f8882f`, `cd032bd`).
- **sotFS-ε** · Mirror Phantom · Tier-2 sotfs writes silently
  dropped (`efdb8b6`).
- **sotFS-ζ** · honey-planting API + planted bait files (`0897050`).
- **sotFS-η** · Ollivier-Ricci curvature monitor
  (Forman-Ricci approximation) (`71741ac`).
- **sotFS-θ** · trigger demo + Forman-Ricci rule pack (see v0.4
  cluster).
- **sotFS-ι** · deception-functor type + 3 instances; swap tier-int
  reads to functor predicates (`effcc8f`, `d866d5c`).

### Added — OpenBSD lineage (obsd-α through γ)

- **obsd-α** · vendor `strlcpy` / `strlcat` from OpenBSD (ISC)
  (`3563208`).
- **obsd-β** · vendor `arc4random` + ChaCha20 PRNG · seed
  `AT_RANDOM` (`4fdd85b`).
- **obsd-γ** · mmap guard pages + ASLR jitter (`c7efa73`).

### Added — A3 sentinel rule engine (in-orch)

- In-orch sentinel rule engine + runtime tier promotion (`4fbe72e`).
- Pledge templates + tier-escalation trigger (`7dc6e21`).

### Smoke

- **33/33** signature checks · L1-L8 baseline established
  (`dcaa6e6`).

---

## [v0.2-l5-tier-promotion] · 2026-05-22 (proposed)

Profile system + the first operator-visible asymmetry: sotShell
sees the truth, the sotBox doesn't.

### Added — L4 + L5

- **L4 · sotShell + sotinfo · operator console** · "you are NOT
  on Linux. you are on sotOs." tagline (`e260dc1`, `b74df79`).
- **L4-Phase-B** · command-dispatch loop + PROMOTE_TIER (`ff77310`).
- **L5 · profile system** · Alpine 3.18 + Ubuntu 22.04.3 LTS
  identities · per-spawn switchable (`76f429f`, `be515b5`).

### Added — Spec

- **sotBox Gráfico spec** · Wayland on sotOs (L9-L11 vision)
  (`5c84557`).
- **sotFS · Ollivier-Ricci curvature + deception functor** ·
  research spec (`a8448ee`).
- **OpenBSD lineage spec** · "cannibalize audited primitives"
  (`eaff373`).
- **sotFS · graph-rewriting filesystem on DPO foundations**
  (`b392056`).
- **sotNet · capability-based network stack with STAR tiers**
  (`1bcf980`).

---

## [v0.1-l1-l4-foundation] · 2026-05-21 (proposed)

Foundation · LucAs Linux syscall translator, sotShell baseline, OCC,
cap_ext v1. The system can run static Linux ELF binaries
(L1 hello-world through L3c `cat /proc/self/maps`) end-to-end.

### Added — L1-L3 LucAs runtime

- **L3c** · signals + ioctls + `/proc/self/maps` synthesis
  (`93f1ece`, `326da18`, `ad02e81`, `c8ac142`).
- **L3b** · execve + pipe + dup2 + true concurrency · shared fault
  EP + badged dispatch (`1fb1424`, `cb9e288`, `f6e3393`, `71a110a`,
  `51cd52c`, `a3eb32a`, `ca163fc`).
- **L3a** · orchestrator + fork + wait4 · nested-fault-loop model
  (`950d664`, `b3c2570`, `825dc81`, `e67c8e6`, `1e56d9e`,
  `4256efd`, `a4d34a7`, `4ea834b`, `4bc0bd8`).
- **L2** · `busybox ls /etc` · VFS interface + static + /proc
  backends, mount table, fd table, syscall handlers
  (`21229ce`, `98b209d`, `a1f5b8a`, `db39b27`, `267e66d`,
  `ae8c187`, `546e109`, …).
- **L2 debug** · diagnose seL4 not saving user RSP on syscall trap
  (`07e3c83`) · motivates ADR-005.
- **L1** · Linux hello-world ELF runs end-to-end · stack setup,
  PT_LOAD mapping, exit + write + arch_prctl + brk + uname + mmap +
  getpid + sched_yield (`0772986`, plus ~15 prior commits in the
  same day).
- **LucAs killer-feature architecture spec** (`2b97e8e`).

### Added — Formal foundations

- **STO v2 spec with OCC** · no-lost-update invariant
  (`7a02691`).
- **Real OCC implementation with bounded registry** (`90fe0d0`).
- **Isabelle theories + first refinement theorems · no `sorry`**
  (`2dd0a30`, `124d3ad`).
- **Isabelle session ROOT for sotOs verification** (`124d3ad`).
- **cap_ext** · TLA+ v3 spec + protocol/registry/IPC/test for
  wrap+revoke (`196f0fb`, `253c75b`).
- **TLC v3 + invocations-sequence bound** (`d3d5632`).
- **Bench harness** · IPC baseline, per-op latency, throughput,
  sweep_cost; validated bench_baseline runs end-to-end in QEMU
  (`89e5263`, `d2aee78`).

### Added — Build + bootstrap

- **Fedora bootstrap script for seL4 stack** (`cf6b1f4`).
- **Canonical seL4 layout via symlinks** (`f9a3434`).
- **`sel4runtime` cloned and added to canonical `projects/`**
  (`dad7a8d`).
- **Top-level CMake composition** (`2716115`).
- **`just verify` wires `tla2tools.jar`** (`2d77c6e`).

### Added — Docs / ADRs

- **Architecture, threat model, ADRs (seL4 / libsel4-raw / STO)**
  (`33a4402`).
- **ADR-005** · seL4 kernel patch · user-RSP save on syscall trap
  (ADR · sel4-syscall-rsp-save).
- **ADR-006** · libsel4allocman memset use-after-zero fix · local
  patch in `external/seL4_libs`.
- **ADR-0004 OCC choice, ADR-0005 Isabelle over Coq** (`6bb8d7a`).
- **L1-L16 roadmap + TODO list** (`dc3c333`).
- **One-page pitch for external audiences** (`226cf7a`).

---

## [v0.0-scaffold] · 2026-05-21 (initial)

Repository scaffolding · directory structure, license, justfile,
gitignore, editorconfig.

- `chore: scaffold directory structure` (`f5abec6`).
- `chore: add root config files (gitignore, editorconfig, license, justfile)` (`25d5ac6`).

---

## Notes on the date column

All dated releases above are "proposed" · the project has **no git
tags** at the time of writing. The dates correspond to the
underlying commit cluster (see `git log --oneline --date=short`)
and will be set in stone when the maintainer cuts the corresponding
annotated tags. v0.5-showcase is the next intended tag.
