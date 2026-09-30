# sotkernel/compat — programs written for seL4, running on sotKernel

What is here: the layer that lets sotOs's user space (root, orch, LucAs, daVE, ...) run on sotKernel without rewriting its
~3600 seL4 call sites.

- `include/sotk/sel4_syscalls.h` — replaces libsel4's syscall primitives (`x64_sys_*`) when compiled with `-DSOTK`
  (`patches/kernel/0004`).  Send/Call/Recv/Reply go to sotKernel's IPC; a `Call` on a kernel-object capability comes back
  `-ENOTEP` and lands in `src/sotk_invoke.c`.
- `src/sotk_invoke.c` — decodes libsel4's invocation stubs (CNode_*, TCB_*, Untyped_Retype, X86_Page_*, IOPort, IRQ) into
  sotKernel's `SOT_SYS_OBJ` operations.  `tests/api_test.c` runs the real stubs against it (`compat/build_test.sh`).
- `src/sotk_root.c` / `src/sotk_start.S` — the root task's entry (`_sotk_start`): builds a seL4-style `seL4_BootInfo` and the
  fixed `seL4_CapInitThread*` slots from the kernel's boot info, then continues at the real `_sel4_start`.
- `include/allocman/utspace/sotk.h`, `src/utspace_sotk.c` — allocman's untyped allocator for arena-based objects
  (`patches/seL4_libs/0002`).
- `CMakeLists.txt` — the `sotk_compat` library, linked into every user-space executable of a SOTK build.

Build the whole user space for sotKernel (the seL4 build in `build/` is untouched):

    mkdir build-sotk && cd build-sotk && ../init-build.sh -DSOTK=ON && ninja sotk_root_image   # images/sotk-root.elf

Boot it (the pool, capability and slot tables of the kernel are build parameters; a production image uses the big ones):

    SOTK_MEM_PAGES=131072 SOTK_MAX_CAPS=262144 SOTK_ARENA_MAX=1024 SOTK_ROOT_SLOTS=131072 sotkernel/tools/build_kernel.sh /tmp/k.elf
    qemu-system-x86_64 -kernel /tmp/k.elf -initrd build-sotk/images/sotk-root.elf -m 2048 -cpu max -smp 2 -nographic \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04
