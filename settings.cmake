# sotOs · seL4 build settings
# Loaded by CMake via -C settings.cmake at configure time.

# Architecture & platform
set(KernelArch          "x86"   CACHE STRING "")
set(KernelSel4Arch      "x86_64" CACHE STRING "")
set(KernelX86Sel4Arch   "x86_64" CACHE STRING "")
set(KernelPlatform      "pc99"  CACHE STRING "")

# Debug builds: enable kernel printf + debug putchar (serial 0x3f8)
set(KernelDebugBuild           ON  CACHE BOOL "")
set(KernelPrinting             ON  CACHE BOOL "")
set(KernelVerificationBuild    OFF CACHE BOOL "")

# sotOs ADR-005: disable KernelSkimWindow (Meltdown mitigation) so the
# Linux ABI compatibility patch (save user RSP on syscall trap) can
# write to kernel data from the syscall entry path. Without SKIM, the
# kernel address space is mapped in user CR3 too, so the save works.
# This is a dev-build tradeoff · production builds for Meltdown-vulnerable
# CPUs need a proper trampoline-page solution.
set(KernelSkimWindow           OFF CACHE BOOL "")

# Build a Tickless/fast scheduler suitable for QEMU
set(KernelMaxNumNodes          "1"   CACHE STRING "")
set(KernelOptimisation         "-O2" CACHE STRING "")

# Userland: enable libc support
set(LibSel4MuslcSys            ON  CACHE BOOL "")
set(LibSel4DebugFunctionInstrumentation OFF CACHE BOOL "")

# Image generation
set(KernelRootCNodeSizeBits    "16" CACHE STRING "") # 13→16 (8K→64K slots) for L11-β-2 CPython embed · root needs ~6500 frame caps for 26 MiB orch.elf
