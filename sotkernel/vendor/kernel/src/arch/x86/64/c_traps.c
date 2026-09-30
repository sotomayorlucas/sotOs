/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <config.h>
#include <model/statedata.h>
#include <machine/fpu.h>
#include <kernel/traps.h>
#include <arch/machine/debug.h>
#include <kernel/stack.h>

#include <api/syscall.h>

/* sotOs Linux ABI compat (ADR-005): user RSP at syscall trap.
 * Populated by handle_fastsyscall in traps.S before LOAD_USER_CONTEXT
 * clobbers it.  Read by handleUnknownSyscall to set TCB.registers[RSP]. */
word_t x64KS_user_rsp_save;

/* sotOs Linux ABI compat (ADR-005): user RSP at syscall trap.
 * Populated by handle_fastsyscall in traps.S before LOAD_USER_CONTEXT
 * clobbers it.  Read by handleUnknownSyscall to set TCB.registers[RSP]. */
word_t x64KS_user_rsp_save;

#ifdef CONFIG_VTX
static void NORETURN USED vmlaunch_failed(word_t failInvalid, word_t failValid)
{
    NODE_LOCK_SYS;

    c_entry_hook();

    if (failInvalid) {
        userError("current VMCS pointer is not valid");
    }
    if (failValid) {
        userError("vmlaunch/vmresume error %d", (int)vmread(VMX_DATA_INSTRUCTION_ERROR));
    }

    handleVmEntryFail();
    restore_user_context();
}

static void NORETURN restore_vmx(tcb_t *cur_thread, vcpu_t *vcpu)
{
    restoreVMCS();
#ifdef CONFIG_HARDWARE_DEBUG_API
    /* Do not support breakpoints in VMs, so just disable all breakpoints */
    loadAllDisabledBreakpointState(cur_thread);
#endif
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
    vcpu_restore_guest_msrs(vcpu);
#endif /* CONFIG_X86_64_VTX_64BIT_GUESTS */

    /* attempt to do a vmlaunch/vmresume */
    asm volatile(
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
        // Save host's GS, Shadow GS, and FS
        "mov $0xC0000101, %%ecx\n"
        "rdmsr\n"
        "shl $0x20,%%rdx\n"
        "or %%rdx, %%rax\n"
        "mov %%rax, %%r11\n" // R11 has GS
        "swapgs\n"
        "rdmsr\n"
        "shl $0x20,%%rdx\n"
        "or %%rdx,%%rax\n"
        "mov %%rax, %%r12\n" // R12 has Shadow GS
        "mov $0xC0000100, %%ecx\n"
        "rdmsr\n"
        "shl $0x20,%%rdx\n"
        "or %%rdx, %%rax\n"
        "mov %%rax, %%r13\n" // R13 has FS
        "movq %[host_msr], %%rsp\n" // host_gs
        "pushq %%r13\n"
        "pushq %%r12\n"
        "pushq %%r11\n"

        // Restore guest's GS and Shadow GS
        "mov $0xC0000101, %%ecx\n"
        "swapgs\n"
        "movq %[guest_msr], %%rsp\n" // guest_gs
        "popq %%rax\n"       // GS
        "mov %%rax,%%rdx\n"
        "shr $0x20,%%rdx\n"
        "wrmsr\n"
        "swapgs\n"
        "popq %%rax\n"       // Shadow GS
        "mov %%rax,%%rdx\n"
        "shr $0x20,%%rdx\n"
        "wrmsr\n"
        "swapgs\n"
        "mov $0xC0000100, %%ecx\n"
        "popq %%rax\n"       // FS
        "mov %%rax,%%rdx\n"
        "shr $0x20,%%rdx\n"
        "wrmsr\n"
        "movq %[guest_regs], %%rsp\n"
#else /* not CONFIG_X86_64_VTX_64BIT_GUESTS */
        // Set our stack pointer to the top of the tcb so we can efficiently pop
        "movq %[guest_regs], %%rsp\n"
#endif /* CONFIG_X86_64_VTX_64BIT_GUESTS */
        "cmpq $0x1, (%[launched])\n" // is the VM launched already?
        "jne launch\n"
        "popq %%rax\n"
        "popq %%rbx\n"
        "popq %%rcx\n"
        "popq %%rdx\n"
        "popq %%rsi\n"
        "popq %%rdi\n"
        "popq %%rbp\n"
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
        "popq %%r8\n"
        "popq %%r9\n"
        "popq %%r10\n"
        "popq %%r11\n"
        "popq %%r12\n"
        "popq %%r13\n"
        "popq %%r14\n"
        "popq %%r15\n"
#else /* not CONFIG_X86_64_VTX_64BIT_GUESTS */
#ifdef ENABLE_SMP_SUPPORT
        "swapgs\n"
#endif
#endif /* CONFIG_X86_64_VTX_64BIT_GUESTS */
        "vmresume\n" // yes, do the vmresume
        "jmp done\n"

        "launch:\n"
        "popq %%rax\n"
        "popq %%rbx\n"
        "popq %%rcx\n"
        "popq %%rdx\n"
        "popq %%rsi\n"
        "popq %%rdi\n"
        "popq %%rbp\n"
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
        "popq %%r8\n"
        "popq %%r9\n"
        "popq %%r10\n"
        "popq %%r11\n"
        "popq %%r12\n"
        "popq %%r13\n"
        "popq %%r14\n"
        "popq %%r15\n"
#else /* not CONFIG_X86_64_VTX_64BIT_GUESTS */
#ifdef ENABLE_SMP_SUPPORT
        "swapgs\n"
#endif
#endif /* CONFIG_X86_64_VTX_64BIT_GUESTS */
        "vmlaunch\n" // no, do the vmlaunch

        "done:\n"
        "setb %%al\n"
        "sete %%bl\n"
        "movzx %%al, %%rdi\n"
        "movzx %%bl, %%rsi\n"
        // if we get here we failed

#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
        // Restore host's GS, Shadow GS, and FS
        "sub $0xA8, %%rsp\n" // 15 * 8 (regs) + 3 * 8 (guest_msr) + 3 * 8 (host_msr)
        "mov $0xC0000101, %%ecx\n"
        "pop %%rax\n"
        "movq %%rax, %%rdx\n"
        "shr $0x20, %%rdx\n"
        "wrmsr\n" // GS
        "swapgs\n"
        "pop %%rax\n"
        "movq %%rax, %%rdx\n"
        "shr $0x20, %%rdx\n"
        "wrmsr\n" // Shadow GS
        "mov $0xC0000100, %%ecx\n"
        "pop %%rax\n"
        "movq %%rax, %%rdx\n"
        "shr $0x20, %%rdx\n"
        "wrmsr\n" // FS

#else /* not CONFIG_X86_64_VTX_64BIT_GUESTS */
#ifdef ENABLE_SMP_SUPPORT
        "swapgs\n"
        "movq %%gs:%c[stack_offset], %%rsp\n"
#else
        "leaq kernel_stack_alloc + %c[stack_size], %%rsp\n"
#endif
#endif /* CONFIG_X86_64_VTX_64BIT_GUESTS */
        "leaq vmlaunch_failed(%%rip), %%rax\n"
        "jmp *%%rax\n"
        :
        : [guest_regs]"r"(vcpu->gp_registers),
        [launched]"r"(&vcpu->launched),
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
        [stack_size]"i"(BIT(CONFIG_KERNEL_STACK_BITS)),
        [guest_msr]"r"(vcpu->guest_msr_registers),
        [host_msr]"r"(vcpu->host_msr_registers)
#else /* not CONFIG_X86_64_VTX_64BIT_GUESTS */
        [stack_size]"i"(BIT(CONFIG_KERNEL_STACK_BITS))
#ifdef ENABLE_SMP_SUPPORT
        , [stack_offset]"i"(OFFSETOF(nodeInfo_t, stackTop))
#endif
#endif /* CONFIG_X86_64_VTX_64BIT_GUESTS */
        // Clobber memory so the compiler is forced to complete all stores
        // before running this assembler. Leave rbx, r8, r9 and r10 not clobbered
        // so that the inputs get pinned to those general purpose registers.
        : "memory", "cc", "rax", "rcx", "rdx", "r11", "r12", "r13", "r14", "r15"
    );
    UNREACHABLE();
}
#endif

void VISIBLE NORETURN restore_user_context(void)
{
    c_exit_hook();

    NODE_UNLOCK_IF_HELD;

    /* we've now 'exited' the kernel. If we have a pending interrupt
     * we should 'enter' it again */
    if (ARCH_NODE_STATE(x86KSPendingInterrupt) != int_invalid) {
        interrupt_t irq = servicePendingIRQ();
        /* reset our stack and jmp to the IRQ entry point */
        asm volatile(
            "movq %[stack_top], %%rsp\n"
            "movq %[syscall], %%rsi\n"
            "movq %[irq], %%rdi\n"
            "call c_handle_interrupt"
            :
            : [stack_top] "r"(&(kernel_stack_alloc[CURRENT_CPU_INDEX()][BIT(CONFIG_KERNEL_STACK_BITS)])),
            [syscall] "i"(0), /* syscall is unused for irq path */
            [irq] "r"((seL4_Word)irq)
            : "memory");
        UNREACHABLE();
    }

    tcb_t *cur_thread = NODE_STATE(ksCurThread);
    word_t *irqstack = x64KSIRQStack[CURRENT_CPU_INDEX()];
#ifdef CONFIG_VTX
    vcpu_t *vcpu = cur_thread->tcbArch.tcbVCPU;
    if (thread_state_ptr_get_tsType(&cur_thread->tcbState) == ThreadState_RunningVM) {
        vcpu_fpu_to_guest(cur_thread, vcpu);
        restore_vmx(cur_thread, vcpu);
    } else if (vcpu) {
        vcpu_fpu_to_host(cur_thread, vcpu);
    }
#endif

#ifdef CONFIG_HARDWARE_DEBUG_API
    restore_user_debug_context(cur_thread);
#endif

#ifdef ENABLE_SMP_SUPPORT
#ifdef CONFIG_KERNEL_SKIM_WINDOW
    word_t user_cr3 = MODE_NODE_STATE(x64KSCurrentUserCR3);
#endif /* CONFIG_KERNEL_SKIM_WINDOW */
    swapgs();
#endif /* ENABLE_SMP_SUPPORT */

    if (config_set(CONFIG_KERNEL_X86_IBRS_BASIC)) {
        x86_disable_ibrs();
    }

    // Check if we are returning from a syscall/sysenter or from an interrupt
    // There is a special case where if we would be returning from a sysenter,
    // but are current singlestepping, do a full return like an interrupt
    /* sotOs · daVE Hito 7 (WoW64) · un hilo de COMPATIBILIDAD vuelve SIEMPRE
     * por iretq.
     *
     * `sysretq` no restaura CS de ningun lado: lo toma de IA32_STAR, que
     * lleva el selector de 64 bits.  O sea que un hilo de 32 bits que
     * volviera por la salida rapida quedaria en modo de 64 bits sin que nadie
     * lo pidiera, y la siguiente instruccion se decodificaria con otro ancho
     * — un fallo que no parece un fallo, sino codigo que hace otra cosa.
     *
     * El marco de iretq SI lleva CS, y es el unico camino que puede
     * devolverle al hilo el segmento en el que estaba. */
    if (likely(cur_thread->tcbArch.tcbContext.registers[Error] == -1) &&
        !(cur_thread->tcbFlags & seL4_TCBFlag_compat32) &&
        (!config_set(CONFIG_SYSENTER) || !config_set(CONFIG_HARDWARE_DEBUG_API)
         || ((cur_thread->tcbArch.tcbContext.registers[FLAGS] & FLAGS_TF) == 0))) {
        if (config_set(CONFIG_KERNEL_SKIM_WINDOW)) {
            /* if we are using the SKIM window then we are trying to hide kernel state from
             * the user in the case of Meltdown where the kernel region is effectively readable
             * by the user. To prevent a storage channel across threads through the irq stack,
             * which is indirectly controlled by the user, we need to clear the stack. We perform
             * this here since when we return *from* an interrupt we must use this stack and
             * cannot clear it. This means if we restore from interrupt, then enter from a syscall
             * and switch to a different thread we must either on syscall entry, or before leaving
             * the kernel, clear the irq stack. */
            irqstack[0] = 0;
            irqstack[1] = 0;
            irqstack[2] = 0;
            irqstack[3] = 0;
            irqstack[4] = 0;
            irqstack[5] = 0;
        }
        if (config_set(CONFIG_SYSENTER)) {
            cur_thread->tcbArch.tcbContext.registers[FLAGS] &= ~FLAGS_IF;
#if defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW)
            register word_t user_cr3_r11 asm("r11") = user_cr3;
#endif
            asm volatile(
                // Set our stack pointer to the top of the tcb so we can efficiently pop
                "movq %0, %%rsp\n"
                "popq %%rdi\n"
                "popq %%rsi\n"
                "popq %%rax\n"
                "popq %%rbx\n"
                "popq %%rbp\n"
                "popq %%r12\n"
                "popq %%r13\n"
                "popq %%r14\n"
                // skip RDX
                "addq $8, %%rsp\n"
                "popq %%r10\n"
                "popq %%r8\n"
                "popq %%r9\n"
                "popq %%r15\n"
                //restore RFLAGS
                "popfq\n"
                // reset interrupt bit
                "orq %[IF], -8(%%rsp)\n"
                // Restore NextIP
                "popq %%rdx\n"
                // Skip ERROR
                "addq $8, %%rsp\n"
                // Restore RSP
                "popq %%rcx\n"
                // Skip FaultIP
                "addq $8, %%rsp\n"
#if defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW)
                "popq %%rsp\n"
                "movq %%r11, %%cr3\n"
                "movq %%rsp, %%r11\n"
#else
                "popq %%r11\n"
#ifdef CONFIG_KERNEL_SKIM_WINDOW
                "movq (x64KSCurrentUserCR3), %%rsp\n"
                "movq %%rsp, %%cr3\n"
#endif /* CONFIG_KERNEL_SKIM_WINDOW */
#endif /* defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW) */
                // More register but we can ignore and are done restoring
                // enable interrupt disabled by sysenter
                "sti\n"
                SYSEXITQ "\n"
                :
                : "r"(&cur_thread->tcbArch.tcbContext.registers[RDI]),
#if defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW)
                "r"(user_cr3_r11),
#endif
                [IF] "i"(FLAGS_IF)
                // Clobber memory so the compiler is forced to complete all stores
                // before running this assembler
                : "memory"
            );
        } else {
            asm volatile(
                // Set our stack pointer to the top of the tcb so we can efficiently pop
                "movq %0, %%rsp\n"
                "popq %%rdi\n"
                "popq %%rsi\n"
                "popq %%rax\n"
                "popq %%rbx\n"
                "popq %%rbp\n"
                "popq %%r12\n"
                "popq %%r13\n"
                "popq %%r14\n"
                "popq %%rdx\n"
                "popq %%r10\n"
                "popq %%r8\n"
                "popq %%r9\n"
                "popq %%r15\n"
                //restore RFLAGS
                "popq %%r11\n"
                // Restore NextIP
#if defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW)
                "popq %%rsp\n"
                "movq %%rcx, %%cr3\n"
                "movq %%rsp, %%rcx\n"
#else
                "popq %%rcx\n"
#ifdef CONFIG_KERNEL_SKIM_WINDOW
                "movq (x64KSCurrentUserCR3), %%rsp\n"
                "movq %%rsp, %%cr3\n"
#endif /* CONFIG_KERNEL_SKIM_WINDOW */
#endif /* defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW) */
                // clear RSP to not leak information to the user
                "xor %%rsp, %%rsp\n"
                // More register but we can ignore and are done restoring
                // enable interrupt disabled by sysenter
                "sysretq\n"
                :
                : "r"(&cur_thread->tcbArch.tcbContext.registers[RDI])
#if defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW)
                , "c"(user_cr3)
#endif
                // Clobber memory so the compiler is forced to complete all stores
                // before running this assembler
                : "memory"
            );
        }
    } else {
        /* construct our return from interrupt frame */
#ifdef CONFIG_KERNEL_SKIM_WINDOW
        /* Have to zero this to prevent storage channel */
        irqstack[0] = 0;
#endif
        /* sotOs · daVE Hito 7 · DS y ES TAMBIEN, y esto no es cosmetica.
         *
         * En modo largo el procesador IGNORA DS y ES, asi que este kernel
         * nunca los carga: valen lo que quedo, que suele ser el selector
         * nulo.  En modo COMPATIBILIDAD se vuelven a usar, y un DS nulo hace
         * que CUALQUIER acceso a memoria dispare #GP.
         *
         * El sintoma fue exacto y engañoso: el `mov eax, imm32` corrio (rax
         * traia la magia) y el `mov [addr], eax` de la instruccion siguiente
         * murio con vector 13.  O sea que el modo se habia entrado bien y el
         * codigo se decodificaba bien — lo que faltaba era un segmento de
         * datos.  GDT_DS_3 ya es plano de 32 bits y sirve tal cual. */
        /* sotOs · daVE Hito 7 · EL TEB DE 32 BITS VIVE EN `fs:`, Y AHI LA
         * BASE SALE DEL DESCRIPTOR, NO DEL MSR.
         *
         * En modo largo, `fs:` usa la base de 64 bits del MSR FSBASE y el
         * selector no importa — por eso `seL4_TCB_SetTLSBase` alcanza.  En
         * modo COMPATIBILIDAD el procesador vuelve a la regla de siempre: la
         * base sale del descriptor del selector cargado, y con un selector
         * NULO cualquier acceso `fs:` dispara #GP.
         *
         * Eso es exactamente lo que hace `mov eax, fs:[0x30]` —la lectura del
         * PEB, y la comprobacion anti-depurador mas comun que existe en codigo
         * de 32 bits— asi que sin esto una muestra de 32 bits no se muere
         * «por WoW64»: se muere en su primera instruccion interesante.
         *
         * Windows lo resuelve igual: el TEB de 32 bits se alcanza por un
         * selector cuyo descriptor tiene la base del TEB.  Aqui se reprograma
         * GDT_FS con la base del hilo en cada vuelta a usuario.  Es barato
         * —dos escrituras a memoria— y solo ocurre para los hilos marcados. */
        if (cur_thread->tcbFlags & seL4_TCBFlag_compat32) {
            uint32_t b32 = (uint32_t)getRegister(cur_thread, FS_BASE);
            gdt_entry_t *gdt = x86KSGlobalState[CURRENT_CPU_INDEX()].x86KSgdt;
            gdt[GDT_FS] = gdt_entry_gdt_data_up_new(
                              (b32 >> 24) & 0xFF,   /* base high  */
                              1,                    /* granularity */
                              1,                    /* op size · 32 bits */
                              0,                    /* avl */
                              0xf,                  /* limit high */
                              1,                    /* present */
                              3,                    /* dpl */
                              1,                    /* always 1 */
                              (b32 >> 16) & 0xFF,   /* base mid   */
                              b32 & 0xFFFF,         /* base low   */
                              0xffff                /* limit low  */
                          );
            asm volatile("mov %0, %%fs" :: "r"((uint16_t)SEL_FS));
        }
        irqstack[1] = getRegister(cur_thread, NextIP);
        /* sotOs · daVE Hito 7 · el CS sale de la BANDERA, no del arreglo de
         * registros.  `seL4_UserContext` no expone CS —el kernel lo pone— asi
         * que la unica forma de que un servidor raiz pida modo compatibilidad
         * es una bandera de TCB, igual que ADR-006 hizo con linuxABI.
         *
         * Derivarlo aqui y no guardarlo en `registers[CS]` es a proposito: si
         * estuviera en los dos sitios, un `seL4_TCB_WriteRegisters` que no
         * supiera de esto devolveria el hilo a 64 bits sin decirlo. */
        irqstack[2] = (cur_thread->tcbFlags & seL4_TCBFlag_compat32)
                      ? SEL_CS_3_32 : getRegister(cur_thread, CS);
        irqstack[3] = getRegister(cur_thread, FLAGS);
        irqstack[4] = getRegister(cur_thread, RSP);
        /* La PILA tambien · `pusha` moria con #SS por la misma razon que el
         * `mov` moria con #GP: el descriptor de datos de 64 bits es
         * expand-down. */
        irqstack[5] = (cur_thread->tcbFlags & seL4_TCBFlag_compat32)
                      ? SEL_DS_3_32 : getRegister(cur_thread, SS);
        asm volatile(
            /* sotOs · daVE Hito 7 · DS y ES, Y ANTES DE LOS POPS.
             *
             * En modo largo el procesador IGNORA DS y ES, asi que este kernel
             * nunca los carga: valen lo que quedo, que suele ser el selector
             * NULO.  En modo COMPATIBILIDAD vuelven a usarse, y un DS nulo
             * hace que cualquier acceso a memoria dispare #GP.
             *
             * El sintoma fue exacto y engañoso: `mov eax, imm32` corrio (rax
             * traia la magia, asi que el modo y el ancho eran correctos) y el
             * `mov [addr], eax` que venia detras murio con vector 13.  Lo que
             * faltaba no era el modo: era el segmento de datos.
             *
             * Va DENTRO del bloque y antes de los `pop` porque todos los
             * registros que el operando podria ocupar se sobreescriben mas
             * abajo — un `mov` a `ds` puesto fuera del bloque se hace con un
             * registro que el bloque pisa.
             *
             * Se carga SIEMPRE y no solo para los hilos de 32 bits: en modo
             * largo el valor es inerte, y una rama aqui costaria mas que el
             * `mov`.  GDT_DS_3 ya es plano de 32 bits y sirve para los dos. */
            "mov %w[uds], %%ds\n"
            "mov %w[uds], %%es\n"
            // Set our stack pointer to the top of the tcb so we can efficiently pop
            "movq %0, %%rsp\n"
            "popq %%rdi\n"
            "popq %%rsi\n"
            "popq %%rax\n"
            "popq %%rbx\n"
            "popq %%rbp\n"
            "popq %%r12\n"
            "popq %%r13\n"
            "popq %%r14\n"
            "popq %%rdx\n"
            "popq %%r10\n"
            "popq %%r8\n"
            "popq %%r9\n"
            "popq %%r15\n"
            /* skip RFLAGS, Error, NextIP, RSP, and FaultIP */
            "addq $40, %%rsp\n"
            "popq %%r11\n"

#if defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW)
            /* pop into rsp as we're done with the stack for now and we need to
             * preserve our rcx value as it has our next cr3 value */
            "popq %%rsp\n"
#else
            "popq %%rcx\n"
#endif /* defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW) */

#ifdef ENABLE_SMP_SUPPORT
            // Swapping gs twice here is worth it as it allows us to efficiently
            // set the user gs base previously
            "swapgs\n"
#ifdef CONFIG_KERNEL_SKIM_WINDOW
            /* now we stash rcx in the scratch space that we can access once we've
             * loaded the user cr3 */
            "movq %%rsp, %%gs:%c[scratch_offset]\n"
#endif /* CONFIG_KERNEL_SKIM_WINDOW */
            "movq %%gs:8, %%rsp\n"
#ifdef CONFIG_KERNEL_SKIM_WINDOW
            /* change to the user address space and then load the value of rcx that
             * we stashed */
            "movq %%rcx, %%cr3\n"
            "movq %%gs:%c[scratch_offset], %%rcx\n"
#endif /* CONFIG_KERNEL_SKIM_WINDOW */
            "addq $8, %%rsp\n"
            // Switch to the user GS value
            "swapgs\n"
#else /* !ENABLE_SMP_SUPPORT */
#ifdef CONFIG_KERNEL_SKIM_WINDOW
            "movq (x64KSCurrentUserCR3), %%rsp\n"
            "movq %%rsp, %%cr3\n"
#endif /* CONFIG_KERNEL_SKIM_WINDOW */
            "leaq x64KSIRQStack + 8, %%rsp\n"
#endif /* ENABLE_SMP_SUPPORT */
            "iretq\n"
            :
            : "r"(&cur_thread->tcbArch.tcbContext.registers[RDI])
            /* Para un hilo de compatibilidad, el dato que CRECE HACIA ARRIBA;
             * para los demas, el de siempre (que en modo largo es inerte). */
            , [uds] "r"((word_t)((cur_thread->tcbFlags & seL4_TCBFlag_compat32)
                                 ? SEL_DS_3_32 : SEL_DS_3))
#if defined(ENABLE_SMP_SUPPORT) && defined(CONFIG_KERNEL_SKIM_WINDOW)
            , "c"(user_cr3)
            , [scratch_offset] "i"(nodeSkimScratchOffset)
#endif
            // Clobber memory so the compiler is forced to complete all stores
            // before running this assembler
            : "memory"
        );
    }
    UNREACHABLE();
}

void VISIBLE NORETURN c_x64_handle_interrupt(int irq, int syscall);
void VISIBLE NORETURN c_x64_handle_interrupt(int irq, int syscall)
{
    if (config_set(CONFIG_KERNEL_X86_IBRS_BASIC)) {
        x86_enable_ibrs();
    }
    word_t *irq_stack = x64KSIRQStack[CURRENT_CPU_INDEX()];
    setRegister(NODE_STATE(ksCurThread), Error, irq_stack[0]);
    /* In the case of an interrupt the NextIP and the FaultIP should be the same value,
     * i.e. the address of the instruction the CPU was about to execute before the
     * interrupt. This is the 5th value pushed on by the hardware, so indexing from
     * the bottom is x64KSIRQStack[1] */
    setRegister(NODE_STATE(ksCurThread), NextIP, irq_stack[1]);
    setRegister(NODE_STATE(ksCurThread), FaultIP, irq_stack[1]);
    setRegister(NODE_STATE(ksCurThread), FLAGS, irq_stack[3]);
    setRegister(NODE_STATE(ksCurThread), RSP, irq_stack[4]);
    c_handle_interrupt(irq, syscall);
    UNREACHABLE();
}
