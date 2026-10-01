#include <lucas/gt.h>
#include <lucas/gm.h>
#include <lucas/linuxabi_flag.h>
#include "client_setup.h"
#include "state.h"

#include <sotutils/mapping.h>
#include <sotutils/api.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <sotapi/sotapi.h>
#include <simple/simple.h>
#include <orch/sotbox.h>   /* orch_get_fault_ep */
#include <stdio.h>
#include <string.h>

int lucas_client_setup(lucas_state_t *st) {
    int err;

    /* The sotbox's CNode, with the badged fault endpoint in slot 1 (see gm_client_cnode_new) */
    err = gm_client_cnode_new(st, "lucas");
    if (err) return err;

    /* Its first thread: IPC buffer mapped at ipc_vaddr, TCB configured to fault to slot 1, at our priority. */
    gm_obj_t ipc_frame_obj, tcb_obj;
    uintptr_t ipc_vaddr = 0x7ffff1000000UL;
    err = gm_thread_create(st, ipc_vaddr, &tcb_obj, &ipc_frame_obj);
    if (err) { printf("[lucas] client thread creation failed (stage %d)\n", err); return err; }
    st->client_ipc_buffer_frame = ipc_frame_obj.cptr;
    st->client_ipc_buffer_obj = ipc_frame_obj;   /* P2a · capture for teardown (.ut cookie) */
    st->client_tcb = tcb_obj.cptr;
    st->client_tcb_obj = tcb_obj;                /* P2a · capture for teardown (.ut cookie) */

    /* ADR-006 · mark this as a Linux-ABI thread so the kernel routes ALL its
     * syscalls to UnknownSyscall (LUCAS dispatches; avoids the seL4 syscall-selector
     * collision on e.g. poll(timeout=-1)). clear=0, set=linuxABI. */
    /* FAIL CLOSED · this flag is the whole containment, not a nicety.
     *
     * The kernel gate it installs (c_traps.c) routes EVERY syscall of this
     * thread to handleUnknownSyscall before any cap invocation can happen. With
     * it set, the thread cannot invoke the fault EP it holds no matter what
     * rights that cap carries. Without it, it can.
     *
     * This used to print and continue to the Resume, which resumed a thread with
     * a live cap on the endpoint that serves every other sotbox. The narrowed
     * rights above make that far less useful to an attacker, but "less useful"
     * is not the property being claimed here -- so this returns instead. */
    err = lucas_set_linuxabi(st->client_tcb, "sotbox main tcb");
    if (err) {
        printf("[lucas] REFUSING to start the sotbox uncontained\n");
        return err;
    }

    /* Write initial registers: RIP = entry_point, RSP = stack_top, all else 0.
     * sot_UserContext on x86_64 has fields: rip, rsp, rflags, rax..r15,
     * fs_base, gs_base (confirmed from
     * external/kernel/libsotapi/sot_arch_include/x86_64/sotapi/sot_arch/types.h). */
    sot_UserContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.rip = (sot_word_t)st->entry_point;
    ctx.rsp = (sot_word_t)st->stack_top;
    if (LUCAS_ABI_IS_NT(st->abi)) {
        /* Andamio del Hito 1a · el HANDLE de la consola entra en rcx.  Lo
         * reemplaza NtCreateFile sobre \Device\ConDrv en el Hito 2, y hasta
         * entonces la convencion esta escrita en los dos extremos. */
        ctx.rcx = (sot_word_t)st->dave_entry_rcx;
    }
#ifdef LUCAS_TRACE_L2_WR
    printf("[l:wr-client_setup:182] tcb=%lu rax=0x%lx rip=0x%lx (initial)\n",
           (unsigned long)st->client_tcb,
           (unsigned long)ctx.rax,
           (unsigned long)ctx.rip);
#endif
    if (LUCAS_ABI_IS_NT(st->abi)) {
        /* El TEB de Windows vive en gs:0 · sin esta base, `gs:0x60` lee de la
         * direccion 0 y el primer GetModuleHandleA se lleva la caja por
         * delante, con un fallo que no se parece a «falta la base de GS».
         *
         * Se escribe el contexto ENTERO (incluye fs_base y gs_base); el resto
         * de lucAs escribe 18 palabras y deja las dos bases quietas, que es lo
         * correcto para Linux porque ahi las gobierna arch_prctl. */
        ctx.gs_base = (sot_word_t)st->dave_gs_base;
        /* Y la de FS · el TEB de 32 bits.  En modo compatibilidad `fs:` sigue
         * saliendo del MSR FSBASE, asi que la misma escritura sirve. */
        ctx.fs_base = (sot_word_t)st->dave_fs_base;
    }
    err = gt_write_regs(st->client_tcb, sizeof(ctx)/sizeof(sot_word_t), &ctx);
    if (err) { printf("[lucas] WriteRegisters failed (%d)\n", err); return err; }

    printf("[lucas] client TCB configured · badged_ep=%lu (badge=%d) cnode=%lu tcb=%lu\n",
           (unsigned long)st->fault_ep, st->slot_index + 1,
           (unsigned long)st->client_cnode,
           (unsigned long)st->client_tcb);
    return 0;
}

int lucas_client_resume(lucas_state_t *st) {
    extern void lucas_doom_probe(const char *tag);
    /* daVE Hito 7 · una imagen de 32 bits corre en modo COMPATIBILIDAD.
     *
     * La bandera va ANTES del Resume · ponerla despues es una carrera que
     * gana el hilo, y lo que perderia son sus primeras instrucciones
     * decodificadas con el ancho equivocado. */
    if (st->abi == LUCAS_ABI_NT32) {
        int ferr = gt_set_flags(st->client_tcb, sot_TCBFlag_linuxABI | sot_TCBFlag_compat32);
        if (ferr)
            printf("[lucas] SetFlags(compat32) fallo (%d) · el PE32 correria "
                   "en 64 bits y se decodificaria mal\n", ferr);
    }
    lucas_doom_probe("client_resume:PRE-TCB_Resume");
    int err = gt_resume(st->client_tcb);
    lucas_doom_probe("client_resume:POST-TCB_Resume");
    if (err) printf("[lucas] TCB_Resume failed (%d)\n", err);
    else      printf("[lucas] client resumed · executing %s\n",
                     st->abi == LUCAS_ABI_NT32 ? "PE32 (ABI NT · 32 bits)"
                   : st->abi == LUCAS_ABI_NT   ? "PE32+ (ABI NT)"
                                               : "Linux ELF");
    return err;
}
