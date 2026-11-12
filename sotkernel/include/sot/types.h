/* sot/types.h · the basic types and constants of sotOs programs. */
#ifndef SOT_TYPES_H
#define SOT_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sotk/abi.h>

#ifdef SOT_HOST_IPC
#include <sotapi/sotapi.h>	/* the host tests' stub of the legacy message API (the stubs under tests/host) */
#endif

typedef uint64_t sot_word_t;
typedef uint64_t sot_cap_t;
typedef int sot_err_t;
typedef uint8_t sot_Uint8;
typedef uint16_t sot_Uint16;
typedef uint32_t sot_Uint32;
typedef uint64_t sot_Uint64;

#define sot_CapNull ((sot_cap_t)0)
#define sot_MsgMaxLength SOT_MSG_MAX
#define sot_PageBits 12
#define sot_LargePageBits 21
#define sot_WordBits 64

/* the rights a mapping or a capability carries: SOT_R | SOT_W | SOT_X */
typedef uint32_t sot_CapRights_t;
#define sot_NoRights ((sot_CapRights_t)0)
#define sot_CanRead ((sot_CapRights_t)SOT_R)
#define sot_ReadWrite ((sot_CapRights_t)(SOT_R | SOT_W))
#define sot_AllRights ((sot_CapRights_t)(SOT_R | SOT_W | SOT_X))

static inline sot_CapRights_t
sot_CapRights_new(int grant_reply, int grant, int can_read, int can_write)
{
	(void)grant_reply;
	(void)grant;
	return (can_read ? SOT_R : 0) | (can_write ? SOT_W : 0);
}
static inline int sot_CapRights_get_capAllowRead(sot_CapRights_t r) { return (r & SOT_R) != 0; }
static inline int sot_CapRights_get_capAllowWrite(sot_CapRights_t r) { return (r & SOT_W) != 0; }

/* page attributes of a mapping */
typedef uint32_t sot_X86_VMAttributes;
#define sot_X86_Default_VMAttributes 0u
#define sot_X86_ExecuteNever 4u

/* the registers of a stopped thread, in the order the kernel's struct sot_regs keeps them */
typedef struct sot_UserContext_ {
	sot_word_t rip, rsp, rflags, rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15;
	sot_word_t fs_base, gs_base;
} sot_UserContext;


#define sot_NoError 0

/* thread flags (SOT_OBJ_TCB_FLAGS) */
typedef enum {
	sot_TCBFlag_NoFlag = 0x0,
	sot_TCBFlag_linuxABI = 0x2,	/* every system call of the thread becomes a fault for its handler (a Linux guest) */
	sot_TCBFlag_compat32 = 0x4,	/* the thread runs in 32-bit compatibility mode */
} sot_TCBFlag;

/* the words of the fault frame a handler receives for a guest's system call, in order (the kernel writes it in this layout) */
enum {
	sot_UnknownSyscall_RAX, sot_UnknownSyscall_RBX, sot_UnknownSyscall_RCX, sot_UnknownSyscall_RDX, sot_UnknownSyscall_RSI,
	sot_UnknownSyscall_RDI, sot_UnknownSyscall_RBP, sot_UnknownSyscall_R8, sot_UnknownSyscall_R9, sot_UnknownSyscall_R10,
	sot_UnknownSyscall_R11, sot_UnknownSyscall_R12, sot_UnknownSyscall_R13, sot_UnknownSyscall_R14, sot_UnknownSyscall_R15,
	sot_UnknownSyscall_FaultIP, sot_UnknownSyscall_SP, sot_UnknownSyscall_FLAGS, sot_UnknownSyscall_Syscall,
	sot_UnknownSyscall_Length,
};

#endif
