/* sot/types.h · the basic types and constants of sotOs programs. */
#ifndef SOT_TYPES_H
#define SOT_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sotk/abi.h>

typedef uint64_t sot_word_t;
typedef uint64_t sot_cap_t;
typedef int sot_err_t;
typedef uint8_t sot_Uint8;
typedef uint16_t sot_Uint16;
typedef uint32_t sot_Uint32;
typedef uint64_t sot_Uint64;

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

#endif
