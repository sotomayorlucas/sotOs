/* vmm_vmi.h -- reading a guest from outside: its page tables, its memory, and the few Windows structures a trap needs to make sense
 * of its arguments (docs/hybrid-guest-plan.md, I3).  Everything here is ring 3, has no state, and trusts nothing the guest holds:
 * every address is walked, every length is checked against a bound the caller gives, and a structure that does not look right is
 * refused, never guessed at.  The offsets that change between Windows builds are not here: they come in a table (struct vmi_offsets). */
#ifndef VMM_VMI_H
#define VMM_VMI_H
#include <stdint.h>

#define VMI_OK		0
#define VMI_EFAULT	(-1)	/* the address is not mapped by the guest's tables, or a table (or the data) lies outside guest memory */
#define VMI_EMODE	(-2)	/* not 4-level long mode: paging off, legacy or PAE paging, or 5-level paging */
#define VMI_EINVAL	(-3)	/* the structure read is not what it should be: a bad length field, a string too long for the caller's buffer */

#define VMI_READ_MAX	65536u	/* the most one vmi_read copies: a caller that asks for more has a length it took from the guest unchecked */

struct vmi_cpu {		/* what of the vCPU the walk depends on (struct sot_vm_run has all four after an exit) */
	uint64_t cr0, cr3, cr4, efer;
};

#define VMI_PG_W	1u	/* writable all the way down */
#define VMI_PG_U	2u	/* user-accessible all the way down */
#define VMI_PG_NX	4u	/* no-execute at some level */

int	vmi_gva_to_gpa(const struct vmi_cpu *c, uint64_t gva, uint64_t *gpa, unsigned *flags);	/* flags may be NULL */
int	vmi_read(const struct vmi_cpu *c, uint64_t gva, void *dst, uint64_t n);			/* all n bytes or an error and *dst untouched past what it says */

/* Windows x64.  UNICODE_STRING is { u16 Length (bytes); u16 MaximumLength; u32 pad; wchar *Buffer }.  The text comes out as bytes, one
 * per UTF-16 unit, '?' for whatever is not printable ASCII, NUL-terminated: enough to match a path or print it, and nothing in it can
 * be mistaken for a control character.  *units is how many UTF-16 units the string has. */
int	vmi_read_unicode(const struct vmi_cpu *c, uint64_t gva, char *out, unsigned out_size, unsigned *units);

struct vmi_objattr {		/* OBJECT_ATTRIBUTES { u32 Length = 0x30; HANDLE RootDirectory; UNICODE_STRING *ObjectName; u32 Attributes; ... } */
	uint64_t root_directory;
	uint32_t attributes;
	unsigned name_units;
	char name[512];		/* the ObjectName, as vmi_read_unicode gives it; empty if the pointer is NULL */
};
int	vmi_read_objattr(const struct vmi_cpu *c, uint64_t gva, struct vmi_objattr *out);

struct vmi_offsets {		/* per Windows build, from its symbols (I4): where in EPROCESS these fields are */
	uint32_t eprocess_size;			/* the structure's size: every offset below must fall inside it */
	uint32_t eprocess_pid;			/* UniqueProcessId, a pointer-sized handle */
	uint32_t eprocess_image_name;		/* ImageFileName, 15 bytes, not always NUL-terminated */
	uint32_t eprocess_dirbase;		/* Pcb.DirectoryTableBase: the process's CR3 */
};
struct vmi_process {
	uint64_t pid, dirbase;
	char image[16];
};
int	vmi_read_process(const struct vmi_cpu *c, const struct vmi_offsets *o, uint64_t eprocess, struct vmi_process *out);
#endif /* VMM_VMI_H */
