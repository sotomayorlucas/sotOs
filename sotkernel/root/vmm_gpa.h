/*
 * vmm_gpa.h -- is a range the guest names inside a range the monitor owns?
 *
 * Both numbers of such a range come from the guest: an address out of a descriptor it wrote, a length out of a command.  So no sum of
 * the two may be formed before they are checked -- gpa + n wraps for a gpa near 2^64, and the wrapped sum is small.  gpa_ptr(), every
 * device's way from a guest-physical address to a pointer, is gpa_lookup(); the fw_cfg file a guest may write uses span_in() on a
 * position the guest moves.  Pure: host-tested in src/test/vmm_gpa_unit.
 */
#ifndef VMM_GPA_H
#define VMM_GPA_H
#include <stdint.h>

/* [at, at + n) inside [base, base + len)?  base + len is the monitor's own and does not wrap; at and n are anybody's. */
static inline int
span_in(uint64_t at, uint64_t n, uint64_t base, uint64_t len)
{
#ifdef MUT_GPA_SUM_WRAPS
	return at >= base && at + n <= base + len;			/* as it was written before */
#else
	return at >= base && n <= len && at - base <= len - n;
#endif
}

/* The pointer to n bytes of guest-physical memory at gpa, or 0: the RAM, from address 0, or a firmware's ROM when there is one. */
static inline uint8_t *
gpa_lookup(uint64_t gpa, uint64_t n, uint8_t *ram_p, uint64_t ram_len, uint8_t *rom_p, uint64_t rom_at, uint64_t rom_bytes)
{
	if (span_in(gpa, n, 0, ram_len))
		return ram_p + gpa;
	if (rom_p && span_in(gpa, n, rom_at, rom_bytes))
		return rom_p + (gpa - rom_at);
	return 0;
}
#endif /* VMM_GPA_H */
