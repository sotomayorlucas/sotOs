/*
 * mmio_family.h -- the deterministic pseudo-random family of byte strings the MMIO decoder's host tests are driven with.
 *
 * One definition for the two programs that use it (vmm_mmio_decode_unit.c on the decoder alone, mmio_exit_drive.c on the whole
 * handler before and after the decoder was split out), so that "the same family" is the same code.  A round is fifteen bytes, how
 * many of them the caller hands over, and the code segment's mode; each program then tries every reported length on it.
 */
#ifndef MMIO_FAMILY_H
#define MMIO_FAMILY_H

#include <stdint.h>

#define FAMILY_BYTES	15		/* the longest x86 instruction */
#define FAMILY_ROUNDS	200000u

static uint64_t family_rng = 0x9E3779B97F4A7C15ULL;

static uint64_t
family_rnd(void)
{
	family_rng ^= family_rng << 13;
	family_rng ^= family_rng >> 7;
	family_rng ^= family_rng << 17;
	return family_rng;
}

/* bytes a decoder branches on, so that the random strings reach past the first test */
static const uint8_t family_hot[] = { 0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x65, 0x40, 0x44, 0x48, 0x4C, 0x4F, 0x0F, 0xB6, 0xB7, 0xBE, 0xBF,
    0x88, 0x89, 0x8A, 0x8B, 0xA0, 0xA1, 0xA2, 0xA3, 0xC6, 0xC7, 0x04, 0x05, 0x25, 0x44, 0x84, 0x07, 0x00 };

static void
family_round(uint8_t b[FAMILY_BYTES], unsigned *n, unsigned *mode)
{
	*n = (unsigned)(family_rnd() % (FAMILY_BYTES + 1));
	*mode = (unsigned)(family_rnd() % 3);
	for (unsigned k = 0; k < FAMILY_BYTES; k++)
		b[k] = (family_rnd() & 3) ? family_hot[family_rnd() % sizeof(family_hot)] : (uint8_t)family_rnd();
}

#endif
