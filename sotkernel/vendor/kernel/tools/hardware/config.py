#
# Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: GPL-2.0-only
#
from typing import List, Set
from hardware.memory import Region


class Config:
    ''' Abstract config class '''
    arch = 'unknown'

    def __init__(self, sotarch, addrspace_max):
        self.sotarch = sotarch
        self.addrspace_max = addrspace_max

    def get_kernel_phys_align(self) -> int:
        ''' Used to align the base of physical memory. Returns alignment size in bits. '''
        return 0

    def get_page_bits(self) -> int:
        ''' Get page size in bits for this arch '''
        return 12  # 4096-byte pages

    def get_device_page_bits(self) -> int:
        ''' Get page size in bits for mapping devices for this arch '''
        return self.get_page_bits()


class ARMConfig(Config):
    ''' Config class for ARM '''
    arch = 'arm'

    def __init__(self, sotarch, addrspace_max):
        super().__init__(sotarch, addrspace_max)
        # On AArch32 the kernel requires at least super section alignment for physBase.
        # Page sizes differ on arm_hyp which is why the alignment changes even though
        # both arm_hyp and arm are 32-bit.
        if sotarch == 'arm_hyp':
            self.KERNEL_PHYS_ALIGN = 25
        elif sotarch == 'aarch32':
            self.KERNEL_PHYS_ALIGN = 24
        else:
            # On AArch64, `PADDR_BASE` is always zero, and only `KERNEL_ELF_PADDR_BASE`
            # uses `PHYS_BASE`, which is influenced by this alignment.
            # For simplicity, we require that `KERNEL_ELF_PADDR_BASE` is aligned
            # to sot_LargePageBits so that we can map it directly using 2MiB
            # pages. This does however reserve memory from the true bottom of
            # RAM up to this alignment (exposed as device UT), but this is no
            # more than part of a single 2MiB page, which should be acceptable
            # on AArch64.
            self.KERNEL_PHYS_ALIGN = 21

    def get_kernel_phys_align(self) -> int:
        return self.KERNEL_PHYS_ALIGN


class RISCVConfig(Config):
    ''' Config class for RISCV '''
    arch = 'riscv'
    MEGAPAGE_BITS_RV32 = 22  # 2^22 = 4 MiByte
    MEGAPAGE_BITS_RV64 = 21  # 2^21 = 2 MiByte
    MEGA_PAGE_SIZE_RV64 = 2**MEGAPAGE_BITS_RV64

    def get_device_page_bits(self) -> int:
        ''' Get page size in bits for mapping devices for this arch '''
        if (self.sotarch == 'riscv32'):
            # 4MiB device pages
            return self.MEGAPAGE_BITS_RV32
        elif (self.sotarch == 'riscv64'):
            # 2MiB device pages for sv39 and sv48
            return self.MEGAPAGE_BITS_RV64
        raise ValueError('Unsupported sotarch "{}" specified.'.format(self.sotarch))


def get_arch_config(sotarch: str, addrspace_max: int) -> Config:
    ''' Return an appropriate Config object for the given architecture '''
    if sotarch in ['aarch32', 'aarch64', 'arm_hyp']:
        return ARMConfig(sotarch, addrspace_max)
    elif sotarch in ['riscv32', 'riscv64']:
        return RISCVConfig(sotarch, addrspace_max)
    else:
        raise ValueError('Unsupported sotarch "{}" specified.'.format(sotarch))
