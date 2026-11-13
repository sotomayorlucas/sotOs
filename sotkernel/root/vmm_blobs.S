/* vmm_blobs.S -- the guest's kernel and initramfs, as read-only data of the VMM (paths from tools/build_vmm.sh). */
	.section .rodata
	.balign	4096
	.globl	linux_img, linux_img_end, initrd_img, initrd_img_end
linux_img:
	.incbin	LINUX_IMG
linux_img_end:
	.balign	4096
initrd_img:
	.incbin	INITRD_IMG
initrd_img_end:
	.balign	4096
	.globl	syspol_img, syspol_img_end
syspol_img:
	.incbin	SYSPOL_IMG
syspol_img_end:
	.globl	netpol_img, netpol_img_end
netpol_img:
	.incbin	NETPOL_IMG
netpol_img_end:
	.balign	4096
	.globl	bios_img, bios_img_end
bios_img:
	.incbin	BIOS_IMG
bios_img_end:
