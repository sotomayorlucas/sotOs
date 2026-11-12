/* svm_guest.S -- the guest svm.c runs: vmx_guest.S's program, reporting through VMMCALL, plus report 5 (CPUID 0x80000001 ecx). */
#define GUEST_SVM
#define HCALL		vmmcall
#define G_START		svm_guest_start
#define G_END		svm_guest_end
#include "vmx_guest.S"
