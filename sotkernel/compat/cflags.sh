# Include path for code that uses libsel4's headers with sotKernel's syscall layer (compat/include first).
R=/home/lucas/sotOs-private
C=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SEL4_INC="-DSOTK=1 -I$C/include -I$C/../include -I$R/kernel/libsel4/include -I$R/kernel/libsel4/arch_include/x86 -I$R/kernel/libsel4/sel4_arch_include/x86_64 -I$R/kernel/libsel4/sel4_plat_include/pc99 -I$R/kernel/libsel4/mode_include/64 -I$R/build/libsel4/include -I$R/build/libsel4/arch_include/x86 -I$R/build/libsel4/sel4_arch_include/x86_64 -I$R/build/libsel4/autoconf -I$R/build/libsel4/gen_config -I$R/build/kernel/gen_config"
