# Include path for code that uses libsotapi's headers with sotKernel's syscall layer (compat/include first).
R=/home/lucas/sotOs-private
C=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SOT_INC="-DSOTK=1 -I$C/include -I$C/../include -I$R/kernel/libsotapi/include -I$R/kernel/libsotapi/arch_include/x86 -I$R/kernel/libsotapi/sot_arch_include/x86_64 -I$R/kernel/libsotapi/sot_plat_include/pc99 -I$R/kernel/libsotapi/mode_include/64 -I$R/build/libsotapi/include -I$R/build/libsotapi/arch_include/x86 -I$R/build/libsotapi/sot_arch_include/x86_64 -I$R/build/libsotapi/autoconf -I$R/build/libsotapi/gen_config -I$R/build/kernel/gen_config"
