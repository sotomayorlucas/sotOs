    .text
    .globl _start
_start:
    /* daVE deja el HANDLE de consola en rcx al arrancar la caja.  banner()
       lo espera como su primer argumento (tambien rcx, MS x64 ABI), asi que
       un jmp puro alcanza: no toca ningun registro. */
    jmp banner
