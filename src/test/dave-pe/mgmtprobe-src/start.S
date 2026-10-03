    .text
    .globl _start
_start:
    /* El entry de NT garantiza RSP%16==8 (como si nos hubieran llamado).
       banner() es una funcion C compilada normal: espera exactamente esa
       convencion en SU propio entry, asi que hace falta un `call` (que
       empuja 8 bytes) desde un RSP ya alineado a 16 -- de ahi el `and`. */
    and $-16, %rsp
    call mgmtprobe
1:  jmp 1b
