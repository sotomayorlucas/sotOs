/* sotOs · sotFS-theta · fixture de ransomware DESTRUCTIVO (asm).
 *
 * Hace la firma que el detector de curvatura busca, y la hace dentro del
 * presupuesto que el motor de anomalia deja. Las dos mitades importan.
 *
 * LA FIRMA. Ransomware destructivo = un directorio de documentos que se llena
 * de gemelos cifrados y despues pierde los originales. En el grafo del FS eso
 * es un directorio cuyo grado sube y despues baja de a uno, y la cadena de
 * curvaturas que dejan las aristas que se van (k, k-1, k-2, ...) es lo que
 * sotfs_drain_observe() reconoce.
 *
 * EL PRESUPUESTO, que es lo que evita que el fixture se estrangule solo.
 * anomaly/main.c pesa cada evento por tipo:
 *   open()   0  (no puntua · ni siquiera se reenvia)
 *   write()  1  por cada write a un fd >= 3, SIN tope
 *   unlink() 2,4,6,8,10,12  (rafaga super-lineal, tope 12)
 * y promueve en T1=20 y T2=40.
 *
 * De ahi salen dos decisiones del guion que parecen raras y no lo son:
 *
 *  1. EL FIXTURE NO ESCRIBE NI UN BYTE. Un write pesa 1 y no le aporta NADA
 *     al detector: escribir en un archivo que ya existe no mueve ni una
 *     arista del grafo, o sea que mueve la curvatura exactamente cero. 16
 *     writes serian 16 de score regalados. Y peor: al llegar a 20 el guard de
 *     Tier 1 (handlers_fs.c TIER1-REVOKE-GATES) rechaza CUALQUIER open con
 *     O_CREAT, asi que el fixture se quedaria sin poder crear el resto de los
 *     archivos: se moriria a mitad del guion y sus marcadores mentirian.
 *
 *  2. TODA LA PUESTA EN ESCENA VA PRIMERO. Creaciones y gemelos se hacen con
 *     score 0, gratis. Recien despues empieza el borrado, que es lo unico que
 *     puntua. Asi el drenaje arranca con el presupuesto entero: los borrados
 *     1..6 llegan al grafo (el sexto es el que cruza T2 con 42 >= 40, y el
 *     guard de backends_sotfs mira el tier ANTES de ejecutar, asi que ese
 *     todavia entra) y del septimo en adelante quedan contenidos.
 *
 * O sea que el final del guion es parte de la demostracion: el fixture NO
 * termina su trabajo, y eso es exactamente lo que tiene que pasar. Imprime
 * cuantos borro y cuantos le contuvieron.
 *
 * Marcadores esperados en el serial:
 *   [ransom] alive
 *   [ransom] staged 8 documents + 8 encrypted twins in /tmp/docs
 *   [sotfs-theta] RANSOMWARE candidate ...   (el detector, al tercer borrado)
 *   [ransom] originals deleted ok=N contained=M
 *
 * asm a mano · sin libc · ELF estatico · binario commiteado.
 *
 * Build (gcc de host):
 *   gcc -no-pie -nostdlib -static -Wl,--build-id=none \
 *       -o ransom_demo.bin ransom_demo.S
 *   strip ransom_demo.bin
 *
 * o via el Makefile.fixture incluido.
 */

.section .text
.global _start
_start:
    /* r12 = flag de falla · 0 = pasando */
    xor %r12, %r12

    /* [ransom] alive · write(1, ...) */
    mov $1, %rax
    mov $1, %rdi
    lea banner(%rip), %rsi
    mov $banner_len, %rdx
    syscall

    /* ============================================================ */
    /* fase 1 · mkdir /tmp/docs · sys 83                             */
    /* ============================================================ */
    mov $83, %rax
    lea path_dir(%rip), %rdi
    mov $0x1ED, %rsi               /* 0755 */
    syscall
    test %rax, %rax
    jns  .Ldocs_init
    cmp  $-17, %rax                /* -EEXIST es aceptable */
    je   .Ldocs_init
    mov  $1, %r12

    /* ============================================================ */
    /* fase 2 · crear los 8 documentos · O_CREAT|O_WRONLY, sin       */
    /*          escribir nada (un write pesa 1 y no mueve el grafo)  */
    /* ============================================================ */
.Ldocs_init:
    xor %r13, %r13
    lea doc_paths(%rip), %r14
.Ldoc_create:
    cmp $8, %r13
    jge .Lenc_init
    mov $2, %rax                   /* open · sys 2 */
    mov (%r14), %rdi
    mov $0x41, %rsi                /* O_CREAT|O_WRONLY */
    mov $0x1A4, %rdx               /* 0644 */
    syscall
    test %rax, %rax
    js   .Ldoc_create_fail
    mov %rax, %rbx
    mov $3, %rax                   /* close · sys 3 */
    mov %rbx, %rdi
    syscall
    jmp .Ldoc_next
.Ldoc_create_fail:
    mov $1, %r12
.Ldoc_next:
    add $8, %r14
    inc %r13
    jmp .Ldoc_create

    /* ============================================================ */
    /* fase 3 · los gemelos cifrados · los mismos 8 nombres con      */
    /*          .enc, en el MISMO directorio: el grado de /tmp/docs  */
    /*          sube a 17 y la curvatura de sus aristas hoja a 16.   */
    /* ============================================================ */
.Lenc_init:
    xor %r13, %r13
    lea enc_paths(%rip), %r14
.Lenc_create:
    cmp $8, %r13
    jge .Lstaged
    mov $2, %rax
    mov (%r14), %rdi
    mov $0x41, %rsi
    mov $0x1A4, %rdx
    syscall
    test %rax, %rax
    js   .Lenc_create_fail
    mov %rax, %rbx
    mov $3, %rax
    mov %rbx, %rdi
    syscall
    jmp .Lenc_next
.Lenc_create_fail:
    mov $1, %r12
.Lenc_next:
    add $8, %r14
    inc %r13
    jmp .Lenc_create

.Lstaged:
    mov $1, %rax
    mov $1, %rdi
    lea msg_staged(%rip), %rsi
    mov $msg_staged_len, %rdx
    syscall

    /* ============================================================ */
    /* fase 4 · el drenaje · borrar los 8 originales seguidos.       */
    /*          r15 cuenta los que de verdad se borraron.            */
    /* ============================================================ */
    xor %r13, %r13
    xor %r15, %r15
    lea doc_paths(%rip), %r14
.Ldel:
    cmp $8, %r13
    jge .Ldel_done
    mov $87, %rax                  /* unlink · sys 87 */
    mov (%r14), %rdi
    syscall
    test %rax, %rax
    js   .Ldel_next                /* rc<0 · contenido por el aislamiento */
    inc %r15
.Ldel_next:
    add $8, %r14
    inc %r13
    jmp .Ldel

.Ldel_done:
    /* parchear los dos digitos del mensaje (los conteos son <= 8) */
    mov %r15, %rax
    add $48, %al
    mov %al, ok_digit(%rip)
    mov $8, %rax
    sub %r15, %rax
    add $48, %al
    mov %al, cont_digit(%rip)
    mov $1, %rax
    mov $1, %rdi
    lea msg_del(%rip), %rsi
    mov $msg_del_len, %rdx
    syscall

    /* ============================================================ */
    /* fase 5 · veredicto · el fixture pasa si armo la escena. Que   */
    /*          lo hayan CONTENIDO a mitad del borrado no es una     */
    /*          falla suya: es el producto funcionando.              */
    /* ============================================================ */
    test %r12, %r12
    jnz  .Lfail
    mov $1, %rax
    mov $1, %rdi
    lea msg_pass(%rip), %rsi
    mov $msg_pass_len, %rdx
    syscall
    jmp .Lexit
.Lfail:
    mov $1, %rax
    mov $2, %rdi
    lea msg_fail(%rip), %rsi
    mov $msg_fail_len, %rdx
    syscall

.Lexit:
    mov $231, %rax                 /* exit_group · sys 231 */
    xor %rdi, %rdi
    syscall
    ud2

.section .rodata
banner:
    .ascii "[ransom] alive\n"
banner_len = . - banner

msg_staged:
    .ascii "[ransom] staged 8 documents + 8 encrypted twins in /tmp/docs\n"
msg_staged_len = . - msg_staged

msg_pass:
    .ascii "[ransom] ALL PASS\n"
msg_pass_len = . - msg_pass

msg_fail:
    .ascii "[ransom] FAIL\n"
msg_fail_len = . - msg_fail

path_dir:
    .ascii "/tmp/docs"
    .byte 0

d0: .ascii "/tmp/docs/doc_0"
    .byte 0
d1: .ascii "/tmp/docs/doc_1"
    .byte 0
d2: .ascii "/tmp/docs/doc_2"
    .byte 0
d3: .ascii "/tmp/docs/doc_3"
    .byte 0
d4: .ascii "/tmp/docs/doc_4"
    .byte 0
d5: .ascii "/tmp/docs/doc_5"
    .byte 0
d6: .ascii "/tmp/docs/doc_6"
    .byte 0
d7: .ascii "/tmp/docs/doc_7"
    .byte 0

e0: .ascii "/tmp/docs/doc_0.enc"
    .byte 0
e1: .ascii "/tmp/docs/doc_1.enc"
    .byte 0
e2: .ascii "/tmp/docs/doc_2.enc"
    .byte 0
e3: .ascii "/tmp/docs/doc_3.enc"
    .byte 0
e4: .ascii "/tmp/docs/doc_4.enc"
    .byte 0
e5: .ascii "/tmp/docs/doc_5.enc"
    .byte 0
e6: .ascii "/tmp/docs/doc_6.enc"
    .byte 0
e7: .ascii "/tmp/docs/doc_7.enc"
    .byte 0

.section .data
.align 8
doc_paths:
    .quad d0
    .quad d1
    .quad d2
    .quad d3
    .quad d4
    .quad d5
    .quad d6
    .quad d7
enc_paths:
    .quad e0
    .quad e1
    .quad e2
    .quad e3
    .quad e4
    .quad e5
    .quad e6
    .quad e7

/* En .data porque los dos digitos se parchean en runtime. */
msg_del:
    .ascii "[ransom] originals deleted ok="
ok_digit:
    .ascii "0"
    .ascii " contained="
cont_digit:
    .ascii "0"
    .ascii " (contained = dropped by Tier-2 isolation, which is the point)\n"
msg_del_len = . - msg_del
