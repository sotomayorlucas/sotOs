# comic v0.5: especificación

Estado: prototipo ejecutable. La semántica normativa es el intérprete de referencia de
`comic/comic.py` (`parse` y `serialize`). Donde este texto y el intérprete difieran, hay un error
en uno de los dos y ninguno manda: se reporta. Lo que este documento llama "se cumple" quiere decir
"se cumple en las pruebas de `tests/all.sh`", salvo que diga explícitamente otra cosa.

## 1. Alcance

Un contrato comic describe un formato binario **no recursivo, de anidamiento acotado y con
longitudes dependientes de campos ya leídos**. No es la clase de los lenguajes libres de contexto:
`u8[len]` depende de un valor, y no hay recursión. La clase es comparable a la de EverParse3D y Vest
sin sus combinadores recursivos. Todo contrato tiene `MAX_BYTES` finito, calculado por el
compilador.

Fuera de v0: enteros con signo, arreglos de primitivos que no sean `u8`, arreglos anidados cuyo
largo dependa de campos de otra instancia, varints, campos de bits que crucen bytes, opcionales
fuera de `match`, streaming, prueba de inclusión entre gramáticas.

## 2. Sintaxis

Es el EBNF del hilo, con estos cierres de huecos. Cada uno es una decisión mía y se puede revertir.

| Hueco en el EBNF del hilo | Decisión en v0 |
|---|---|
| `Term` y `ConstVal` no están definidos | Una sola gramática de expresiones tipadas (abajo) |
| No es LL(1) en `(` (paréntesis de predicado o de aritmética) | El parser acepta ambos y decide por tipo |
| Precedencia entre `+ - & \| ^ << >>` sin definir | Mezclar operadores aritméticos distintos sin paréntesis es error de compilación |
| Precedencia entre `&&` y `\|\|` | Mezclarlos sin paréntesis es error de compilación |
| `grammar X vN { }` (mensaje de MCP1) contra `module` + `entrypoint` (mensaje de comic) | Se usa `module a.b.c vN;` + `entrypoint`; MCP1 quedó transcripto a esa forma |
| Cota de `u8[n]` variable | Obligatoria: `u8[n; max = M]` |

```
Module     = "module" Ident {"." Ident} "v" Int ";" {Decl} Entry
Decl       = "const" Ident ":" UInt "=" ConstExpr ";"
           | "enum" Ident ":" UInt "{" {Ident "=" Int ","} "}"
           | "bitfield" Ident ":" UInt "{" {(Ident | "pad_zero") ":" Int ","} "}"
           | "struct" Ident "{" {Item} "}"
Entry      = "entrypoint" Ident "{" {Item} "eof" ";" "}"
Item       = "const" Ident ":" "u8" "[" Int "]" "=" "[" Int {"," Int} "]" ";"
           | "const" Ident ":" Prim "=" ConstExpr ";"
           | "field" Ident ":" Type ["where" Bool] ";"
           | "match" Ident "{" {Arm} "}"
Arm        = (Ident "::" Ident | Int) "=>" "{" {Item} "}" ["|"]
Type       = Prim | Ident | "u8" "[" Len "]" | Ident "[" Len "]"
Len        = Int | Ident ";" "max" "=" Int
Prim       = "u8" | "u16_le" | "u16_be" | "u32_le" | "u32_be" | "u64_le" | "u64_be" | "bool_u8"
Bool       = Or ;  Or = And {"||" And} ;  And = Not {"&&" Not} ;  Not = ["!"] Cmp
Cmp        = Arith (("=="|"!="|"<"|"<="|">"|">=") Arith | "in" Arith "..=" Arith) | "(" Bool ")"
Arith      = Atom {Op Atom}          (un solo Op por nivel sin paréntesis)
Atom       = Int | Ident | Ident "::" Ident | "(" Arith ")"
```

Reglas estáticas (`tests/reject.py` tiene un caso que debe rechazarse por cada una):

- L1. Un tipo se declara antes de usarse. No hay recursión posible.
- L2. `match` discrimina sobre un campo entero o enum ya leído del mismo `struct`; ramas disjuntas
  por construcción (valores literales distintos). Valor sin rama: `E_MATCH`. No hay rama por defecto.
- L3. Todo arreglo variable lleva `max`. El elemento de un arreglo ocupa al menos 1 byte.
- L4. Un predicado o un largo solo referencia constantes y campos enteros ya leídos del mismo
  `struct` (las ramas de un `match` heredan el alcance; los nombres son únicos por `struct`).
- L5. Un `bitfield` cubre exactamente el ancho de su tipo base, del bit menos significativo al más
  significativo. `pad_zero` debe ser 0. Enums y ramas sin valores repetidos.
- L6. El `entrypoint` termina en `eof;` y es la última declaración. Sobrar bytes es `E_TRAIL`.
- Además: declaraciones sin uso, predicados insatisfacibles por intervalos y `MAX_BYTES` mayor que
  2^30 son errores de compilación.

## 3. Semántica de reconocimiento

Entrada: `b[0..len)`. Estado: posición `pos`, entorno de campos enteros leídos. Los ítems se
procesan en orden. El primer fallo termina con `(status, err_at)`.

| Código | Nombre | Cuándo | `err_at` |
|---|---|---|---|
| 0 | OK | se consumió exactamente `len` | 0 |
| 1 | TRUNC | faltan bytes para el ítem | inicio del ítem |
| 2 | TRAIL | sobran bytes tras `eof` | `pos` |
| 3 | CONST | bytes distintos de la constante | inicio del ítem |
| 4 | ENUM | valor fuera del enum | inicio del ítem |
| 5 | PAD | bits `pad_zero` distintos de 0 | inicio del ítem |
| 6 | BOOL | `bool_u8` distinto de 0 o 1 | inicio del ítem |
| 7 | WHERE | predicado falso | inicio del ítem |
| 8 | ARITH | desborde, resta negativa o desplazamiento ≥ 64 al evaluar | inicio del ítem |
| 9 | MATCH | discriminante sin rama | `pos` |
| 10 | COUNT | largo o cantidad mayor que `max` | `pos` |
| 11 | TOOLONG | `len > MAX_BYTES` (se chequea antes de leer) | `MAX_BYTES` |
| 12 | CAP | la cinta o el buffer de salida no alcanzan | n/a |
| 13 | TAPE | cinta inválida al serializar | n/a |

Orden dentro de un campo: longitud (TRUNC), luego dominio del tipo (ENUM, PAD, BOOL), luego `where`
(ARITH o WHERE). El orden es normativo: los cuatro reconocedores generados devuelven el mismo par
`(status, err_at)`, no solo el mismo veredicto. comic-vm es la excepción: solo se compara
aceptar o rechazar, porque sus códigos de error son otros.

Aritmética: `u64` chequeada **en ejecución**. `+` desborda en `E_ARITH`; `-` con resultado negativo
es `E_ARITH`; `<<` y `>>` con desplazamiento ≥ 64 son `E_ARITH`; `<<` descarta bits altos (igual que
`ALU_CHECKED` en la VM del hilo). `&&` y `||` cortan: `a > b && (a - b) <= K` no falla por la resta.

Decidido por Lucas el 30/12/2026 (decisión 1): L4 queda como "predicados puros, sin división, con
aritmética `u64` chequeada en ejecución (`E_ARITH`) y evaluación con corte". No hay rechazo
estático de desbordes.

## 4. Cinta de eventos, parseo y serialización

`parse` emite un evento por campo hoja, en orden de lectura: `(field_id u16, off u32, len u32,
val u64)`. Para campos enteros, `val` es el valor y `len` el ancho. Para `u8[..]`, `val = 0` y
`(off, len)` apunta dentro de la entrada: no se copia. Las constantes no emiten evento.

`validate` reconoce sin cinta. `encode(cinta, src)` es el serializador canónico: recorre el contrato
consumiendo eventos y reescribe constantes. Es estricto: `field_id` esperado, `len` igual al ancho,
`val = 0` en eventos de bytes, valor en el dominio del tipo, predicados verdaderos, `off + len`
dentro de `src`, y ningún evento sobrante. Cualquier otra cosa es `E_TAPE`.

Propiedades que se comprueban (por prueba diferencial en todos los contratos; por CBMC solo donde
REVISION.md lo dice):

- P1. `parse(b) = OK(t)` implica `encode(t, b) = b`.
- P2. `encode(t, s) = OK(b)` implica `parse(b) = OK(t')` con `t'` igual a `t` salvo los `off`.
- P3. Ningún acceso fuera de `[0, len)`, ningún desborde aritmético sin chequear, terminación.

P1 y P2 juntas dan no maleabilidad del formato (cada valor tiene una sola codificación). En este
lenguaje eso es casi inmediato por construcción: todos los campos son de ancho fijo o de largo
explícito, y no hay alternativas sin discriminante. No es un resultado difícil, y no está probado
de forma general: está probado caso por caso.

## 5. IR canónica y `grammar_hash`

`comic canon` emite una IR de texto: una línea por declaración usada, en orden de dependencia, sin
comentarios, constantes plegadas, enums resueltos a enteros. Empieza con `comic-ir 0` y termina con
`endentry`. `grammar_hash = SHA-256(IR en UTF-8)`.

Decidido por Lucas el 30/12/2026 (decisión 2): la identidad del contrato es SHA-256 de la IR
canónica. El hash del bytecode no identifica contratos. Consecuencias que fijó:

- Lo que viaja firmado entre nodos es la IR canónica; cada nodo la compila localmente a CVM1.
- La GTable indexa por `(ir_hash, bytecode_hash)`. El vínculo entre ambos lo certifica el
  compilador local (o una compilación reproducible), no `verify()`: `verify()` prueba terminación
  y seguridad de memoria, no que el bytecode implemente esa IR.

Los nombres de campos y tipos entran en el hash. Renombrar un campo cambia el contrato.

## 6. Cotas estáticas

`MIN_BYTES`, `MAX_BYTES`, `EV_MAX` (eventos), `DEPTH` (anidamiento de structs), y cotas de
desenrollado para CBMC. Los intervalos de un campo se infieren solo de conjunciones de primer nivel
con forma `campo OP literal` o `campo in a..=b`; cualquier otra forma usa el rango del tipo. Es
decir: las cotas son correctas pero pueden ser holgadas.

## 7. Backends

| Backend | Salida | Restricciones |
|---|---|---|
| C | un `.h` C11 freestanding, sin libc, sin asignación dinámica, sin recursión | compila con `-Wall -Wextra -Werror -pedantic` en gcc 13 y clang 18 |
| Rust | un módulo sin `std`, sin `alloc`, sin `unsafe` | compila como `#![no_std] #![forbid(unsafe_code)]` con `-D warnings` |
| CVM | el contenedor binario `.cvm1` (sección 7.5), que es lo que carga el kernel, y las mismas tablas `CODE`, `IMM`, `JUMPS`, `CONSTS` como estáticos Rust para las pruebas del host | solo reconoce; ver límites abajo |

### 7.1 Booleanos en comic-vm: NNF y `JMP_IF_CMP` (v0.1, decisión 3)

El compilador pasa cada `where` a forma normal negada: empuja `!` hasta las hojas (las seis
comparaciones son cerradas bajo negación; `!(x in a..=b)` queda como una hoja "fuera de rango").
La NNF conserva el orden de evaluación y el corte, así que conserva también cuándo aparece `E_ARITH`.
Los tres operandos de un `in` se evalúan antes de cualquier salto, como en la referencia.

Opcode nuevo `0x0D JMP_IF_CMP`, salto condicional solo hacia adelante:

| Campo | Bits | Contenido |
|---|---|---|
| `a` | 8 | `r2:4 \| r1:4` (como `CMP_FAIL`) |
| `b` | 16 | `target_pc:12 \| imm:1 \| cmp:3`, con `cmp` en los bits bajos (como `CMP_FAIL`) |
| `c` | 32 | `imm_idx` en los 16 bits bajos; los altos en 0 |

Si la comparación es verdadera salta a `target_pc`; si no, sigue en `pc + 1`. En `verify()` usa
`check_fwd`, `pending_targets.set` y `propagate`, igual que `MATCH_JUMP`, y además propaga a
`pc + 1`. Son 26 líneas en `verify()` y 20 en `run()`. No cambia el modelo de lazos ni el fuel.

Esquema de bajada: `a || b` es `JMP_IF_CMP a -> L; exigir b; L:`. `a && b` dentro de una
disyunción salta por la negación de `a`. No hay carga de inmediato: un literal a la izquierda de
`-`, `<<` o `>>` se materializa con `t = r ^ r; t = t + literal`.

Siguen sin entrar en la máquina, y el backend los rechaza con `CvmUnsupported`: más de 12 campos
enteros referenciados por contrato, expresiones que necesiten más de 3 temporales, lazos con cota
mayor que 1024, destinos de salto mayores que 4095, más de 1024 bytes de constantes. El backend
emite el contenedor binario CVM1 (`comic-rs emit-cvm1`, sección 7.5) y, para las pruebas del host,
las mismas tablas como estáticos Rust (`comic-rs emit-cvm`). Desde v0.4 el compilador del build es
`comic-rs`; `comic.py` emite lo mismo byte a byte y queda como oráculo dual (sección 10).

`tests/reject_vm.rs` tiene bytecodes adversarios escritos a mano: al menos uno por cada una de las
14 variantes de `VerifyError`, y cuatro programas de control que deben aceptarse.

Observación sobre L3 que salió de escribir esos casos: un lazo externo cuyo único consumo es un
lazo interno se rechaza por `ZeroProgressLoop`, porque el interno puede dar 0 vueltas. Es correcto
y conservador, pero conviene decirlo en la especificación de la VM.

## 7.2 Proyección canónica de campos (diferencial Tipo III, v0.1)

Cuando comic y el legado aceptan la misma entrada, se compara cómo leyó cada uno los campos.

- El adaptador del legado informa pares `campo=valor` con los nombres del contrato.
- Bytes canónicos: por cada campo proyectado, en orden de `field_id`:
  `field_id u16 LE | len u32 LE | valor`, con valor `u64 LE` (len 8) para enteros y los bytes
  crudos para `u8[..]`. El ancho y el orden de bytes en el cable no entran: ese es el punto.
- Hash de proyección: SHA-256 de esa concatenación, calculado sobre los campos que el legado informa.
- Hay Tipo III si los hashes difieren; la huella lleva el `field_id` del primer campo divergente.
  En el `.mrepro`, `divergent_field_id` guarda `field_id + 1` (0 sigue siendo "no aplica").

Si el legado no expone su parseo, el adaptador deduce la proyección de lo que el legado hizo. El
de libmodbus (`legacy/libmodbus_adapter.c`) corre cada pedido dos veces sobre mapas de memoria con
contenidos complementarios y lee qué celdas cambiaron y qué devolvió la respuesta.

Huellas: `(tipo, estado comic, estado legado, campo, conjunto)`. Para un `E_WHERE`, "conjunto" es
el índice del primer término de primer nivel del `where` que dio falso. Es diagnóstico, no
normativo, y sirve para separar causas que caen en el mismo campo.

## 7.3 Cruce monitor contra receptor (v0.1)

`monitor/cross.py` enfrenta dos implementaciones reales entre sí con el contrato como eje: el
contrato da nombre a los campos y dice qué regla viola cada entrada. El receptor responde por el
protocolo de shadow; el monitor se corre por lotes sobre una captura con un flujo TCP por entrada
(pedido y respuesta real del receptor) y se resume en una tabla alineada con el corpus.

Clases, miradas desde el receptor: A, ejecuta y el monitor no registra nada; E, ejecuta y el
monitor no registra el pedido pero deja una marca; B, ambos registran y los campos difieren sin
marca; C, el monitor registra con marca; D, el monitor registra limpio y el receptor rechaza.
Las entradas en las que el receptor deja bytes sin leer quedan fuera: son flujo, no un mensaje.
No hay minimización en este cruce.

## 7.4 Flujos: varios pedidos por conexión y planes de corte (arnés, no lenguaje)

comic sigue siendo un mensaje por contrato. `monitor/flow.py` arma secuencias de 2 a 4 pedidos con
entradas ya clasificadas por el contrato (V válido, X inválido, W escritura, R lectura; formas VV,
VVV, VVVV, XV, VXV, XVV, VX, XW, WR, XXV, WXW) y tres políticas de Transaction ID (original, todos
iguales, todos distintos). Cada secuencia se corre bajo ocho planes de corte deterministas: `uno`
(todo en un segmento), `pdu` (un pedido por segmento), `mbap3`, `mbap6`, `mbap7` (además, corte a
3, 6 o 7 bytes de cada pedido), `medio` (mitad del PDU), `goteo` (cada 3 bytes) y `desfasado`
(segmentos que cruzan la frontera entre pedidos). Los cortes se guardan relativos al pedido.

Oráculo: lista ordenada de indicaciones del receptor (función y proyección) contra lista ordenada
de transacciones con pedido del monitor. Resultados: MENOS, MAS, CAMPO, más dos banderas que no
dependen de la alineación (escritura ejecutada que no figura en ninguna transacción del monitor;
escritura registrada que el receptor no ejecutó) y si el monitor dejó alguna marca.

Minimización con candado sobre el resultado: nivel 1 quita pedidos y cortes; nivel 2, por pedido,
borra bloques y pone bytes en cero conservando la causa comic de ese pedido. Cada ronda evalúa todos
los candidatos en una sola corrida del monitor. Los casos se guardan como texto en `.flujo`
(pedidos, cortes absolutos, versión del monitor, lo observado); no usan el contrato ShadowRepro,
que describe un solo mensaje.

Límites que hay que leer antes de interpretar un resultado:
- El receptor no ve la segmentación. Es el bucle del servidor de ejemplo de libmodbus
  (`modbus_receive`, `modbus_reply`, cerrar si falla) simulado con el adaptador, que recibe todo el
  resto del flujo de una vez y usa un contexto nuevo por mensaje. Los tiempos entre segmentos y el
  byte timeout de libmodbus quedan fuera. La dependencia del plan de corte que se informa es del
  monitor.
- Tras ciertas excepciones `modbus_reply` vacía el socket. Acá descarta todo lo que venía detrás
  porque todo llegó junto; en una red real depende de los tiempos.
- En la captura, cada respuesta viaja después del segmento que completa su pedido.
- El mapa de memoria se restaura entre mensajes: una escritura no altera lecturas posteriores.

## 7.5 Contenedor binario CVM1 (v0.2; canónico desde v0.3)

`comic-rs emit-cvm1 G.comic > G.cvm1` serializa el programa de comic-vm: es el compilador por
defecto del build. `comic.py emit-cvm1` tiene que producir el mismo archivo byte a byte y se conserva
como oráculo dual; ese contrato vale de v0.4 a v1.0 (sección 10.1). Todo little-endian, sin relleno
ni bytes sobrantes.

| Offset | Bytes | Campo | Regla de `cvm_load` |
|---|---|---|---|
| 0 | 4 | magic | `"CVM1"` |
| 4 | 1 | version | 1 |
| 5 | 1 | flags | 0 |
| 6 | 2 | code_len | 1..=512 |
| 8 | 2 | imm_count | 0..=512 |
| 10 | 2 | jump_arm_count | 0..=256 |
| 12 | 4 | const_len | 0..=1024 (v0.3; en v0.2 era 16384) |
| 16 | 4 | min_bytes | cota semántica de comic; `verify.min_bytes <= min_bytes <= max_bytes` |
| 20 | 4 | max_bytes | cota semántica de comic; `<= 2^30` |
| 24 | 4 | declared_max_steps | `verify.max_steps <= declared_max_steps <= 16384` |
| 28 | 4 | reserved | 0 |
| 32 | 32 | ir_hash | SHA-256 de la IR canónica (`grammar_hash`) |

Siguen `code` (8 bytes por instrucción), `imm_pool` (8 por constante), `jump_table` (16 por entrada:
`value` u64, `target_pc` u16, 6 bytes en cero) y `const_pool`. La longitud del archivo es exactamente
`64 + 8*code_len + 8*imm_count + 16*jump_arm_count + const_len`.

`cvm_load(bytes, &mut CvmSlot)` (en `cvm/vm_verify.rs`, sin `unsafe`, sin heap) decodifica a buffers fijos,
corre `verify()`, comprueba las dos desigualdades y calcula `bytecode_hash = SHA-256(archivo)`. Un
slot con carga fallida no entrega programa. `CvmSlot::check(input)` es la frontera completa: rechazo
O(1) por `min_bytes`/`max_bytes` de la cabecera (`check_len`, que el kernel llama antes de tocar
el mensaje) y después `run()`.

**Canonicidad (v0.3).** Toda entrada de `imm_pool`, toda entrada de `jump_table` y todo byte de
`const_pool` tiene que estar referenciado por al menos una instrucción. `verify()` marca lo que
usa en tres bitsets fijos en pila (64, 32 y 128 bytes) durante su única pasada, y `cvm_load`
rechaza el primer índice sin marcar con `UnusedImm`, `UnusedJumpArm` o `UnusedConstByte`. Dos
referencias pueden solaparse. Así dos archivos distintos ya no pueden representar el mismo
programa con distinto `bytecode_hash` por relleno inerte. Lo que la regla no cubre: dos programas
distintos que reconocen el mismo lenguaje siguen teniendo hashes distintos. El emisor de
`comic.py` comprueba la misma propiedad por su cuenta (`emit_cvm.pool_unused`) antes de escribir;
los seis contratos ya la cumplían sin cambios. Un `CvmSlot` ocupa 13.432 bytes; 16 slots, 214.912.

comic-vm está partida en tres archivos para que se vea qué corre dónde: `cvm/vm_run.rs`
(intérprete: lo único que corre en cada mensaje), `cvm/vm_verify.rs` (`verify` y `cvm_load`: solo
al registrar una gramática) y `cvm/sha256.rs` (identidad del contenedor: solo al registrar).
`tests/cvm_run_nostd.rs` compila `vm_run.rs` solo, para que la ruta caliente no pueda depender de
los otros dos.

Decisiones tomadas al implementarlo, que no estaban en el pedido:
- El relleno de `JumpArm` se rechaza en toda entrada, también en las que el código no referencia.
- `ir_hash` se copia, no se comprueba: el cargador no tiene la IR. El vínculo entre `ir_hash` y el
  bytecode lo certifica quien compila (decisión 2). Un contenedor puede mentir su `ir_hash`.
- (v0.2, revertida en v0.3) No se exigía que las entradas de los pools estuvieran referenciadas.
- `declared_max_steps` la calcula el emisor por su cuenta (`step_bound` en `comic-rs/src/emit_cvm.rs`
  y en `comic/emit_cvm.py`), sin usar `verify()`; las pruebas exigen que coincida exactamente.

Cláusula de L3 para lazos anidados: `verify()` exige que toda ruta del cuerpo de un lazo consuma
al menos 1 byte contando solo lo que el propio cuerpo garantiza. Un lazo externo cuyo único consumo
es un lazo interno se rechaza, porque el interno puede dar 0 vueltas. Es una restricción
conservadora deliberada (Lucas, 30/12/2026): rechaza programas que terminarían igual.

## 8. No implementado

Harnesses Kani (ni `cvm_load` ni comic-vm tienen
prueba formal: su evidencia son casos adversarios y mutantes); del kernel solo existe lo de las
secciones 9 y 11; Tipo IV por tiempo o por consumo (v0.5 solo cubre faltas de hardware; el timeout
por timer entra en v0.8); `refines` y `SYS_CAP_DERIVE_REFINED` (v0.6); inclusión de sub-gramáticas;
proyección de campos derivados (por ejemplo, los bits de 0x0F empaquetados); cargador ELF,
revocación, página de guarda de la pila del kernel (v0.8).

## 9. Microkernel mínimo de v0.3 (`kernel/`)

Lo que sigue describe lo implementado y probado en QEMU `virt` con un hart, no un diseño general.

**Arranque y memoria.** S-Mode bajo OpenSBI, imagen plana en `0x8020_0000`, enlazada en
`PHYS_OFFSET + física` con `PHYS_OFFSET = 0xFFFF_FFC0_0000_0000`. Sv39 con páginas de 4 KiB: `.text`
`R|X`, `.rodata` `R`, el resto de la RAM `R|W`, siempre `U=0` y `G=1`. `sstatus.SUM = 0` siempre: el
kernel llega a memoria de usuario solo caminando la tabla de la tarea (`sv39::user_pte` exige `V`,
`U` y los permisos pedidos) y accediendo por el mapa directo. Sin heap, sin interrupciones, sin
apropiación. Dos tareas de U-Mode embebidas en el kernel (sin cargador ELF).

**Layout de una tarea.** `0x1_0000` código y datos de solo lectura (`R|X|U`) y, en páginas aparte,
datos (`R|W|U`); `0x2_F000` guarda de pila (sin mapear); `0x3_0000` pila de 4 KiB; `0x10_0000` Arena de
Transferencia, 4 páginas (solo el Emisor); `0x20_0000` Ventana de Recepción, 8 slots de 4 KiB, uno
por endpoint (solo el Receptor); `0x40_0000` datos de prueba de solo lectura del Emisor, que no
estaba en el layout pedido.

**ABI.** `ecall` con `a7` = número y `a0..a3` = argumentos; devuelve `(a0 = status, a1)`.

| N | Llamada | Devuelve en `a1` |
|---|---|---|
| 0 | `SYS_NOP()` | 0 |
| 1 | `SYS_GTABLE_REGISTER(admin_cap, cvm1_uaddr, cvm1_len)` | `grammar_id` (1..=16), o el código del `CvmLoadError` |
| 2 | `SYS_CAP_SEND_LOCAL(ep_cap, buf_uaddr, len, flags)` | `err_at \| field_id << 32` si rechaza comic-vm |
| 3 | `SYS_CAP_RECV_LOCAL(ep_cap, recv_slot_uaddr)` | `badge << 32 \| len` |
| 4 | `SYS_DEBUG_WRITE(buf_uaddr, len)` (hasta 256 bytes) | bytes escritos |
| 5 | `SYS_EXIT(code)` | no vuelve: apaga por SBI SRST |

`status`: 0 entregado; 1..=14 rechazos del kernel que no leen el mensaje (`E_BADCAP`, `E_PERM`,
`E_GRAMMAR`, `E_NO_GRAMMAR`, `E_NOT_WAITING`, `E_LEN`, `E_FLAGS`, `E_ROUTE`, `E_FAULT`, `E_RECV`,
`E_CVM_LOAD`, `E_FULL`, `E_OWNER`, `E_NOSYS`); `16 + k` rechazo de comic-vm con `k` la variante de
`VmError`. La lista y los valores están en `kernel/src/abi.rs`.

**Contratos.** Un endpoint y cada capacidad nacen atados a un contrato del manifiesto de arranque,
identificado por `(ir_hash, bytecode_hash)`. Hasta que alguien registra ese contenedor exacto, el
endpoint rechaza todo con `E_NO_GRAMMAR`. `grammar_id = 0` existe solo en el endpoint de control y
en el de línea base de las mediciones.

**`cap_send_local`.** Primero los chequeos O(1): capacidad, permiso `SEND`, `cap.grammar_id ==
ep.grammar_id`, receptor esperando, `len <= 4096` y `len` dentro de `[min_bytes, max_bytes]` del
contrato. Después una de dos rutas (`flags`: 1 fuerza inline, 2 fuerza page-flip, 0 elige: page-flip
si `len > 1024` y el buffer es una página de la Arena):

- *inline*: el mensaje no cruza un límite de página; se copia a un scratchpad de S-Mode, comic-vm
  valida la copia, y solo entonces se copian `len` bytes al slot del receptor.
- *page-flip*: el buffer es una página entera de la Arena; se invalida la PTE del emisor y se hace
  `sfence.vma` antes de leer un byte; comic-vm valida sobre el mapa directo; si rechaza, se
  restaura la PTE; si acepta, se pone en cero `[len..4096)` y la página se mapea en el slot del
  receptor.

En las dos, la entrega despierta al receptor con un cambio directo (`satp` + `sret`).

**Decisión de v0.3 que no estaba en el pedido: el page-flip es un préstamo de solo lectura.** El
receptor ve la página `R|U`, sin `W`. Cuando vuelve a llamar a `SYS_CAP_RECV_LOCAL` sobre ese
endpoint, el kernel le quita la página y se la devuelve al emisor en la misma dirección. Como el
receptor nunca pudo escribirla, no hay nada suyo que limpiar ni canal de vuelta. La alternativa
pedida (transferencia de propiedad con reciclaje por un endpoint de retorno) no cierra con seis
llamadas y encuentro síncrono: el emisor tendría que estar esperando en el endpoint de retorno
mientras envía.

**Faltas de página de U-Mode.** Con la feature `test_fault_resume` (todas las builds de prueba) el
kernel las registra y reanuda la tarea en la instrucción siguiente con `a0 = 0xFA17_0000 | scause`
y `a1 = stval`: sirve para que una tarea compruebe que un acceso falta y siga. Sin esa feature no
hay política: el kernel informa la falta y detiene el sistema (sonda H10). La política real
(terminar la tarea; dentro de `shadow-sandbox`, clasificar Tipo IV y reiniciar el dominio) es de v0.5.

**Fuera de alcance en v0.3:** cargador ELF, revocación general, timer, SMP, más de dos tareas,
liberación de marcos, descarga de gramáticas, hardware real.

### 9.1 Decisiones de v0.3 cerradas por Lucas (30/12/2026)

1. El page-flip es un préstamo `R|U` que vuelve al emisor cuando el receptor re-arma el endpoint.
   Queda fijo de v0.3 a v1.0. Un receptor que necesite conservar datos más allá de su próximo
   `recv` copia sus `len` bytes.
2. El vínculo endpoint-contrato por manifiesto se mantiene hasta v0.5. La derivación dinámica entra
   en v0.6 (`SYS_CAP_DERIVE_REFINED`) y la creación dinámica de tareas y endpoints en v0.8.
3. Reanudar faltas de U-Mode existe solo bajo `test_fault_resume`. Política real en v0.5.
4. `INLINE_MAX = 1024` es un umbral provisional de emulador, hasta medir en una placa rv64gc.
5. La limpieza de la cola `[len..4096)` es obligatoria en todo page-flip.
6. Los tres mutantes que omiten `sfence.vma` siguen sin control: deuda declarada hasta v0.8 o hasta
   tener hardware con ASID.
7. La región `0x40_0000` del Emisor y los 8 slots de la Ventana de Recepción quedan aprobados.
8. El kernel se compila con `rustc 1.97` y `core` compilado a mano mientras el entorno no tenga
   acceso al target oficial.

Anotado para v0.8, sin implementar: página de guarda para la pila de 64 KiB del kernel, y revisar
las 74 instrucciones de diferencia en T2-T3 entre la ruta inline y la de page-flip.

## 10. comic-rs: el compilador en Rust y el oráculo dual (v0.4)

`comic-rs/` es el compilador que usa el build desde v0.4. `comic/comic.py` no se tocó y queda como
segundo front-end: corre en cada `tests/all.sh` y sigue respaldando `shadow/` y `monitor/`.

**Restricciones.** Un solo crate, `rustc` del host, solo `std`, ninguna dependencia externa,
`#![forbid(unsafe_code)]`, `-D warnings`. SHA-256 es `cvm/sha256.rs`, incluido tal cual.

| Módulo | Qué hace |
|---|---|
| `lexer` | tokens: números decimales o `0x` con `_`, identificadores ASCII, puntuación |
| `parser` | descendente recursivo; liga nombres al leer (L1), tipa expresiones, pliega constantes |
| `ast` | árbol, tipos primitivos y el evaluador de expresiones con aritmética u64 chequeada (L4) |
| `check` | intervalos de los campos, cotas de bytes, eventos y profundidad, L3, declaraciones sin uso |
| `canon` | IR canónica y `grammar_hash` |
| `eval` | intérprete propio: `parse` con cinta de eventos y `encode` |
| `emit_c`, `emit_rs` | backends C11 freestanding y Rust `no_std` |
| `emit_cvm` | NNF, `JMP_IF_CMP`, tablas Rust y contenedor `.cvm1`; cota de pasos y canonicidad de pools propias |

**Órdenes.** `comic-rs check|canon|hash|prefix|emit-c|emit-rs|emit-cvm|emit-cvm1|eval ARCHIVO.comic`.
`emit-rust` es alias de `emit-rs`. `eval` lee casos por la entrada estándar con el protocolo de
`tests/driver.c` (`P <hex>` o `S <hex> id:off:len:val ...`) y responde con su propio intérprete.

**Contrato entre los dos front-ends.** Para toda gramática, las dos herramientas tienen que dar el
mismo veredicto, el mismo mensaje de error y, si compila, la misma salida byte a byte en cada
orden. Eso incluye el `.cvm1`: la asignación de registros y el orden de los pools son parte del
formato de salida, no una libertad del compilador, porque `bytecode_hash` identifica el contenedor.

**Qué comparten y qué no.** Los textos de runtime que van dentro del C y del Rust generados
(`comic-rs/src/rt_c.txt`, `rt_rs.txt`) son los mismos en los dos compiladores: son parte del
formato. Un error en ese runtime no lo ve el oráculo dual; lo ven el diferencial contra los
intérpretes y CBMC. Todo lo demás está escrito dos veces, pero por el mismo autor y con comic.py a
la vista: son dos implementaciones, no dos lecturas independientes de la especificación.

**Discrepancias conocidas: ninguna desde v0.5.** Las dos de v0.4 (un literal `0x_` sin dígitos y un
operando que no entra en su campo de instrucción, por ejemplo `max = 4294967296` en un
`u8[n; max = ...]`) terminaban en comic.py con una excepción de Python sin capturar. v0.5 las
corrige en `comic/comic.py` y `comic/emit_cvm.py`: ahora las dos herramientas dan el mismo
diagnóstico. `tests/reject.py` las conserva como casos de regresión (38 casos, 0 discrepancias).

Diferencia de representación, sin caso que la ejercite: comic.py usa enteros sin límite para las
cotas; comic-rs usa `u128` con saturación. Solo podría cambiar el número que aparece en el mensaje
"MAX_BYTES ... supera el limite" cuando la cota pasa de 2^128; el rechazo es el mismo.

### 10.1 Decisiones de v0.4 cerradas por Lucas (30/12/2026)

1. Los dos fallos sin capturar de `comic.py` se corrigen al empezar v0.5 (hecho; párrafo anterior).
2. El `.cvm1` idéntico byte a byte entre `comic-rs` y `comic.py` es contrato de v0.4 a v1.0. Sirve
   para reproducibilidad de `bytecode_hash`; no es una segunda opinión sobre la semántica.
3. No se reescribe el segundo front-end antes de v1.0. La redacción que corresponde es: dos
   implementaciones en dos lenguajes del mismo autor, no dos lecturas independientes de la
   especificación.
4. El generador de gramáticas y el de corpus no se portan a comic-rs antes de v0.8.
5. `shadow/` y `monitor/` del host siguen en Python.
6. Quedan para v0.8 la página de guarda de la pila del kernel y las 74 instrucciones de T2-T3.

## 11. v0.5: tap de Shadow Twin, dominio desechable y `libmodbus` real en U-Mode

Como la sección 9, esto describe lo implementado y probado en QEMU `virt` con un hart.

**Escenarios.** El código de S-Mode es uno solo. Lo único que cambia entre imágenes es el
manifiesto de arranque: `kernel/src/manifest_v03.rs` (dos tareas, el escenario de la sección 9) o
`kernel/src/manifest_v05.rs` (feature `escenario_v05`). El planificador pasa a ser "la tarea lista
de mayor índice"; sigue sin haber timer ni apropiación. Si ninguna tarea está lista el kernel se
detiene con un mensaje.

**Escenario v0.5.** Cuatro tareas: 0 Emisor (interpreta un guion de envíos que arma el host), 1
Receptor (C, `libmodbus` 3.1.10 sin modificar detrás del endpoint Modbus), 2 `shadow-oracle` (Rust)
y 3 `shadow-sandbox` (C, la misma `libmodbus`, CSpace vacío). Tres endpoints: control del Receptor,
Modbus (contrato `ModbusTcpRequest`) y control del oráculo (`EP_FLAG_UNTAPPABLE`). Sin timer, el
oráculo corre solo cuando el guion le manda una orden por su endpoint de control: el consumo del
anillo es cooperativo, no concurrente.

**Llamadas nuevas.** 0..5 no cambian, salvo que `SYS_EXIT` apaga la máquina solo si la tarea tiene
`TF_DRIVER`; en otra tarea la termina.

| N | Llamada | Devuelve |
|---|---|---|
| 6 | `SYS_SHADOW_ATTACH(ep_cap, ring_uaddr, ring_pages, flags)` | `(ST_OK, capacidad)` |
| 7 | `SYS_SANDBOX_RUN(sbx_cap, in_uaddr, in_len, out_uaddr)` | `(ST_OK, out_len)` o `(SANDBOX_FAULT, scause)` con `(scause, stval, sepc)` en `out[0..24]` |
| 8 | `SYS_SANDBOX_RESET(sbx_cap)` | `(ST_OK, 0)` |
| 9 | `SYS_SANDBOX_RETURN(buf, len)` | no vuelve; solo desde un sandbox |

Códigos nuevos: `E_UNTAPPABLE = 32`, `E_BUSY = 33`, `SANDBOX_FAULT = 34`, `E_STATE = 35`,
`E_SBX_RETURN = 36`. Los valores 16..31 siguen reservados para comic-vm. Derechos nuevos:
`CAP_RIGHT_SHADOW_TAP` (8) y el de supervisar un sandbox (16, capacidad de clase `KIND_SANDBOX`).

**`SYS_SHADOW_ATTACH`.** En orden: la capacidad es de endpoint y tiene `CAP_RIGHT_SHADOW_TAP`
(`E_PERM`); el endpoint no es `EP_FLAG_UNTAPPABLE` (`E_UNTAPPABLE`); no tiene ya un tap (`E_BUSY`);
`flags` bien formado (`E_FLAGS`): bits 0..1 punto de tap (1 `PRE_GUARD`, 2 `POST_GUARD`), 8..15
`sample_stride` (1..=255), 16..19 log2 del tamaño de slot (9..=12), el resto en cero; entre 1 y 16
páginas (`E_LEN`); el anillo empieza alineado dentro de la región `RING = 0x30_0000` y cada página
está mapeada `V|R|W|U` en la tarea que llama (`E_FAULT`). El kernel guarda la dirección física de
cada página en ese momento y nunca vuelve a caminar la tabla: el anillo queda fijo. La región `RING`
existe para que un anillo no pueda ser una página de la Arena, que el kernel le quita a su dueño en
cada page-flip.

**Anillo SPSC, drop-on-full.** El primer slot es la cabecera: `0` magic `"MSR1"` (u32), `4`
`slot_size` (u32), `8` `capacity`, `16` `head`, `24` `tail`, `32` `dropped_samples`, `40`
`total_samples`, `48` `seen` (u64, little-endian). Las muestras van en los slots `1..=capacity`,
posición `head mod capacity`. El kernel es el único productor y conserva `head` y los contadores en
su propia memoria; a la cabecera solo los copia. De la memoria de usuario lee una sola cosa, `tail`,
y no le cree: si `head - tail` no está en `0..=capacity`, trata el anillo como lleno. Anillo lleno
quiere decir `dropped_samples += 1` y nada más: `cap_send_local` nunca bloquea ni falla por el tap.
`seen` cuenta los mensajes que llegaron al punto de tap; `total_samples`, los que el `stride`
seleccionó (`seen mod stride == 0`).

**Muestra.** `ShadowSampleHeader` de 64 bytes: `0` `seq` u64, `8` `len` u32, `12` `cap_len` u32,
`16` `grammar_id` u32, `20` `vm_status` u32, `24` `vm_err_at` u64 (el `a1` de la sección 9), `32`
`tap_point` u8, `33` ruta u8 (0 inline, 1 page-flip), `34` flags u16 (bit 0: truncada), `36` `badge`
u32, resto en cero. Sigue el payload, hasta `slot_size - 64` bytes.

**Qué ve cada punto de tap.** Los dos están después de que comic-vm corre, para que la muestra
lleve el veredicto. `PRE_GUARD` muestrea todo mensaje que llegó a comic-vm, aceptado o rechazado;
`POST_GUARD`, solo los aceptados. En la ruta inline la muestra sale de la copia privada que se
validó; en page-flip, de la página ya quitada al emisor: en ningún caso de memoria que el emisor
todavía pueda escribir. **Límite:** un mensaje que rechazan los chequeos O(1) anteriores (capacidad,
receptor que no espera, `len` fuera de `[min_bytes, max_bytes]` del contrato) no llega al tap.

**Dominio desechable.** Una tarea con `TF_SANDBOX` no tiene capacidades y su única llamada es
`SYS_SANDBOX_RETURN`; cualquier otra devuelve `E_PERM`. `SYS_SANDBOX_RUN` copia la entrada a la
página `SBX_IN = 0x50_0000` del sandbox (la ve `R|U`), pone sus registros en cero, lo hace entrar
por su punto de entrada con `a0 = in_len` y bloquea al supervisor hasta que el sandbox retorna o
falta. `SYS_SANDBOX_RESET` rehace todas sus páginas escribibles (datos, bss, pila, heap, entrada) a
partir de la imagen; el código es `R|X` y no se toca.

**Política de faltas de U-Mode** (sin `test_fault_resume`; esa feature queda solo para la regresión
del escenario v0.3). Toda excepción de U-Mode que no sea `ecall`: si la tarea es un sandbox, queda
`Faulted` y su supervisor recibe `SANDBOX_FAULT` con `(scause, stval, sepc)`; el resto del sistema
sigue. Si no, la tarea se termina y no se reanuda. **Límites:** las páginas que una tarea terminada
tenía prestadas no se devuelven (no hay revocación hasta v0.8); un sandbox en bucle infinito cuelga
el sistema, porque no hay timer. El Tipo IV de v0.5 cubre faltas de hardware; el timeout preemptivo
entra en v0.8.

**Layout agregado.** `0x30_0000` anillo (hasta 16 páginas); `0x50_0000` entrada del sandbox;
`0x70_0000` tope de una pila grande opcional (el oráculo usa 8 páginas); `0x80_0000` heap estático
(112 páginas para las tareas que cargan las tablas de `libmodbus`).

**`libmodbus` sin modificar.** `kernel/build05.sh` compila `modbus.c`, `modbus-tcp.c` y
`modbus-data.c` directamente desde `$LIBMODBUS_SRC/src` con `clang --target=riscv64-unknown-elf
-march=rv64gc -ffreestanding -nostdinc`, contra cabeceras propias (`kernel/user/c/include/`) y un
shim (`kernel/user/c/libc.c`): `malloc` por bump sobre el heap, `recv`/`select`/`send` sobre un
buffer que llena la IPC, y el resto de sockets devolviendo `ENOSYS`. `kernel/tools/lmsum.py` toma de
los `.d` del compilador la lista de archivos de `libmodbus` que realmente se leyeron (9) y compara
su SHA-256 con `kernel/user/c/libmodbus-3.1.10.sha256`, sacado del tarball original; si alguno
difiere o la lista queda vacía, el build falla. `config.h` es propio: el tarball no trae uno (lo
genera `configure`).

**shadow-oracle.** Por cada muestra: (1) recalcula el veredicto con su propia copia de comic-vm
sobre el mismo `.cvm1` y lo compara con el de la cabecera; (2) `RESET` + `RUN` del sandbox con el
payload; (3) clasifica: Tipo I (comic rechaza, el legado acepta), Tipo II (comic acepta, el legado
rechaza), Tipo III (los dos aceptan y la proyección canónica difiere en un campo), Tipo IV (el
sandbox falta); (4) por cada huella nueva `(tipo, status de comic, status del legado, clave)`
minimiza con borrado de bloques y puesta en cero bajo candado de predicado (el candidato tiene que
conservar la huella exacta; presupuesto de 300 corridas) y emite un `.mrepro` conforme a
`grammars/shadow_repro.comic`. La clave es el campo que reporta comic-vm (Tipo I), el campo
divergente (Tipo III) o `scause << 56 | sepc` (Tipo IV). `legacy_build_hash` es el SHA-256 de la
imagen del sandbox calculado en el build: el kernel no lo atestigua.
