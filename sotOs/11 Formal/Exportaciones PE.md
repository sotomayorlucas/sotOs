---
tipo: referencia
area: formal
tags: [formal, hoare, invariantes, dave, pe]
estado: completo
---

# Exportaciones PE · especificación formal

El contrato de `RtlFindExportedRoutineByName` y la tabla de exportaciones del ntdll sintetizado ([[08 daVE/pe-loader|pe-loader]]).

## `RtlFindExportedRoutineByName` — búsqueda binaria

```
{ P }  RtlFindExportedRoutineByName(base, name)  { Q }
```

### Precondición `P`

```
P ≜  base es un PE válido (MZ + PE\0\0)  ∧  name ≠ NULL
```

### Postcondición `Q`

```
Q ≜
    name está en la tabla de exportaciones  ⇒  ret == base + AddressOfFunctions[ordinal]
  ∧ name no está                            ⇒  ret == NULL
```

## El invariante de búsqueda binaria

La tabla `AddressOfNames[0..n_names)` está **ordenada alfabéticamente**. El bucle:

```
inv:
    0 ≤ lo ≤ hi ≤ n_names
  ∧ (name ∈ AddressOfNames[0..n_names)) ⇒ name ∈ AddressOfNames[lo..hi)
```

Al salir del bucle, `lo == hi`; si `name` estaba, se encontró en una iteración `c == 0` (comparación `dn_streq(name, n) == 0`).

> [!important] La tabla tiene que estar ordenada ENTERA
> `module.c` **mezcla** las nativas en orden alfabético, no las pega al final — `AddressOfNames` tiene que salir ordenado entero, o la búsqueda binaria falla justo en las que se agregaron.

## El invariante del constructor `dave_module_build_ntdll`

```
I_export ≜
    (1) AddressOfNames está ordenado alfabéticamente (para la búsqueda binaria)
    (2) toda importación de la IAT se ata a algo — su función o el stub NOT_IMPLEMENTED
    (3) AddressOfNameOrdinals[i] indexa AddressOfFunctions correctamente
    (4) SizeOfImage cubre el blob nativo (DAVE_NATIVE_BLOB_RVA + VSIZE)
```

### La tripla del constructor

```
{ img tiene capacidad ≥ DAVE_MODULE_MIN_SIZE }
  dave_module_build_ntdll(img, cap, base, build, &out)
{ ret == 0  ∧  I_export  ∧  out.size == SizeOfImage redondeado a página }
```

> [!warning] El cero en la IAT es fatal
> Lo que **no** puede quedar es un cero en la IAT: el binario saltaría a la dirección 0 y el fallo no diría nada. El gate lo verifica: «la IAT se resolvió».

## `RtlFindExportedRoutineByName` resuelve DOS imágenes

El test (`virtual.c:2138`, `:2140`) llama con `module` (el ntdll sintetizado) y con `ptr` (la copia mapeada). La tripla:

```
{ P }  RtlFindExportedRoutineByName(module, name)  { ret == pNtClose }
{ P }  RtlFindExportedRoutineByName(ptr, name)     { ret - pNtClose == delta }   — delta = ptr - module
```

> Porque el parser lee el RVA del directorio de exportaciones **de la propia imagen** (no una tabla a mano), resuelve cualquier base con la misma estructura.

Ver [[08 daVE/pe-loader|pe-loader]], [[08 daVE/nt-dispatch|nt-dispatch]], [[08 daVE/oracle|oracle]].
