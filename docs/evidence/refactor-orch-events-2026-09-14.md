# R7: eventos de procd y registro de anomalías

Corte: **2026-09-14**. Base `20a2c145c405428ee8f1ee9f0f4b02bcd9ee6672`.
Tramo acotado antes de la pausa solicitada por el propietario.

## Cambio

`procd_events.c` posee la notificación, el cursor y el puntero resuelto al
ring de procd. El bootstrap entrega un préstamo de la región compartida;
el poll recibe explícitamente la disponibilidad del WAL y el endpoint de
sotinit. Conserva su lugar antes de recibir el siguiente IPC, el presupuesto
de 16 eventos y el orden registro → espejo WAL → intento de aviso a init.
No modifica mappings, capabilities ni lectores del camino de syscalls.

`anomaly_log.c` posee el registro de 16 entradas y ofrece un contrato común
en `include/orch/anomaly_log.h`. La respuesta IPC usa el mismo snapshot que
sotctl: elimina un segundo recorrido manual, conserva orden cronológico y
traducción del PID al consultar, e inicializa el mensaje completo a cero.
El hook del WAL sigue registrando eventos de sistema con PID cero.

Main pasa de **3.745 a 3.461 líneas**. Los dos módulos nuevos tienen 180 y
58 líneas respectivamente. Sus headers describen propiedad y límites;
los comentarios históricos del código extraído se sustituyen por contratos.

## Verificación y alcance

- Build completo `ninja -C build sotOs-shell rootserver_image`: aprobado.
- `just test`: **51/51 suites**. Orch reúne **1.167 referencias en 30 grupos**.
- **171 referencias nuevas** bajo ASan/UBSan y warnings como errores: 54 de
  registro y 117 de consumo de eventos. Se originan en los cuerpos anteriores
  y en la antigua respuesta IPC, no en una copia de la implementación nueva.
- Registro: vacío, capacidad, sobrescritura, vuelta de la secuencia de 16 bits,
  límites y NULL, lectura repetida, cambio de traducción PID y padding completo.
  Eventos: señales ausentes, header tardío, presupuesto, retraso/descarte,
  rebinding, gating del WAL, versión ocupada, slots libres, error de escritura
  y ausencia de endpoint init. Se enlaza el ring productivo de procd.
- Cinco cuerpos conservan sus tokens tras los cambios explícitos de nombres,
  parámetros y declaraciones. Nueve archivos de recursos y lectores permanecen
  iguales, incluidos spawn, fork, execve, fault loop y el replay de procd.
- QEMU/KVM, disco privado y mismo sotShell: cinco intercambios por imagen,
  con las mismas observaciones: dos consultas `anomaly-log` (5 y 6 entradas),
  glibc completado y Python 3.12.13 desde shell trusted. No se observaron los
  faults inesperados buscados. El disco original mantiene su hash.
- Formato: **94 archivos**, cero diferencias, clang-format 18.1.8.
  Inventario y whitespace revisados con `just repo-check` y `git diff --check`.

La comparación nativa normaliza únicamente las dos direcciones host del
mensaje de resolución SHM. La comparación guest acredita los cinco
intercambios; no acredita equivalencia de todo el serial. Un primer intento
exigía cuatro registros procd completos y falló: el registro de slot 0 de la
imagen anterior está intercalado con BOOTSTRAP de root. Se conservan tres
registros completos antes y cuatro después, sus crudos y el intento inicial;
no se reconstruye la línea ni se transforma esa comparación en PASS.

El contrato sigue siendo best-effort: backlog no se rearma por sí mismo,
el espejo lee estado actual con ocho intentos y NBSend no confirma recepción.
La tabla SHM conserva la confianza y comprobaciones anteriores; no se añade
una validación general de offsets ni se prueba concurrencia del escritor.
La secuencia del registro vuelve a cero tras 65.535. Ver
[contratos y límites](../../src/orch/README.md#eventos-de-procesos-y-registro-de-anomalías).

No se ejecutó otro combo SSH. Los resultados históricos mantienen sus
binarios y hashes; M-SERIAL y FULL no cambian. La siguiente frontera sigue
siendo sesiones SSH y bombas de red, además de las deudas de staging y rechazo
de argumentos del tramo anterior. El trabajo queda pausado tras publicar.

## Evidencia

[Directorio local](../../evidence/refactor-orch-events-20260914/): fuentes base,
extracción anterior, fixtures, corpus, logs nativos, auditoría de código,
build, batería general, runner QEMU y serial crudo. Los tests mantenidos están
en [tests/host/orch](../../tests/host/orch/README.md#eventos-de-procd-y-registro-de-anomalías).

| Artefacto | SHA-256 |
| --- | --- |
| Fuentes base ZIP | `bebbf09b51993797fc6755264bbd6cd4790a93a6db023d96cb1caa593665965c` |
| Delta código ZIP | `34dbd59c1a5c78836a545b493a06a37dc477834083ad099c5cba882b8d7acadc` |
| Rootserver anterior | `ecf98835a571b8458c2a868f75d642afa74d6bfb1b6ffa054f7211f4c1ccf4dd` |
| Rootserver nuevo | `50d5658dc6e9d292cb3698b44f4f2dfbeccce82ec0cc79cec4c6149c5a91ece4` |
| Orch nuevo | `cdbf7b41a497bcfafbc8c5b5d25983b22e610e8d8bfbc4015d6e1a1dba962da2` |
| Serial anterior | `72219e5ee2ec0f602e798553521778799a4cc9401f9db751f6703422fe6ce37b` |
| Serial nuevo | `175d273f891bef5dfc79376f2e2f9290c48ae93f8aa5e6812988feab89c136b1` |
| Disco original antes/después | `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5` |
