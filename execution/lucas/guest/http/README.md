# http_server · el invitado HTTP

El programa del slot que habla HTTP: un servidor de notas, mínimo. Es un
ejecutable Linux estático, igual que `modbus_server`, de la arquitectura para la
que se construya, y se puede correr fuera del sistema:

    qemu-aarch64 build/guest/http_server.elf 8080
    qemu-riscv64 build/riscv64/guest/http_server.elf 8080

Sin argumento escucha en el 8080. Atiende un cliente por vez.

Todo es de este repositorio (MIT): `http_server.c` y la libc mínima de los
invitados (`../linux_libc.c`, `../include/`). No usa bibliotecas de terceros.

## Qué atiende

| Pedido | Respuesta |
|---|---|
| `GET /` | 200, una página chica |
| `GET /api/v1/status` | 200, JSON: `{"status":"ok","requests":N,"note_bytes":M}` |
| `GET /api/v1/notes` | 200, la nota guardada (vacía si no hay) |
| `POST /api/v1/notes` | 201, guarda el cuerpo como nota: `{"saved":M}` |
| `PUT /api/v1/notes` | 200, lo mismo |
| `DELETE /api/v1/notes` | 200, la borra |
| `HEAD` de cualquiera de los `GET` | las mismas cabeceras, sin cuerpo |
| otro método en una ruta que existe | 405, con `Allow` |
| otra ruta | 404 |
| una nota de más de 200 bytes, o un pedido de más de 1023 | 413 |
| una primera línea sin método y destino | 400, y corta |

Lo que sigue a un `?` en el destino no se mira.

## Lo que contesta y lo que acepta

**Contesta** dentro del subconjunto que deja pasar la frontera
(`mercury/http/http_wire.h`): cada respuesta mide menos de 292 bytes, lleva un
`Content-Length` exacto y ningún `Transfer-Encoding`. La de un `HEAD` no lleva
`Content-Length` ni cuerpo. Si contestara otra cosa, el gate cortaría la
conexión de un cliente legítimo.

**Acepta** bastante más, como cualquier servidor escrito sin pensar en quién
tiene adelante: fines de línea de un solo LF, HTTP/1.0, el método en minúsculas,
varios espacios entre palabras, un `Content-Length` con signo, con ceros adelante
o repetido, pedidos sin `Host`, y pedidos encadenados. No es un descuido: es la
línea de base contra la que compara Shadow Twin. Cada una de esas cosas la
frontera la rechaza y este programa la atendería.

`tests/http_guest_on_linux.py` fija las dos mitades contra el binario sin
instrumentar, y pasa cada respuesta por el modelo del contrato de salida.

## Límites

- Una nota, en memoria. Se pierde al reiniciar el slot.
- Sin TLS, sin autenticación, sin conexiones en paralelo.
- No entiende `Transfer-Encoding`, ni `Expect`, ni `Connection: close`: la
  conexión dura hasta que el cliente la cierra.

## Llamadas al sistema

Ocho de las 17 que atiende LucAs: `socket`, `bind`, `listen`, `accept`,
`recvfrom`, `sendto`, `close` y `write`. No agrega ninguna.
