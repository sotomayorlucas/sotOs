# tests

```sh
make test          # todo
make test-quick    # sin langsec ni la nanoVM
```

| Prueba | Qué comprueba | Sobre qué |
|---|---|---|
| `check_sdf.py` | invariantes de confinamiento y coherencia con `layout.h`; 5 defectos plantados deben detectarse | el SDF |
| `check_links.py` | todo enlace interno de los `.md` resuelve dentro del árbol; ninguno sale del repositorio | el árbol |
| `host/capsule_test.c` | SHA-256 y HMAC contra vectores publicados; cápsulas con un negativo por código de rechazo | host |
| `host/loader_test.c` | carga del ELF invitado real, pila inicial, límites de `guest_ptr`, ELFs rotos | host |
| `guest_on_linux.py` | el programa del sotBox es un binario Linux: mismas respuestas bajo `qemu-aarch64` | host |
| `langsec.sh` | pruebas heredadas de MercuriOS para comic (sin CBMC ni mutantes) | host |
| `smoke_nanovm.py` | sotHyper arranca Linux hasta el login | QEMU |
| `smoke_qemu.py` | el corte vertical: 16 comprobaciones con red, teclado y pantalla reales | QEMU |

`qemu_harness.py` arranca QEMU sin ventana, inyecta teclas por QMP en el
dispositivo virtio-keyboard y captura la pantalla.

Regla del repositorio: una comprobación que no puede fallar no cuenta. Las de
confinamiento prueban los dos sentidos (lo válido pasa, lo inválido no) o
comparan el mismo estímulo bajo dos configuraciones.

Lo que **no** hay: pruebas de rendimiento, de carga, de concurrencia de varias
conexiones, fuzzing del gate o del compositor en el target, ni hardware real.
