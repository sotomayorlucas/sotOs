# tests

```sh
make test          # todo
make test-quick    # sin langsec ni la nanoVM
```

| Prueba | Qué comprueba | Sobre qué |
|---|---|---|
| `check_sdf.py` | invariantes de confinamiento, un solo escritor por región de contrato y coherencia con `layout.h`; 6 defectos plantados deben detectarse. Lo mismo para el perfil nanoVM (N1 a N7, 7 defectos plantados) | los dos SDF |
| `check_links.py` | todo enlace interno de los `.md` resuelve dentro del árbol; ninguno sale del repositorio | el árbol |
| `host/ring_test.c` | anillos: cada extremo corre con los permisos de mapeo que le da el SDF (una escritura indebida mata la prueba); orden, registros, productor hostil | host |
| `host/capsule_test.c` | hashes y Ed25519 contra vectores publicados (RFC 8032) y una firma maleada; cápsulas con 19 negativos | host |
| `host/loader_test.c` | carga del ELF invitado real, pila inicial, límites de `guest_ptr`, ELFs rotos | host |
| `guest_on_linux.py` | el programa del sotBox es un binario Linux: mismas respuestas bajo `qemu-aarch64` | host |
| `langsec.sh` | pruebas heredadas de MercuriOS para comic (sin CBMC ni mutantes) | host |
| `host/tunnel_filter_test.c` | filtro del túnel de sotHyper: 3 tramas que pasan y 21 variantes de una sola diferencia que se descartan | host |
| `smoke_nanovm_mercury.py` | el slot sotHyper detrás de Mercury, de punta a punta: 31 comprobaciones con red y puerto serie reales (pedido válido hasta el invitado y vuelta; inválido cortado o con señuelo sin llegar al invitado; sin egreso directo; `sotsh` detiene y reinicia) | QEMU |
| `smoke_qemu.py` | el corte vertical: 16 comprobaciones con red, teclado y pantalla reales | QEMU |

`qemu_harness.py` arranca QEMU sin ventana, inyecta teclas por QMP en el
dispositivo virtio-keyboard y captura la pantalla. `smoke_nanovm_mercury.py`
trae su propio arnés: ese perfil no tiene teclado ni pantalla y a `sotsh` se le
escribe por el puerto serie.

Regla del repositorio: una comprobación que no puede fallar no cuenta. Las de
confinamiento prueban los dos sentidos (lo válido pasa, lo inválido no) o
comparan el mismo estímulo bajo dos configuraciones.

Lo que **no** hay: pruebas de rendimiento, de carga, de concurrencia de varias
conexiones, fuzzing del gate o del compositor en el target, ni hardware real.
