# Los dos modos de la demo

Un guion, dos ejecutores. El runbook operativo esta en
[docs/operations/arsenal-demo.md](../../docs/operations/arsenal-demo.md); esto
describe como esta partido el codigo y por que.

| Archivo | Responsabilidad |
| --- | --- |
| `script.py` | El guion como dato: un beat por cosa que pasa en pantalla, con su propio marcador de verificacion. No ejecuta nada. |
| `stage.py` | El invitado vivo: arranque de QEMU, tecleo por el monitor y espera de marcadores sobre el serial. No sabe que es un acto. |
| `auto.py` | Lo corre solo y emite un veredicto con evidencia. |
| `live.py` | Lo apunta y deja que el operador marque el ritmo. |

## Por que el guion es un dato y no dos scripts

Porque los dos modos tienen que contar lo mismo. Si el automatico y el
interactivo fueran dos secuencias separadas, la primera vez que alguien ajusta
un comando en uno de los dos se desincronizan en silencio, y eso se descubre en
la mesa. Con una sola lista, una divergencia es un bug de codigo.

## Por que se teclea por el monitor y se lee por el serial

En la demo con ventana, las dos vistas del guion —la shell canary y, tras F12,
la consola del operador— son la **misma** consola en pantalla, alimentada por el
teclado virtio. El serial es otra consola. Para que el publico vea el F12 hay
que escribir donde mira el publico, y eso es `sendkey` por el monitor de QEMU.

El serial se usa solo para **leer**: la salida de la consola en pantalla tambien
sale por el UART, asi que cada beat espera su marcador en el log crudo en vez de
dormir un tiempo fijo. Es el mismo par que ya usa `tools/cine-capture.sh`.

## Por que `wait()` devuelve un offset y no un booleano

Para que el veredicto sea auditable. Con el offset guardado en `report.json`,
cualquiera puede abrir el serial y comprobar que el marcador se escribio
**despues** del beat, en vez de creerle al reporte. El modo de fallo que esto
previene es concreto: el serial de un arranque tiene decenas de miles de bytes y
varias frases del guion aparecen mas de una vez, asi que una busqueda sobre el
archivo entero pondria en verde cualquier corrida.

`tests/host/demo/script_tests.py` fija esa propiedad, ademas de comprobar que
todo comando del guion sea tecleable y que todo beat obligatorio traiga su
prueba.

## Alcance

Estos dos modos demuestran y verifican **su propia corrida**: que cada paso
ocurrio y que no hubo faults del host. No miden fidelidad de la decepcion ni
contencion; eso lo hacen sus gates, y el
[inventario](../../docs/gate-inventory.md) dice cual cubre que. Un PASS aca no
amplia ninguna de esas garantias.

Tampoco reconstruyen imagenes ni terminan un QEMU ajeno: si hay uno vivo, se
niegan a arrancar.
