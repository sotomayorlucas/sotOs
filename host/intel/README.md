# host/intel · de lo que un atacante hizo en el engaño a inteligencia y detección (Fase 5)

Toma el NDJSON que exporta `sothostd` (Fase 3) y, por cada **sesión de atacante** (una conexión de red con comportamientos observados), produce: un paquete **STIX 2.1** validado,
un evento en **MISP**, las técnicas de **MITRE ATT&CK**, reglas **Sigma generadas** que cierran el ciclo en Security Analytics (Fase 4) y el **grafo de procedencia** para **Graph Hunter**.
sotOs sigue siendo una fuente de señal, no un SOC: **nada de esto corre dentro de sotOs.**

Arquitectura, mediciones y límites: [`docs/management-plane.md`](../../docs/management-plane.md) §10.

## Uso

```bash
just intel-up                                  # MISP (la primera vez tarda varios minutos: inicializa la base; credenciales en ~/.local/state/sotos-intel, 0600)
just intel-process ~/.local/state/sothostd/lab-01/export /tmp/intel-out --misp
just siem-setup-extra /tmp/intel-out/rules     # carga las reglas generadas (la de sotos al detector; la de network, como regla del tipo `network`)
just intel-down                                # baja MISP (los datos quedan; --purge los borra)

just test-intel                                # el gate OFFLINE (sin VM ni Docker; entra en la línea de base)
just test-intel-live                           # el criterio de salida EN VIVO: atacante por SSH → hallazgo → MISP → regla → Graph Hunter (~10 min)
```

MISP escucha **solo en `127.0.0.1:18443`**, con versiones **fijadas** (misp-core v2.5.48) y TLS autofirmado (el cliente lo sabe: solo habla con loopback). Necesita ~2,5 GB de RAM.

## Qué hay

| Archivo | Qué es |
|---|---|
| `extract.py` | observaciones (comportamientos) e **IoC** a partir de los eventos exportados. Un comportamiento es lo que el atacante *hizo*; un IoC es un dato que identifica su *infraestructura* y se puede buscar en otra red (hoy, **IP públicas** o de documentación RFC 5737). |
| `attack.py`, `attack.lock` | el mapeo a técnicas (depende de la ruta o del puerto, no sólo del tipo de evento), validado contra los datos **oficiales** de ATT&CK (v19.2, sha256 fijado). |
| `stix_export.py` | el paquete STIX 2.1: `attack-pattern` oficiales, un `indicator` por IoC, `observed-data` por comportamiento, un `report` por sesión. Ids deterministas (uuid5): MISP no duplica al reimportar. Valida con el validador oficial de OASIS. |
| `mispctl.py`, `docker-compose.yml` | MISP en contenedores (`init up status import events down`) y la importación con las etiquetas de la galaxia **nativa** de ATT&CK. |
| `sigmagen.py` | las reglas Sigma generadas: `sotos-gen-ioc-destino` (logsource `sotos`) y `sotos-gen-ioc-red` (logsource `network`). Id y título **estables**: un IoC nuevo actualiza la misma regla. |
| `gh_export.py`, `gh_client.py`, `gh_hunt.rs` | el grafo de procedencia en el formato que Graph Hunter ya lee (sin tocar su código), su cliente y un binario de hunting que se compila contra su repositorio, en el caché. |
| `intelctl.py` | el orquestador: `process --export <dir> --out <dir> [--misp]`. |
| `env.py`, `requirements.lock` | el entorno aislado (`uv`, Python 3.12) con `stix2`, el validador y PyMISP, **versiones fijadas**; los esquemas JSON de STIX 2.1 se bajan al commit fijado y se verifican por el hash del árbol. |

## Lo que NO produce (dicho)

`sottrace` no emite **dominios**, **líneas de comandos** ni **hashes** de lo descargado: el extractor no inventa lo que el sensor no ve. Por eso los IoC son sólo direcciones IP y las
reglas generadas sólo vigilan destinos. Si se quieren dominios o hashes, el guest tiene que emitirlos (decisión pendiente, §10.6).
